//! What a model detector's rule runs with, and how its detector call's
//! failures are answered (#843, design §4): System One and the LLM judge
//! (#844), each a [`ModelDetector`] variant with its arm in `Engine::ask`.
use super::policy::{Category, Threshold};
use crate::inference::{error::InferenceError, workload_types::SystemoneResponse};

/// A model rule's `timeout_ms` when it sets none (never beyond the request's
/// deadline).
pub const DEFAULT_TIMEOUT_MS: u32 = 5_000;

/// A runnable model rule's detector call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRule {
    /// The detector model's public name.
    pub model: String,
    pub timeout_ms: u32,
    pub detector: ModelDetector,
    /// What it reads of a generation request (`new_content`, or `all`).
    pub scope: super::policy::DetectorScope,
    /// A judge rule's own rubric (category `custom`), asked in a call of
    /// its own.
    pub rubric: Option<String>,
}

/// The model detector a rule asks, with its own settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelDetector {
    /// One `noul` question per category (`guardrails::systemone`); a
    /// category is found at `threshold` (thousandths).
    Systemone { threshold: Threshold },
    /// A chat model asked by a rubric per category, answering with the
    /// `report` tool (`guardrails::judge`); a category is found flagged at
    /// `threshold` (thousandths).
    /// `custom`: the rule judges by its own rubric ([`ModelRule::rubric`]),
    /// in a call of its own.
    Judge { threshold: Threshold, custom: bool },
}
impl ModelDetector {
    /// The most new content one detector call sends, in bytes of UTF-8.
    pub fn max_input_bytes(self) -> usize {
        match self {
            Self::Systemone { .. } => super::systemone::MAX_INPUT_BYTES,
            Self::Judge { .. } => super::judge::MAX_INPUT_BYTES,
        }
    }
    /// The detector's name (the metrics' `detector` label).
    pub fn label(self) -> &'static str {
        match self {
            Self::Systemone { .. } => "systemone",
            Self::Judge { .. } => "llm_judge",
        }
    }
    /// Whether two rules of this detector that name the same model (and
    /// `timeout_ms`) are asked in one call, each reading the shared answer
    /// with its own settings.
    pub fn same_call(self, other: Self) -> bool {
        match (self, other) {
            (Self::Systemone { .. }, Self::Systemone { .. }) => true,
            // A rule with its own rubric is never asked with another's.
            (Self::Judge { custom: a, .. }, Self::Judge { custom: b, .. }) => !a && !b,
            (Self::Systemone { .. }, Self::Judge { .. })
            | (Self::Judge { .. }, Self::Systemone { .. }) => false,
        }
    }
    /// The categories of `categories` this rule finds in a call's answers,
    /// or `None` for an invalid answer.
    pub fn found(self, categories: &[Category], answers: &Answers) -> Option<Vec<Category>> {
        match (self, answers) {
            (Self::Systemone { threshold }, Answers::Systemone(r)) => {
                super::systemone::found(threshold, categories, r)
            }
            (Self::Judge { threshold, .. }, Answers::Judge(verdict)) => {
                verdict.as_ref().map(|v| v.found(threshold, categories))
            }
            // A call's answer is of the detector that made it.
            (Self::Systemone { .. }, Answers::Judge(_))
            | (Self::Judge { .. }, Answers::Systemone(_)) => None,
        }
    }
}

/// What one detector call answered.
pub enum Answers {
    /// Boxed: a System One answer is large beside a verdict.
    Systemone(Box<SystemoneResponse>),
    /// The judge's verdict for the call's categories; `None` when its answer
    /// was not exactly the `report` call (an invalid verdict).
    Judge(Option<super::judge::Verdict>),
}

/// How a detector call's failure is answered under a fail-closed rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Transient (a timeout, a busy route, pool, share or scope, an
    /// unavailable or overloaded provider, a cooling or draining route, the
    /// store): 503 `guardrail_unavailable`, retryable.
    Unavailable,
    /// The detector cannot answer for this configuration (its model missing,
    /// unavailable to the workspace or unsupported, an unbounded price, a
    /// request it rejects, an invalid answer): 503
    /// `guardrail_detector_failed`, not retryable.
    DetectorFailed,
    /// The request's own credentials or limits refused the detector call (a
    /// key revoked meanwhile, a budget, unresolved usage, a token
    /// reservation, its key's or workspace's requests at once or per minute,
    /// a provider's own rate limit): that error, unchanged.
    Denied(InferenceError),
    /// The text is more than the detector model reads: 400
    /// `guardrail_input_too_large`, not retryable.
    TooLarge,
}

/// The class of a detector call's error. Exhaustive: a new error is classed
/// here before it compiles.
pub fn failure(error: InferenceError) -> Failure {
    use InferenceError as E;
    match error {
        E::Timeout
        | E::ScopeBusy
        | E::UpstreamUnavailable
        | E::Overloaded
        | E::RouteCoolingDown(_)
        | E::RouteDrained(_)
        | E::Storage
        | E::GuardrailUnavailable
        | E::GuardrailThrottled(_) => Failure::Unavailable,
        // `Busy` is a requests-at-once or per-minute limit of the request's
        // key or workspace (a full guardrail pool or share is not an error
        // of the call: `DetectError::NotMade`), or the provider's 429.
        E::Busy
        | E::Unauthenticated
        | E::BudgetExceeded(_)
        | E::UnresolvedUsage(_)
        | E::TokenReservationExceedsLimit(_)
        | E::JobLimitExceeded(_) => Failure::Denied(error),
        E::InvalidRequest
        | E::InvalidField(_)
        | E::UnknownField(_)
        | E::ModelUnavailable
        | E::Unsupported
        | E::Configuration
        | E::PriceUnbounded
        | E::ImageEditNotPriced
        | E::UpstreamRejected
        | E::InvalidUpstream
        | E::Guardrail(_) => Failure::DetectorFailed,
        E::ContextLength => Failure::TooLarge,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_classed_as_the_design_says() {
        use InferenceError as E;
        assert_eq!(failure(E::ContextLength), Failure::TooLarge);
        for e in [
            E::Timeout,
            E::UpstreamUnavailable,
            E::RouteCoolingDown(3),
            E::Storage,
        ] {
            assert_eq!(failure(e), Failure::Unavailable, "{e:?}");
        }
        for e in [
            E::BudgetExceeded(crate::inference::error::LimitScope::Workspace),
            E::Unauthenticated,
            E::Busy,
        ] {
            assert_eq!(failure(e), Failure::Denied(e), "{e:?}");
        }
        for e in [
            E::ModelUnavailable,
            E::Unsupported,
            E::Configuration,
            E::InvalidUpstream,
        ] {
            assert_eq!(failure(e), Failure::DetectorFailed, "{e:?}");
        }
    }
}
