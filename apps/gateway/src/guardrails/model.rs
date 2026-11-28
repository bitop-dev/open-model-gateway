//! What a model detector's rule runs with, and how its detector call's
//! failures are answered (#843, design §4). System One is the first model
//! detector; another (the LLM judge, #844) adds its own [`ModelDetector`]
//! variant and its arm in `Engine::ask`.
use super::policy::Threshold;
use crate::inference::error::InferenceError;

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
}

/// The model detector a rule asks, with its own settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelDetector {
    /// One `noul` question per category (`guardrails::systemone`); a
    /// category is found at `threshold` (thousandths).
    Systemone { threshold: Threshold },
}
impl ModelDetector {
    /// The most new content one detector call sends, in bytes of UTF-8.
    pub fn max_input_bytes(self) -> usize {
        match self {
            Self::Systemone { .. } => super::systemone::MAX_INPUT_BYTES,
        }
    }
    /// The detector's name (the metrics' `detector` label).
    pub fn label(self) -> &'static str {
        match self {
            Self::Systemone { .. } => "systemone",
        }
    }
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
    /// reservation): that error, unchanged.
    Denied(InferenceError),
}

/// The class of a detector call's error. Exhaustive: a new error is classed
/// here before it compiles.
pub fn failure(error: InferenceError) -> Failure {
    use InferenceError as E;
    match error {
        E::Timeout
        | E::Busy
        | E::ScopeBusy
        | E::UpstreamUnavailable
        | E::Overloaded
        | E::RouteCoolingDown(_)
        | E::RouteDrained(_)
        | E::Storage
        | E::GuardrailUnavailable
        | E::GuardrailThrottled(_) => Failure::Unavailable,
        E::Unauthenticated
        | E::BudgetExceeded(_)
        | E::UnresolvedUsage(_)
        | E::TokenReservationExceedsLimit(_)
        | E::JobLimitExceeded(_) => Failure::Denied(error),
        E::InvalidRequest
        | E::InvalidField(_)
        | E::UnknownField(_)
        | E::ContextLength
        | E::ModelUnavailable
        | E::Unsupported
        | E::Configuration
        | E::PriceUnbounded
        | E::UpstreamRejected
        | E::InvalidUpstream
        | E::Guardrail(_) => Failure::DetectorFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_classed_as_the_design_says() {
        use InferenceError as E;
        for e in [
            E::Timeout,
            E::Busy,
            E::UpstreamUnavailable,
            E::RouteCoolingDown(3),
            E::Storage,
        ] {
            assert_eq!(failure(e), Failure::Unavailable, "{e:?}");
        }
        for e in [
            E::BudgetExceeded(crate::inference::error::LimitScope::Workspace),
            E::Unauthenticated,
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
