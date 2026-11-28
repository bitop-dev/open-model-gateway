//! The model rules' stage of the guardrail step (#843, design §3 and §4):
//! each model rule's detector call, bounded by the workspace's share of the
//! detector pool and the request's deadline, and its verdict recorded on the
//! decision (`guardrails::enforce::model_rules`).
use uuid::Uuid;

use crate::auth::Principal;
use crate::guardrails::enforce::{Decision, Policy, RefusalKind};
use crate::guardrails::policy::Workload;
use crate::inference::error::InferenceError;

/// What the model rules' stage leaves of a request's deadline for recording
/// its decisions: a detector call that runs out of time is recorded as
/// `detector_failed` before the request's own deadline drops the stage.
const RECORDING_TIME: std::time::Duration = std::time::Duration::from_millis(250);

/// The request a model stage decides on (`Engine::model_stage`): the client
/// request its detector calls are linked to, its workload and its deadline.
#[derive(Clone, Copy)]
pub(super) struct ModelStage {
    pub(super) parent: Uuid,
    pub(super) workload: Workload,
    pub(super) deadline: tokio::time::Instant,
}

impl crate::inference::Engine {
    /// The model rules' stage (#843, design §3 and §4): after the pattern
    /// rules, and only when none of them refused, each model rule that
    /// applies asks its detector model about `text` (the request's new
    /// content) through its own detector call ([`Self::ask`]) within its
    /// `timeout_ms` and the request's deadline, less the time recording the
    /// decision takes. They run at once, but never more of them than a
    /// workspace's share of the detector pool, so a policy with more model
    /// rules than the share still answers on an idle gateway. A finding is
    /// monitored or blocked like a pattern rule's; a failure records
    /// `detector_failed` and refuses under a fail-closed rule (§4's
    /// classes). Returns the denial a fail-closed rule's detector call met,
    /// which the request is answered with unchanged unless a rule blocked it
    /// ([`Decision::denied`]). No input, answer or score is kept.
    pub(super) async fn model_stage(
        &self,
        principal: &Principal,
        policy: &Policy,
        stage: ModelStage,
        text: Option<&str>,
        decision: &mut Decision,
    ) -> Option<InferenceError> {
        use crate::guardrails::model::{Failure, failure};
        use futures_util::StreamExt as _;
        if decision.refusal.is_some() {
            return None;
        }
        let text = text.filter(|t| !t.trim().is_empty())?;
        let rules: Vec<_> = policy.model_rules(stage.workload).collect();
        let (fits, too_large): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .partition(|(_, m)| text.len() <= m.detector.max_input_bytes());
        for (r, _) in too_large {
            decision.model_verdict(r, Err(RefusalKind::InputTooLarge));
        }
        let deadline = stage
            .deadline
            .checked_sub(RECORDING_TIME)
            .unwrap_or(stage.deadline);
        let calls: Vec<_> = fits
            .iter()
            .map(|&(r, model)| self.ask(principal, stage.parent, r, model, text, deadline))
            .collect();
        let answers: Vec<_> = futures_util::stream::iter(calls)
            .buffered(self.guardrail_shares.share())
            .collect()
            .await;
        let mut denial = None;
        for ((r, _), answer) in fits.iter().zip(answers) {
            match answer {
                Ok(Some(found)) => decision.model_verdict(r, Ok(&found)),
                Ok(None) => decision.model_verdict(r, Err(RefusalKind::DetectorFailed)),
                Err(error) => match failure(error) {
                    Failure::Unavailable => {
                        decision.model_verdict(r, Err(RefusalKind::Unavailable));
                        if let Some(seconds) = error.retry_after_seconds() {
                            decision.wait_at_least(seconds);
                        }
                    }
                    Failure::DetectorFailed => {
                        decision.model_verdict(r, Err(RefusalKind::DetectorFailed));
                    }
                    Failure::Denied(error) => {
                        if let Some(event) = decision.model_denied(r) {
                            denial.get_or_insert((event, error));
                        }
                    }
                },
            }
        }
        decision.model_refused();
        let (event, error) = denial?;
        decision.denied(event).then_some(error)
    }

    /// One model rule's detector call about `text`, by `deadline` and its
    /// own `timeout_ms` (from when it starts): the categories it found, or
    /// `None` for an invalid answer. A second model detector adds its arm.
    async fn ask(
        &self,
        principal: &Principal,
        parent: Uuid,
        rule: &crate::guardrails::enforce::CompiledRule,
        model: &crate::guardrails::model::ModelRule,
        text: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Vec<crate::guardrails::policy::Category>>, InferenceError> {
        use crate::guardrails::{model::ModelDetector, systemone};
        let started = std::time::Instant::now();
        let until = deadline.min(
            tokio::time::Instant::now()
                + std::time::Duration::from_millis(u64::from(model.timeout_ms)),
        );
        let found = match model.detector {
            ModelDetector::Systemone { threshold } => {
                let request = systemone::request(&model.model, &rule.categories, text);
                let response = self.detect(*principal, parent, request, until).await?;
                systemone::found(threshold, &rule.categories, &response)
            }
        };
        crate::metrics::METRICS
            .guardrail_detector_seconds(model.detector.label(), started.elapsed());
        Ok(found)
    }
}
