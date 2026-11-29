//! How a refusal reads in an error body and what it records.
use serde_json::Value;

use super::{Refusal, RefusalKind};
use crate::guardrails::policy::OutputMode;

/// What a decision records (`guardrail_events.action`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Monitored,
    Redacted,
    Blocked,
    /// A `stop` rule's finding cut the output stream (#845).
    Stopped,
    DetectorFailed,
    Skipped,
}
impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitored => "monitored",
            Self::Redacted => "redacted",
            Self::Blocked => "blocked",
            Self::Stopped => "stopped",
            Self::DetectorFailed => "detector_failed",
            Self::Skipped => "skipped",
        }
    }
}

impl Refusal {
    /// The `guardrail` object of an error body: the policy (rule set), the
    /// rule, the stage, the category family and the detector.
    pub fn json(&self) -> Value {
        serde_json::json!({
            "policy_id": self.rule_set_id,
            "rule_id": self.rule_id,
            "stage": if self.output { "output" } else { "input" },
            "category": self.category.as_str(),
            "detector": self.detector.as_str(),
        })
    }
}

/// The action a refusal of `kind` by a rule whose output mode is `mode`
/// records: a `stop` rule's finding stops the output, a `block` rule's
/// withholds it.
pub(super) fn refusing_action(kind: RefusalKind, mode: OutputMode) -> Action {
    match kind {
        RefusalKind::OutputBlocked if mode == OutputMode::Stop => Action::Stopped,
        RefusalKind::InputBlocked | RefusalKind::OutputBlocked => Action::Blocked,
        RefusalKind::NotSupported | RefusalKind::OutputTooLarge => Action::Skipped,
        RefusalKind::DetectorFailed => Action::DetectorFailed,
        RefusalKind::Unavailable | RefusalKind::InputTooLarge => Action::DetectorFailed,
    }
}
