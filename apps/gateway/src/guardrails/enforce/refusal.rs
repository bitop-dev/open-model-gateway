//! How a refusal reads in an error body and what it records.
use serde_json::Value;

use super::{Action, Refusal, RefusalKind};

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

/// The action a refusal of `kind` records.
pub(super) fn refusing_action(kind: RefusalKind) -> Action {
    match kind {
        RefusalKind::InputBlocked | RefusalKind::OutputBlocked => Action::Blocked,
        RefusalKind::NotSupported | RefusalKind::OutputTooLarge => Action::Skipped,
        RefusalKind::DetectorFailed => Action::DetectorFailed,
        RefusalKind::Unavailable | RefusalKind::InputTooLarge => Action::DetectorFailed,
    }
}
