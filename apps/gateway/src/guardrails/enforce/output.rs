//! The output decision (docs/guardrails-design.md §7 "Monitor"): a
//! workspace's output rules run on what one attempt delivered, once, after
//! the response ended. Monitor never withholds output, so this decision
//! never refuses and `on_error` has no effect on output: what a rule finds
//! is recorded as `monitored`, output past the cap as `skipped` (once per
//! rule), and a scan that could not finish as `detector_failed`.
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;

use super::{Action, Budget, CUSTOM_BUDGET, Decision, DetectContext, Event, Findings, Policy};
use crate::guardrails::output::OutputText;

impl Policy {
    /// Whether any rule checks generation output (otherwise no output is
    /// collected).
    pub fn watches_output(&self) -> bool {
        !self.output.is_empty()
    }
    /// Whether an output rule scans custom patterns.
    pub fn output_has_custom(&self) -> bool {
        self.output.iter().any(|r| r.custom)
    }
    /// Whether an output rule looks for personal data.
    pub fn output_has_personal(&self) -> bool {
        self.output.iter().any(|r| r.personal)
    }
    /// Whether a local layer's writer chose an output rule's custom patterns
    /// or personal data (its scans use the local output slots).
    pub fn output_is_local(&self) -> bool {
        self.output
            .iter()
            .any(|r| r.local_custom || r.local_personal)
    }

    /// The output rules' decision on what one attempt delivered.
    pub fn decide_output(&self, output: &OutputText) -> Decision {
        self.decide_output_with(output, &Budget::time(CUSTOM_BUDGET))
    }
    /// As [`Policy::decide_output`], within `budget`.
    pub fn decide_output_with(&self, output: &OutputText, budget: &Budget) -> Decision {
        let mut decision = Decision::default();
        let input = output.inspection();
        let builtin: OnceCell<Findings> = OnceCell::new();
        let personal = RefCell::new(HashMap::new());
        let ctx = DetectContext {
            budget,
            builtin: &builtin,
            personal: &personal,
        };
        for r in &self.output {
            if output.overflowed() {
                decision.events.push(r.event(r.first(), Action::Skipped, 1));
            }
            if input.is_empty() {
                continue;
            }
            // A stored pattern that no longer compiles: the rule could not
            // run (recorded, never refused).
            let Some(detector) = r.detector.as_ref() else {
                decision
                    .events
                    .push(r.event(r.first(), Action::DetectorFailed, 1));
                continue;
            };
            let Ok(inspected) = detector.inspect(&ctx, &input) else {
                decision
                    .events
                    .push(r.event(r.first(), Action::DetectorFailed, 1));
                continue;
            };
            if let Some(category) = inspected.spent {
                decision
                    .events
                    .push(r.event(category, Action::DetectorFailed, 1));
            }
            for (category, kind, count) in inspected.counts {
                if count > 0 {
                    let count = u32::try_from(count).unwrap_or(u32::MAX).min(1_000_000);
                    decision.events.push(Event {
                        kind,
                        ..r.event(category, Action::Monitored, count)
                    });
                }
            }
        }
        decision
    }
    /// The decision when the output could not be scanned (no output scan
    /// slot in time): every output rule `skipped`.
    pub fn output_skipped(&self) -> Decision {
        Decision {
            events: self
                .output
                .iter()
                .map(|r| r.event(r.first(), Action::Skipped, 1))
                .collect(),
            ..Decision::default()
        }
    }
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
