//! The output decision (docs/guardrails-design.md §7, §14 "Output monitor",
//! "Output blocking"): a workspace's output rules run on what one attempt
//! delivered, once, after the upstream ended. A monitor rule never withholds
//! output and its `on_error` has no effect on it: what it finds is
//! `monitored`, output past the cap `skipped` (once per rule), a scan that
//! could not finish `detector_failed`. A block rule's output is held until
//! this decision: what it finds is `blocked` and refuses the output, and
//! under `fail_closed` output it could not check is refused too. A stop
//! rule's output is read in windows as it streams (`stop_window`) and cut at
//! its first finding (`stopped`); at the end it decides on the whole output
//! like a block rule.
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;

use super::{
    Action, Budget, CUSTOM_BUDGET, Decision, DetectContext, Event, Findings, Policy, RefusalKind,
    mark_refused, refuse,
};
use crate::guardrails::output::OutputText;
use crate::guardrails::policy::{OnError, OutputMode};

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

    /// Whether a rule holds output back until it is checked (`stop` or
    /// `block`): the engine then holds the delivered attempt's output
    /// (`output_hold`).
    pub fn holds_output(&self) -> bool {
        self.output.iter().any(enforces)
    }
    /// Whether the held output is released as `stop` rules read it (no
    /// `block` rule holds the whole response).
    pub fn stops_output(&self) -> bool {
        self.holds_output()
            && !self
                .output
                .iter()
                .any(|r| r.output_mode == OutputMode::Block)
    }
    /// Whether a rule that holds output fails closed (then output it could
    /// not check is withheld, else it is released and recorded).
    pub fn holds_fail_closed(&self) -> bool {
        self.output
            .iter()
            .any(|r| enforces(r) && r.on_error == OnError::FailClosed)
    }

    /// The output rules' decision on what one attempt delivered. A block
    /// rule's finding refuses it (`guardrail_output_blocked`); a fail-closed
    /// block rule that could not read all of it refuses it too (past the cap
    /// `guardrail_output_too_large`, a spent budget `guardrail_unavailable`,
    /// a pattern that no longer compiles `guardrail_detector_failed`); a
    /// fail-open one records and lets it through. Monitor rules never refuse.
    pub fn decide_output(&self, output: &OutputText) -> Decision {
        #[cfg(test)]
        if self.output.iter().any(|r| {
            super::SPEND_BUDGET
                .lock()
                .unwrap()
                .get_mut(&r.id)
                .and_then(std::collections::VecDeque::pop_front)
                .unwrap_or(false)
        }) {
            return self.decide_output_with(output, &Budget::steps(0));
        }
        self.decide_output_with(output, &Budget::time(CUSTOM_BUDGET))
    }
    /// As [`Policy::decide_output`], within `budget`.
    pub fn decide_output_with(&self, output: &OutputText, budget: &Budget) -> Decision {
        let mut decision = Decision {
            output: true,
            ..Decision::default()
        };
        let input = output.inspection();
        let builtin: OnceCell<Findings> = OnceCell::new();
        let personal = RefCell::new(HashMap::new());
        let ctx = DetectContext {
            budget,
            builtin: &builtin,
            personal: &personal,
        };
        for r in &self.output {
            // A model rule decides after the pattern rules, through its own
            // detector call (`Engine::output_model_stage`).
            if r.model.is_some() {
                continue;
            }
            let closed = enforces(r) && r.on_error == OnError::FailClosed;
            if output.overflowed() {
                decision.events.push(r.event(r.first(), Action::Skipped, 1));
                if closed {
                    refuse(&mut decision, r, RefusalKind::OutputTooLarge, r.first());
                }
            }
            if input.is_empty() {
                continue;
            }
            // A stored pattern that no longer compiles, or a detector that
            // gave no verdict: the rule could not run.
            let inspected = r
                .detector
                .as_ref()
                .and_then(|d| d.inspect(&ctx, &input).ok());
            let Some(inspected) = inspected else {
                decision
                    .events
                    .push(r.event(r.first(), Action::DetectorFailed, 1));
                if closed {
                    refuse(&mut decision, r, RefusalKind::DetectorFailed, r.first());
                }
                continue;
            };
            if let Some(category) = inspected.spent {
                decision
                    .events
                    .push(r.event(category, Action::DetectorFailed, 1));
                if closed {
                    refuse(&mut decision, r, RefusalKind::Unavailable, category);
                }
            }
            for (category, kind, count) in inspected.counts {
                if count > 0 {
                    let count = u32::try_from(count).unwrap_or(u32::MAX).min(1_000_000);
                    let action = match r.output_mode {
                        OutputMode::Block => Action::Blocked,
                        OutputMode::Stop => Action::Stopped,
                        _ => Action::Monitored,
                    };
                    decision.events.push(Event {
                        kind,
                        ..r.event(category, action, count)
                    });
                    if enforces(r) {
                        refuse(&mut decision, r, RefusalKind::OutputBlocked, category);
                    }
                }
            }
        }
        mark_refused(&mut decision);
        decision
    }
    /// The decision when the output could not be scanned now (no output
    /// scan slot in time, no room in the held-output budget): a fail-closed
    /// block rule withholds it (retryable `guardrail_unavailable`), every
    /// other output rule records `skipped`.
    pub fn output_skipped(&self) -> Decision {
        self.skipped_of(|_| true)
    }
    /// As [`Policy::output_skipped`] for the pattern rules only: what the
    /// pattern pass decides when it cannot scan now. The model rules then
    /// decide on their own (`Engine::output_model_stage`), so each rule is
    /// recorded once.
    pub fn output_patterns_skipped(&self) -> Decision {
        self.skipped_of(|r| r.model.is_none())
    }
    /// As [`Policy::output_skipped`] for every rule but those `left_out`
    /// (the rules another part of the check decides).
    pub fn output_skipped_except(&self, left_out: &[uuid::Uuid]) -> Decision {
        self.skipped_of(|r| !left_out.contains(&r.id))
    }
    /// As [`Policy::output_skipped`] for the rules `only`.
    pub fn output_skipped_only(&self, only: &[uuid::Uuid]) -> Decision {
        self.skipped_of(|r| only.contains(&r.id))
    }
    /// Whether an output rule is a pattern rule (the pattern pass has work).
    pub fn output_has_patterns(&self) -> bool {
        self.output.iter().any(|r| r.model.is_none())
    }
    fn skipped_of(&self, of: impl Fn(&super::CompiledRule) -> bool) -> Decision {
        let mut decision = Decision {
            output: true,
            ..Decision::default()
        };
        for r in self.output.iter().filter(|r| of(r)) {
            if enforces(r) && r.on_error == OnError::FailClosed {
                decision
                    .events
                    .push(r.event(r.first(), Action::DetectorFailed, 1));
                refuse(&mut decision, r, RefusalKind::Unavailable, r.first());
            } else {
                decision.events.push(r.event(r.first(), Action::Skipped, 1));
            }
        }
        if let Some(refusal) = &mut decision.refusal {
            refusal.scanned = false;
        }
        mark_refused(&mut decision);
        decision
    }
}

impl Policy {
    /// The decision on output past the per-attempt cap while it is held: a
    /// fail-closed block rule stops it (`guardrail_output_too_large`), every
    /// output rule records `skipped` (nothing is scanned: the stop does not
    /// depend on what the output holds).
    pub fn output_too_large(&self) -> Decision {
        let mut decision = Decision {
            output: true,
            ..Decision::default()
        };
        for r in &self.output {
            decision.events.push(r.event(r.first(), Action::Skipped, 1));
            if enforces(r) && r.on_error == OnError::FailClosed {
                refuse(&mut decision, r, RefusalKind::OutputTooLarge, r.first());
            }
        }
        mark_refused(&mut decision);
        decision
    }
    /// The decision on a request whose output this release never reads (a
    /// native batch's results) under a block rule: refused
    /// (`guardrail_not_supported`, run it in the gateway instead), whatever
    /// the rule's `on_error`, as an enforcing input rule refuses one.
    pub fn output_unread(&self) -> Option<Decision> {
        let r = self.output.iter().find(|r| enforces(r))?;
        let mut decision = Decision {
            output: true,
            ..Decision::default()
        };
        decision.events.push(r.event(r.first(), Action::Skipped, 1));
        refuse(&mut decision, r, RefusalKind::NotSupported, r.first());
        mark_refused(&mut decision);
        Some(decision)
    }
    /// What a block rule records for output it let through unheld
    /// (fail-open: no room in the held-output budget): `skipped`.
    pub fn output_released(&self) -> Vec<Event> {
        self.output
            .iter()
            .filter(|r| enforces(r))
            .map(|r| r.event(r.first(), Action::Skipped, 1))
            .collect()
    }
}

impl Policy {
    /// Whether an output rule does not enforce (a monitor rule), and those
    /// rules as a policy of their own (`unenforced_output`): what checks the
    /// text that arrived before another rule stopped a stream. Without one,
    /// nothing is left to check.
    pub fn has_unenforced_output(&self) -> bool {
        self.output.iter().any(|r| !enforces(r))
    }
    /// See [`Policy::has_unenforced_output`].
    pub fn unenforced_output(&self) -> Option<Policy> {
        let output: Vec<_> = self
            .output
            .iter()
            .filter(|r| !enforces(r))
            .cloned()
            .collect();
        (!output.is_empty()).then(|| Policy {
            rules: Vec::new(),
            output,
        })
    }
}

impl Decision {
    /// This decision with only the rules that do not enforce on output
    /// (monitor rules): what they found in output another rule cut.
    pub fn unenforced(mut self, policy: &Policy) -> Self {
        self.refusal = None;
        self.events.retain(|e| {
            policy
                .output
                .iter()
                .any(|r| r.id == e.rule_id && !enforces(r))
        });
        for e in &mut self.events {
            e.refused = false;
            e.refuses = false;
        }
        self
    }
    /// This decision on output that never reached the client (it dropped the
    /// stream while the output was held, or the upstream failed): nothing
    /// was enforced on it, so a block rule's findings are `monitored` and
    /// nothing is refused.
    pub fn undelivered(mut self) -> Self {
        self.refusal = None;
        for e in &mut self.events {
            if matches!(e.action, Action::Blocked | Action::Stopped) {
                e.action = Action::Monitored;
            }
            e.refused = false;
            e.refuses = false;
        }
        self
    }
}

/// Whether an output rule enforces (stops or withholds output) rather than
/// monitors.
pub(super) fn enforces(r: &super::CompiledRule) -> bool {
    r.output_mode >= OutputMode::Stop
}

impl super::CompiledRule {
    /// Whether this rule withholds output until it is checked (`block`).
    pub fn enforces_output(&self) -> bool {
        enforces(self)
    }
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
