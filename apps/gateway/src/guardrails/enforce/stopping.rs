//! The `stop` rules' decision on one window of streamed text
//! (`guardrails::stop`, docs/guardrails-design.md §14 "Output stopping
//! (#845)").
use super::output::enforces;
use super::{
    Action, Budget, CUSTOM_BUDGET, Decision, Event, Policy, RefusalKind, mark_refused, refuse,
};
use crate::guardrails::detector::{Inspection, Part, Spans};
use crate::guardrails::policy::{Category, OnError, OutputMode};
use crate::guardrails::stop::{CONTEXT, Due, fits_reach};

/// A `stop` rule's verdict on one window.
pub enum StopCheck {
    /// Nothing stops the stream; `pending` is where the earliest match still
    /// held back starts; `skipped` are the fail-open rules that did not read
    /// the window (the text is let go unread by them).
    Clear {
        pending: Option<usize>,
        skipped: Vec<Event>,
    },
    Stop(Decision),
}

impl Policy {
    fn stop_rules(&self) -> impl Iterator<Item = &super::CompiledRule> {
        self.output
            .iter()
            .filter(|r| r.output_mode == OutputMode::Stop)
    }
    /// Whether a window of `len` bytes may cost more than an inline read:
    /// custom patterns (anyone's, on a local layer), or personal data past
    /// what is read inline elsewhere. The built-in shapes on a bounded
    /// window are read inline.
    pub fn stop_needs_slot(&self, len: usize, personal_inline: usize) -> bool {
        self.stop_rules()
            .any(|r| r.custom || (r.personal && len > personal_inline))
    }
    /// Whether the window read's slots are the local layers' (their custom
    /// patterns or personal data are anyone's).
    pub fn stop_is_local(&self) -> bool {
        self.stop_rules()
            .any(|r| r.local_custom || r.local_personal)
    }

    /// The `stop` rules' decision on one window: a finding that ends by
    /// `due.settled`, or has grown to `holdback`, stops the stream
    /// (`stopped`); one past it is held back (`pending`, the earliest start),
    /// and so is an AWS secret key's label still open at the window's end
    /// (its value comes last, after any whitespace). A fail-closed rule that
    /// cannot read the window (its pattern no longer compiles, or matches
    /// longer than the window holds with `holdback`, or its scan could not
    /// finish) stops the stream before anything unread leaves; a fail-open
    /// one lets the window go unread by it (`skipped`).
    pub fn stop_window(&self, due: &Due, holdback: usize) -> StopCheck {
        let mut window = Inspection::default();
        window.push(&due.text, Part::Content);
        let budget = Budget::time(CUSTOM_BUDGET);
        let mut pending: Option<usize> = None;
        let mut skipped = Vec::new();
        let mut hold = |at: usize| pending = Some(pending.map_or(at, |p| p.min(at)));
        for r in self.stop_rules() {
            let fail_closed = r.on_error == OnError::FailClosed;
            let fits = r
                .detector
                .as_ref()
                .filter(|d| fits_reach(d.reach(), holdback));
            let found = fits.map(|d| d.spans(&window, &budget));
            let Some(Ok(Spans::Found(found))) = found else {
                let kind = if fits.is_some() {
                    RefusalKind::Unavailable
                } else {
                    RefusalKind::DetectorFailed
                };
                if fail_closed {
                    return StopCheck::Stop(stop_failed(r, kind));
                }
                skipped.push(r.event(r.first(), Action::Skipped, 1));
                continue;
            };
            for f in found.0 {
                // Held back only while it may still turn out data: one that
                // grew to the holdback is a finding already.
                let long = f.span.len().saturating_add(CONTEXT) >= holdback;
                if f.span.end <= due.settled || long {
                    return StopCheck::Stop(stopped(r, f.category, f.kind));
                }
                hold(f.span.start);
            }
            // An AWS secret key's label with only whitespace (a separator,
            // part of a value) after it, open at the window's end.
            if due.open && r.categories.contains(&Category::Secret) {
                // The window's own text, without `OPEN` after it.
                let open = due.text.len() - due.text.chars().last().map_or(0, char::len_utf8);
                if let Some(start) = crate::guardrails::secrets::open_label(&due.text[..open]) {
                    if (open - start).saturating_add(CONTEXT) >= holdback {
                        return StopCheck::Stop(stopped(r, Category::Secret, None));
                    }
                    hold(start);
                }
            }
        }
        StopCheck::Clear { pending, skipped }
    }
    /// The verdict on a window no scan slot was free for in time: a
    /// fail-closed `stop` rule stops the stream (`guardrail_unavailable`);
    /// a fail-open one lets it go unread (`skipped`).
    pub fn stop_unread(&self) -> StopCheck {
        let mut skipped = Vec::new();
        for r in self.stop_rules() {
            if r.on_error == OnError::FailClosed {
                return StopCheck::Stop(stop_failed(r, RefusalKind::Unavailable));
            }
            skipped.push(r.event(r.first(), Action::Skipped, 1));
        }
        StopCheck::Clear {
            pending: None,
            skipped,
        }
    }
    /// Whether `rule` enforces on output (stops or withholds it).
    pub fn enforces_output(&self, rule: uuid::Uuid) -> bool {
        self.output.iter().any(|r| r.id == rule && enforces(r))
    }
}

/// A stop rule's finding: the stream stops (`stopped`, refused).
fn stopped(
    r: &super::CompiledRule,
    category: Category,
    kind: Option<crate::guardrails::policy::Kind>,
) -> Decision {
    let mut decision = Decision {
        output: true,
        ..Decision::default()
    };
    decision.events.push(Event {
        kind,
        ..r.event(category, Action::Stopped, 1)
    });
    refuse(&mut decision, r, RefusalKind::OutputBlocked, category);
    mark_refused(&mut decision);
    decision
}

/// A fail-closed `stop` rule that could not read a window: the stream stops.
fn stop_failed(r: &super::CompiledRule, kind: RefusalKind) -> Decision {
    let mut decision = Decision {
        output: true,
        ..Decision::default()
    };
    decision
        .events
        .push(r.event(r.first(), Action::DetectorFailed, 1));
    refuse(&mut decision, r, kind, r.first());
    mark_refused(&mut decision);
    decision
}
