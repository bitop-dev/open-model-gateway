//! The `stop` rules' decision on one window of streamed text
//! (`guardrails::stop`, docs/guardrails-design.md §14 "Output stopping
//! (#845)").
use super::{Action, Budget, Decision, Event, Policy, RefusalKind, mark_refused, refuse};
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
impl StopCheck {
    /// Both verdicts on one window: a stop wins, what is held back is the
    /// earlier, and the rules that did not read it are both's.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Stop(d), _) | (_, Self::Stop(d)) => Self::Stop(d),
            (
                Self::Clear {
                    pending: a,
                    skipped: mut s,
                },
                Self::Clear {
                    pending: b,
                    skipped: t,
                },
            ) => {
                s.extend(t);
                let pending = match (a, b) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                Self::Clear {
                    pending,
                    skipped: s,
                }
            }
        }
    }
}

/// Which part of the `stop` rules a window read covers: what costs little
/// on the stream's task (`Inline`: the built-in shapes, and personal data
/// unless `personal`), or what may cost more off the async workers in a
/// scan slot (`Slot`: custom patterns, anyone's on a local layer, and
/// personal data when `personal` says a window can pass what is read inline).
/// Both parts of one read take the same `personal`, so every part of every
/// rule is in exactly one of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StopPart {
    Inline { personal: bool },
    Slot { personal: bool },
}

impl Policy {
    fn stop_rules(&self) -> impl Iterator<Item = &super::CompiledRule> {
        self.output
            .iter()
            .filter(|r| r.output_mode == OutputMode::Stop)
    }
    /// Whether a stop rule's window read takes a scan slot.
    fn slot_rule(r: &super::CompiledRule, personal: bool) -> bool {
        r.custom || (r.personal && personal)
    }
    /// Whether any stop rule's window read takes a scan slot (`personal`:
    /// a window can pass what personal data is read inline).
    pub fn stop_has_slot_rules(&self, personal: bool) -> bool {
        self.stop_rules().any(|r| Self::slot_rule(r, personal))
    }
    /// Whether the window read's slots are the local layers' (their custom
    /// patterns or personal data are anyone's).
    pub fn stop_is_local(&self) -> bool {
        self.stop_rules()
            .any(|r| r.local_custom || r.local_personal)
    }

    /// The `stop` rules' decision on one window, for `part`: a finding that
    /// ends by `due.settled`, or has grown to `holdback`, stops the stream
    /// (`stopped`); one past it is held back (`pending`, the earliest start),
    /// and so is an AWS secret key's label still open at the window's end
    /// (its value comes last, after any whitespace). A fail-closed rule that
    /// cannot read the window (its pattern no longer compiles, or matches
    /// longer than the window holds with `holdback`, or its scan could not
    /// finish) stops the stream before anything unread leaves; a fail-open
    /// one lets the window go unread by it (`skipped`).
    pub fn stop_window(
        &self,
        due: &Due,
        holdback: usize,
        part: StopPart,
        budget: &Budget,
    ) -> StopCheck {
        let mut window = Inspection::default();
        window.push(&due.text, Part::Content);
        let mut pending: Option<usize> = None;
        let mut skipped = Vec::new();
        let mut hold = |at: usize| pending = Some(pending.map_or(at, |p| p.min(at)));
        let (StopPart::Inline { personal } | StopPart::Slot { personal }) = part;
        let inline = matches!(part, StopPart::Inline { .. });
        for r in self.stop_rules() {
            let slot = Self::slot_rule(r, personal);
            let read = match (inline, slot) {
                (false, false) => continue,
                // A slot rule's cheap part (its built-in shapes, its personal
                // data while windows stay small) is read inline.
                (true, true) => r
                    .detector
                    .as_ref()
                    .map(|d| d.cheap_spans(&window, budget, !personal)),
                // The rest of a slot rule (its custom patterns, its personal
                // data on large windows), read nowhere else.
                (false, true) => r
                    .detector
                    .as_ref()
                    .filter(|d| fits_reach(d.reach(), holdback))
                    .map(|d| d.costly_spans(&window, budget, personal)),
                (true, false) => r
                    .detector
                    .as_ref()
                    .filter(|d| fits_reach(d.reach(), holdback))
                    .map(|d| d.spans(&window, budget)),
            };
            let found = match read {
                Some(Ok(Spans::Found(found))) => found,
                // The cheap part of a rule whose patterns no longer compile
                // is the slot part's failure.
                None if inline && slot => continue,
                other => {
                    let kind = if other.is_some() {
                        RefusalKind::Unavailable
                    } else {
                        RefusalKind::DetectorFailed
                    };
                    if r.on_error == OnError::FailClosed {
                        return StopCheck::Stop(stop_failed(r, kind));
                    }
                    skipped.push(r.event(r.first(), Action::Skipped, 1));
                    continue;
                }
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
            // part of a value) after it, open at the window's end; read with
            // the built-in shapes.
            if due.open && inline && r.categories.contains(&Category::Secret) {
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
    /// The decision when a window read failed and its windows are gone
    /// (never, short of a panic): the stream stops, `guardrail_unavailable`.
    pub fn stop_broken(&self) -> Decision {
        let r = self.stop_rules().next();
        r.map_or_else(Decision::default, |r| {
            stop_failed(r, RefusalKind::Unavailable)
        })
    }
    /// The verdict of the slot rules on a window no scan slot was free for
    /// in time: a fail-closed one stops the stream (`guardrail_unavailable`);
    /// a fail-open one lets it go unread (`skipped`). The built-in shapes
    /// (`StopPart::Inline`) are read all the same.
    pub fn stop_unread(&self, personal: bool) -> StopCheck {
        let mut skipped = Vec::new();
        for r in self.stop_rules().filter(|r| Self::slot_rule(r, personal)) {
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
