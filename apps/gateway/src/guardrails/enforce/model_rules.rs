//! The model rules' part of a decision (#843, design §4): which rules a
//! detector model decides, what text it reads, and how its verdicts are
//! recorded. The detector calls themselves are the engine's
//! (`inference/guardrails/model_stage.rs`).
use super::*;
use crate::guardrails::model::{DEFAULT_TIMEOUT_MS, ModelDetector, ModelRule};
use crate::guardrails::policy::DetectorScope;

impl CompiledRule {
    /// A `detector_failed` decision, and why (`Event::failure`):
    /// `unavailable`, `input_too_large`, or `detector_failed` for any other
    /// failure (`denied`, the request's own limits, is set by
    /// `Decision::model_denied`).
    pub(super) fn failed_event(&self, category: Category, kind: RefusalKind) -> Event {
        Event {
            failure: Some(match kind {
                RefusalKind::Unavailable => "unavailable",
                RefusalKind::InputTooLarge => "input_too_large",
                _ => "detector_failed",
            }),
            ..self.event(category, Action::DetectorFailed, 1)
        }
    }
}

/// What a stored model rule this release runs asks: `None` for a rule of
/// another detector, or one that names no detector model.
pub(super) fn model_rule(rule: &crate::guardrails::policy::Rule) -> Option<ModelRule> {
    let model = rule.detector.reference.clone()?;
    let detector = match rule.detector.kind {
        DetectorKind::Systemone => ModelDetector::Systemone {
            threshold: rule
                .threshold
                .unwrap_or(crate::guardrails::systemone::DEFAULT_THRESHOLD),
        },
        DetectorKind::LlmJudge => ModelDetector::Judge {
            threshold: rule
                .threshold
                .unwrap_or(crate::guardrails::judge::DEFAULT_THRESHOLD),
            custom: rule.detector.rubric.is_some(),
        },
        _ => return None,
    };
    Some(ModelRule {
        model,
        timeout_ms: rule.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
        detector,
        scope: rule.detector.scope.unwrap_or(DetectorScope::NewContent),
        rubric: rule.detector.rubric.clone(),
    })
}

impl Refusal {
    /// A pattern scan whose custom-pattern budget ran out (a wall-clock
    /// budget a busy replica can spend too, so a batch line is tried again):
    /// an `Unavailable` that scanned, of a detector that runs in the
    /// gateway. A model detector's `Unavailable` is its call's answer, which
    /// a line's retry would only pay for again.
    pub fn spent(&self) -> bool {
        self.kind == RefusalKind::Unavailable
            && self.scanned
            && self.detector.egress() == crate::guardrails::policy::Egress::Local
    }
}

impl Policy {
    /// The model rules that apply to `workload`, with what each runs: their
    /// detector models decide after the pattern rules.
    pub fn model_rules(
        &self,
        workload: Workload,
    ) -> impl Iterator<Item = (&CompiledRule, &ModelRule)> {
        self.rules
            .iter()
            .filter(move |r| r.workloads.contains(&workload))
            .filter_map(|r| r.model.as_ref().map(|m| (r, m)))
    }
    /// The output rules with a detector model (#844): they decide after the
    /// output's pattern rules (`Engine::output_model_stage`).
    pub fn output_model_rules(&self) -> impl Iterator<Item = (&CompiledRule, &ModelRule)> {
        self.output
            .iter()
            .filter_map(|r| r.model.as_ref().map(|m| (r, m)))
    }
    /// The most text any of `workload`'s model rules reads (`None`: no
    /// model rule applies).
    pub fn model_input_cap(&self, workload: Workload) -> Option<usize> {
        self.model_rules(workload)
            .map(|(_, m)| m.detector.max_input_bytes())
            .max()
    }
}

/// The texts a generation request's model rules read: its new content, for
/// the rules of scope `new_content` (and as the fallback of a fail-open rule
/// of scope `all`, [`Self::of_rule`]), and every user and tool text, for
/// those of scope `all`, built only when a rule reads it. A request of
/// another workload has no turns: both are all of its content.
pub struct ModelTexts {
    new_content: Option<ModelText>,
    all: Option<ModelText>,
    same: bool,
}
impl ModelTexts {
    /// The texts of `request` under `policy`'s generation model rules.
    pub fn of_chat(policy: &Policy, request: &ChatRequest) -> Self {
        let Some(cap) = policy.model_input_cap(Workload::Generation) else {
            return Self::same(None);
        };
        let reads = |scope| {
            policy
                .model_rules(Workload::Generation)
                .any(|(_, m)| m.scope == scope)
        };
        Self {
            new_content: new_content(request, cap),
            all: reads(DetectorScope::All)
                .then(|| all_content(request, cap))
                .flatten(),
            same: false,
        }
    }
    /// One text for every scope (a request without turns).
    pub fn same(text: Option<ModelText>) -> Self {
        Self {
            new_content: text,
            all: None,
            same: true,
        }
    }
    /// The scope and text model rule `r` (`m`) reads (`None`: nothing to
    /// judge): its scope's, except that a fail-open rule of scope `all`
    /// whose text is more than its detector reads reads the new content.
    /// Failing open on the history would pass the new content unjudged, so
    /// a scope of `all` (a workspace's tightening) never asks less than the
    /// `new_content` rule it tightens; a fail-closed rule refuses instead.
    /// When both scopes read the same text (no assistant turn), it is the
    /// new content's, so rules of both scopes share one call.
    pub fn of_rule(&self, r: &CompiledRule, m: &ModelRule) -> (DetectorScope, Option<&ModelText>) {
        if self.same || m.scope == DetectorScope::NewContent {
            return (DetectorScope::NewContent, self.new_content.as_ref());
        }
        match self.all.as_ref() {
            Some(t)
                if t.bytes() > m.detector.max_input_bytes()
                    && r.on_error != OnError::FailClosed =>
            {
                (DetectorScope::NewContent, self.new_content.as_ref())
            }
            all if all == self.new_content.as_ref() => {
                (DetectorScope::NewContent, self.new_content.as_ref())
            }
            all => (DetectorScope::All, all),
        }
    }
}

/// The text the model rules read, or its length when that is more than any
/// of them reads (it is then never joined).
#[derive(Debug, PartialEq, Eq)]
pub enum ModelText {
    Text(String),
    TooLarge(usize),
}
impl ModelText {
    /// The text's length in bytes of UTF-8.
    pub fn bytes(&self) -> usize {
        match self {
            Self::Text(t) => t.len(),
            Self::TooLarge(n) => *n,
        }
    }
    /// `pieces` joined by blank lines, unless longer than `cap`; `None` when
    /// no piece has text.
    pub(crate) fn of(mut pieces: Vec<&str>, cap: usize) -> Option<Self> {
        pieces.retain(|t| !t.trim().is_empty());
        let separators = 2 * pieces.len().checked_sub(1)?;
        let len = pieces.iter().map(|t| t.len()).sum::<usize>() + separators;
        Some(if len > cap {
            Self::TooLarge(len)
        } else {
            Self::Text(pieces.join("\n\n"))
        })
    }
}

impl Decision {
    /// Record an output model rule's verdict (#844): each category found
    /// is `blocked` under a block rule, withholding the output
    /// (`guardrail_output_blocked`), else `monitored`; a failure (`Err`, the
    /// refusal it makes) records `detector_failed` (`skipped` past the cap) and withholds the output
    /// only under a fail-closed block rule (an output refusal never invites
    /// a retry). Call [`Decision::model_refused`] once every verdict is in.
    pub fn output_model_verdict(
        &mut self,
        r: &CompiledRule,
        verdict: Result<&[Category], RefusalKind>,
    ) {
        let blocking = r.output_mode >= OutputMode::Block;
        let found = match verdict {
            Ok(found) => found,
            Err(kind) => {
                // The action its refusal records: output past the cap is
                // `skipped`, as for the pattern rules; any other failure
                // `detector_failed`.
                self.events.push(r.event(
                    r.first(),
                    super::refusal::refusing_action(kind, r.output_mode),
                    1,
                ));
                if blocking && r.on_error == OnError::FailClosed {
                    refuse(self, r, kind, r.first());
                }
                return;
            }
        };
        for category in found {
            let action = if blocking {
                Action::Blocked
            } else {
                Action::Monitored
            };
            self.events.push(r.event(*category, action, 1));
            if blocking {
                refuse(self, r, RefusalKind::OutputBlocked, *category);
            }
        }
    }
    /// Record an output model rule whose call the guardrail pool or the
    /// workspace's share refused, as an output check without a slot: a
    /// fail-closed block rule withholds the output (`guardrail_unavailable`),
    /// every other rule records `skipped`.
    pub fn output_model_not_made(&mut self, r: &CompiledRule) {
        if r.output_mode >= OutputMode::Block && r.on_error == OnError::FailClosed {
            self.events
                .push(r.event(r.first(), Action::DetectorFailed, 1));
            refuse(self, r, RefusalKind::Unavailable, r.first());
        } else {
            self.events.push(r.event(r.first(), Action::Skipped, 1));
        }
    }
    /// Record an output model rule not asked because the client left: the
    /// output reaches no one, so nothing is withheld: `skipped`.
    pub fn output_model_unasked(&mut self, r: &CompiledRule) {
        self.events.push(r.event(r.first(), Action::Skipped, 1));
    }
    /// Record a model rule's verdict, as `decide` records a pattern rule's:
    /// each category found is monitored or blocked (one value: a model
    /// answers whether, not how many); a failure (`Err`, the refusal it
    /// makes) records `detector_failed` and refuses only under a fail-closed
    /// rule. Call [`Decision::model_refused`] once every verdict is in.
    pub fn model_verdict(&mut self, r: &CompiledRule, verdict: Result<&[Category], RefusalKind>) {
        let found = match verdict {
            Ok(found) => found,
            Err(kind) => {
                self.events.push(r.failed_event(r.first(), kind));
                if r.on_error == OnError::FailClosed {
                    refuse(self, r, kind, r.first());
                }
                return;
            }
        };
        let blocking = r.action == InputAction::Block;
        for category in found {
            let action = if blocking {
                Action::Blocked
            } else {
                Action::Monitored
            };
            self.events.push(r.event(*category, action, 1));
            if blocking {
                refuse(self, r, RefusalKind::InputBlocked, *category);
            }
        }
    }
    /// Record a model rule whose detector call the request's own
    /// credentials or limits refused (a budget, unresolved usage, a token
    /// reservation, a revoked key): `detector_failed`, refusing under a
    /// fail-closed rule, whose event's index is returned for
    /// [`Decision::denied`] (the request is then answered with that error
    /// unchanged, design §4, not a guardrail refusal).
    pub fn model_denied(&mut self, r: &CompiledRule) -> Option<usize> {
        let mut event = r.event(r.first(), Action::DetectorFailed, 1);
        event.failure = Some("denied");
        event.refuses = r.on_error == OnError::FailClosed;
        self.events.push(event);
        event.refuses.then(|| self.events.len() - 1)
    }
    /// Record a model rule whose detector call was not made (the guardrail
    /// pool or the workspace's share was full), as a pattern scan that found
    /// no slot: nothing was inspected, so a fail-closed rule refuses
    /// `Unavailable` with no decision of its own (`scanned: false`: it does
    /// not count toward the key's bound, and a batch line is tried again;
    /// `scope="guardrail_capacity"` counts it), and a fail-open rule records
    /// `skipped`.
    pub fn model_not_made(&mut self, r: &CompiledRule) {
        if r.on_error == OnError::FailOpen {
            self.events.push(r.event(r.first(), Action::Skipped, 1));
            return;
        }
        if self
            .refusal
            .is_none_or(|c| rank(RefusalKind::Unavailable) < rank(c.kind))
        {
            self.refusal = Some(Refusal {
                kind: RefusalKind::Unavailable,
                rule_set_id: r.rule_set_id,
                rule_id: r.id,
                category: r.first(),
                detector: r.kind,
                scanned: false,
                retry_after: 0,
                output: self.output,
            });
        }
    }
    /// A token count's model rules: a count is never judged, so each records
    /// `skipped`. An enforcing (block) rule keeps the prompt in the gateway:
    /// the count is the gateway's own estimate, or, when the estimate cannot
    /// read the request (`estimable` false: an image), it is refused
    /// `guardrail_not_supported`. Returns whether the count must stay local.
    pub fn count_unjudged(&mut self, policy: &Policy, estimable: bool) -> bool {
        if self.refusal.is_some() {
            return false;
        }
        let mut local = false;
        for (r, _) in policy.model_rules(Workload::Generation) {
            self.events.push(r.event(r.first(), Action::Skipped, 1));
            if r.action == InputAction::Block {
                local = true;
                if !estimable {
                    refuse(self, r, RefusalKind::NotSupported, r.first());
                }
            }
        }
        mark_refused(self);
        local
    }
    /// Mark the decision the request is refused with, once every model
    /// rule's verdict is recorded.
    pub fn model_refused(&mut self) {
        mark_refused(self);
    }
    /// Answer the request with the admission denial recorded at `event`
    /// ([`Decision::model_denied`]) unless a rule blocked it: a finding is
    /// the request's own answer, while a detector that failed or was
    /// unavailable says less than a spent budget, which a retry does not
    /// change. The denial then replaces the guardrail refusal, and its event
    /// is the one refused. Returns whether it does.
    pub fn denied(&mut self, event: usize) -> bool {
        if self
            .refusal
            .is_some_and(|r| r.kind == RefusalKind::InputBlocked)
        {
            return false;
        }
        self.refusal = None;
        for e in &mut self.events {
            e.refused = false;
        }
        self.events[event].refused = true;
        true
    }
    /// A retryable refusal waits at least `seconds` (a detector route
    /// cooling down): a sooner retry would only run the other detectors
    /// again.
    pub fn wait_at_least(&mut self, seconds: u32) {
        if let Some(r) = &mut self.refusal
            && r.kind == RefusalKind::Unavailable
        {
            r.retry_after = r.retry_after.max(seconds);
        }
    }
}

/// The text a model rule judges in a generation request: its new content,
/// what follows the last assistant turn (design §13.6; a trailing assistant
/// prefill does not count), the user's and the
/// tools' text, not the system prompt or earlier turns. Image parts are not
/// text; what cannot be read is decided by `decide` (`uninspectable`).
pub fn new_content(request: &ChatRequest, cap: usize) -> Option<ModelText> {
    // A trailing assistant turn is a prefill (the start of the answer the
    // client asks for), not history: the boundary is the last assistant turn
    // before the last turn of anyone else.
    let end = request
        .messages
        .iter()
        .rposition(|m| m.role != Role::Assistant)
        .map_or(0, |i| i + 1);
    let start = request.messages[..end]
        .iter()
        .rposition(|m| m.role == Role::Assistant)
        .map_or(0, |i| i + 1);
    ModelText::of(user_and_tool_text(&request.messages[start..end]), cap)
}

/// The text a model rule of scope `all` judges in a generation request: every
/// user and tool text, history included (a client writes its own history, so
/// text placed before an assistant turn of the client's is judged too); not
/// the system prompt, assistant turns or tool calls.
pub fn all_content(request: &ChatRequest, cap: usize) -> Option<ModelText> {
    ModelText::of(user_and_tool_text(&request.messages), cap)
}

/// The text of `messages`' user and tool turns, in order.
fn user_and_tool_text(messages: &[crate::inference::types::Message]) -> Vec<&str> {
    let mut texts: Vec<&str> = Vec::new();
    for m in messages {
        if !matches!(m.role, Role::User | Role::Tool) {
            continue;
        }
        match &m.content {
            Some(crate::inference::types::Content::Text(text)) => texts.push(text),
            Some(crate::inference::types::Content::Parts(parts)) => {
                for p in parts {
                    if let crate::inference::types::Part::Text(text) = p {
                        texts.push(text);
                    }
                }
            }
            None => {}
        }
    }
    texts
}

/// The text a model rule judges in a request of another workload: every
/// content segment of its inspection (it has no turns: all of it is new).
pub fn inspected_text(input: &Inspection<'_>, cap: usize) -> Option<ModelText> {
    let pieces = input
        .segments
        .iter()
        .filter(|s| s.part == Part::Content)
        .map(|s| s.text.as_ref())
        .collect();
    ModelText::of(pieces, cap)
}
