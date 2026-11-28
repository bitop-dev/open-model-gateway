//! Input enforcement (docs/guardrails-design.md §3 "Input", §4, §6): a
//! workspace's effective rules compiled for the engine, the text a request
//! sends upstream, and the decision for one request.
//!
//! Every rule runs on its own and the strictest outcome wins. A rule this
//! release cannot run (its detector, category, action or workload needs a
//! later release) is never skipped silently: it fails like a detector, under
//! its own `on_error`. A rule whose scan could not finish now (its budget ran
//! out, or no scan slot was free) is unavailable: the request is refused with
//! a retryable `guardrail_unavailable` whatever the rule's `on_error`, never
//! forwarded uninspected. The decision holds rule ids, codes and counts,
//! never matched text.
use std::cell::OnceCell;
use std::collections::BTreeSet;

use serde_json::Value;
use uuid::Uuid;

use super::detector::{Budget, DetectContext, Detector, Findings, Inspection, Part};
use super::policy::{
    Category, DetectorKind, EffectiveRule, InactiveReason, InputAction, Kind, Layer, OnError,
    OutputMode, RedactScope, Uninspectable, Workload,
};
use super::secrets::PatternDetector;
use crate::inference::types::{ChatRequest, Role};

/// One effective rule, ready to run.
#[derive(Clone)]
pub struct CompiledRule {
    pub id: Uuid,
    pub rule_set_id: Uuid,
    pub layer: Layer,
    pub revision: i64,
    pub kind: DetectorKind,
    pub categories: Vec<Category>,
    action: InputAction,
    on_error: OnError,
    workloads: BTreeSet<Workload>,
    uninspectable: Uninspectable,
    redact_scope: RedactScope,
    /// A local tightening entry made this platform rule stricter, so its
    /// outcome may be an owner-made choice.
    tightened: bool,
    /// `None`: a rule this release cannot run (a later release's detector,
    /// or a pattern that no longer compiles), or a model rule (`model`).
    detector: Option<std::sync::Arc<dyn Detector>>,
    /// A model rule this release runs (System One): its detector model
    /// decides, after the pattern rules (`Engine::model_stage`).
    pub model: Option<super::model::ModelRule>,
    /// The rule has custom patterns from a local layer (user-written).
    local_custom: bool,
    custom: bool,
    /// The rule looks for personal data (its scan's cost is the input's,
    /// like custom patterns'); `local_personal` when a local layer wrote it.
    personal: bool,
    local_personal: bool,
}

/// A workspace's effective input rules, and its output rules (`output`).
/// Empty when nothing applies, which is the common case: the engine then
/// does no work.
#[derive(Default)]
pub struct Policy {
    rules: Vec<CompiledRule>,
    /// Runnable rules with an output mode that cover generation (only
    /// `monitor` is runnable in this release): `enforce::output`.
    output: Vec<CompiledRule>,
}
impl Policy {
    /// The rules that run: active entries, and entries this release cannot
    /// run (which fail under their `on_error`). Inactive entries (egress under
    /// `local_only`, a dangling tightening) and runnable rules whose input
    /// action is `off` do not run.
    pub fn compile(effective: &[EffectiveRule]) -> Self {
        Self::compile_with(effective, &std::collections::HashMap::new())
    }
    /// As [`Policy::compile`], with the rules' custom-pattern detectors
    /// already compiled (`shared::detectors`, by rule id); a rule missing
    /// there is compiled here. Rules without custom patterns compile no
    /// regex (the built-in shapes are compiled once per process).
    pub fn compile_with(
        effective: &[EffectiveRule],
        compiled: &std::collections::HashMap<Uuid, super::shared::Compiled>,
    ) -> Self {
        let mut rules = Vec::new();
        let mut output = Vec::new();
        for e in effective {
            let Some(rule) = &e.rule else { continue };
            let runnable = match e.inactive_reason {
                None => true,
                Some(InactiveReason::NotRunnable) => false,
                Some(_) => continue,
            };
            let on_output = runnable
                && rule.output_mode != OutputMode::Off
                && rule.workloads.contains(&Workload::Generation);
            // A rule this release cannot run fails under its on_error whatever
            // its input action (it may enforce on output).
            let on_input = !runnable || rule.input_action != InputAction::Off;
            if !on_input && !on_output {
                continue;
            }
            let categories: Vec<Category> = rule.detector.categories.iter().copied().collect();
            let detector: Option<std::sync::Arc<dyn Detector>> = match rule.detector.kind {
                DetectorKind::Pattern if runnable => match compiled.get(&e.id) {
                    Some(shared) => shared.clone().map(|d| d as std::sync::Arc<dyn Detector>),
                    None => PatternDetector::within(
                        &categories,
                        &rule.detector.kinds.iter().copied().collect::<Vec<_>>(),
                        &rule.detector.patterns,
                        super::patterns::Limit::of(e.layer),
                    )
                    .map(|d| std::sync::Arc::new(d) as std::sync::Arc<dyn Detector>),
                },
                _ => None,
            };
            let model = match (rule.detector.kind, &rule.detector.reference) {
                (DetectorKind::Systemone, Some(model)) if runnable => {
                    Some(super::model::ModelRule {
                        model: model.clone(),
                        timeout_ms: rule.timeout_ms.unwrap_or(super::model::DEFAULT_TIMEOUT_MS),
                        detector: super::model::ModelDetector::Systemone {
                            threshold: rule
                                .threshold
                                .unwrap_or(super::systemone::DEFAULT_THRESHOLD),
                        },
                    })
                }
                _ => None,
            };
            let custom = !rule.detector.patterns.is_empty();
            let personal = !rule.detector.kinds.is_empty();
            let compiled = CompiledRule {
                id: e.id,
                rule_set_id: e.rule_set_id,
                layer: e.layer,
                revision: e.revision,
                kind: rule.detector.kind,
                categories,
                action: rule.input_action,
                on_error: rule.on_error,
                workloads: rule.workloads.clone(),
                uninspectable: rule.uninspectable,
                redact_scope: rule.redact_scope,
                tightened: !e.tightened_by.is_empty(),
                detector,
                model,
                local_custom: custom && e.layer == Layer::WorkspaceLocal,
                custom,
                personal,
                local_personal: personal && e.layer == Layer::WorkspaceLocal,
            };
            if on_output {
                output.push(compiled.clone());
            }
            if on_input {
                rules.push(compiled);
            }
        }
        Self { rules, output }
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.output.is_empty()
    }
    /// Whether any rule applies to `workload` (otherwise the request's text
    /// is not even collected).
    pub fn applies_to(&self, workload: Workload) -> bool {
        self.rules.iter().any(|r| r.workloads.contains(&workload))
    }
    /// Whether `rule` is one this release runs (not a later release's).
    pub fn runnable(&self, rule: Uuid) -> bool {
        self.rules
            .iter()
            .any(|r| r.id == rule && (r.detector.is_some() || r.model.is_some()))
    }
    /// The model rules that apply to `workload`, with what each runs: their
    /// detector models decide after the pattern rules.
    pub fn model_rules(
        &self,
        workload: Workload,
    ) -> impl Iterator<Item = (&CompiledRule, &super::model::ModelRule)> {
        self.rules
            .iter()
            .filter(move |r| r.workloads.contains(&workload))
            .filter_map(|r| r.model.as_ref().map(|m| (r, m)))
    }
    /// Whether any rule scans custom patterns.
    pub fn has_custom(&self) -> bool {
        self.rules.iter().any(|r| r.custom)
    }
    /// Whether any rule scans custom patterns a local layer's writer wrote
    /// (their scans use their own slots).
    pub fn has_local_custom(&self) -> bool {
        self.rules.iter().any(|r| r.local_custom)
    }
    /// Whether any rule looks for personal data.
    pub fn has_personal(&self) -> bool {
        self.rules.iter().any(|r| r.personal)
    }
    /// Whether a local layer's writer chose a personal-data rule (its scans
    /// use the local slots, as local custom patterns do).
    pub fn has_local_personal(&self) -> bool {
        self.rules.iter().any(|r| r.local_personal)
    }
}

/// Tests: for listed rules, whether each of their next decisions has its
/// custom-pattern budget spent at once (the real-path tests run with a long
/// budget).
#[cfg(test)]
pub static SPEND_BUDGET: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<Uuid, std::collections::VecDeque<bool>>>,
> = std::sync::LazyLock::new(Default::default);

/// The time a request's custom patterns may take in all (tests run with a
/// long one, so a stalled runner never turns into a refusal; the budget's
/// own behaviour is tested with step budgets).
pub const CUSTOM_BUDGET: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(60)
} else {
    std::time::Duration::from_millis(250)
};

/// The workloads whose input this release inspects (also through
/// `/v1/messages/count_tokens` and gateway-run batch lines). A rule may also
/// name images, transcription and realtime, which are never read: it decides
/// on them unread (`uninspectable`). Other workloads cannot be named.
pub const INSPECTED_WORKLOADS: [&str; 2] = ["generation", "embeddings"];

/// What a decision records (`guardrail_events.action`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Monitored,
    Redacted,
    Blocked,
    DetectorFailed,
    Skipped,
}
impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monitored => "monitored",
            Self::Redacted => "redacted",
            Self::Blocked => "blocked",
            Self::DetectorFailed => "detector_failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One recorded decision: a rule, a category, what happened and how many
/// distinct values were found (1 for a failure or a skip).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub rule_set_id: Uuid,
    pub rule_id: Uuid,
    pub revision: i64,
    pub layer: Layer,
    pub detector: DetectorKind,
    pub category: Category,
    /// The personal-data kind of a personal-data finding; `None` otherwise.
    pub kind: Option<Kind>,
    pub action: Action,
    pub count: u32,
    /// The decision the client was refused with.
    pub refused: bool,
    /// This rule's own verdict: the decision refuses its request, whether
    /// or not it is the one the client was refused with (several rules, or
    /// a finding and unreadable content, can each refuse one request).
    pub refuses: bool,
    /// The rule was a platform rule a local tightening made stricter.
    pub tightened: bool,
}

/// Why a request is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    /// A blocking rule found something (400 `guardrail_input_blocked`).
    InputBlocked,
    /// A fail-closed rule's scan could not finish now (503
    /// `guardrail_unavailable`, retryable).
    Unavailable,
    /// A fail-closed rule cannot run in this release (503
    /// `guardrail_detector_failed`, not retryable).
    DetectorFailed,
    /// An enforcing rule cannot read some of the request (400
    /// `guardrail_not_supported`).
    NotSupported,
    /// A fail-closed model rule's new content is above what one detector call
    /// sends (`ModelDetector::max_input_bytes`; 400 `guardrail_input_too_large`,
    /// not retryable).
    InputTooLarge,
}

/// The refusal a client sees: the rule set (policy), the rule, the category
/// family and the detector; ids and fixed codes only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub rule_set_id: Uuid,
    pub rule_id: Uuid,
    pub category: Category,
    pub detector: DetectorKind,
    /// Whether the request was scanned before it was refused: `false` when
    /// no scan slot was free (an `Unavailable` that says nothing about the
    /// input, so a batch line is tried again; a spent budget is the input's
    /// own and is not). Not part of the error body.
    pub scanned: bool,
    /// The least `Retry-After` of an `Unavailable` refusal, in seconds (0:
    /// the guardrail default): a detector route's cooldown. Not part of the
    /// error body.
    pub retry_after: u32,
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
            && self.detector.egress() == super::policy::Egress::Local
    }
    /// The `guardrail` object of an error body: the policy (rule set), the
    /// rule, the stage, the category family and the detector.
    pub fn json(&self) -> Value {
        serde_json::json!({
            "policy_id": self.rule_set_id,
            "rule_id": self.rule_id,
            "stage": "input",
            "category": self.category.as_str(),
            "detector": self.detector.as_str(),
        })
    }
}

/// The decision for one request.
#[derive(Default)]
pub struct Decision {
    pub events: Vec<Event>,
    pub refusal: Option<Refusal>,
    /// A redact rule found something to replace: unless the request is
    /// refused, it is rewritten (`Policy::redact`) before it is sent.
    pub redact: bool,
}

fn rank(kind: RefusalKind) -> u8 {
    match kind {
        RefusalKind::InputBlocked => 0,
        RefusalKind::Unavailable => 1,
        RefusalKind::DetectorFailed => 2,
        RefusalKind::NotSupported => 3,
        RefusalKind::InputTooLarge => 4,
    }
}

impl CompiledRule {
    fn event(&self, category: Category, action: Action, count: u32) -> Event {
        Event {
            rule_set_id: self.rule_set_id,
            rule_id: self.id,
            revision: self.revision,
            layer: self.layer,
            detector: self.kind,
            category,
            kind: None,
            action,
            count,
            refused: false,
            refuses: false,
            tightened: self.tightened,
        }
    }
    fn first(&self) -> Category {
        self.categories.first().copied().unwrap_or(Category::Custom)
    }
}

/// Make `r`'s refusal the request's unless a stronger one is already.
fn refuse(d: &mut Decision, r: &CompiledRule, kind: RefusalKind, category: Category) {
    let refusal = Refusal {
        kind,
        rule_set_id: r.rule_set_id,
        rule_id: r.id,
        category,
        detector: r.kind,
        scanned: true,
        retry_after: 0,
    };
    if d.refusal.is_none_or(|c| rank(kind) < rank(c.kind)) {
        d.refusal = Some(refusal);
    }
    // The refusing decision was just recorded.
    let action = refusing_action(kind);
    if let Some(e) = d
        .events
        .iter_mut()
        .rev()
        .find(|e| e.rule_id == r.id && e.category == category && e.action == action)
    {
        e.refuses = true;
    }
}
/// The action a refusal of `kind` records.
fn refusing_action(kind: RefusalKind) -> Action {
    match kind {
        RefusalKind::InputBlocked => Action::Blocked,
        RefusalKind::NotSupported => Action::Skipped,
        RefusalKind::DetectorFailed | RefusalKind::Unavailable | RefusalKind::InputTooLarge => {
            Action::DetectorFailed
        }
    }
}

/// A rule that gave no verdict. One that cannot run in this release
/// (`DetectorFailed`) fails under its own `on_error`. One that could not
/// finish now (`Unavailable`: its budget ran out, or no scan slot was free)
/// refuses the request with a retryable error whatever its `on_error`: a
/// request is never forwarded uninspected because the gateway was busy.
fn failed(d: &mut Decision, r: &CompiledRule, category: Category, kind: RefusalKind) {
    d.events.push(r.event(category, Action::DetectorFailed, 1));
    if kind == RefusalKind::Unavailable || r.on_error == OnError::FailClosed {
        refuse(d, r, kind, category);
    }
}

impl Policy {
    /// Run every rule that applies to `workload` on `input` (`None`: the
    /// workload carries no text a detector can read), within the request's
    /// custom-pattern budget.
    pub fn decide(&self, workload: Workload, input: Option<&Inspection<'_>>) -> Decision {
        #[cfg(test)]
        if self.spend_budget_now() {
            return self.decide_with(workload, input, &Budget::steps(0));
        }
        self.decide_with(workload, input, &Budget::time(CUSTOM_BUDGET))
    }
    /// Tests: whether this decision's budget is spent at once
    /// ([`SPEND_BUDGET`]: the next answer of a listed rule's sequence).
    #[cfg(test)]
    fn spend_budget_now(&self) -> bool {
        let mut spend = SPEND_BUDGET.lock().unwrap();
        self.rules.iter().any(|r| {
            spend
                .get_mut(&r.id)
                .and_then(std::collections::VecDeque::pop_front)
                .unwrap_or(false)
        })
    }
    /// The decision on a request whose text this release could read but
    /// does not (a native batch, sent to the provider's own batch API): an
    /// enforcing rule refuses it whatever its `uninspectable`, since letting
    /// it through would pass text the rule checks everywhere else (the
    /// client can run the batch in the gateway, which reads each line).
    pub fn decide_unread(&self, workload: Workload) -> Decision {
        self.decide_in(workload, None, &Budget::time(CUSTOM_BUDGET), true)
    }
    /// As [`Policy::decide`], within `budget`.
    pub fn decide_with(
        &self,
        workload: Workload,
        input: Option<&Inspection<'_>>,
        budget: &Budget,
    ) -> Decision {
        self.decide_in(workload, input, budget, false)
    }
    /// `readable_text`: the content is text the rule could read, sent
    /// unread (`decide_unread`), so `uninspectable: allow` does not pass it.
    fn decide_in(
        &self,
        workload: Workload,
        input: Option<&Inspection<'_>>,
        budget: &Budget,
        readable_text: bool,
    ) -> Decision {
        let mut decision = Decision::default();
        let builtin: OnceCell<Findings> = OnceCell::new();
        let personal = std::cell::RefCell::new(std::collections::HashMap::new());
        let ctx = DetectContext {
            budget,
            builtin: &builtin,
            personal: &personal,
        };
        for r in self
            .rules
            .iter()
            .filter(|r| r.workloads.contains(&workload))
        {
            if r.detector.is_none() && r.model.is_none() {
                failed(&mut decision, r, r.first(), RefusalKind::DetectorFailed);
                continue;
            }
            // Only a generation request is ever rewritten. A redact rule
            // covers generation alone (the write side refuses any other
            // workload; no database constraint does), so one that reaches
            // another workload anyway blocks what it finds: its value is
            // never sent as a Monitor rule's would be.
            let redacting = r.action == InputAction::Redact && workload == Workload::Generation;
            let blocking =
                r.action == InputAction::Block || (r.action == InputAction::Redact && !redacting);
            // A redact rule enforces too: what it cannot read it cannot
            // redact, so `deny` refuses it as a Block rule does.
            let enforcing = blocking || redacting;
            // A model rule's verdict on the text comes later (`judge`); what
            // it cannot read is decided here, as for every rule.
            if let (Some(input), Some(detector)) = (input, &r.detector) {
                let Ok(inspected) = detector.inspect(&ctx, input) else {
                    failed(&mut decision, r, r.first(), RefusalKind::DetectorFailed);
                    continue;
                };
                if let Some(category) = inspected.spent {
                    // The budget ran out: the custom patterns or the
                    // personal-data scan gave no verdict now (what they
                    // found until then still counts below).
                    failed(&mut decision, r, category, RefusalKind::Unavailable);
                }
                for (category, kind, count) in inspected.counts {
                    if count == 0 {
                        continue;
                    }
                    // A redact rule's findings are monitored until the
                    // rewrite replaces them with what it did; on a request
                    // another rule refuses, nothing was sent, and they stay.
                    decision.redact |= redacting;
                    let action = if blocking {
                        Action::Blocked
                    } else {
                        Action::Monitored
                    };
                    let count = u32::try_from(count).unwrap_or(u32::MAX).min(1_000_000);
                    decision.events.push(Event {
                        kind,
                        ..r.event(category, action, count)
                    });
                    if blocking {
                        refuse(&mut decision, r, RefusalKind::InputBlocked, category);
                    }
                }
            }
            if input.is_none_or(|i| i.uninspectable) {
                // Nothing was found: the rule could not read the request.
                decision.events.push(r.event(r.first(), Action::Skipped, 1));
                if enforcing && (r.uninspectable == Uninspectable::Deny || readable_text) {
                    refuse(&mut decision, r, RefusalKind::NotSupported, r.first());
                }
            }
        }
        mark_refused(&mut decision);
        decision
    }
    /// The decision when no scan could run now (no scan slot was free): every
    /// rule that applies is unavailable (a retryable refusal), except a rule
    /// this release cannot run, which is a detector failure under its own
    /// `on_error` as in [`Policy::decide_with`].
    pub fn unavailable(&self, workload: Workload) -> Decision {
        let mut decision = Decision::default();
        for r in self
            .rules
            .iter()
            .filter(|r| r.workloads.contains(&workload))
        {
            let kind = if r.detector.is_some() || r.model.is_some() {
                RefusalKind::Unavailable
            } else {
                RefusalKind::DetectorFailed
            };
            failed(&mut decision, r, r.first(), kind);
        }
        if let Some(refusal) = &mut decision.refusal {
            refusal.scanned = false;
        }
        mark_refused(&mut decision);
        decision
    }
}

impl Decision {
    /// Record a model rule's verdict, as `decide` records a pattern rule's:
    /// each category found is monitored or blocked (one value: a model
    /// answers whether, not how many); a failure (`Err`, the refusal it
    /// makes) records `detector_failed` and refuses only under a fail-closed
    /// rule. Call [`Decision::model_refused`] once every verdict is in.
    pub fn model_verdict(&mut self, r: &CompiledRule, verdict: Result<&[Category], RefusalKind>) {
        let found = match verdict {
            Ok(found) => found,
            Err(kind) => {
                self.events
                    .push(r.event(r.first(), Action::DetectorFailed, 1));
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
        event.refuses = r.on_error == OnError::FailClosed;
        self.events.push(event);
        event.refuses.then(|| self.events.len() - 1)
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
pub fn new_content(request: &ChatRequest) -> String {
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
    let mut texts: Vec<&str> = Vec::new();
    for m in &request.messages[start..end] {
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
    texts.retain(|t| !t.trim().is_empty());
    texts.join("\n\n")
}

/// The text a model rule judges in a request of another workload: every
/// content segment of its inspection (it has no turns: all of it is new).
pub fn inspected_text(input: &Inspection<'_>) -> String {
    input
        .segments
        .iter()
        .filter(|s| s.part == super::detector::Part::Content)
        .map(|s| s.text.as_ref())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Mark the event the request was refused with.
fn mark_refused(decision: &mut Decision) {
    // Exactly one event is the refused one: a later, stronger refusal (a
    // model rule's finding after another's failure) takes its place.
    for e in &mut decision.events {
        e.refused = false;
    }
    if let Some(r) = decision.refusal {
        let action = refusing_action(r.kind);
        if let Some(e) = decision.events.iter_mut().rev().find(|e| {
            e.rule_id == r.rule_id && e.category == r.category && e.action == action && e.refuses
        }) {
            // The decision `refuse` recorded as refusing (its rule's own
            // verdict): the refused decision always refuses.
            e.refused = true;
        }
    }
}

/// The text a generation request sends upstream: every message (content,
/// tool-call ids, names and arguments, raw and parsed), tool definitions, the
/// forced tool's name, and the native Messages envelopes and options that
/// replace or add to them on Anthropic routes (system, stop sequences,
/// output schema, context management, thinking, task budget, cache controls,
/// deferred tools, earlier thinking, `anthropic-beta` values). A value present in
/// several forms counts once. Consecutive system messages, and a native
/// message's text blocks, are also read joined, so text split across blocks
/// is found, and so are a message's text parts. Images (image parts of
/// Chat Completions and Responses messages, native image blocks), audio, and
/// documents that are not plain text cannot be read: the request is
/// uninspectable.
pub fn chat_inspection(request: &ChatRequest) -> Inspection<'_> {
    let mut input = Inspection::default();
    let mut system = Vec::new();
    for m in &request.messages {
        let part = match m.role {
            Role::System | Role::Developer => Part::System,
            Role::Tool => Part::ToolResult,
            Role::User | Role::Assistant => Part::Content,
        };
        match &m.content {
            Some(crate::inference::types::Content::Text(text)) => {
                input.push(text, part);
                if part == Part::System {
                    system.push(text.as_str());
                }
            }
            Some(crate::inference::types::Content::Parts(parts)) => {
                // Text parts are read alone and joined (text split across
                // parts is found); an image cannot be read, so the request is
                // uninspectable. Nothing of an image is read, kept or shown.
                let mut texts = Vec::new();
                for p in parts {
                    match p {
                        crate::inference::types::Part::Text(text) => {
                            input.push(text, part);
                            texts.push(text.as_str());
                            if part == Part::System {
                                system.push(text.as_str());
                            }
                        }
                        // The text on both sides of an image is still read
                        // joined: a provider reads the parts in order.
                        crate::inference::types::Part::Image(_) => input.uninspectable = true,
                    }
                }
                join(&mut input, &mut texts, part);
            }
            None => {}
        }
        if part != Part::System {
            join(&mut input, &mut system, Part::System);
        }
        if let Some(id) = &m.tool_call_id {
            input.push(id, Part::ToolResult);
        }
        for call in &m.tool_calls {
            input.push(&call.id, Part::ToolArguments);
            input.push(&call.name, Part::ToolArguments);
            input.push(&call.arguments, Part::ToolArguments);
            // Adapters may decode the arguments: read them decoded too.
            if let Some(parsed) = crate::inference::json_weight::parse_document(&call.arguments) {
                owned(&parsed, Part::ToolArguments, &mut input);
            }
        }
    }
    join(&mut input, &mut system, Part::System);
    for tool in request.tools.iter() {
        input.push(&tool.name, Part::ToolDescription);
        if let Some(d) = &tool.description {
            input.push(d, Part::ToolDescription);
        }
        json(&tool.parameters, Part::ToolDescription, &mut input);
    }
    if let Some(crate::inference::types::ToolChoice::Function(name)) = &request.tool_choice {
        input.push(name, Part::ToolDescription);
    }
    if let Some(options) = &request.messages_options {
        for m in &options.native_messages {
            message(m, &mut input);
        }
        for t in &options.native_tools {
            json(t, Part::ToolDescription, &mut input);
        }
        if let Some(system) = &options.system {
            content(system, Part::System, &mut input);
        }
        for t in &options.history_thinking {
            block(t, Part::Content, &mut input);
        }
        for v in [
            &options.output_config,
            &options.context_management,
            &options.thinking,
            &options.task_budget,
        ]
        .into_iter()
        .flatten()
        {
            json(v, Part::System, &mut input);
        }
        for v in options.cache_controls.iter().chain(&options.defer_loading) {
            json(v, Part::System, &mut input);
        }
        // `anthropic-beta` values are client text forwarded as headers.
        for beta in &options.beta_headers {
            input.push(beta, Part::System);
        }
        for stop in options.stop_sequences.iter().flatten() {
            input.push(stop, Part::System);
        }
    }
    input
}

/// Push the joined texts of `pending` (two or more) and clear it.
fn join<'a>(input: &mut Inspection<'a>, pending: &mut Vec<&'a str>, part: Part) {
    if pending.len() > 1 {
        input.push_owned(pending.concat(), part);
    }
    pending.clear();
}

/// The text of embedding inputs.
pub fn texts_inspection<'a>(texts: impl IntoIterator<Item = &'a String>) -> Inspection<'a> {
    let mut input = Inspection::default();
    for t in texts {
        input.push(t, Part::Content);
    }
    input
}

/// A native Messages message: `{role, content}`.
fn message<'a>(m: &'a Value, input: &mut Inspection<'a>) {
    match m.get("content") {
        Some(c) => content(c, Part::Content, input),
        None => json(m, Part::Content, input),
    }
}

/// Message or system content: a string, or blocks (whose texts are also
/// read joined).
fn content<'a>(c: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match c {
        Value::String(s) => input.push(s, part),
        Value::Array(blocks) => {
            let mut texts = Vec::new();
            for b in blocks {
                if let Some(Value::String(t)) = b.get("text") {
                    texts.push(t.as_str());
                }
                block(b, part, input);
            }
            join(input, &mut texts, part);
        }
        other => json(other, part, input),
    }
}

/// One content block. Known shapes skip only what cannot be read (an
/// encoded or remote source); any other value has every string read,
/// signatures and redacted reasoning included (a client may send them).
fn block<'a>(b: &'a Value, part: Part, input: &mut Inspection<'a>) {
    let Some(map) = b.as_object() else {
        return json(b, part, input);
    };
    match map.get("type").and_then(Value::as_str) {
        Some("image" | "image_url" | "input_image" | "audio" | "input_audio" | "file") => {
            input.uninspectable = true;
        }
        Some("document") => {
            for (key, value) in map {
                if key == "source" {
                    source(value, part, input);
                } else {
                    json(value, part, input);
                }
            }
        }
        Some("tool_result") => {
            for (key, value) in map {
                if key == "content" {
                    content(value, Part::ToolResult, input);
                } else {
                    json(value, Part::ToolResult, input);
                }
            }
        }
        _ => json(b, part, input),
    }
}

/// A document's source: plain text or content blocks are read; anything
/// else (base64, a URL, a file) cannot be.
fn source<'a>(s: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match s.get("type").and_then(Value::as_str) {
        Some("text") => match s.get("data") {
            Some(Value::String(data)) => input.push(data, part),
            _ => input.uninspectable = true,
        },
        Some("content") => match s.get("content") {
            Some(c) => content(c, part, input),
            None => input.uninspectable = true,
        },
        _ => input.uninspectable = true,
    }
}

/// Every string of an arbitrary JSON value, object keys included.
fn json<'a>(v: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match v {
        Value::String(s) => input.push(s, part),
        Value::Array(items) => items.iter().for_each(|i| json(i, part, input)),
        Value::Object(map) => {
            for (key, value) in map {
                input.push(key, part);
                json(value, part, input);
            }
        }
        _ => {}
    }
}

/// As [`json`], for a value the gateway parsed itself (also a tool call's
/// decoded arguments in a response, `guardrails::output`).
pub(super) fn owned(v: &Value, part: Part, input: &mut Inspection<'_>) {
    match v {
        Value::String(s) => input.push_owned(s.clone(), part),
        Value::Array(items) => items.iter().for_each(|i| owned(i, part, input)),
        Value::Object(map) => {
            for (key, value) in map {
                input.push_owned(key.clone(), part);
                owned(value, part, input);
            }
        }
        _ => {}
    }
}

mod output;
mod redact;

#[cfg(test)]
#[path = "enforce_tests.rs"]
mod tests;
