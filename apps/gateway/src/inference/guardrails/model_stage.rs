//! The model rules' stage of the guardrail step (#843, design §3 and §4):
//! one detector call per detector model, bounded by the workspace's share of
//! the detector pool and the request's deadline, and each rule's verdict on
//! it recorded on the decision (`guardrails::enforce::model_rules`).
use uuid::Uuid;

use crate::auth::Principal;
use crate::guardrails::enforce::{
    CompiledRule, Decision, ModelText, ModelTexts, Policy, RefusalKind,
};
use crate::guardrails::model::{Answers, Failure, ModelRule, failure};
use crate::guardrails::policy::{Category, DetectorScope, Workload};
use crate::inference::error::InferenceError;
use crate::inference::workload::DetectError;

/// The client request a detector call is made for: what takes the
/// gateway's one authorization exception (a detector call is admitted
/// without the key's model restriction). Only this module makes one, for
/// the request whose model stage runs ([`Engine::model_stage`]); every
/// other request carries `None` where it would go. `try_detect` and
/// `try_judge` take one, so no other module can make a detector call.
/// The type is public (it is the type of a public field); its value is
/// made only here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectorParent(Uuid);
impl DetectorParent {
    fn new(parent: Uuid) -> Self {
        Self(parent)
    }
    /// The client request's id (`guardrail_parent_request_id`).
    pub(crate) fn id(self) -> Uuid {
        self.0
    }
    /// A parent for tests of the detector calls themselves.
    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) fn for_test(parent: Uuid) -> Self {
        Self(parent)
    }
}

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

/// One detector call of the stage: the model rules it answers (each reads
/// the shared answer with its own settings) and the union of their
/// categories.
struct Asked<'p> {
    model: &'p ModelRule,
    /// The scope its rules read ([`ModelTexts::of_rule`]) and its text.
    scope: DetectorScope,
    text: &'p str,
    rules: Vec<(&'p CompiledRule, &'p ModelRule)>,
    categories: Vec<Category>,
}

/// A rule the stage asks about: its scope ([`ModelTexts::of_rule`]) and text.
type Read<'p> = (&'p CompiledRule, &'p ModelRule, DetectorScope, &'p str);

/// The stage's calls: rules that name the same detector model with the same
/// `timeout_ms` and scope (and a detector that can share a call) are asked
/// once.
fn calls<'p>(rules: Vec<Read<'p>>) -> Vec<Asked<'p>> {
    let mut calls: Vec<Asked<'p>> = Vec::new();
    for (r, m, scope, text) in rules {
        let same = calls.iter_mut().find(|c| {
            c.model.model == m.model
                && c.model.timeout_ms == m.timeout_ms
                && c.scope == scope
                && c.model.detector.same_call(m.detector)
        });
        let call = match same {
            Some(call) => call,
            None => {
                calls.push(Asked {
                    model: m,
                    scope,
                    text,
                    rules: Vec::new(),
                    categories: Vec::new(),
                });
                calls.last_mut().expect("just pushed")
            }
        };
        call.rules.push((r, m));
        for c in &r.categories {
            if !call.categories.contains(c) {
                call.categories.push(*c);
            }
        }
    }
    calls
}

impl crate::inference::Engine {
    /// The model rules' stage (#843, design §3 and §4): after the pattern
    /// rules, and only when none of them refused, the model rules that apply
    /// ask their detector models about their scope's text (`texts`: the
    /// request's new content, or all of its user and tool text),
    /// one call per detector model ([`calls`], [`Self::ask`]), each within
    /// its `timeout_ms` and the request's deadline, less the time recording
    /// the decision takes. The calls run at once, but never more of them
    /// than a workspace's share of the detector pool, so a policy with more
    /// calls than the share still answers on an idle gateway; one that the
    /// request's own requests-at-once limit refused while another of its
    /// calls ran is asked again once they have all ended. A finding is
    /// monitored or blocked like a pattern rule's; a failure records
    /// `detector_failed` and refuses under a fail-closed rule (§4's
    /// classes); a call not made is decided as a scan with no slot. Returns
    /// the denial a fail-closed rule's call met, which the request is
    /// answered with unchanged unless a rule blocked it
    /// ([`Decision::denied`]). No input, answer or score is kept.
    pub(super) async fn model_stage(
        &self,
        principal: &Principal,
        policy: &Policy,
        stage: ModelStage,
        texts: Option<&ModelTexts>,
        decision: &mut Decision,
    ) -> Option<InferenceError> {
        use futures_util::StreamExt as _;
        if decision.refusal.is_some() {
            return None;
        }
        let texts = texts?;
        // Each rule reads its scope's text; one with nothing to read is not
        // asked, and one whose text is more than its detector reads fails as
        // input too large.
        let mut fits = Vec::new();
        for (r, m) in policy.model_rules(stage.workload) {
            let (scope, text) = texts.of_rule(r, m);
            match text {
                None => {}
                Some(t) if t.bytes() > m.detector.max_input_bytes() => {
                    decision.model_verdict(r, Err(RefusalKind::InputTooLarge));
                }
                Some(ModelText::Text(t)) => fits.push((r, m, scope, t.as_str())),
                Some(ModelText::TooLarge(_)) => {
                    decision.model_verdict(r, Err(RefusalKind::InputTooLarge));
                }
            }
        }
        let deadline = stage
            .deadline
            .checked_sub(RECORDING_TIME)
            .unwrap_or(stage.deadline);
        let calls = calls(fits);
        let asking: Vec<_> = calls
            .iter()
            .map(|c| self.ask(principal, DetectorParent::new(stage.parent), c, deadline))
            .collect();
        let mut answers: Vec<_> = futures_util::stream::iter(asking)
            .buffered(self.guardrail_shares.share())
            .collect()
            .await;
        if calls.len() > 1 {
            for (c, answer) in calls.iter().zip(answers.iter_mut()) {
                if matches!(answer, Err(DetectError::Failed(InferenceError::Busy))) {
                    // Boxed: a detector call's future contains a workload's
                    // guardrail step, which contains this stage.
                    let parent = DetectorParent::new(stage.parent);
                    *answer = Box::pin(self.ask(principal, parent, c, deadline)).await;
                }
            }
        }
        let mut denial = None;
        for (c, answer) in calls.iter().zip(&answers) {
            for &(r, m) in &c.rules {
                if let Some(event) = verdict(decision, r, m, answer) {
                    denial.get_or_insert(event);
                }
            }
        }
        decision.model_refused();
        let (event, error) = denial?;
        decision.denied(event).then_some(error)
    }

    /// One detector call about `text`, by `deadline` and its own
    /// `timeout_ms` (from when it starts), one arm per model detector.
    async fn ask(
        &self,
        principal: &Principal,
        parent: DetectorParent,
        call: &Asked<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<Answers, DetectError> {
        use crate::guardrails::{judge, model::ModelDetector, systemone};
        let started = std::time::Instant::now();
        let (model, text) = (call.model, call.text);
        let until = deadline.min(
            tokio::time::Instant::now()
                + std::time::Duration::from_millis(u64::from(model.timeout_ms)),
        );
        let answers = match model.detector {
            ModelDetector::Systemone { .. } => {
                let request = systemone::request(&model.model, &call.categories, text);
                self.try_detect(*principal, parent, request, until)
                    .await
                    .map(|r| Answers::Systemone(Box::new(r)))
            }
            // Past the cap once written as JSON: more than the judge reads.
            ModelDetector::Judge { .. } if !judge::fits(text) => {
                Err(DetectError::Failed(InferenceError::ContextLength))
            }
            ModelDetector::Judge { .. } => {
                let request = judge::request(
                    &model.model,
                    &call.categories,
                    text,
                    &judge::tag(),
                    model.rubric.as_deref(),
                );
                // The verdict is read for the call's categories; the
                // response, and anything else the model wrote, goes no
                // further.
                self.try_judge(*principal, parent, request, until)
                    .await
                    .map(|response| {
                        Answers::Judge(judge::verdict(
                            &call.categories,
                            model.rubric.is_some(),
                            &response,
                        ))
                    })
            }
        };
        if !matches!(answers, Err(DetectError::NotMade)) {
            crate::metrics::METRICS
                .guardrail_detector_seconds(model.detector.label(), started.elapsed());
        }
        answers
    }
}

/// Record one rule's verdict on its call's answer; the denial (its event and
/// the error) a fail-closed rule's call met, if any.
fn verdict(
    decision: &mut Decision,
    r: &CompiledRule,
    m: &ModelRule,
    answer: &Result<Answers, DetectError>,
) -> Option<(usize, InferenceError)> {
    let error = match answer {
        Ok(answers) => {
            match m.detector.found(&r.categories, answers) {
                Some(found) => decision.model_verdict(r, Ok(&found)),
                None => decision.model_verdict(r, Err(RefusalKind::DetectorFailed)),
            }
            return None;
        }
        Err(DetectError::NotMade) => {
            decision.model_not_made(r);
            return None;
        }
        Err(DetectError::Failed(error)) => *error,
    };
    let kind = match failure(error) {
        Failure::Unavailable => RefusalKind::Unavailable,
        Failure::DetectorFailed => RefusalKind::DetectorFailed,
        Failure::TooLarge => RefusalKind::InputTooLarge,
        Failure::Denied(error) => return decision.model_denied(r).map(|event| (event, error)),
    };
    decision.model_verdict(r, Err(kind));
    if let Some(seconds) = error
        .retry_after_seconds()
        .filter(|_| kind == RefusalKind::Unavailable)
    {
        decision.wait_at_least(seconds);
    }
    None
}
