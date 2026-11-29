//! The model rules' stage of the guardrail step (#843, design §3 and §4):
//! one detector call per detector model, bounded by the workspace's share of
//! the detector pool and the request's deadline, and each rule's verdict on
//! it recorded on the decision (`guardrails::enforce::model_rules`).
use uuid::Uuid;

use crate::auth::Principal;
use crate::guardrails::enforce::{CompiledRule, Decision, ModelText, Policy, RefusalKind};
use crate::guardrails::model::{Answers, Failure, ModelRule, failure};
use crate::guardrails::policy::{Category, Workload};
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

/// The request a model stage decides on (`Engine::model_stage`,
/// `Engine::output_model_stage`): the client request its detector calls are
/// linked to, its workload and its deadline.
#[derive(Clone, Copy)]
pub(in crate::inference) struct ModelStage {
    pub(in crate::inference) parent: Uuid,
    pub(in crate::inference) workload: Workload,
    pub(in crate::inference) deadline: tokio::time::Instant,
}

/// One detector call of the stage: the model rules it answers (each reads
/// the shared answer with its own settings) and the union of their
/// categories.
struct Asked<'p> {
    model: &'p ModelRule,
    rules: Vec<(&'p CompiledRule, &'p ModelRule)>,
    categories: Vec<Category>,
}

/// The stage's calls: rules that name the same detector model with the same
/// `timeout_ms` (and a detector that can share a call) are asked once.
fn calls<'p>(rules: Vec<(&'p CompiledRule, &'p ModelRule)>) -> Vec<Asked<'p>> {
    let mut calls: Vec<Asked<'p>> = Vec::new();
    for (r, m) in rules {
        let same = calls.iter_mut().find(|c| {
            c.model.model == m.model
                && c.model.timeout_ms == m.timeout_ms
                && c.model.detector.same_call(m.detector)
        });
        let call = match same {
            Some(call) => call,
            None => {
                calls.push(Asked {
                    model: m,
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
    /// ask their detector models about `text` (the request's new content),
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
        text: Option<&ModelText>,
        decision: &mut Decision,
    ) -> Option<InferenceError> {
        if decision.refusal.is_some() {
            return None;
        }
        let text = text?;
        let (fits, too_large): (Vec<_>, Vec<_>) = policy
            .model_rules(stage.workload)
            .partition(|(_, m)| text.bytes() <= m.detector.max_input_bytes());
        for (r, _) in too_large {
            decision.model_verdict(r, Err(RefusalKind::InputTooLarge));
        }
        let ModelText::Text(text) = text else {
            decision.model_refused();
            return None;
        };
        let (calls, answers) = self
            .answers(principal, stage.parent, fits, text, stage.deadline, None)
            .await;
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

    /// The output model rules' part of an output decision (#844, design §14
    /// "Output model rules"): after the pattern rules, and only when none of
    /// them refused, the model rules with an output mode judge what the
    /// client receives (`model_rules::output_content`), grouped and bounded
    /// as on input, by `stage.deadline`. Their calls are linked to the client
    /// request `stage.parent`. Once the client has left (`audience`), no call
    /// starts: those rules record `skipped`. A finding is `monitored`, or
    /// `blocked` (withholding the output) under a block rule; a failure
    /// records `detector_failed` and withholds the output only under a
    /// fail-closed block rule. No output, answer or score is kept.
    pub(in crate::inference) async fn output_model_stage(
        &self,
        principal: &Principal,
        policy: &Policy,
        stage: ModelStage,
        output: &crate::guardrails::output::OutputText,
        audience: &crate::inference::output_hold::Audience,
        decision: &mut Decision,
    ) {
        if decision.refusal.is_some() {
            return;
        }
        let rules: Vec<_> = policy.output_model_rules().collect();
        let Some(cap) = rules
            .iter()
            .map(|(_, m)| m.detector.max_input_bytes())
            .max()
        else {
            return;
        };
        // Output past the per-attempt cap was not all read: too large for
        // every rule, whatever the part read holds (blank text included).
        if output.overflowed() {
            for (r, _) in rules {
                decision.output_model_verdict(r, Err(RefusalKind::OutputTooLarge));
            }
            decision.model_refused();
            return;
        }
        let Some(text) = crate::guardrails::enforce::output_content(output, cap) else {
            return;
        };
        let (fits, too_large): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .partition(|(_, m)| text.bytes() <= m.detector.max_input_bytes());
        for (r, _) in too_large {
            decision.output_model_verdict(r, Err(RefusalKind::OutputTooLarge));
        }
        let ModelText::Text(text) = text else {
            decision.model_refused();
            return;
        };
        let (calls, answers) = self
            .answers(
                principal,
                stage.parent,
                fits,
                &text,
                stage.deadline,
                Some(audience),
            )
            .await;
        for (c, answer) in calls.iter().zip(&answers) {
            for &(r, m) in &c.rules {
                output_verdict(decision, r, m, answer, audience.left());
            }
        }
        decision.model_refused();
    }

    /// The detector calls of `rules` about `text` and their answers, in the
    /// order of [`calls`]: by `deadline` (less the time recording takes),
    /// never more of them at once than the workspace's share of the pool; one
    /// that the request's own requests-at-once limit refused while another
    /// ran is asked again once they have all ended. With an `audience`, a
    /// call whose client has left is not started ([`Self::ask`]).
    async fn answers<'p>(
        &self,
        principal: &Principal,
        parent: Uuid,
        rules: Vec<(&'p CompiledRule, &'p ModelRule)>,
        text: &str,
        deadline: tokio::time::Instant,
        audience: Option<&crate::inference::output_hold::Audience>,
    ) -> (Vec<Asked<'p>>, Vec<Result<Answers, DetectError>>) {
        use futures_util::StreamExt as _;
        let deadline = deadline.checked_sub(RECORDING_TIME).unwrap_or(deadline);
        let calls = calls(rules);
        let asking: Vec<_> = calls
            .iter()
            .map(|c| {
                self.ask(
                    principal,
                    DetectorParent::new(parent),
                    c,
                    text,
                    deadline,
                    audience,
                )
            })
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
                    let parent = DetectorParent::new(parent);
                    *answer =
                        Box::pin(self.ask(principal, parent, c, text, deadline, audience)).await;
                }
            }
        }
        (calls, answers)
    }

    /// One detector call about `text`, by `deadline` and its own
    /// `timeout_ms` (from when it starts), one arm per model detector. With
    /// an `audience` whose client has left, it is not made
    /// ([`DetectError::NotMade`]): no work that costs money starts for a
    /// client that is gone.
    async fn ask(
        &self,
        principal: &Principal,
        parent: DetectorParent,
        call: &Asked<'_>,
        text: &str,
        deadline: tokio::time::Instant,
        audience: Option<&crate::inference::output_hold::Audience>,
    ) -> Result<Answers, DetectError> {
        use crate::guardrails::{judge, model::ModelDetector, systemone};
        if audience.is_some_and(crate::inference::output_hold::Audience::left) {
            return Err(DetectError::NotMade);
        }
        let started = std::time::Instant::now();
        let model = call.model;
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

/// Record one output model rule's verdict on its call's answer. A call not
/// made because the client left records `skipped`; one the pool or share
/// refused is decided as an output check without a slot; a failure is
/// classed as on input, except that the request's own denial of the call (a
/// budget, a rate) cannot answer a response already generated and charged:
/// it withholds as unavailable under a fail-closed block rule.
fn output_verdict(
    decision: &mut Decision,
    r: &CompiledRule,
    m: &ModelRule,
    answer: &Result<Answers, DetectError>,
    left: bool,
) {
    let error = match answer {
        Ok(answers) => {
            let found = m.detector.found(&r.categories, answers);
            decision.output_model_verdict(r, found.as_deref().ok_or(RefusalKind::DetectorFailed));
            return;
        }
        Err(DetectError::NotMade) if left => return decision.output_model_unasked(r),
        Err(DetectError::NotMade) => return decision.output_model_not_made(r),
        Err(DetectError::Failed(error)) => *error,
    };
    let kind = match failure(error) {
        Failure::Unavailable | Failure::Denied(_) => RefusalKind::Unavailable,
        Failure::DetectorFailed => RefusalKind::DetectorFailed,
        Failure::TooLarge => RefusalKind::OutputTooLarge,
    };
    decision.output_model_verdict(r, Err(kind));
}
