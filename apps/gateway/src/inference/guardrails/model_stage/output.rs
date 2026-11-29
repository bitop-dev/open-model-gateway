//! The output model rules' stage (#844, design §14 "Output model rules"):
//! after the output's pattern pass, the model rules with an output mode
//! judge what the client receives, through the input stage's calls
//! ([`Engine::answers`], [`Engine::ask`]), grouped and bounded as on input.
use super::*;
use crate::guardrails::output::OutputText;

/// The scope every output call is grouped under: output has one text (what
/// was delivered), whichever text a rule reads on input.
const OUTPUT_SCOPE: DetectorScope = DetectorScope::All;
use crate::inference::output_hold::Audience;

/// Which of the output model rules' calls a decision makes. Held output is
/// released once the calls an enforcing rule needs have answered; the calls
/// only monitor rules need run after the release, so they never delay it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::inference) enum OutputCalls {
    /// Every call: output that is not held, after the response.
    All,
    /// Before the release of held output: each call a block rule needs (a
    /// monitor rule that shares one reads the same answer).
    Held,
    /// After the release of held output: each call no block rule needs.
    Deferred,
}
impl OutputCalls {
    /// The output model rules whose calls this part makes, grouped as
    /// [`calls`] groups them.
    fn select(self, policy: &Policy) -> Vec<(&CompiledRule, &ModelRule)> {
        let rules: Vec<_> = policy.output_model_rules().collect();
        if self == Self::All {
            return rules;
        }
        calls(
            rules
                .iter()
                .map(|&(r, m)| (r, m, OUTPUT_SCOPE, ""))
                .collect(),
        )
        .into_iter()
        .filter(|c| {
            let enforced = c.rules.iter().any(|(r, _)| r.enforces_output());
            enforced == (self == Self::Held)
        })
        .flat_map(|c| c.rules)
        .collect()
    }
    /// Decide this part's rules that got no verdict (their calls ran out of
    /// time, or the client left) as calls not made: a fail-closed block rule
    /// withholds the output (`guardrail_unavailable`), any other records
    /// `skipped`.
    pub(in crate::inference) fn unanswered(self, policy: &Policy, decision: &mut Decision) {
        for (r, _) in self.select(policy) {
            if !decision.events.iter().any(|e| e.rule_id == r.id) {
                decision.output_model_not_made(r);
            }
        }
        decision.model_refused();
    }
    /// The model rules among `policy`'s output rules: those a check after a
    /// cut leaves unjudged (`skipped`, no call).
    pub(in crate::inference) fn unjudged(policy: &Policy, decision: &mut Decision) {
        for (r, _) in policy.output_model_rules() {
            decision.output_model_unasked(r);
        }
    }
    /// Whether this part makes any call.
    pub(in crate::inference) fn any(self, policy: &Policy) -> bool {
        !self.select(policy).is_empty()
    }
    /// The rules this part leaves to the other (a held decision's: the
    /// deferred ones), which a decision without a slot must not record.
    pub(in crate::inference) fn left_out(self, policy: &Policy) -> Vec<Uuid> {
        match self {
            Self::Held => Self::Deferred
                .select(policy)
                .into_iter()
                .map(|(r, _)| r.id)
                .collect(),
            Self::All | Self::Deferred => Vec::new(),
        }
    }
}

/// What the output model rules judge, made once from the collected output
/// so the output itself (up to the per-attempt cap) is not kept while their
/// calls wait: the judged text (`OutputText::judged_text`, at most the
/// largest detector input), or that it is past it.
pub(in crate::inference) struct Judged {
    /// The output was not all read (past the per-attempt cap).
    overflowed: bool,
    content: Option<ModelText>,
}
impl Judged {
    /// `None` when no output model rule applies.
    pub(in crate::inference) fn of(policy: &Policy, output: &OutputText) -> Option<Self> {
        let cap = policy
            .output_model_rules()
            .map(|(_, m)| m.detector.max_input_bytes())
            .max()?;
        let overflowed = output.overflowed();
        let content = if overflowed {
            None
        } else {
            output.judged_text(cap)
        };
        Some(Self {
            overflowed,
            content,
        })
    }
}

/// One output model stage: the client request its calls are billed and
/// linked to, the deadline, the client's presence and which calls it makes.
pub(in crate::inference) struct OutputStage<'a> {
    pub(in crate::inference) principal: &'a Principal,
    pub(in crate::inference) parent: Uuid,
    pub(in crate::inference) deadline: tokio::time::Instant,
    pub(in crate::inference) audience: &'a Audience,
    pub(in crate::inference) calls: OutputCalls,
}

impl crate::inference::Engine {
    /// The output model rules' part of an output decision: after the
    /// pattern rules, and only when none of them refused, the selected
    /// rules (`stage.calls`) judge `judged`, by `stage.deadline`. Once the
    /// client has left (`stage.audience`), no call starts: those rules
    /// record `skipped`. A finding is `monitored`, or `blocked` (withholding
    /// the output) under a block rule; a failure records `detector_failed`
    /// (`skipped` past the cap) and withholds the output only under a
    /// fail-closed block rule. No output, answer or score is kept.
    pub(in crate::inference) async fn output_model_stage(
        &self,
        policy: &Policy,
        stage: OutputStage<'_>,
        judged: &Judged,
        decision: &mut Decision,
    ) {
        let rules = stage.calls.select(policy);
        // Refused already (by a pattern rule): the output is withheld or
        // cut, so no call is made; each rule records `skipped`.
        if decision.refusal.is_some() {
            for (r, _) in rules {
                decision.output_model_unasked(r);
            }
            return;
        }
        if rules.is_empty() {
            return;
        }
        // Output past the per-attempt cap was not all read: too large for
        // every rule, whatever the part read holds (blank text included).
        if judged.overflowed {
            for (r, _) in rules {
                decision.output_model_verdict(r, Err(RefusalKind::OutputTooLarge));
            }
            decision.model_refused();
            return;
        }
        let Some(text) = &judged.content else {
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
        let fits = fits
            .into_iter()
            .map(|(r, m)| (r, m, OUTPUT_SCOPE, text.as_str()))
            .collect();
        let (calls, answers) = self
            .answers(
                stage.principal,
                stage.parent,
                fits,
                stage.deadline,
                Some(stage.audience),
            )
            .await;
        for (c, answer) in calls.iter().zip(&answers) {
            for &(r, m) in &c.rules {
                output_verdict(decision, r, m, answer, stage.audience.left());
            }
        }
        decision.model_refused();
    }
}

/// Record one output model rule's verdict on its call's answer. A call not
/// made because the client left records `skipped`; one the pool or share
/// left no room for until its time ran out is decided as an output check
/// without a slot; a failure is classed as on input, except that the
/// request's own denial of the call (a budget, a rate) cannot answer a
/// response already generated and charged: it withholds as unavailable
/// under a fail-closed block rule.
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
