//! The engine's guardrail step (docs/guardrails-design.md §3 "Input", §4):
//! after candidate filtering and before the route plan, once per root
//! request, so a refused request reserves nothing and reaches no provider.
//! Failover reuses the inspected request; nothing is inspected twice.
//!
//! The workspace's compiled policy comes from a per-replica cache under the
//! `guardrails` and `access` topics; a stale entry whose rule sets are
//! unchanged is revalidated with one read, never recompiled. A decision is
//! recorded in `guardrail_events` (ids, codes and counts; at most
//! `MAX_EVENT_ROWS` rows per request) and counted in
//! `gateway_guardrail_decisions_total`; the text is dropped as soon as the
//! decision is made. Scans that leave the async workers take bounded,
//! per-workspace scan slots (`guardrails::limits`).
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use uuid::Uuid;

use super::error::InferenceError;
use super::repository::route_lookup_storage;
use crate::auth::Principal;
use crate::cache::Lookup;
use crate::guardrails::detector::Inspection;
use crate::guardrails::enforce::{Decision, Event, Policy, RefusalKind};
use crate::guardrails::limits::{self, LOCAL_SCANS, MAX_EVENT_ROWS, RECORDED, SHARED_SCANS};
use crate::guardrails::policy::{Workload, compose};
use crate::guardrails::stored::{self, Heads};
use crate::store::Store;

/// What the engine records for one request's decision.
pub struct GuardrailRecord<'a> {
    pub root_request_id: Uuid,
    pub principal: Principal,
    /// The client operation (`guardrail_events.operation`).
    pub operation: &'static str,
    /// The catalog model the request named.
    pub model: &'a str,
    /// Whether the client asked for a stream.
    pub streamed: bool,
    /// `input`, or `output` for a delivered attempt's output check.
    pub stage: &'static str,
    /// The rows to write (the refused one first).
    pub events: &'a [Event],
    /// Further decisions of the request that were not written as rows.
    pub omitted: u32,
}

/// A cached policy and the rule-set heads it was compiled from.
pub struct CachedPolicy {
    heads: Heads,
    policy: Arc<Policy>,
}

/// One compile per workspace at a time on this replica: concurrent misses
/// wait for it instead of compiling copies.
static LOADS: LazyLock<Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// Holds a workspace's load lock; the map entry goes with its last holder or
/// waiter (an entry a dropped waiter leaves behind goes with the workspace's
/// next load).
struct Load {
    workspace: Uuid,
    lock: Arc<tokio::sync::Mutex<()>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}
impl Load {
    async fn enter(workspace: Uuid) -> Self {
        let lock = {
            let mut loads = LOADS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(loads.entry(workspace).or_default())
        };
        let mut load = Self {
            workspace,
            lock,
            held: None,
        };
        load.held = Some(Arc::clone(&load.lock).lock_owned().await);
        load
    }
}
impl Drop for Load {
    fn drop(&mut self) {
        self.held = None;
        let mut loads = LOADS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Only the map and this holder: nobody else waits for it.
        if Arc::strong_count(&self.lock) == 2 {
            loads.remove(&self.workspace);
        }
    }
}

/// Inputs above this many bytes, and any input a custom pattern scans (its
/// cost may be any user's), are scanned off the async workers in scan slots.
pub(super) const LARGE_INPUT: usize = 64 * 1024;
/// A personal-data scan costs up to six passes of the input: one above this
/// many bytes is scanned in a slot too.
pub(super) const PERSONAL_INLINE: usize = 4 * 1024;

impl Store {
    /// A workspace's compiled guardrail policy (empty ones too): a cache hit
    /// costs no statement; a stale or unconfirmed entry costs one read of the
    /// rule-set heads, and a recompile only when they changed. A confirmed
    /// miss waits for a load of the workspace already running and is then
    /// served by it; with unconfirmed versions every lookup reads the heads
    /// (in parallel) and only compiles wait for each other.
    pub(crate) async fn guardrail_policy(
        &self,
        workspace: Uuid,
    ) -> Result<Arc<Policy>, InferenceError> {
        let cache = &self.caches.guardrails;
        let versions = &self.caches.versions;
        // Peeked before each lookup, which drops a stale entry.
        let mut stale = cache.peek(&workspace);
        let mut load = None;
        let stamp = match cache.get(versions, &workspace) {
            Lookup::Hit(entry) => return Ok(Arc::clone(&entry.policy)),
            Lookup::Bypass => None,
            Lookup::Miss(_) => {
                load = Some(Load::enter(workspace).await);
                // One stored while this request waited is newer.
                stale = cache.peek(&workspace).or(stale);
                match cache.get(versions, &workspace) {
                    // Loaded by the request this one waited for.
                    Lookup::Hit(entry) => return Ok(Arc::clone(&entry.policy)),
                    Lookup::Miss(stamp) => Some(stamp),
                    Lookup::Bypass => None,
                }
            }
        };
        let keep = |entry: Arc<CachedPolicy>| {
            let policy = Arc::clone(&entry.policy);
            match stamp {
                Some(stamp) => cache.insert(workspace, entry, stamp),
                None => cache.insert_unconfirmed(workspace, entry),
            }
            policy
        };
        let read_heads = async || {
            let mut conn = self.pool.acquire().await.map_err(route_lookup_storage)?;
            let heads = stored::workspace_heads(&mut conn, workspace)
                .await
                .map_err(route_lookup_storage)?;
            Ok::<_, InferenceError>((conn, heads))
        };
        let (mut conn, mut heads) = read_heads().await?;
        if let Some(entry) = stale.filter(|e| e.heads == heads) {
            // Unconfirmed, it is served as it is: storing it again could
            // replace a newer compile.
            return Ok(if stamp.is_some() {
                keep(entry)
            } else {
                Arc::clone(&entry.policy)
            });
        }
        if load.is_none() {
            // Unconfirmed: the heads were read without the lock, so read them
            // again under it; compiles then run one at a time, each from the
            // heads current when it started, and the last one stored is the
            // latest.
            drop(conn);
            let _ = load.insert(Load::enter(workspace).await);
            (conn, heads) = read_heads().await?;
            if let Some(entry) = cache.peek(&workspace).filter(|e| e.heads == heads) {
                return Ok(Arc::clone(&entry.policy));
            }
        }
        // Heads and rules from one snapshot: the policy is cached under the
        // heads it was read at.
        let (heads, layers) = stored::workspace_layers(&mut conn, workspace)
            .await
            .map_err(route_lookup_storage)?;
        drop(conn);
        let Ok((platform, local)) = layers else {
            tracing::warn!(workspace_id = %workspace, "a stored guardrail rule is not readable by this release");
            return Err(InferenceError::GuardrailUnavailable);
        };
        let effective = compose(platform.as_ref(), local.as_ref());
        // Custom patterns are compiled once per replica and rule revision,
        // shared by every workspace's policy (`guardrails::shared`): in a
        // compile slot, off the async workers and without a connection,
        // waiting for one at most as long as for a scan slot. The rest of a
        // policy compiles no regex.
        let compiled = crate::guardrails::shared::detectors(&effective)
            .await
            .map_err(|_| InferenceError::GuardrailUnavailable)?;
        let policy = Policy::compile_with(&effective, &compiled);
        Ok(keep(Arc::new(CachedPolicy {
            heads,
            policy: Arc::new(policy),
        })))
    }

    /// The guardrail step of a request whose text this release does not read
    /// (a native batch: its lines are encoded for the provider's own batch
    /// API): an enforcing rule refuses it, also under `uninspectable: allow`
    /// (its text is readable in a gateway-run batch); a monitor rule records
    /// `skipped`.
    pub(crate) async fn guard_unread(
        &self,
        principal: &Principal,
        request: Guarded<'_>,
    ) -> Result<(), InferenceError> {
        let policy = self.guardrail_policy(principal.workspace_id).await?;
        if !policy.applies_to(request.workload) {
            return Ok(());
        }
        throttled(principal)?;
        let decision = policy.decide_unread(request.workload);
        let (events, omitted) = rows(&decision, "input");
        if !events.is_empty() {
            self.record_guardrail_events(&GuardrailRecord {
                root_request_id: request.request_id,
                principal: *principal,
                operation: request.operation,
                model: request.model,
                streamed: request.streamed,
                stage: "input",
                events: &events,
                omitted,
            })
            .await?;
            RECORDED.note(principal.key_id, limits::now());
        }
        verdict(&decision)
    }

    /// A created native batch of generation requests, whose results this
    /// release does not read: one `skipped` output decision per output rule
    /// of its workspace, so an operator sees its output went unread. Called
    /// only once the batch is admitted (a refused batch records none, and the
    /// rows are bounded by the batches admission lets a key create), best
    /// effort: like any output decision it never fails the request, and a
    /// failed insert is counted
    /// (`gateway_guardrail_output_unrecorded_total{reason="record_failed"}`).
    pub(crate) async fn record_unread_output(&self, principal: &Principal, request: Guarded<'_>) {
        let Ok(policy) = self.guardrail_policy(principal.workspace_id).await else {
            crate::metrics::METRICS.guardrail_output_unrecorded("record_failed");
            return;
        };
        if request.workload != Workload::Generation || !policy.watches_output() {
            return;
        }
        let (events, omitted) = rows(&policy.output_skipped(), "output");
        let written = self
            .record_guardrail_events(&GuardrailRecord {
                root_request_id: request.request_id,
                principal: *principal,
                operation: request.operation,
                model: request.model,
                streamed: request.streamed,
                stage: "output",
                events: &events,
                omitted,
            })
            .await;
        if written.is_err() {
            crate::metrics::METRICS.guardrail_output_unrecorded("record_failed");
        }
    }

    /// Append one request's decisions (one statement, outside any admission
    /// transaction: a refused request takes no lock and holds nothing).
    pub(crate) async fn record_guardrail_events(
        &self,
        record: &GuardrailRecord<'_>,
    ) -> Result<(), InferenceError> {
        let e = record.events;
        let col = |f: fn(&Event) -> String| e.iter().map(f).collect::<Vec<_>>();
        let omitted: Vec<i32> = (0..e.len())
            .map(|i| {
                if i == 0 {
                    i32::try_from(record.omitted).unwrap_or(i32::MAX)
                } else {
                    0
                }
            })
            .collect();
        sqlx::query(
            "INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,streamed,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,tightened,omitted,kind,refuses)
             SELECT id,$2,$3,$4,$5,$6,$16,$21,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,tightened,omitted,kind,refuses
             FROM unnest($1::uuid[],$7::uuid[],$8::uuid[],$9::bigint[],$10::text[],$11::text[],$12::text[],$13::text[],$14::int[],$15::boolean[],$17::boolean[],$18::int[],$19::text[],$20::boolean[])
              AS t(id,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,tightened,omitted,kind,refuses)",
        )
        .bind(e.iter().map(|_| Uuid::now_v7()).collect::<Vec<_>>())
        .bind(record.root_request_id)
        .bind(record.principal.workspace_id)
        .bind(record.principal.key_id)
        .bind(record.operation)
        .bind(record.model)
        .bind(e.iter().map(|v| v.rule_set_id).collect::<Vec<_>>())
        .bind(e.iter().map(|v| v.rule_id).collect::<Vec<_>>())
        .bind(e.iter().map(|v| v.revision).collect::<Vec<_>>())
        .bind(col(|v| v.layer.as_str().to_owned()))
        .bind(col(|v| v.detector.as_str().to_owned()))
        .bind(col(|v| v.category.as_str().to_owned()))
        .bind(col(|v| v.action.as_str().to_owned()))
        .bind(
            e.iter()
                .map(|v| i32::try_from(v.count).unwrap_or(i32::MAX))
                .collect::<Vec<_>>(),
        )
        .bind(e.iter().map(|v| v.refused).collect::<Vec<_>>())
        .bind(record.streamed)
        .bind(e.iter().map(|v| v.tightened).collect::<Vec<_>>())
        .bind(omitted)
        // A personal-data kind's label (never matched text), else null.
        .bind(e.iter().map(|v| v.kind.map(|k| k.as_str())).collect::<Vec<_>>())
        // Each rule's own verdict (`Event::refuses`).
        .bind(e.iter().map(|v| v.refuses).collect::<Vec<_>>())
        .bind(record.stage)
        .execute(&self.pool)
        .await
        .map_err(route_lookup_storage)?;
        Ok(())
    }
}

/// The facts of a request the guardrail step records.
pub(crate) struct Guarded<'a> {
    pub(crate) request_id: Uuid,
    pub(crate) operation: &'static str,
    pub(crate) model: &'a str,
    pub(crate) streamed: bool,
    pub(crate) workload: Workload,
}

/// `guardrail_events.operation` of a token count.
pub(super) const COUNT_OPERATION: &str = "count_tokens";

/// What the model rules' stage leaves of a request's deadline for recording
/// its decisions: a detector call that runs out of time is recorded as
/// `detector_failed` before the request's own deadline drops the stage.
const RECORDING_TIME: std::time::Duration = std::time::Duration::from_millis(250);

/// Count a decision's events in the metrics.
fn count(decision: &Decision, stage: &'static str) {
    for event in &decision.events {
        crate::metrics::METRICS.guardrail_decision(
            stage,
            event.detector.as_str(),
            event.category.as_str(),
            event.action.as_str(),
        );
    }
}

/// The rows to write: the refused decision first, then the others, at most
/// `MAX_EVENT_ROWS`; the number left out is recorded on the first row.
pub(super) fn rows(decision: &Decision, stage: &'static str) -> (Vec<Event>, u32) {
    count(decision, stage);
    let mut events = decision.events.clone();
    events.sort_by_key(|e| !e.refused);
    let omitted = events.len().saturating_sub(MAX_EVENT_ROWS);
    events.truncate(MAX_EVENT_ROWS);
    (events, u32::try_from(omitted).unwrap_or(u32::MAX))
}

/// 429 before any scan when the key reached this minute's bound of
/// unadmitted recorded requests.
fn throttled(principal: &Principal) -> Result<(), InferenceError> {
    RECORDED
        .check(principal.key_id, limits::now())
        .map_err(|seconds| {
            crate::metrics::METRICS.guardrail_unscanned("rate_limited");
            InferenceError::GuardrailThrottled(seconds)
        })
}

/// The request's outcome (a refusal's rows count toward the key's bound
/// through its [`Unadmitted`] mark).
fn verdict(decision: &Decision) -> Result<(), InferenceError> {
    decision
        .refusal
        .map_or(Ok(()), |r| Err(InferenceError::Guardrail(r)))
}

impl super::Engine {
    /// The guardrail step of a generation request (a token count too),
    /// within its deadline. The request comes back as it is to be sent:
    /// rewritten by the workspace's redact rules when one found something
    /// and nothing refused it.
    pub(super) async fn guard_chat(
        &self,
        principal: &Principal,
        request: super::types::ChatRequest,
        request_id: Uuid,
        operation: &'static str,
        deadline: tokio::time::Instant,
    ) -> Result<(super::types::ChatRequest, Unadmitted), InferenceError> {
        let (request, unadmitted, _) = self
            .guard_generation(principal, request, request_id, operation, deadline)
            .await?;
        Ok((request, unadmitted))
    }

    /// As [`Engine::guard_chat`], with the workspace's output rules from the
    /// same policy (one read for both stages), when it has any.
    pub(super) async fn guard_generation(
        &self,
        principal: &Principal,
        request: super::types::ChatRequest,
        request_id: Uuid,
        operation: &'static str,
        deadline: tokio::time::Instant,
    ) -> Result<
        (
            super::types::ChatRequest,
            Unadmitted,
            Option<super::output_check::OutputWatch>,
        ),
        InferenceError,
    > {
        let model = request.model.clone();
        let facts = Guarded {
            request_id,
            operation,
            model: &model,
            streamed: request.stream && operation != COUNT_OPERATION,
            workload: Workload::Generation,
        };
        tokio::time::timeout_at(deadline, async {
            let policy = self.repository.guardrails(principal.workspace_id).await?;
            let output = self.output_watch(&policy);
            if !policy.applies_to(Workload::Generation) {
                return Ok((request, Unadmitted::new(None), output));
            }
            if self.per_key_bound {
                throttled(principal)?;
            }
            let input = Some(crate::guardrails::enforce::chat_inspection(&request));
            let mut decision = self
                .decided(principal, &policy, Workload::Generation, input)
                .await?;
            let request = if decision.refusal.is_none() && decision.redact {
                let (request, redaction) = self.redacted(principal, &policy, request).await?;
                decision = decision.rewritten(&policy, redaction);
                request
            } else {
                request
            };
            // The model rules decide on the request as it would be sent: a
            // value a redact rule replaced never reaches a detector model
            // either. A token count sends nothing to a model that answers
            // and is never admitted, so no detector call is made (and paid)
            // for it: only its pattern rules apply.
            let text = (operation != COUNT_OPERATION)
                .then(|| policy.model_rules(Workload::Generation).next())
                .flatten()
                .map(|_| crate::guardrails::enforce::new_content(&request));
            let stage = ModelStage {
                parent: request_id,
                workload: Workload::Generation,
                deadline,
            };
            let denial = self
                .model_stage(principal, &policy, stage, text.as_deref(), &mut decision)
                .await;
            let unadmitted = self.recorded(principal, facts, decision).await?;
            if let Some(denial) = denial {
                return Err(denial);
            }
            Ok((request, unadmitted, output))
        })
        .await
        .map_err(|_| InferenceError::Timeout)?
    }

    /// Inspect a request's input under its workspace's policy. `Ok` lets it
    /// continue, with the [`Unadmitted`] mark the caller clears once an
    /// attempt is admitted; a refusal is an `InferenceError::Guardrail*`. The
    /// text is collected only when a rule applies to `workload`, and dropped
    /// when the decision is made.
    pub(super) async fn guard_input<'a>(
        &self,
        principal: &Principal,
        request: Guarded<'_>,
        deadline: tokio::time::Instant,
        input: impl FnOnce() -> Option<Inspection<'a>>,
    ) -> Result<Unadmitted, InferenceError> {
        let Some(policy) = self.guard_policy(principal, request.workload).await? else {
            return Ok(Unadmitted::new(None));
        };
        let input = input();
        let text = policy
            .model_rules(request.workload)
            .next()
            .and(input.as_ref())
            .map(crate::guardrails::enforce::inspected_text);
        let mut decision = self
            .decided(principal, &policy, request.workload, input)
            .await?;
        let stage = ModelStage {
            parent: request.request_id,
            workload: request.workload,
            deadline,
        };
        let denial = self
            .model_stage(principal, &policy, stage, text.as_deref(), &mut decision)
            .await;
        let unadmitted = self.recorded(principal, request, decision).await?;
        match denial {
            Some(denial) => Err(denial),
            None => Ok(unadmitted),
        }
    }

    /// The model rules' stage (#843, design §3 and §4): after the pattern
    /// rules, and only when none of them refused, each model rule that
    /// applies asks its detector model about `text` (the request's new
    /// content) through its own detector call ([`Self::ask`]) within its
    /// `timeout_ms` and the request's deadline, less the time recording the
    /// decision takes. They run at once, but never more of them than a
    /// workspace's share of the detector pool, so a policy with more model
    /// rules than the share still answers on an idle gateway. A finding is
    /// monitored or blocked like a pattern rule's; a failure records
    /// `detector_failed` and refuses under a fail-closed rule (§4's
    /// classes). Returns the denial a fail-closed rule's detector call met,
    /// which the request is answered with unchanged unless a rule blocked it
    /// ([`Decision::denied`]). No input, answer or score is kept.
    async fn model_stage(
        &self,
        principal: &Principal,
        policy: &Policy,
        stage: ModelStage,
        text: Option<&str>,
        decision: &mut Decision,
    ) -> Option<InferenceError> {
        use crate::guardrails::model::{Failure, failure};
        use futures_util::StreamExt as _;
        if decision.refusal.is_some() {
            return None;
        }
        let text = text.filter(|t| !t.trim().is_empty())?;
        let rules: Vec<_> = policy.model_rules(stage.workload).collect();
        let (fits, too_large): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .partition(|(_, m)| text.len() <= m.detector.max_input_bytes());
        for (r, _) in too_large {
            decision.model_verdict(r, Err(RefusalKind::InputTooLarge));
        }
        let deadline = stage
            .deadline
            .checked_sub(RECORDING_TIME)
            .unwrap_or(stage.deadline);
        let calls: Vec<_> = fits
            .iter()
            .map(|&(r, model)| self.ask(principal, stage.parent, r, model, text, deadline))
            .collect();
        let answers: Vec<_> = futures_util::stream::iter(calls)
            .buffered(self.guardrail_shares.share())
            .collect()
            .await;
        let mut denial = None;
        for ((r, _), answer) in fits.iter().zip(answers) {
            match answer {
                Ok(Some(found)) => decision.model_verdict(r, Ok(&found)),
                Ok(None) => decision.model_verdict(r, Err(RefusalKind::DetectorFailed)),
                Err(error) => match failure(error) {
                    Failure::Unavailable => {
                        decision.model_verdict(r, Err(RefusalKind::Unavailable));
                        if let Some(seconds) = error.retry_after_seconds() {
                            decision.wait_at_least(seconds);
                        }
                    }
                    Failure::DetectorFailed => {
                        decision.model_verdict(r, Err(RefusalKind::DetectorFailed));
                    }
                    Failure::Denied(error) => {
                        if let Some(event) = decision.model_denied(r) {
                            denial.get_or_insert((event, error));
                        }
                    }
                },
            }
        }
        decision.model_refused();
        let (event, error) = denial?;
        decision.denied(event).then_some(error)
    }

    /// One model rule's detector call about `text`, by `deadline` and its
    /// own `timeout_ms` (from when it starts): the categories it found, or
    /// `None` for an invalid answer. A second model detector adds its arm.
    async fn ask(
        &self,
        principal: &Principal,
        parent: Uuid,
        rule: &crate::guardrails::enforce::CompiledRule,
        model: &crate::guardrails::model::ModelRule,
        text: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Vec<crate::guardrails::policy::Category>>, InferenceError> {
        use crate::guardrails::{model::ModelDetector, systemone};
        let started = std::time::Instant::now();
        let until = deadline.min(
            tokio::time::Instant::now()
                + std::time::Duration::from_millis(u64::from(model.timeout_ms)),
        );
        let found = match model.detector {
            ModelDetector::Systemone { threshold } => {
                let request = systemone::request(&model.model, &rule.categories, text);
                let response = self.detect(*principal, parent, request, until).await?;
                systemone::found(threshold, &rule.categories, &response)
            }
        };
        crate::metrics::METRICS
            .guardrail_detector_seconds(model.detector.label(), started.elapsed());
        Ok(found)
    }

    /// The workspace's policy when a rule applies to `workload` (after the
    /// key's bound of recorded unadmitted requests).
    async fn guard_policy(
        &self,
        principal: &Principal,
        workload: Workload,
    ) -> Result<Option<Arc<crate::guardrails::enforce::Policy>>, InferenceError> {
        let policy = self.repository.guardrails(principal.workspace_id).await?;
        if !policy.applies_to(workload) {
            return Ok(None);
        }
        if self.per_key_bound {
            throttled(principal)?;
        }
        Ok(Some(policy))
    }

    /// The scan slots a policy's scans take: the local pool when a local
    /// layer's writer chose custom patterns or personal data.
    fn slots(policy: &crate::guardrails::enforce::Policy) -> &'static Arc<limits::ScanSlots> {
        if policy.has_local_custom() || policy.has_local_personal() {
            &LOCAL_SCANS
        } else {
            &SHARED_SCANS
        }
    }

    /// The decision on `input`.
    async fn decided(
        &self,
        principal: &Principal,
        policy: &Arc<crate::guardrails::enforce::Policy>,
        workload: Workload,
        input: Option<Inspection<'_>>,
    ) -> Result<Decision, InferenceError> {
        Ok(match input {
            // Off the async workers, in a bounded slot that moves into the
            // scan (held until the scan ends even when the request is
            // dropped). No slot in time: every rule is unavailable.
            Some(input)
                if input.len() > LARGE_INPUT
                    || policy.has_custom()
                    || (policy.has_personal() && input.len() > PERSONAL_INLINE) =>
            {
                match Self::slots(policy).acquire(principal.workspace_id).await {
                    Ok(slot) => {
                        let owned = input.into_owned();
                        let policy = Arc::clone(policy);
                        tokio::task::spawn_blocking(move || {
                            let _slot = slot;
                            timed(|| policy.decide(workload, Some(&owned)))
                        })
                        .await
                        .map_err(|_| InferenceError::GuardrailUnavailable)?
                    }
                    Err(limits::NoSlot) => no_slot(policy, workload)?,
                }
            }
            input => timed(|| policy.decide(workload, input.as_ref())),
        })
    }

    /// The request rewritten by its redact rules, off the async workers in a
    /// scan slot (the rewrite reads every text its rules' scopes cover).
    async fn redacted(
        &self,
        principal: &Principal,
        policy: &Arc<crate::guardrails::enforce::Policy>,
        request: super::types::ChatRequest,
    ) -> Result<(super::types::ChatRequest, Decision), InferenceError> {
        // No slot in time: refused as busy, like the decision's own scan.
        let Ok(slot) = Self::slots(policy).acquire(principal.workspace_id).await else {
            crate::metrics::METRICS.guardrail_unscanned("no_slot");
            return Err(InferenceError::GuardrailUnavailable);
        };
        let policy = Arc::clone(policy);
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let mut request = request;
            let decision = timed(|| policy.redact(&mut request));
            (request, decision)
        })
        .await
        .map_err(|_| InferenceError::GuardrailUnavailable)
    }

    /// Record a decision and answer with it.
    async fn recorded(
        &self,
        principal: &Principal,
        request: Guarded<'_>,
        decision: Decision,
    ) -> Result<Unadmitted, InferenceError> {
        let Guarded {
            request_id,
            operation,
            model,
            streamed,
            ..
        } = request;
        // A gateway-run batch line whose budget ran out is tried again by
        // the runner: this try's decisions are not recorded, so Logs and the
        // totals show only the try that answered (the line's last try, or
        // the one that ran), never a refusal of a request that then ran. A
        // line its batch stops meanwhile is reported as not run. The metrics
        // count every try's decisions.
        if let Some(refusal) = decision.refusal.filter(|r| r.spent() && spent_retried()) {
            count(&decision, "input");
            return Err(InferenceError::Guardrail(refusal));
        }
        let (events, omitted) = rows(&decision, "input");
        // Taken before the insert, so a request dropped during it counts too.
        let unadmitted =
            Unadmitted::new((self.per_key_bound && !events.is_empty()).then_some(principal.key_id));
        if !events.is_empty() {
            self.repository
                .record_guardrails(&GuardrailRecord {
                    root_request_id: request_id,
                    principal: *principal,
                    operation,
                    model,
                    streamed,
                    stage: "input",
                    events: &events,
                    omitted,
                })
                .await?;
        }
        verdict(&decision)?;
        Ok(unadmitted)
    }
}

/// No scan slot in time. Busy, like an admission `Busy`: nothing was
/// scanned, so the refusal writes no row and does not count toward the
/// key's bound (a saturated replica never throttles clean traffic). A rule
/// this release cannot run still refuses (fail-closed) or lets through
/// (fail-open) under its own `on_error`: only its decisions are kept, never
/// one for a rule that was not scanned.
fn no_slot(
    policy: &crate::guardrails::enforce::Policy,
    workload: Workload,
) -> Result<Decision, InferenceError> {
    let mut decision = policy.unavailable(workload);
    if let Some(refusal) = decision
        .refusal
        .filter(|r| r.kind == RefusalKind::Unavailable)
    {
        crate::metrics::METRICS.guardrail_unscanned("no_slot");
        return Err(InferenceError::Guardrail(refusal));
    }
    decision.events.retain(|e| !policy.runnable(e.rule_id));
    Ok(decision)
}

/// A request whose guardrail decisions wrote rows and that was not admitted
/// yet. Dropped before admission (refused by guardrails or by admission,
/// failed before an attempt, or abandoned), it counts toward its key's bound
/// of recorded requests (`RECORDED`): the guardrail step runs before
/// admission, so without it a key whose requests admission refuses could
/// make the replica write rows without bound. Once an attempt is admitted
/// the request never counts, whatever happens upstream: it is bounded like
/// any admitted request, by the rate, concurrency and budget limits that
/// apply to it. A token count is never admitted, so it always counts.
#[must_use]
pub(super) struct Unadmitted {
    key: Option<Uuid>,
    admitted: std::sync::atomic::AtomicBool,
}
impl Unadmitted {
    fn new(key: Option<Uuid>) -> Self {
        Self {
            key,
            admitted: std::sync::atomic::AtomicBool::new(false),
        }
    }
    /// A request whose guardrails never ran (a guardrail detector call the
    /// engine makes itself): it never counts.
    pub(super) fn none() -> Self {
        Self::new(None)
    }
    /// An attempt of the request was admitted: it does not count.
    pub(super) fn admitted(&self) {
        self.admitted
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
impl Drop for Unadmitted {
    fn drop(&mut self) {
        if let Some(key) = self.key
            && !self.admitted.load(std::sync::atomic::Ordering::Relaxed)
        {
            RECORDED.note(key, limits::now());
        }
    }
}

tokio::task_local! {
    /// Set by the batch runner around a line's try: a refusal for a spent
    /// budget will be tried again, so its decisions are not recorded.
    static SPENT_RETRIED: bool;
}
/// Run `try_line` with [`SPENT_RETRIED`] set to `retried`.
pub(crate) async fn with_spent_retried<F: std::future::Future>(
    retried: bool,
    try_line: F,
) -> F::Output {
    SPENT_RETRIED.scope(retried, try_line).await
}
fn spent_retried() -> bool {
    SPENT_RETRIED.try_with(|r| *r).unwrap_or(false)
}

/// Run a decision, timing only the scan (never a slot wait).
fn timed(decide: impl FnOnce() -> Decision) -> Decision {
    let started = std::time::Instant::now();
    let decision = decide();
    crate::metrics::METRICS.guardrail_detector_seconds("pattern", started.elapsed());
    decision
}

/// `guardrail_events.operation` of a generation protocol.
pub(super) fn operation(protocol: super::types::ApiProtocol) -> &'static str {
    use super::types::ApiProtocol;
    match protocol {
        ApiProtocol::Responses => "responses",
        ApiProtocol::Messages => "messages",
        ApiProtocol::Embeddings => "embeddings",
        _ => "chat_completions",
    }
}

/// The request a model stage decides on (`Engine::model_stage`): the client
/// request its detector calls are linked to, its workload and its deadline.
#[derive(Clone, Copy)]
struct ModelStage {
    parent: Uuid,
    workload: Workload,
    deadline: tokio::time::Instant,
}
