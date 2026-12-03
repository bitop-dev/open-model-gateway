use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use super::*;
use crate::{inference::types::*, providers::ProviderAdapter};
use async_trait::async_trait;
use futures_util::stream;

mod messages_frontend;

#[derive(Default)]
struct MemoryRepository {
    deployments: Mutex<Vec<Deployment>>,
    starts: AtomicUsize,
    finishes: Mutex<Vec<ExecutionFinish>>,
    finish_calls: AtomicUsize,
    finished: tokio::sync::Notify,
    fail_start: AtomicBool,
    /// Routes admission refuses as drained (`routing::drain`) before it
    /// records anything.
    drained_at_admission: Mutex<std::collections::HashSet<Uuid>>,
    /// `start` never returns (an admission stuck behind a lock).
    hang_start: AtomicBool,
    fail_finish: AtomicBool,
    /// `finish` never returns (a write stuck behind a lock or a failover).
    hang_finish: AtomicBool,
    /// `finish` stops at a gate: `gate_entered` fires when a write reaches it
    /// and the write continues once `gate_release` is notified.
    gate_finish: AtomicBool,
    gate_entered: tokio::sync::Notify,
    gate_release: tokio::sync::Notify,
    /// `route_result` never returns; `health_entered` fires when it starts.
    gate_health: AtomicBool,
    health_entered: tokio::sync::Notify,
    plan: Mutex<Option<crate::routing::RoutePlan>>,
    attempts: Mutex<Vec<(Uuid, i32)>>,
    health: Mutex<Vec<Option<InferenceError>>>,
    guardrails: Mutex<std::sync::Arc<crate::guardrails::enforce::Policy>>,
    guardrail_events: Mutex<Vec<crate::guardrails::enforce::Event>>,
    /// What a probe claim answers (`None`: the route is closed).
    probe_claim: Mutex<Option<crate::routing::ProbeClaim>>,
    /// Each route's circuit as `route_state` reports it (absent: closed).
    route_states: Mutex<std::collections::HashMap<Uuid, crate::routing::RouteState>>,
    /// The first-content close fails.
    fail_close: AtomicBool,
    /// A held probe slot was lost before the send (expired or superseded).
    renew_lost: AtomicBool,
    /// Probe calls in order: "claim <route>", "close <epoch>", "release <epoch>",
    /// and "health" for each health write.
    probe_log: Mutex<Vec<String>>,
}
#[async_trait]
impl InferenceRepository for MemoryRepository {
    // No residency in this in-memory repository: nothing to re-check.
    async fn residency_admits(
        &self,
        _deployment: Uuid,
        _planned: Option<&str>,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    async fn guardrails(
        &self,
        _: Uuid,
    ) -> Result<std::sync::Arc<crate::guardrails::enforce::Policy>, InferenceError> {
        Ok(self.guardrails.lock().unwrap().clone())
    }
    async fn record_guardrails(
        &self,
        record: &crate::inference::guardrails::GuardrailRecord<'_>,
    ) -> Result<(), InferenceError> {
        self.guardrail_events
            .lock()
            .unwrap()
            .extend_from_slice(record.events);
        Ok(())
    }
    async fn deployments(&self, _: &Principal, _: &str) -> Result<Vec<Deployment>, InferenceError> {
        Ok(self.deployments.lock().unwrap().clone())
    }
    /// An in-memory list: there is no cache to bypass.
    async fn live_candidates(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.deployments(principal, model).await
    }
    async fn route_plan(
        &self,
        _: &Principal,
        _: &str,
        candidates: &[Deployment],
        _: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        Ok(self.plan.lock().unwrap().clone().unwrap_or_else(|| {
            crate::routing::RoutePlan::single(candidates.iter().map(|d| d.id).collect())
        }))
    }
    async fn route_result(
        &self,
        _: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        if self.gate_health.load(Ordering::SeqCst) {
            self.health_entered.notify_one();
            std::future::pending::<()>().await;
        }
        self.health.lock().unwrap().push(error);
        self.probe_log.lock().unwrap().push("health".into());
        Ok(())
    }
    async fn route_probe_claim(
        &self,
        deployment: Uuid,
        _: Uuid,
        hold: std::time::Duration,
    ) -> Result<crate::routing::ProbeClaim, InferenceError> {
        // The slot is held at most for the request's remaining time and the
        // settlement deadline.
        assert!(
            hold > SETTLEMENT_DEADLINE
                && hold <= EngineLimits::default().request_timeout + SETTLEMENT_DEADLINE
        );
        self.probe_log
            .lock()
            .unwrap()
            .push(format!("claim {deployment}"));
        Ok(self
            .probe_claim
            .lock()
            .unwrap()
            .unwrap_or(crate::routing::ProbeClaim::Closed))
    }
    async fn route_probe_close(&self, _: Uuid, epoch: i64) -> Result<(), InferenceError> {
        self.probe_log
            .lock()
            .unwrap()
            .push(format!("close {epoch}"));
        if self.fail_close.load(Ordering::SeqCst) {
            return Err(InferenceError::Storage);
        }
        Ok(())
    }
    async fn route_probe_renew(
        &self,
        _: Uuid,
        epoch: i64,
        _: std::time::Duration,
    ) -> Result<bool, InferenceError> {
        self.probe_log
            .lock()
            .unwrap()
            .push(format!("renew {epoch}"));
        Ok(!self.renew_lost.load(Ordering::SeqCst))
    }
    async fn route_state(
        &self,
        deployment: Uuid,
    ) -> Result<crate::routing::RouteState, InferenceError> {
        Ok(self
            .route_states
            .lock()
            .unwrap()
            .get(&deployment)
            .copied()
            .unwrap_or(crate::routing::RouteState::Closed))
    }
    async fn route_probe_release(&self, _: Uuid, epoch: i64) -> Result<(), InferenceError> {
        self.probe_log
            .lock()
            .unwrap()
            .push(format!("release {epoch}"));
        Ok(())
    }
    async fn start(&self, record: &ExecutionStart) -> Result<(), InferenceError> {
        if self
            .drained_at_admission
            .lock()
            .unwrap()
            .contains(&record.deployment_id)
        {
            return Err(InferenceError::RouteDrained(None));
        }
        self.attempts
            .lock()
            .unwrap()
            .push((record.root_request_id, record.attempt_number));
        self.starts.fetch_add(1, Ordering::SeqCst);
        if self.hang_start.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail_start.load(Ordering::SeqCst) {
            return Err(InferenceError::Storage);
        }
        Ok(())
    }
    async fn finish(&self, record: &ExecutionFinish) -> Result<(), InferenceError> {
        self.finish_calls.fetch_add(1, Ordering::SeqCst);
        if self.gate_finish.load(Ordering::SeqCst) {
            self.gate_entered.notify_one();
            self.gate_release.notified().await;
        }
        if self.fail_finish.load(Ordering::SeqCst) {
            return Err(InferenceError::Storage);
        }
        if self.hang_finish.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.finishes.lock().unwrap().push(ExecutionFinish {
            id: record.id,
            outcome: record.outcome,
            error: record.error,
            usage: record.usage,
            elapsed_ms: record.elapsed_ms,
        });
        self.finished.notify_one();
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Complete,
    Stream,
    Truncated,
    Pending,
    Connecting,
    BadOrder,
    Error,
    Throttled,
    InvalidBody,
    InvalidStream,
    /// A delta without text, an empty one, then content and a complete end.
    LateContent,
    /// Content, then the upstream fails.
    ContentThenError,
    /// 100 deltas of 1 KiB, then nothing more (the upstream hangs).
    ManyThenPending,
}
const OBSERVED: Usage = Usage {
    input_tokens: Some(9),
    output_tokens: Some(16),
    billing: None,
    meters: None,
    output_image_variant: None,
    provider_cost_microusd: None,
    provider_cost_is_charge: false,
    reasoning_tokens: None,
    reported_model: None,
    input_image_tokens: None,
};
struct Adapter {
    mode: Mode,
    calls: AtomicUsize,
    id: &'static str,
}
#[async_trait]
impl ProviderAdapter for Adapter {
    fn id(&self) -> &'static str {
        self.id
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: false,
            document_input: false,
            text_chat: true,
            streaming: true,
            tools: false,
        }
    }
    async fn execute(
        &self,
        _: &Deployment,
        _: ChatRequest,
    ) -> Result<ProviderOutput, InferenceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // This fake stands for an upstream call: as a real adapter's request
        // builder would, it marks the attempt as possibly sent.
        crate::inference::dispatch::started();
        let events = match self.mode {
            Mode::Complete => {
                return Ok(ProviderOutput::Complete(Box::new(ChatResponse {
                    messages_content: None,
                    reasoning: None,
                    content: Some("hello".into()),
                    tool_calls: vec![],
                    finish_reason: FinishReason::Stop,
                    usage: Usage {
                        input_tokens: Some(3),
                        output_tokens: Some(1),
                        billing: None,
                        ..Default::default()
                    },
                })));
            }
            Mode::Error => return Err(InferenceError::UpstreamUnavailable),
            Mode::Throttled => return Err(InferenceError::Busy),
            Mode::InvalidBody => {
                return evidence::preserve(Err(InferenceError::InvalidUpstream), || {
                    Some(Ok(OBSERVED))
                });
            }
            Mode::InvalidStream => {
                return Ok(ProviderOutput::Stream(Box::pin(stream::once(async {
                    evidence::preserve(Err(InferenceError::InvalidUpstream), || Some(Ok(OBSERVED)))
                }))));
            }
            Mode::Connecting => return std::future::pending().await,
            Mode::Pending => return Ok(ProviderOutput::Stream(Box::pin(stream::pending()))),
            Mode::ManyThenPending => {
                let deltas = (0..100).map(|_| {
                    Ok(ChatEvent::Delta {
                        text: Some("a".repeat(1024)),
                        tool_calls: vec![],
                    })
                });
                let hangs = stream::iter(deltas).chain(stream::pending());
                return Ok(ProviderOutput::Stream(Box::pin(hangs)));
            }
            Mode::Stream => vec![
                Ok(ChatEvent::Delta {
                    text: Some("hello".into()),
                    tool_calls: vec![],
                }),
                Ok(ChatEvent::Finish(FinishReason::Stop)),
                Ok(ChatEvent::Usage(Box::new(Usage {
                    input_tokens: Some(3),
                    output_tokens: Some(1),
                    billing: None,
                    ..Default::default()
                }))),
                Ok(ChatEvent::Done),
            ],
            Mode::LateContent => vec![
                Ok(ChatEvent::Delta {
                    text: None,
                    tool_calls: vec![],
                }),
                Ok(ChatEvent::Delta {
                    text: Some(String::new()),
                    tool_calls: vec![],
                }),
                Ok(ChatEvent::Delta {
                    text: Some("hello".into()),
                    tool_calls: vec![],
                }),
                Ok(ChatEvent::Finish(FinishReason::Stop)),
                Ok(ChatEvent::Usage(Box::new(Usage {
                    input_tokens: Some(3),
                    output_tokens: Some(1),
                    billing: None,
                    ..Default::default()
                }))),
                Ok(ChatEvent::Done),
            ],
            Mode::ContentThenError => vec![
                Ok(ChatEvent::Delta {
                    text: Some("hello".into()),
                    tool_calls: vec![],
                }),
                Err(InferenceError::UpstreamUnavailable),
            ],
            Mode::Truncated => vec![Ok(ChatEvent::Finish(FinishReason::Stop))],
            Mode::BadOrder => vec![Ok(ChatEvent::Done)],
        };
        Ok(ProviderOutput::Stream(Box::pin(stream::iter(events))))
    }
}
fn request(stream: bool) -> ChatRequest {
    ChatRequest {
        messages_options: None,
        model: "public/alias".into(),
        messages: vec![Message {
            role: Role::User,
            content: Some("hi".into()),
            tool_calls: vec![],
            tool_call_id: None,
            tool_result_is_error: false,
        }],
        tools: std::sync::Arc::new(vec![]),
        tool_choice: None,
        temperature: None,
        max_output_tokens: None,
        stream,
    }
}
fn principal() -> Principal {
    Principal {
        key_id: Uuid::new_v4(),
        workspace_id: Uuid::new_v4(),
        user_id: Some(Uuid::new_v4()),
    }
}
fn fixture(mode: Mode, limits: EngineLimits) -> (Engine, Arc<MemoryRepository>, Arc<Adapter>) {
    let repository = Arc::new(MemoryRepository::default());
    repository.deployments.lock().unwrap().push(Deployment {
        image_input: false,
        document_input: false,
        id: Uuid::new_v4(),
        provider: "future_vendor".into(),
        upstream_model: "private-model".into(),
        credential_ref: "unused".into(),
        endpoint: None,
        region: None,
        supported_protocols: vec!["chat_completions".into()],
    });
    let adapter = Arc::new(Adapter {
        mode,
        calls: AtomicUsize::new(0),
        id: "future_vendor",
    });
    let mut registry = ProviderRegistry::default();
    registry.register(adapter.clone()).unwrap();
    (
        Engine::new(repository.clone(), registry, limits).unwrap(),
        repository,
        adapter,
    )
}

#[test]
fn billing_partitions_and_raw_inclusive_bounds_fail_closed() {
    let billing = crate::billing::BillingUsage {
        total_input_tokens: Some(3),
        uncached_input_tokens: Some(1),
        cache_read_input_tokens: Some(2),
        cache_write_input_tokens: Some(0),
        cache_write_default_input_tokens: Some(0),
        cache_write_5m_input_tokens: Some(0),
        cache_write_1h_input_tokens: Some(0),
    };
    let usage = Usage {
        input_tokens: Some(3),
        output_tokens: Some(1),
        billing: Some(billing),
        ..Default::default()
    };
    assert!(valid_usage(usage));
    assert!(!valid_usage(Usage {
        input_tokens: Some(4),
        ..usage
    }));
    assert!(!valid_usage(Usage {
        billing: Some(crate::billing::BillingUsage {
            cache_read_input_tokens: Some(4),
            ..billing
        }),
        ..usage
    }));
    assert!(valid_usage(Usage {
        billing: Some(crate::billing::BillingUsage::default()),
        ..usage
    }));
    assert!(!valid_usage(Usage {
        input_tokens: Some(i64::MAX as u64),
        output_tokens: Some(1),
        billing: None,
        ..Default::default()
    }));
    assert!(!valid_usage(Usage {
        input_tokens: Some(0),
        output_tokens: Some(1),
        billing: Some(crate::billing::BillingUsage {
            total_input_tokens: Some(i64::MAX as u64),
            ..Default::default()
        }),
        ..Default::default()
    }));
}
struct EmbeddingAdapter {
    malformed: bool,
}
#[async_trait]
impl ProviderAdapter for EmbeddingAdapter {
    fn id(&self) -> &'static str {
        "embedding_mock"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: false,
            document_input: false,
            text_chat: false,
            streaming: false,
            tools: false,
        }
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        protocol == ApiProtocol::Embeddings
    }
    async fn execute(
        &self,
        _: &Deployment,
        _: ChatRequest,
    ) -> Result<ProviderOutput, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn execute_embeddings(
        &self,
        _: &Deployment,
        request: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, InferenceError> {
        Ok(EmbeddingResponse {
            embeddings: request
                .input
                .iter()
                .map(|_| vec![if self.malformed { f32::NAN } else { 0.1 }, 0.2])
                .collect(),
            usage: Usage {
                input_tokens: Some(3),
                output_tokens: Some(0),
                billing: None,
                ..Default::default()
            },
        })
    }
}
#[tokio::test]
async fn embeddings_require_declared_model_support_and_account_their_real_workload() {
    let (mut engine, repo, _) = fixture(Mode::Complete, EngineLimits::default());
    engine
        .registry
        .register(Arc::new(EmbeddingAdapter { malformed: false }))
        .unwrap();
    repo.deployments.lock().unwrap()[0].provider = "embedding_mock".into();
    let request = EmbeddingRequest {
        model: "public/alias".into(),
        input: vec!["text".into()],
        dimensions: Some(2),
    };
    assert!(matches!(
        engine
            .execute_embeddings(principal(), request.clone(), Uuid::new_v4())
            .await,
        Err(InferenceError::Unsupported)
    ));
    assert_eq!(repo.starts.load(Ordering::SeqCst), 0);
    repo.deployments.lock().unwrap()[0].supported_protocols = vec!["embeddings".into()];
    let response = engine
        .execute_embeddings(principal(), request, Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(response.embeddings, vec![vec![0.1, 0.2]]);
    let rows = repo.finishes.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, Outcome::Succeeded);
    assert_eq!(rows[0].usage.output_tokens, Some(0));
    assert_eq!(rows[0].usage.input_tokens, Some(3));
}
#[tokio::test]
async fn planned_workload_models_never_serve_chat_or_embeddings() {
    for kind in [
        "images",
        "audio_transcriptions",
        "audio_speech",
        "rerank",
        "systemone",
    ] {
        let (engine, repo, _) = fixture(Mode::Complete, EngineLimits::default());
        repo.deployments.lock().unwrap()[0].supported_protocols = vec![kind.into()];
        assert!(matches!(
            engine
                .execute(principal(), request(false), Uuid::new_v4())
                .await,
            Err(InferenceError::Unsupported)
        ));
        let embedding = EmbeddingRequest {
            model: "public/alias".into(),
            input: vec!["text".into()],
            dimensions: None,
        };
        assert!(matches!(
            engine
                .execute_embeddings(principal(), embedding, Uuid::new_v4())
                .await,
            Err(InferenceError::Unsupported)
        ));
        assert_eq!(repo.starts.load(Ordering::SeqCst), 0, "{kind}");
    }
    assert!(ApiProtocol::valid_set(&[
        "chat_completions",
        "responses",
        "messages"
    ]));
    assert!(!ApiProtocol::valid_set(&["chat_completions", "embeddings"]));
    assert!(!ApiProtocol::valid_set(&["images", "rerank"]));
    assert!(!ApiProtocol::valid_set::<&str>(&[]));
    assert!(ApiProtocol::valid_set(&["systemone"]));
}
#[tokio::test]
async fn malformed_embedding_vectors_fail_but_preserve_valid_metering_evidence() {
    let (mut engine, repo, _) = fixture(Mode::Complete, EngineLimits::default());
    engine
        .registry
        .register(Arc::new(EmbeddingAdapter { malformed: true }))
        .unwrap();
    {
        let mut targets = repo.deployments.lock().unwrap();
        targets[0].provider = "embedding_mock".into();
        targets[0].supported_protocols = vec!["embeddings".into()];
    }
    let result = engine
        .execute_embeddings(
            principal(),
            EmbeddingRequest {
                model: "public/alias".into(),
                input: vec!["text".into()],
                dimensions: None,
            },
            Uuid::new_v4(),
        )
        .await;
    assert!(matches!(result, Err(InferenceError::InvalidUpstream)));
    let rows = repo.finishes.lock().unwrap();
    assert_eq!(rows[0].outcome, Outcome::Failed);
    assert_eq!(rows[0].usage.input_tokens, Some(3));
    assert_eq!(rows[0].usage.output_tokens, Some(0));
}

#[tokio::test]
async fn expired_unpolled_stream_releases_capacity_without_poisoning_health() {
    let (engine, repo, _) = fixture(
        Mode::Stream,
        EngineLimits {
            max_concurrent: 1,
            request_timeout: Duration::from_millis(20),
            ..EngineLimits::default()
        },
    );
    let Ok(ProviderOutput::Stream(mut old)) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
    else {
        panic!("expected stream")
    };
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        engine
            .execute(principal(), request(true), Uuid::new_v4())
            .await
            .is_ok()
    );
    assert!(matches!(
        old.next().await,
        Some(Err(InferenceError::Timeout))
    ));
    assert!(repo.health.lock().unwrap().is_empty());
}
fn failover_fixture(
    mode: Mode,
    stream: bool,
    ambiguous: bool,
) -> (Engine, Arc<MemoryRepository>, Arc<Adapter>) {
    let (mut engine, repo, _) = fixture(mode, EngineLimits::default());
    let backup = Arc::new(Adapter {
        mode: if stream { Mode::Stream } else { Mode::Complete },
        calls: AtomicUsize::new(0),
        id: "backup_vendor",
    });
    engine.registry.register(backup.clone()).unwrap();
    let mut deployments = repo.deployments.lock().unwrap();
    let mut second = deployments[0].clone();
    second.id = Uuid::new_v4();
    second.provider = "backup_vendor".into();
    deployments.push(second);
    *repo.plan.lock().unwrap() = Some(crate::routing::RoutePlan {
        deployment_ids: deployments.iter().map(|d| d.id).collect(),
        max_attempts: 2,
        allow_ambiguous_failover: ambiguous,
        probes: Vec::new(),
        held_probe: None,
        residency: None,
    });
    drop(deployments);
    (engine, repo, backup)
}
#[tokio::test]
async fn opt_in_failover_accounts_each_attempt_and_preserves_root_request() {
    let (engine, repo, backup) = failover_fixture(Mode::Throttled, false, false);
    let root = Uuid::new_v4();
    assert!(matches!(
        engine.execute(principal(), request(false), root).await,
        Ok(ProviderOutput::Complete(_))
    ));
    assert_eq!(backup.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*repo.attempts.lock().unwrap(), vec![(root, 1), (root, 2)]);
    let finishes = repo.finishes.lock().unwrap();
    assert_eq!(finishes.len(), 2);
    assert_eq!(finishes[0].outcome, Outcome::Failed);
    assert_eq!(finishes[1].outcome, Outcome::Succeeded);
    assert_ne!(finishes[0].id, finishes[1].id);
}
#[tokio::test]
async fn ambiguous_transport_failover_requires_separate_opt_in() {
    for allow in [false, true] {
        let (engine, _, backup) = failover_fixture(Mode::Error, false, allow);
        let result = engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await;
        assert_eq!(result.is_ok(), allow);
        assert_eq!(backup.calls.load(Ordering::SeqCst), usize::from(allow));
    }
}
#[tokio::test]
async fn no_failover_after_stream_boundary_even_before_any_content() {
    let (engine, repo, backup) = failover_fixture(Mode::BadOrder, true, true);
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(output.next().await.unwrap().is_err());
    assert_eq!(backup.calls.load(Ordering::SeqCst), 0);
    assert_eq!(repo.starts.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn accounting_failure_stops_opt_in_failover() {
    let (engine, repo, backup) = failover_fixture(Mode::Throttled, false, true);
    repo.fail_finish.store(true, Ordering::SeqCst);
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::Storage)
    ));
    assert_eq!(backup.calls.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn new_provider_runs_without_engine_or_database_enum_changes() {
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let result = engine
        .execute(principal(), request(false), Uuid::new_v4())
        .await
        .unwrap();
    assert!(matches!(result, ProviderOutput::Complete(_)));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes[0].outcome, Outcome::Succeeded);
    assert_eq!(finishes[0].usage.input_tokens, Some(3));
}
#[tokio::test]
async fn inaccessible_models_and_unsupported_capabilities_never_call_adapter() {
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let mut req = request(false);
    std::sync::Arc::make_mut(&mut req.tools).push(FunctionTool {
        name: "f".into(),
        description: None,
        parameters: serde_json::json!({}),
        strict: None,
    });
    assert!(matches!(
        engine.execute(principal(), req, Uuid::new_v4()).await,
        Err(InferenceError::Unsupported)
    ));
    repository.deployments.lock().unwrap().clear();
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::ModelUnavailable)
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    assert_eq!(repository.starts.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn streaming_is_accounted_only_after_explicit_terminal_event() {
    let (engine, repository, _) = fixture(Mode::Stream, EngineLimits::default());
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("stream expected")
    };
    assert!(repository.finishes.lock().unwrap().is_empty());
    let mut done = 0;
    while let Some(event) = output.next().await {
        if matches!(event.unwrap(), ChatEvent::Done) {
            done += 1;
        }
    }
    assert_eq!(done, 1);
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Succeeded
    );
}
#[tokio::test]
async fn stream_eof_bad_order_and_wrong_output_mode_fail() {
    for mode in [Mode::Truncated, Mode::BadOrder, Mode::Complete] {
        let (engine, repository, _) = fixture(mode, EngineLimits::default());
        match engine
            .execute(principal(), request(true), Uuid::new_v4())
            .await
        {
            Err(error) => assert_eq!(error, InferenceError::InvalidUpstream),
            Ok(ProviderOutput::Stream(output)) => {
                let events: Vec<_> = output.collect().await;
                assert!(
                    events
                        .iter()
                        .any(|event| matches!(event, Err(InferenceError::InvalidUpstream)))
                );
                assert!(
                    !events
                        .iter()
                        .any(|event| matches!(event, Ok(ChatEvent::Done)))
                );
            }
            _ => panic!("invalid mode accepted"),
        }
        assert_eq!(
            repository.finishes.lock().unwrap()[0].outcome,
            Outcome::Failed
        );
    }
}
#[tokio::test]
async fn total_deadline_bounds_stalled_streams() {
    let (engine, repository, _) = fixture(
        Mode::Pending,
        EngineLimits {
            max_concurrent: 1,
            request_timeout: Duration::from_millis(20),
            ..EngineLimits::default()
        },
    );
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("stream expected")
    };
    assert!(matches!(
        output.next().await,
        Some(Err(InferenceError::Timeout))
    ));
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Failed
    );
}
#[tokio::test]
async fn dropping_unpolled_stream_releases_capacity_and_records_cancellation() {
    let (engine, repository, _) = fixture(
        Mode::Pending,
        EngineLimits {
            max_concurrent: 1,
            ..EngineLimits::default()
        },
    );
    let output = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap();
    assert!(matches!(
        engine
            .execute(principal(), request(true), Uuid::new_v4())
            .await,
        Err(InferenceError::Busy)
    ));
    drop(output);
    timeout(Duration::from_secs(1), repository.finished.notified())
        .await
        .unwrap();
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Cancelled
    );
    assert!(
        engine
            .execute(principal(), request(true), Uuid::new_v4())
            .await
            .is_ok()
    );
}
/// D1b: a body that fails validation still fails, but its valid usage object
/// is recorded on the failed attempt instead of being lost.
#[tokio::test]
async fn invalid_upstream_body_fails_but_preserves_observed_usage() {
    let (engine, repository, _) = fixture(Mode::InvalidBody, EngineLimits::default());
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::InvalidUpstream)
    ));
    let (engine, stream_repository, _) = fixture(Mode::InvalidStream, EngineLimits::default());
    let ProviderOutput::Stream(output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("stream expected")
    };
    let events: Vec<_> = output.collect().await;
    assert!(matches!(
        events.last(),
        Some(Err(InferenceError::InvalidUpstream))
    ));
    for repository in [repository, stream_repository] {
        let finishes = repository.finishes.lock().unwrap();
        assert_eq!(finishes.len(), 1);
        assert_eq!(finishes[0].outcome, Outcome::Failed);
        assert_eq!(finishes[0].error, Some(InferenceError::InvalidUpstream));
        assert_eq!(finishes[0].usage, OBSERVED);
    }
}
#[tokio::test]
async fn provider_errors_are_recorded_without_retry() {
    let (engine, repository, adapter) = fixture(Mode::Error, EngineLimits::default());
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::UpstreamUnavailable)
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Failed
    );
}
#[tokio::test]
async fn deadline_and_client_cancellation_cover_provider_setup() {
    let (engine, repository, _) = fixture(
        Mode::Connecting,
        EngineLimits {
            max_concurrent: 1,
            request_timeout: Duration::from_millis(20),
            ..EngineLimits::default()
        },
    );
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::Timeout)
    ));
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Failed
    );
    let (engine, repository, _) = fixture(Mode::Connecting, EngineLimits::default());
    assert!(
        timeout(
            Duration::from_millis(20),
            engine.execute(principal(), request(false), Uuid::new_v4())
        )
        .await
        .is_err()
    );
    timeout(Duration::from_secs(1), repository.finished.notified())
        .await
        .unwrap();
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Cancelled
    );
}

#[tokio::test]
async fn accounting_failure_before_dispatch_prevents_billable_work() {
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    repository.fail_start.store(true, Ordering::SeqCst);
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::Storage)
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn failed_finalization_does_not_report_success_or_retry_inference() {
    let (engine, repository, adapter) = fixture(Mode::Stream, EngineLimits::default());
    repository.fail_finish.store(true, Ordering::SeqCst);
    let ProviderOutput::Stream(output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    let events: Vec<_> = output.collect().await;
    assert!(matches!(events.last(), Some(Err(InferenceError::Storage))));
    assert!(!events.iter().any(|e| matches!(e, Ok(ChatEvent::Done))));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
}

/// A settlement write that times out leaves the reservation pending exactly
/// like one that fails fast, so it must count as held (#136).
#[tokio::test]
async fn timed_out_finalization_counts_as_held() {
    use crate::metrics::{METRICS, Settlement};
    let (engine, repository, _adapter) = fixture(Mode::Complete, EngineLimits::default());
    repository.hang_finish.store(true, Ordering::SeqCst);
    let before = METRICS.settlement_count(Settlement::Held);
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::Storage)
    ));
    assert!(METRICS.settlement_count(Settlement::Held) > before);
}

/// Streaming guards retain their explicitly opted-in recorder after the ambient scope ends.
#[tokio::test]
async fn diagnostic_explicit_settlement_failure_is_request_owned_after_scope_ends() {
    use crate::db::diagnostics::{self, Handle, Outcome as DiagnosticOutcome, Stage};
    let capture = Handle::new();
    let (engine, repository, adapter) = fixture(Mode::Stream, EngineLimits::default());
    repository.fail_finish.store(true, Ordering::SeqCst);
    let output = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(true), Uuid::new_v4()),
    )
    .await
    .unwrap();
    assert!(diagnostics::current().is_none());
    let ProviderOutput::Stream(output) = output else {
        panic!("expected stream")
    };
    let events: Vec<_> = output.collect().await;
    assert!(matches!(events.last(), Some(Err(InferenceError::Storage))));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Ok(ChatEvent::Done)))
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let snapshot = capture.snapshot();
    assert!(!snapshot.unavailable);
    assert_eq!((snapshot.pending, snapshot.dropped), (0, 0));
    assert_eq!(snapshot.events.len(), 1);
    let event = &snapshot.events[0];
    assert_eq!(event.stage, Stage::ExplicitSettlement);
    assert_eq!(event.outcome, DiagnosticOutcome::Error);
    assert!(
        event.sqlstate.is_none(),
        "repository Storage is not a native SQLSTATE"
    );
}

#[tokio::test]
async fn diagnostic_settlement_timeout_is_not_cancellation_or_a_drop_retry() {
    use crate::db::diagnostics::{self, Handle, Outcome as DiagnosticOutcome, Stage};
    let capture = Handle::new();
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    repository.hang_finish.store(true, Ordering::SeqCst);
    let result = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(false), Uuid::new_v4()),
    )
    .await;
    assert!(matches!(result, Err(InferenceError::Storage)));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    assert!(repository.finishes.lock().unwrap().is_empty());
    let snapshot = capture.snapshot();
    assert!(!snapshot.unavailable);
    assert_eq!((snapshot.pending, snapshot.dropped), (0, 0));
    assert_eq!(
        snapshot.events.len(),
        1,
        "no detached Drop retry after explicit timeout"
    );
    assert_eq!(snapshot.events[0].stage, Stage::ExplicitSettlement);
    assert_eq!(snapshot.events[0].outcome, DiagnosticOutcome::Timeout);
}

#[tokio::test(flavor = "current_thread")]
async fn diagnostic_drop_settlement_registers_before_spawn_and_outlives_scope() {
    use crate::db::diagnostics::{self, Handle, Outcome as DiagnosticOutcome, Stage};
    let capture = Handle::new();
    let (engine, repository, _) = fixture(Mode::Pending, EngineLimits::default());
    let output = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(true), Uuid::new_v4()),
    )
    .await
    .unwrap();
    assert!(diagnostics::current().is_none());
    let notified = repository.finished.notified();
    drop(output);
    let queued = capture.snapshot();
    // Single-thread runtime: the spawned accounting task cannot run before this assertion.
    assert!(
        queued.pending > 0,
        "register detached work before it can be polled"
    );
    timeout(Duration::from_secs(1), notified).await.unwrap();
    let snapshot = capture.snapshot();
    assert!(!snapshot.unavailable);
    assert_eq!((snapshot.pending, snapshot.dropped), (0, 0));
    assert_eq!(snapshot.events.len(), 1);
    assert_eq!(snapshot.events[0].stage, Stage::CancellationSettlement);
    assert_eq!(snapshot.events[0].outcome, DiagnosticOutcome::Success);
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        repository.finishes.lock().unwrap()[0].outcome,
        Outcome::Cancelled
    );
}

/// A client that disconnects while the settlement write is in flight drops
/// the request, not the write: the attempt the upstream reported complete is
/// settled as succeeded with its usage, exactly once, and nothing queues a
/// cancellation for it.
#[tokio::test(start_paused = true)]
async fn dropping_the_request_during_the_settlement_write_still_settles_it() {
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    repository.gate_finish.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = engine.execute(principal(), request(false), Uuid::new_v4()) => {
            panic!("the settlement write is gated")
        }
        _ = repository.gate_entered.notified() => {}
    }
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert!(repository.finishes.lock().unwrap().is_empty());
    repository.gate_release.notify_one();
    timeout(Duration::from_secs(5), repository.finished.notified())
        .await
        .expect("the write finishes after its request was dropped");
    // The clock is paused: it advances only once every task is idle, so a
    // second, cancelling write would have run by now.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes.len(), 1);
    assert_eq!(finishes[0].outcome, Outcome::Succeeded);
    assert_eq!(finishes[0].usage.input_tokens, Some(3));
    assert_eq!(finishes[0].usage.output_tokens, Some(1));
}

/// The same for a streamed response whose final usage was received: the
/// consumer is dropped while the settlement at `Done` is in flight.
#[tokio::test(start_paused = true)]
async fn dropping_the_stream_during_the_final_settlement_write_still_settles_it() {
    let (engine, repository, _) = fixture(Mode::Stream, EngineLimits::default());
    repository.gate_finish.store(true, Ordering::SeqCst);
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    tokio::select! {
        _ = async { while output.next().await.is_some() {} } => {
            panic!("the settlement write is gated")
        }
        _ = repository.gate_entered.notified() => {}
    }
    drop(output);
    repository.gate_release.notify_one();
    timeout(Duration::from_secs(5), repository.finished.notified())
        .await
        .expect("the write finishes after its stream was dropped");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes[0].outcome, Outcome::Succeeded);
    assert_eq!(finishes[0].usage.input_tokens, Some(3));
    assert_eq!(finishes[0].usage.output_tokens, Some(1));
}

/// A drop before the upstream outcome is complete is unchanged: one detached
/// cancellation with unknown usage, never a success.
#[tokio::test(start_paused = true)]
async fn dropping_the_stream_before_the_final_usage_still_cancels_with_unknown_usage() {
    let (engine, repository, _) = fixture(Mode::Pending, EngineLimits::default());
    let notified = repository.finished.notified();
    let ProviderOutput::Stream(output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    drop(output);
    timeout(Duration::from_secs(1), notified).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes[0].outcome, Outcome::Cancelled);
    assert_eq!(finishes[0].usage.input_tokens, None);
    assert_eq!(finishes[0].usage.output_tokens, None);
}

/// A write that fails fast after its request was dropped is reported once
/// (one log line and operational event per failure), is not retried and
/// queues no cancellation: the reservation is left to reconciliation.
#[tokio::test(start_paused = true)]
async fn a_detached_write_that_fails_fast_is_reported_once_and_not_retried() {
    let capture = crate::log_capture_test::Capture::start();
    let (engine, repository, _) = fixture(Mode::Complete, EngineLimits::default());
    repository.gate_finish.store(true, Ordering::SeqCst);
    repository.fail_finish.store(true, Ordering::SeqCst);
    let id = Uuid::new_v4();
    tokio::select! {
        _ = engine.execute(principal(), request(false), id) => panic!("the write is gated"),
        _ = repository.gate_entered.notified() => {}
    }
    repository.gate_release.notify_one();
    let line = format!("{id}");
    timeout(Duration::from_secs(5), async {
        while !capture.text().contains(&line) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the failed write is reported");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let reports = capture
        .text()
        .lines()
        .filter(|l| l.contains(&line) && l.contains("inference finalization failed"))
        .count();
    assert_eq!(reports, 1);
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    assert!(repository.finishes.lock().unwrap().is_empty());
}

/// A request dropped after its write completed, while the routing-health
/// update runs, writes nothing more: no second settlement and no cancellation.
#[tokio::test(start_paused = true)]
async fn dropping_between_the_write_and_the_health_update_writes_nothing_more() {
    let (engine, repository, _) = fixture(Mode::Complete, EngineLimits::default());
    repository.gate_health.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = engine.execute(principal(), request(false), Uuid::new_v4()) => {
            panic!("the health update is gated")
        }
        _ = repository.health_entered.notified() => {}
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes.len(), 1);
    assert_eq!(finishes[0].outcome, Outcome::Succeeded);
    assert!(repository.health.lock().unwrap().is_empty());
}

/// A non-chat workload settles through the same guard: dropped during the
/// write, it still settles as succeeded with its input-only usage.
#[tokio::test(start_paused = true)]
async fn dropping_an_embeddings_request_during_the_write_still_settles_it() {
    let (mut engine, repository, _) = fixture(Mode::Complete, EngineLimits::default());
    engine
        .registry
        .register(Arc::new(EmbeddingAdapter { malformed: false }))
        .unwrap();
    {
        let mut targets = repository.deployments.lock().unwrap();
        targets[0].provider = "embedding_mock".into();
        targets[0].supported_protocols = vec!["embeddings".into()];
    }
    repository.gate_finish.store(true, Ordering::SeqCst);
    let embedding = EmbeddingRequest {
        model: "public/alias".into(),
        input: vec!["text".into()],
        dimensions: Some(2),
    };
    tokio::select! {
        _ = engine.execute_embeddings(principal(), embedding, Uuid::new_v4()) => {
            panic!("the write is gated")
        }
        _ = repository.gate_entered.notified() => {}
    }
    repository.gate_release.notify_one();
    timeout(Duration::from_secs(5), repository.finished.notified())
        .await
        .expect("the write finishes after its request was dropped");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    let finishes = repository.finishes.lock().unwrap();
    assert_eq!(finishes[0].outcome, Outcome::Succeeded);
    assert_eq!(finishes[0].usage.input_tokens, Some(3));
    assert_eq!(finishes[0].usage.output_tokens, Some(0));
}

/// The detached write keeps its request's concurrency slot until it ends: a
/// second request is refused while it hangs and admitted after the deadline.
#[tokio::test(start_paused = true)]
async fn a_detached_write_holds_the_concurrency_slot_until_its_deadline() {
    let (engine, repository, _) = fixture(
        Mode::Complete,
        EngineLimits {
            max_concurrent: 1,
            ..EngineLimits::default()
        },
    );
    repository.hang_finish.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = engine.execute(principal(), request(false), Uuid::new_v4()) => {
            panic!("the write hangs")
        }
        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
    }
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::Busy)
    ));
    tokio::time::sleep(SETTLEMENT_DEADLINE).await;
    repository.hang_finish.store(false, Ordering::SeqCst);
    assert!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await
            .is_ok()
    );
}

/// The detached settlement keeps the deadline: a write stuck after the
/// request was dropped ends at the 3 s deadline, reported once under the
/// explicit-settlement stage, with no cancellation queued behind it.
#[tokio::test(start_paused = true)]
async fn a_stuck_write_of_a_dropped_request_ends_at_the_settlement_deadline_once() {
    use crate::db::accounting_failure::{Cause, Stage};
    use crate::db::diagnostics::{self, Handle};
    let capture = Handle::new();
    let (engine, repository, _) = fixture(Mode::Complete, EngineLimits::default());
    repository.hang_finish.store(true, Ordering::SeqCst);
    let before = Instant::now();
    diagnostics::scope(capture.clone(), async {
        tokio::select! {
            _ = engine.execute(principal(), request(false), Uuid::new_v4()) => {
                panic!("the settlement write hangs")
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    })
    .await;
    assert!(capture.signals().is_empty(), "the deadline has not elapsed");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(Instant::now() - before >= Duration::from_secs(3));
    assert_eq!(
        capture.signals(),
        [(Stage::ExplicitSettlement, Cause::DeadlineInQueue)]
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    assert_eq!(capture.signals().len(), 1);
}

/// #389: the production signal names the explicit settlement deadline, and a
/// request whose accounting succeeds records nothing.
/// (The mock repository hangs before any wait is marked, so the deadline
/// reports the settlement's first wait, the queue.)
#[tokio::test]
async fn accounting_failure_signal_names_the_explicit_settlement_deadline_only_on_failure() {
    use crate::db::accounting_failure::{Cause, Stage};
    use crate::db::diagnostics::{self, Handle};
    use crate::metrics::METRICS;
    let capture = Handle::new();
    let (engine, repository, _adapter) = fixture(Mode::Complete, EngineLimits::default());
    let result = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(false), Uuid::new_v4()),
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(repository.finishes.lock().unwrap().len(), 1);
    assert!(
        capture.signals().is_empty(),
        "nothing is recorded when accounting succeeds"
    );

    let capture = Handle::new();
    let (engine, repository, _adapter) = fixture(Mode::Complete, EngineLimits::default());
    repository.hang_finish.store(true, Ordering::SeqCst);
    let before =
        METRICS.accounting_failure_count(Stage::ExplicitSettlement, Cause::DeadlineInQueue);
    let result = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(false), Uuid::new_v4()),
    )
    .await;
    assert!(matches!(result, Err(InferenceError::Storage)));
    assert_eq!(
        capture.signals(),
        [(Stage::ExplicitSettlement, Cause::DeadlineInQueue)]
    );
    assert!(
        METRICS.accounting_failure_count(Stage::ExplicitSettlement, Cause::DeadlineInQueue)
            > before
    );
}

/// #389: the detached settlement of a cancelled request reports its own
/// deadline under its own stage, to the request that owned it.
#[tokio::test]
async fn accounting_failure_signal_names_the_cancellation_settlement_deadline() {
    use crate::db::accounting_failure::{Cause, Stage};
    use crate::db::diagnostics::{self, Handle};
    use crate::metrics::METRICS;
    let capture = Handle::new();
    let (engine, repository, _) = fixture(Mode::Pending, EngineLimits::default());
    repository.hang_finish.store(true, Ordering::SeqCst);
    let before =
        METRICS.accounting_failure_count(Stage::CancellationSettlement, Cause::DeadlineInQueue);
    let output = diagnostics::scope(
        capture.clone(),
        engine.execute(principal(), request(true), Uuid::new_v4()),
    )
    .await
    .unwrap();
    assert!(capture.signals().is_empty());
    drop(output);
    // The unchanged three-second deadline of the detached settlement.
    timeout(Duration::from_secs(10), async {
        while capture.signals().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the detached settlement deadline is reported");
    assert_eq!(
        capture.signals(),
        [(Stage::CancellationSettlement, Cause::DeadlineInQueue)]
    );
    assert_eq!(repository.finish_calls.load(Ordering::SeqCst), 1);
    assert!(
        METRICS.accounting_failure_count(Stage::CancellationSettlement, Cause::DeadlineInQueue)
            > before
    );
}

#[test]
fn registry_rejects_duplicate_and_invalid_ids() {
    let mut registry = ProviderRegistry::default();
    assert!(
        registry
            .register(Arc::new(Adapter {
                mode: Mode::Complete,
                calls: AtomicUsize::new(0),
                id: "future_vendor"
            }))
            .is_ok()
    );
    assert!(
        registry
            .register(Arc::new(Adapter {
                mode: Mode::Complete,
                calls: AtomicUsize::new(0),
                id: "future_vendor"
            }))
            .is_err()
    );
    assert!(
        registry
            .register(Arc::new(Adapter {
                mode: Mode::Complete,
                calls: AtomicUsize::new(0),
                id: "Bad ID"
            }))
            .is_err()
    );
}

/// A half-open route of the plan (#49): its probe slot answers `claim`.
fn probing(repository: &MemoryRepository, claim: crate::routing::ProbeClaim) -> Uuid {
    let id = repository.deployments.lock().unwrap()[0].id;
    *repository.plan.lock().unwrap() = Some(crate::routing::RoutePlan {
        probes: vec![id],
        ..crate::routing::RoutePlan::single(vec![id])
    });
    *repository.probe_claim.lock().unwrap() = Some(claim);
    id
}

/// The probe log once `expected` entries are in (the slot's close and
/// release run in the background).
async fn probe_log(repository: &MemoryRepository, expected: usize) -> Vec<String> {
    for _ in 0..200 {
        if repository.probe_log.lock().unwrap().len() >= expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    repository.probe_log.lock().unwrap().clone()
}

#[tokio::test]
async fn a_streamed_probe_closes_the_circuit_at_its_first_content_and_not_before() {
    use crate::routing::ProbeClaim;
    let (engine, repository, _) = fixture(Mode::LateContent, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    // A delta without text and an empty one are not content.
    for _ in 0..2 {
        output.next().await.unwrap().unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(probe_log(&repository, 1).await, [format!("claim {route}")]);
    // The first content closes the circuit, before the stream ends.
    output.next().await.unwrap().unwrap();
    assert_eq!(
        probe_log(&repository, 2).await,
        [format!("claim {route}"), "close 7".into()]
    );
    // The complete end is the health write (a success); nothing is held any more.
    while output.next().await.is_some() {}
    assert_eq!(
        probe_log(&repository, 3).await,
        [format!("claim {route}"), "close 7".into(), "health".into()]
    );
    assert_eq!(*repository.health.lock().unwrap(), [None]);
}

#[tokio::test]
async fn a_streamed_probe_that_fails_after_its_content_is_an_ordinary_failure() {
    use crate::routing::ProbeClaim;
    let (engine, repository, _) = fixture(Mode::ContentThenError, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    let ProviderOutput::Stream(output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    let _: Vec<_> = output.collect().await;
    assert_eq!(
        probe_log(&repository, 3).await,
        [format!("claim {route}"), "close 7".into(), "health".into()]
    );
    assert_eq!(
        *repository.health.lock().unwrap(),
        [Some(InferenceError::UpstreamUnavailable)]
    );
}

#[tokio::test]
async fn a_complete_probe_decides_by_its_result_then_frees_any_slot_left() {
    use crate::routing::ProbeClaim;
    for (mode, health) in [
        (Mode::Complete, None),
        (Mode::Error, Some(InferenceError::UpstreamUnavailable)),
    ] {
        let (engine, repository, _) = fixture(mode, EngineLimits::default());
        let route = probing(&repository, ProbeClaim::Claimed(7));
        let _ = engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await;
        // No early close: the result decides, then the slot is freed (a
        // no-op for a slot the decision already ended).
        assert_eq!(
            probe_log(&repository, 3).await,
            [
                format!("claim {route}"),
                "health".into(),
                "release 7".into()
            ]
        );
        assert_eq!(*repository.health.lock().unwrap(), [health]);
    }
}

#[tokio::test]
async fn a_probe_held_elsewhere_sends_nothing_and_reports_the_route_cooling_down() {
    use crate::routing::ProbeClaim;
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Busy(12));
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::RouteCoolingDown(12))
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        repository.starts.load(Ordering::SeqCst),
        0,
        "no reservation"
    );
    assert_eq!(probe_log(&repository, 1).await, [format!("claim {route}")]);
}

#[tokio::test]
async fn a_probe_refused_at_admission_frees_its_slot() {
    use crate::routing::ProbeClaim;
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    repository.fail_start.store(true, Ordering::SeqCst);
    assert!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await
            .is_err()
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        probe_log(&repository, 2).await,
        [format!("claim {route}"), "release 7".into()]
    );
}

/// A route whose circuit never opened is not claimed: the engine adds no
/// statement for it, for generation (complete and streamed) and for a
/// workload (embeddings).
#[tokio::test]
async fn a_healthy_plan_makes_no_probe_call() {
    let (mut engine, repository, _) = fixture(Mode::Complete, EngineLimits::default());
    engine
        .registry
        .register(Arc::new(EmbeddingAdapter { malformed: false }))
        .unwrap();
    {
        let mut targets = repository.deployments.lock().unwrap();
        targets[0].provider = "embedding_mock".into();
        targets[0].supported_protocols = vec!["embeddings".into()];
    }
    let embedding = EmbeddingRequest {
        model: "public/alias".into(),
        input: vec!["text".into()],
        dimensions: Some(2),
    };
    engine
        .execute_embeddings(principal(), embedding, Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(probe_log(&repository, 1).await, ["health"]);
    for stream in [false, true] {
        let mode = if stream { Mode::Stream } else { Mode::Complete };
        let (engine, repository, _) = fixture(mode, EngineLimits::default());
        let output = engine
            .execute(principal(), request(stream), Uuid::new_v4())
            .await
            .unwrap();
        if let ProviderOutput::Stream(output) = output {
            let _: Vec<_> = output.collect().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(*repository.probe_log.lock().unwrap(), ["health"]);
    }
}

/// With the first route's probe held elsewhere, the next route serves the
/// request as its first attempt (the busy route was not an attempt).
#[tokio::test]
async fn a_busy_probe_route_is_passed_over_without_spending_an_attempt() {
    use crate::routing::ProbeClaim;
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let mut second = repository.deployments.lock().unwrap()[0].clone();
    second.id = Uuid::new_v4();
    repository.deployments.lock().unwrap().push(second.clone());
    let first = probing(&repository, ProbeClaim::Busy(5));
    *repository.plan.lock().unwrap() = Some(crate::routing::RoutePlan {
        probes: vec![first],
        ..crate::routing::RoutePlan::single(vec![first, second.id])
    });
    let request_id = Uuid::new_v4();
    engine
        .execute(principal(), request(false), request_id)
        .await
        .unwrap();
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*repository.attempts.lock().unwrap(), [(request_id, 1)]);
}

/// The client drops the probe's stream before any content: the slot is
/// freed without a decision, for the next request.
#[tokio::test]
async fn a_probe_dropped_by_its_client_frees_the_slot() {
    use crate::routing::ProbeClaim;
    let (engine, repository, _) = fixture(Mode::Pending, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    let output = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap();
    drop(output);
    assert_eq!(
        probe_log(&repository, 2).await,
        [format!("claim {route}"), "release 7".into()]
    );
    assert!(repository.health.lock().unwrap().is_empty(), "no decision");
}

/// The request is dropped while its admission is still pending, before any
/// attempt guard exists: the slot it claimed is freed all the same.
#[tokio::test]
async fn a_probe_dropped_before_its_admission_ends_frees_the_slot() {
    use crate::routing::ProbeClaim;
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    repository.hang_start.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            engine.execute(principal(), request(false), Uuid::new_v4())
        )
        .await
        .is_err()
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        probe_log(&repository, 2).await,
        [format!("claim {route}"), "release 7".into()]
    );
}

/// A failover attempt takes its route as it is now: the second route's
/// circuit opened after the plan was made, so nothing is sent there, and
/// the request ends with the first attempt's own error.
#[tokio::test]
async fn a_failover_route_whose_circuit_opened_since_the_plan_is_not_used() {
    // The first route fails with an ambiguous transport error, which this
    // plan allows to fail over; the second route's circuit opened since.
    let (engine, repo, backup) = failover_fixture(Mode::Error, false, true);
    let second = repo.deployments.lock().unwrap()[1].id;
    repo.route_states
        .lock()
        .unwrap()
        .insert(second, crate::routing::RouteState::Open(30));
    let root = Uuid::new_v4();
    assert_eq!(
        engine
            .execute(principal(), request(false), root)
            .await
            .err(),
        Some(InferenceError::UpstreamUnavailable),
        "the first attempt's own error, not the generic Busy"
    );
    assert_eq!(backup.calls.load(Ordering::SeqCst), 0);
    assert_eq!(*repo.attempts.lock().unwrap(), vec![(root, 1)]);
}

/// The probe's first-content close fails; the client then drops the
/// stream: the slot is still freed (the epoch is kept until it ends).
#[tokio::test]
async fn a_probe_whose_close_failed_is_still_freed_when_dropped() {
    use crate::routing::ProbeClaim;
    let (engine, repository, _) = fixture(Mode::LateContent, EngineLimits::default());
    let route = probing(&repository, ProbeClaim::Claimed(7));
    repository.fail_close.store(true, Ordering::SeqCst);
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    for _ in 0..3 {
        output.next().await.unwrap().unwrap();
    }
    assert_eq!(
        probe_log(&repository, 2).await,
        [format!("claim {route}"), "close 7".into()]
    );
    drop(output);
    assert_eq!(
        probe_log(&repository, 3).await,
        [
            format!("claim {route}"),
            "close 7".into(),
            "release 7".into()
        ]
    );
}

/// A batch line's slot, claimed before its capacity wait, is renewed at
/// send time for the engine's own deadline; if it was lost meanwhile
/// (expired, or a newer probe holds it), nothing is sent and the route is
/// cooling down. The lost slot is not released: it is no longer this
/// request's.
#[tokio::test]
async fn a_held_probe_lost_before_the_send_sends_nothing() {
    let (engine, repository, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let route = repository.deployments.lock().unwrap()[0].id;
    *repository.plan.lock().unwrap() = Some(crate::routing::RoutePlan {
        held_probe: Some((route, 7)),
        ..crate::routing::RoutePlan::single(vec![route])
    });
    repository.renew_lost.store(true, Ordering::SeqCst);
    assert!(matches!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await,
        Err(InferenceError::RouteCoolingDown(_))
    ));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(*repository.probe_log.lock().unwrap(), ["renew 7"]);
    // Renewed: the request is the probe and ends its slot as usual.
    repository.renew_lost.store(false, Ordering::SeqCst);
    repository.probe_log.lock().unwrap().clear();
    assert!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await
            .is_ok()
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe_log(&repository, 3).await[0], "renew 7");
}

/// Admission refuses a route drained since the plan was read (another
/// replica's health cache): nothing was sent, no attempt is spent, and the
/// next route serves the request, even when the plan allows one attempt.
#[tokio::test]
async fn a_route_drained_at_admission_is_passed_over_without_spending_an_attempt() {
    let (engine, repo, backup) = failover_fixture(Mode::Complete, false, false);
    let first = repo.deployments.lock().unwrap()[0].id;
    repo.plan.lock().unwrap().as_mut().unwrap().max_attempts = 1;
    repo.drained_at_admission.lock().unwrap().insert(first);
    let root = Uuid::new_v4();
    assert!(matches!(
        engine.execute(principal(), request(false), root).await,
        Ok(ProviderOutput::Complete(_))
    ));
    assert_eq!(backup.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*repo.attempts.lock().unwrap(), vec![(root, 1)]);
}

/// The only route is drained at admission: the model is temporarily
/// unavailable, without a `Retry-After` for a drain with no end.
#[tokio::test]
async fn a_lone_route_drained_at_admission_reports_the_drain() {
    let (engine, repo, adapter) = fixture(Mode::Complete, EngineLimits::default());
    let only = repo.deployments.lock().unwrap()[0].id;
    repo.drained_at_admission.lock().unwrap().insert(only);
    assert_eq!(
        engine
            .execute(principal(), request(false), Uuid::new_v4())
            .await
            .err(),
        Some(InferenceError::RouteDrained(None))
    );
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn the_guardrail_pool_size_is_read_from_its_setting() {
    let read = |value: Option<&str>| {
        super::guardrail_concurrency(|name| {
            assert_eq!(name, "GATEWAY_GUARDRAIL_MAX_CONCURRENT");
            value.map(str::to_owned)
        })
    };
    assert_eq!(read(None).unwrap(), super::GUARDRAIL_CONCURRENCY);
    assert_eq!(read(Some("1")).unwrap(), 1);
    assert_eq!(read(Some("10000")).unwrap(), 10_000);
    for bad in ["0", "10001", "-1", "+5", " 5", "five", ""] {
        assert!(read(Some(bad)).is_err(), "{bad:?}");
    }
}

/// A held stream released unchecked mid-stream (`fail_open`, out of held
/// budget) keeps a copy of its output for the rules like a monitor stream,
/// and hands it off at the request's deadline even if its client stopped
/// reading: the copy never outlives the deadline.
#[tokio::test(start_paused = true)]
async fn a_fail_open_release_hands_off_its_copy_at_the_deadline() {
    use crate::guardrails::policy::{
        Category, Detector, DetectorKind, Entry, InputAction, Layer, OnError, OutputMode,
        Protection, RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
    };
    use futures_util::StreamExt;
    let rule = Rule {
        name: "R".into(),
        protection: Protection::Secrets,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::Custom].into_iter().collect(),
            patterns: vec!["NEVER-[0-9]{9}".into()],
            kinds: Default::default(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Block,
        threshold: None,
        on_error: OnError::FailOpen,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
        local_only: Some(false),
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    let mut limits = EngineLimits {
        request_timeout: Duration::from_secs(10),
        ..EngineLimits::default()
    };
    // One chunk of held output in all: the second outgrows it.
    limits.guardrail_output.held_output_bytes = crate::guardrails::limits::HELD_CHUNK;
    let (engine, repository, _) = fixture(Mode::ManyThenPending, limits);
    *repository.guardrails.lock().unwrap() = Arc::new(crate::guardrails::enforce::Policy::compile(
        &compose(Some(&set), None),
    ));
    let ProviderOutput::Stream(mut output) = engine
        .execute(principal(), request(true), Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("stream expected")
    };
    // Released unchecked: the held events arrive before the upstream ends.
    assert!(matches!(
        output.next().await,
        Some(Ok(ChatEvent::Delta { .. }))
    ));
    // The client stops reading; nothing is recorded before the deadline.
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(repository.guardrail_events.lock().unwrap().is_empty());
    tokio::time::sleep(Duration::from_secs(3)).await;
    for _ in 0..100 {
        if !repository.guardrail_events.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let events = repository.guardrail_events.lock().unwrap().len();
    assert!(events > 0, "the copy was handed off at the deadline");
    drop(output);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        repository.guardrail_events.lock().unwrap().len(),
        events,
        "once"
    );
}

/// A blocked input must refuse as `InputBlocked` even when the held-output
/// budget is full: held-output budget is reserved only after input
/// guardrails pass. A clean streamed request still refuses as `Unavailable`
/// when the budget is full.
#[tokio::test]
async fn blocked_input_returns_input_blocked_when_held_output_is_full() {
    use crate::guardrails::enforce::RefusalKind;
    use crate::guardrails::policy::{
        Category, Detector, DetectorKind, Entry, InputAction, Layer, OnError, OutputMode,
        Protection, RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
    };
    let rule = Rule {
        name: "R".into(),
        protection: Protection::Custom,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::Custom].into_iter().collect(),
            patterns: vec!["BLOCK-ME-[0-9]{4}".into()],
            kinds: Default::default(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: InputAction::Block,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Block,
        threshold: None,
        on_error: OnError::FailClosed,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
        local_only: Some(false),
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    let mut limits = EngineLimits::default();
    limits.guardrail_output.held_output_bytes = crate::guardrails::limits::HELD_CHUNK;
    let (engine, repository, _) = fixture(Mode::Stream, limits);
    *repository.guardrails.lock().unwrap() = Arc::new(crate::guardrails::enforce::Policy::compile(
        &compose(Some(&set), None),
    ));
    let p = principal();
    let _held = engine
        .held_output
        .reserve(p.workspace_id)
        .expect("single chunk available");

    let mut blocked_req = request(true);
    blocked_req.messages[0].content = Some(Content::Text("please BLOCK-ME-1234 now".into()));
    let err = match engine.execute(p, blocked_req, Uuid::new_v4()).await {
        Ok(_) => panic!("blocked input must be refused"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            InferenceError::Guardrail(r) if r.kind == RefusalKind::InputBlocked && !r.output
        ),
        "expected InputBlocked, got {err:?}"
    );

    let clean_req = request(true);
    let err = match engine.execute(p, clean_req, Uuid::new_v4()).await {
        Ok(_) => panic!("clean streamed request must fail when held output is full"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            InferenceError::Guardrail(r) if r.kind == RefusalKind::Unavailable && !r.output
        ),
        "expected Unavailable (held_full), got {err:?}"
    );
}

#[tokio::test]
async fn redact_plus_fail_closed_output_block_writes_no_rows_or_throttle_when_held_output_is_full()
{
    use crate::guardrails::enforce::RefusalKind;
    use crate::guardrails::policy::{
        Category, Detector, DetectorKind, Entry, InputAction, Kind, Layer, OnError, OutputMode,
        Protection, RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
    };
    let rule = Rule {
        name: "R".into(),
        protection: Protection::PersonalData,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::PersonalData].into_iter().collect(),
            patterns: Vec::new(),
            kinds: [Kind::Email].into_iter().collect(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: InputAction::Redact,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Block,
        threshold: None,
        on_error: OnError::FailClosed,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
        local_only: Some(false),
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    let mut limits = EngineLimits::default();
    limits.guardrail_output.held_output_bytes = crate::guardrails::limits::HELD_CHUNK;
    let (mut engine, repository, _) = fixture(Mode::Stream, limits);
    engine.per_key_bound = true;
    *repository.guardrails.lock().unwrap() = Arc::new(crate::guardrails::enforce::Policy::compile(
        &compose(Some(&set), None),
    ));
    let p = principal();
    let _held = engine
        .held_output
        .reserve(p.workspace_id)
        .expect("single chunk available");

    for attempt in 0..(crate::guardrails::limits::RECORDED_PER_MINUTE + 2) {
        let mut req = request(true);
        req.messages[0].content = Some(Content::Text("mail alice@acme-corp.io".into()));
        let err = match engine.execute(p, req, Uuid::new_v4()).await {
            Ok(_) => panic!("held_full request must be refused"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                InferenceError::Guardrail(r) if r.kind == RefusalKind::Unavailable && !r.output
            ),
            "attempt {attempt}: expected Unavailable (not throttled), got {err:?}"
        );
    }
    assert!(
        repository.guardrail_events.lock().unwrap().is_empty(),
        "held_full refusal must not persist Action::Redacted rows"
    );
}
