//! Bounded, typed OTLP/HTTP JSON traces. No automatic tracing-event export.
//!
//! Wire mapping (opentelemetry-proto v1.9.0):
//! - collector/trace/v1/trace_service.proto: ExportTraceServiceRequest.resource_spans
//!   and ExportTraceServiceResponse.partial_success / ExportTracePartialSuccess.rejected_spans.
//! - trace/v1/trace.proto: ResourceSpans.resource / scope_spans, ScopeSpans.scope / spans,
//!   Span.trace_id / span_id / parent_span_id / name / kind / flags /
//!   start_time_unix_nano / end_time_unix_nano / attributes.
//! - resource/v1/resource.proto and common/v1/common.proto: Resource.attributes,
//!   InstrumentationScope.name / version, KeyValue.key / value and
//!   AnyValue.string_value / int_value / bool_value.
//!
//! JSON uses lowerCamelCase, integer enums, hexadecimal ID bytes (the OTLP
//! exception to protobuf base64), decimal-string 64-bit integers/timestamps.
//! Sources: <https://github.com/open-telemetry/opentelemetry-proto/tree/v1.9.0/opentelemetry/proto>
//! and <https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding>.

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Serialize, Serializer};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use uuid::Uuid;

/// Current wall-clock time as OTLP's Unix nanoseconds. Not monotonic: two
/// calls may regress across a system clock adjustment, which [`Span::new`]
/// and [`Span::reserved`] already refuse (`end < start`) rather than panic.
pub fn now_unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Reserves a span id usable as `parent` before the reserving span itself is
/// known to have completed: an "admission"/"settlement"/"upstream.attempt"/
/// "inference.request" wrapper whose own [`Span::reserved`] is only built
/// once its real end boundary is known. `None` only on entropy exhaustion,
/// matching [`Span::new`]'s own failure mode (dropped, never a panic).
pub fn reserve_span_id() -> Option<[u8; 8]> {
    let mut id = crate::entropy::bytes::<8>().ok()?;
    if id == [0; 8] {
        id = crate::entropy::bytes::<8>().ok()?;
    }
    (id != [0; 8]).then_some(id)
}

const MAX_SPAN: usize = 1024;
const MAX_ATTRIBUTES: usize = 24;
const MAX_REQUEST: usize = 64;
const QUEUE: usize = 2048;
const ACTIVE: usize = 256;
const MAX_BATCH: usize = 64;
const MAX_BODY: usize = 64 * 1024;
const EXCHANGE: Duration = Duration::from_secs(2);
const DRAIN: Duration = Duration::from_secs(3);

/// Correlation only, not proof of sampling or delivery. No client trace context
/// participates. The versioned domain is part of this stable mapping.
pub fn trace_id(request: Uuid) -> [u8; 16] {
    let hash = Sha256::new()
        .chain_update(b"omg.inference.trace.v1\0")
        .chain_update(request.as_bytes())
        .finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// Deterministic root decision. Children inherit their gateway context's
/// decision; inbound traceparent/tracestate/baggage are never read here.
pub fn root_sampled(request: Uuid, ratio: f64) -> bool {
    if !ratio.is_finite() || ratio <= 0.0 {
        return false;
    }
    if ratio >= 1.0 {
        return true;
    }
    let hash = Sha256::new()
        .chain_update(b"omg.inference.sample.v1\0")
        .chain_update(request.as_bytes())
        .finalize();
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&hash[..8]);
    // 53 bits are exactly representable, avoiding rounding the maximum to 1.
    let fraction = (u64::from_be_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64;
    fraction < ratio
}

pub use crate::otlp::Delivery;
use crate::otlp::fixed_enum;
fixed_enum!(SpanName {
    InferenceRequest => "inference.request", Routing => "routing", Admission => "admission",
    UpstreamAttempt => "upstream.attempt", Settlement => "settlement",
    RatePrune => "rate_prune", LockWaitPrune => "lock_wait_prune",
    AdmissionQueue => "admission.queue", AdmissionConnect => "admission.connect",
    AdmissionAuthorityLocks => "admission.authority_locks",
    AdmissionRead => "admission.read", AdmissionPrice => "admission.price", AdmissionTotalsLocks => "admission.totals_locks",
    AdmissionLimits => "admission.limits", AdmissionWrite => "admission.write", AdmissionCommit => "admission.commit",
    SettlementQueue => "settlement.queue", SettlementConnect => "settlement.connect", SettlementLocks => "settlement.locks",
    SettlementRead => "settlement.read", SettlementTotalsLocks => "settlement.totals_locks",
    SettlementWrite => "settlement.write", SettlementCommit => "settlement.commit"
});
fixed_enum!(Operation { Chat => "chat", Responses => "responses", Messages => "messages" });
fixed_enum!(Provider { OpenAi => "openai", Anthropic => "anthropic", Bedrock => "bedrock", OpenRouter => "openrouter", Compatible => "openai_compatible", Ollama => "ollama", Vllm => "vllm", Sglang => "sglang" });
fixed_enum!(Route { Chat => "/v1/chat/completions", Responses => "/v1/responses", Messages => "/v1/messages" });
fixed_enum!(Outcome { Completed => "completed", Error => "error", Cancelled => "cancelled", Unknown => "unknown" });
fixed_enum!(ErrorKind { InvalidRequest => "invalid_request", Unauthorized => "unauthorized", Forbidden => "forbidden", NotFound => "not_found", Unsupported => "unsupported", Busy => "busy", Timeout => "timeout", Upstream => "upstream", Storage => "storage", Configuration => "configuration", Cancelled => "cancelled", Unknown => "unknown" });
// `Invalid`: `Span::new`/`Span::reserved` return
// `None` on a malformed shape (end < start, a zero id/trace) or entropy
// exhaustion. No existing reason describes that: `SpanLimit` is a
// successfully-built span too large/unserializable, not one that was
// never built at all. Counted wherever a `Context` or `Recorder` is in
// hand at the failed construction, so "every span is either delivered or
// counted" also covers construction, not just export.
fixed_enum!(DropReason { Contexts => "contexts", RequestLimit => "request_limit", SpanLimit => "span_limit", QueueFull => "queue_full", Shutdown => "shutdown", Ineligible => "ineligible", Delivery => "delivery", Invalid => "invalid" });

/// Live primary admission constructs this capability after a commit that
/// confirms shared-workspace eligibility. An unclassified context exports
/// nothing, including pre-admission observations.
///
/// It also carries the canonical public model alias that admission resolved,
/// so the alias attribute's provenance is admission itself: no caller can
/// pass arbitrary text (a prompt, a key, a raw client model string) as a
/// "validated" alias, or enrol strings into the process-wide alias registry.
pub struct SharedAdmission {
    request: Uuid,
    alias: String,
}
impl SharedAdmission {
    /// The only constructor, and it is private: only code inside this
    /// module (this file's own [`mark_shared`]/[`mark_shared_for_tests`])
    /// can call it at all, so the compiler - not a grep check - is what
    /// prevents any other crate module from fabricating this capability.
    /// `telemetry::tests::shared_admission_has_one_production_call_site`
    /// remains a secondary, informational check of the same invariant.
    fn new(request: Uuid, alias: String) -> Self {
        Self { request, alias }
    }
}

#[derive(Clone)]
pub struct PublicAlias(String);
impl PublicAlias {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Default)]
struct AliasRegistry {
    values: Mutex<HashSet<String>>,
}
impl AliasRegistry {
    /// Only reachable through [`Context::admitted_alias`], with the alias a
    /// [`SharedAdmission`] carries. Contention folds to other rather than waiting.
    fn admission_validated(&self, alias: &str) -> PublicAlias {
        let other = || PublicAlias("other".into());
        if alias.is_empty() || alias.chars().count() > 96 || alias.chars().any(char::is_control) {
            return other();
        }
        let Ok(mut values) = self.values.try_lock() else {
            return other();
        };
        if !values.contains(alias) && values.len() >= 200 {
            return other();
        }
        values.insert(alias.to_owned());
        PublicAlias(alias.to_owned())
    }
}

/// No arbitrary keys, strings, Debug values, URLs or exception messages.
/// UUID variants are server-generated request/attempt IDs, never identity IDs.
///
/// ```compile_fail
/// use open_model_gateway::telemetry::Attribute;
/// let forbidden = Attribute::Prompt("private prompt".to_owned());
/// ```
/// ```compile_fail
/// use open_model_gateway::telemetry::PublicAlias;
/// let unvalidated = PublicAlias("raw client model".to_owned());
/// ```
pub enum Attribute {
    Operation(Operation),
    Model(PublicAlias),
    Provider(Provider),
    InputTokens(u64),
    OutputTokens(u64),
    Streamed(bool),
    Attempt(u8),
    Route(Route),
    Outcome(Outcome),
    Error(ErrorKind),
    FirstContent(Duration),
    Generation(Duration),
    RequestId(Uuid),
    AttemptId(Uuid),
}
impl Attribute {
    fn value(self) -> Option<Value> {
        let string = |key, value: &str| json!({"key":key,"value":{"stringValue":value}});
        let integer = |key, n: u64| {
            (n <= i64::MAX as u64).then(|| json!({"key":key,"value":{"intValue":n.to_string()}}))
        };
        Some(match self {
            Self::Operation(v) => string("gen_ai.operation.name", v.as_str()),
            Self::Model(v) => string("gen_ai.request.model", v.as_str()),
            Self::Provider(v) => string("gen_ai.provider.name", v.as_str()),
            Self::InputTokens(v) => return integer("gen_ai.usage.input_tokens", v),
            Self::OutputTokens(v) => return integer("gen_ai.usage.output_tokens", v),
            Self::Streamed(v) => json!({"key":"gateway.streamed","value":{"boolValue":v}}),
            Self::Attempt(v) if (1..=3).contains(&v) => {
                return integer("gateway.attempt", u64::from(v));
            }
            Self::Attempt(_) => return None,
            Self::Route(v) => string("http.route", v.as_str()),
            Self::Outcome(v) => string("gateway.outcome", v.as_str()),
            Self::Error(v) => string("error.type", v.as_str()),
            Self::FirstContent(v) => {
                return integer("gateway.first_content_ns", v.as_nanos().try_into().ok()?);
            }
            Self::Generation(v) => {
                return integer("gateway.generation_ns", v.as_nanos().try_into().ok()?);
            }
            Self::RequestId(v) => string("gateway.request_id", &v.to_string()),
            Self::AttemptId(v) => string("gateway.attempt_id", &v.to_string()),
        })
    }
}

/// A sanitized completed span. Construction and mutation enforce the wire
/// budget; Serialize only (no untrusted deserialization escape hatch).
pub struct Span {
    name: SpanName,
    trace: [u8; 16],
    id: [u8; 8],
    parent: Option<[u8; 8]>,
    start: u64,
    end: u64,
    attributes: Vec<Value>,
}
impl Span {
    pub fn new(
        name: SpanName,
        trace: [u8; 16],
        parent: Option<[u8; 8]>,
        start: u64,
        end: u64,
    ) -> Option<Self> {
        if trace == [0; 16] || parent == Some([0; 8]) || end < start {
            return None;
        }
        let mut id = crate::entropy::bytes::<8>().ok()?;
        if id == [0; 8] {
            id = crate::entropy::bytes::<8>().ok()?;
        }
        if id == [0; 8] {
            return None;
        }
        Some(Self {
            name,
            trace,
            id,
            parent,
            start,
            end,
            attributes: Vec::new(),
        })
    }
    /// [`Span::new`] with a previously [`reserve_span_id`]d, non-zero id
    /// (rather than a freshly generated one), so a span reserved before it
    /// completed keeps the exact id its children already carry as `parent`.
    pub fn reserved(
        name: SpanName,
        trace: [u8; 16],
        id: [u8; 8],
        parent: Option<[u8; 8]>,
        start: u64,
        end: u64,
    ) -> Option<Self> {
        if trace == [0; 16] || id == [0; 8] || parent == Some([0; 8]) || end < start {
            return None;
        }
        Some(Self {
            name,
            trace,
            id,
            parent,
            start,
            end,
            attributes: Vec::new(),
        })
    }
    pub fn id(&self) -> [u8; 8] {
        self.id
    }
    pub fn attribute(&mut self, attribute: Attribute) -> bool {
        let Some(value) = attribute.value() else {
            return false;
        };
        // Duplicate keys are not legal OTLP attributes. Keep the first.
        if self.attributes.len() >= MAX_ATTRIBUTES
            || self.attributes.iter().any(|v| v["key"] == value["key"])
        {
            return false;
        }
        self.attributes.push(value);
        if serde_json::to_vec(self).map_or(true, |bytes| bytes.len() > MAX_SPAN) {
            self.attributes.pop();
            // This span is retained. Attribute refusal is not a dropped span.
            return false;
        }
        true
    }
}
impl Serialize for Span {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut value = json!({"traceId":hex::encode(self.trace), "spanId":hex::encode(self.id),
            "name":self.name.as_str(), "kind":1, "flags":1,
            "startTimeUnixNano":self.start.to_string(), "endTimeUnixNano":self.end.to_string(), "attributes":self.attributes});
        if let Some(parent) = self.parent {
            value["parentSpanId"] = json!(hex::encode(parent));
        }
        value.serialize(serializer)
    }
}

#[derive(Default)]
struct Counts {
    drops: [AtomicU64; DropReason::COUNT],
    deliveries: [AtomicU64; Delivery::COUNT],
    rejected: AtomicU64,
}
impl Counts {
    fn drop_spans(&self, reason: DropReason, n: u64) {
        self.drops[reason as usize].fetch_add(n, Ordering::Relaxed);
        crate::metrics::METRICS.trace_drop(reason, n);
    }
    fn delivery(&self, outcome: Delivery) {
        self.deliveries[outcome as usize].fetch_add(1, Ordering::Relaxed);
        crate::metrics::METRICS.trace_delivery(outcome);
    }
    fn reject(&self, n: u64) {
        self.rejected.fetch_add(n, Ordering::Relaxed);
        crate::metrics::METRICS.trace_rejected(n);
    }
    #[cfg(test)]
    fn dropped(&self, reason: DropReason) -> u64 {
        self.drops[reason as usize].load(Ordering::Relaxed)
    }
    #[cfg(test)]
    fn deliveries(&self, outcome: Delivery) -> u64 {
        self.deliveries[outcome as usize].load(Ordering::Relaxed)
    }
    #[cfg(test)]
    fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

static ALIASES: std::sync::LazyLock<Arc<AliasRegistry>> = std::sync::LazyLock::new(Arc::default);

#[derive(Clone)]
pub struct Recorder {
    sender: mpsc::Sender<Box<RawValue>>,
    active: Arc<Semaphore>,
    counts: Arc<Counts>,
    stopping: Arc<AtomicBool>,
    ratio: f64,
    aliases: Arc<AliasRegistry>,
}
impl Recorder {
    /// A recorder with no exporter worker, backed directly by its queue
    /// receiver: engine tests capture exactly what a real request would
    /// export (or drop), without a collector.
    pub(crate) fn channel(ratio: f64) -> (Self, mpsc::Receiver<Box<RawValue>>) {
        std::sync::LazyLock::force(&crate::metrics::METRICS);
        let (sender, receiver) = mpsc::channel(QUEUE);
        (
            Self {
                sender,
                active: Arc::new(Semaphore::new(ACTIVE)),
                counts: Arc::default(),
                stopping: Arc::default(),
                ratio,
                aliases: std::sync::LazyLock::force(&ALIASES).clone(),
            },
            receiver,
        )
    }
    pub fn begin(&self, request: Uuid) -> Option<Context> {
        if self.stopping.load(Ordering::Relaxed) || !root_sampled(request, self.ratio) {
            return None;
        }
        let Ok(permit) = self.active.clone().try_acquire_owned() else {
            self.counts.drop_spans(DropReason::Contexts, 1);
            return None;
        };
        Some(Context {
            recorder: self.clone(),
            _permit: permit,
            trace: trace_id(request),
            request,
            spans: Vec::new(),
            observed: 0,
            root_recorded: false,
        })
    }
}

/// The fixed allowlist [`Recorder::record_background`] accepts: only the
/// two independent maintenance-run roots, never
/// an arbitrary [`SpanName`] - which would let a caller mis-tag a
/// background run as a request-scoped span such as `admission`, or bypass
/// `SharedAdmission`'s eligibility design for request spans by routing one
/// through this ungated path instead.
///
/// ```compile_fail
/// use open_model_gateway::telemetry::{BackgroundSpan, SpanName};
/// fn needs_background_span(_: BackgroundSpan) {}
/// needs_background_span(SpanName::Admission);
/// ```
#[derive(Clone, Copy)]
pub enum BackgroundSpan {
    RatePrune,
    LockWaitPrune,
}
impl BackgroundSpan {
    fn name(self) -> SpanName {
        match self {
            Self::RatePrune => SpanName::RatePrune,
            Self::LockWaitPrune => SpanName::LockWaitPrune,
        }
    }
}

impl Recorder {
    /// Records one independent background-root span (`rate_prune`,
    /// `lock_wait_prune` maintenance runs only): no workspace, user, or
    /// request data of any kind, so none of `SharedAdmission`'s privacy
    /// concern applies, and this never goes through `Context`/`export`
    /// (the only export capability for inference-request spans). Still
    /// subject to the same sample ratio, span budget and drop-on-full
    /// queue as every other span.
    pub fn record_background(&self, span: BackgroundSpan, start: u64, end: u64) {
        if self.stopping.load(Ordering::Relaxed) {
            return;
        }
        let synthetic = Uuid::now_v7();
        if !root_sampled(synthetic, self.ratio) {
            return;
        }
        let Some(span) = Span::new(span.name(), trace_id(synthetic), None, start, end) else {
            self.counts.drop_spans(DropReason::Invalid, 1);
            return;
        };
        let Ok(text) = serde_json::to_string(&span) else {
            self.counts.drop_spans(DropReason::SpanLimit, 1);
            return;
        };
        if text.len() > MAX_SPAN {
            self.counts.drop_spans(DropReason::SpanLimit, 1);
            return;
        }
        let Ok(raw) = RawValue::from_string(text) else {
            self.counts.drop_spans(DropReason::SpanLimit, 1);
            return;
        };
        if let Err(error) = self.sender.try_send(raw) {
            let reason = match error {
                mpsc::error::TrySendError::Full(_) => DropReason::QueueFull,
                mpsc::error::TrySendError::Closed(_) => DropReason::Shutdown,
            };
            self.counts.drop_spans(reason, 1);
        }
    }
}

pub struct Context {
    recorder: Recorder,
    _permit: OwnedSemaphorePermit,
    trace: [u8; 16],
    request: Uuid,
    spans: Vec<Span>,
    observed: usize,
    root_recorded: bool,
}
impl Context {
    /// Children share this trace and root sampling decision, without reacquiring
    /// an active context.
    pub fn trace_id(&self) -> [u8; 16] {
        self.trace
    }
    pub fn record(&mut self, mut span: Span) {
        // Capped one below the documented 64 spans/request bound
        // (docs/operations.md), reserving exactly one slot for the root
        // [`Context::record_root`] always adds, so children plus the root
        // can never exceed 64 spans total.
        if self.observed >= MAX_REQUEST - 1 {
            self.recorder.counts.drop_spans(DropReason::RequestLimit, 1);
            return;
        }
        self.observed += 1;
        span.trace = self.trace;
        self.spans.push(span);
    }
    /// Recorded outside the ordinary per-request child-span budget, in the
    /// one slot [`Context::record`] reserves for it:
    /// the root span (`inference.request`) is the trace's sole anchor,
    /// recorded exactly once, last, once the terminal outcome is known.
    /// Three failover attempts plus an admission deadlock retry can fill
    /// the whole child budget before the root is ever recorded; routing it
    /// through that same budget would then drop the root itself, orphaning
    /// every child span that *did* export.
    ///
    /// `pub(crate)`, not `pub`: `RequestTelemetry` (inference/request_telemetry.rs) is the
    /// only caller, and it calls this at most once per request, guarded by
    /// its own `finished` flag - but a second call from anywhere else must
    /// still be safe rather than growing `self.spans` without bound, so a
    /// repeat call here is counted `DropReason::RequestLimit` and dropped,
    /// never pushed twice.
    pub(crate) fn record_root(&mut self, mut span: Span) {
        if self.root_recorded {
            self.recorder.counts.drop_spans(DropReason::RequestLimit, 1);
            return;
        }
        self.root_recorded = true;
        span.trace = self.trace;
        self.spans.push(span);
    }
    /// Counts one span that could never be built at all:
    /// `DropReason::Invalid`, never a silent, uncounted loss.
    pub(crate) fn drop_invalid(&self) {
        self.recorder.counts.drop_spans(DropReason::Invalid, 1);
    }
    /// The model alias admission resolved for this request, folded to
    /// `other` past the registry bound. `None` for another request's admission.
    pub fn admitted_alias(&self, admission: &SharedAdmission) -> Option<PublicAlias> {
        (admission.request == self.request)
            .then(|| self.recorder.aliases.admission_validated(&admission.alias))
    }

    pub fn export(mut self, eligibility: SharedAdmission) {
        if eligibility.request != self.request {
            return;
        }
        for span in self.spans.drain(..) {
            // Practically unreachable (Span serializes a plain JSON tree), but
            // every span is either delivered or counted: never a silent skip.
            let Ok(text) = serde_json::to_string(&span) else {
                self.recorder.counts.drop_spans(DropReason::SpanLimit, 1);
                continue;
            };
            if text.len() > MAX_SPAN {
                self.recorder.counts.drop_spans(DropReason::SpanLimit, 1);
                continue;
            }
            let Ok(raw) = RawValue::from_string(text) else {
                self.recorder.counts.drop_spans(DropReason::SpanLimit, 1);
                continue;
            };
            if let Err(error) = self.recorder.sender.try_send(raw) {
                let reason = match error {
                    mpsc::error::TrySendError::Full(_) => DropReason::QueueFull,
                    mpsc::error::TrySendError::Closed(_) => DropReason::Shutdown,
                };
                self.recorder.counts.drop_spans(reason, 1);
            }
        }
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        self.recorder
            .counts
            .drop_spans(DropReason::Ineligible, self.spans.len() as u64);
    }
}

tokio::task_local! {
    /// Ambient per the one wrapped await, never a request-wide thread-local:
    /// bridges a reserved "admission"/"settlement" wrapper span to the real
    /// phase boundaries reached inside the `governance` module's admission/
    /// settlement transactions, across the `InferenceRepository`
    /// trait-object boundary. Absent for
    /// every call that is not wrapped in [`with_phases`] (disabled
    /// telemetry, or any admission/settlement path outside interactive
    /// generation), so [`mark_phase`]/[`mark_shared`] are then a single
    /// `try_with` failure: no allocation, no hashing.
    static PHASES: Arc<Mutex<PhaseBuffer>>;
}

/// Phase boundaries of one ambient admission or settlement call, collected
/// as real [`Span`]s with [`mark_phase`], plus the [`SharedAdmission`]
/// capability an admission commit resolved, if any ([`mark_shared`]).
pub struct PhaseBuffer {
    trace: [u8; 16],
    parent: [u8; 8],
    mark: u64,
    spans: Vec<Span>,
    eligibility: Option<SharedAdmission>,
}
impl PhaseBuffer {
    /// `parent` is the reserved id of the "admission"/"settlement" wrapper
    /// span the caller will build once this ambient call returns.
    pub fn new(trace: [u8; 16], parent: [u8; 8], start: u64) -> Self {
        Self {
            trace,
            parent,
            mark: start,
            spans: Vec::new(),
            eligibility: None,
        }
    }
    /// Spans recorded since construction, and the eligibility capability a
    /// commit resolved, if any. Takes `self` so a caller merges exactly once.
    pub fn take(self) -> (Vec<Span>, Option<SharedAdmission>) {
        (self.spans, self.eligibility)
    }
}

/// Runs `fut` with `buffer` as the ambient phase recorder nested
/// admission/settlement calls record real boundaries into via [`mark_phase`].
/// The caller still owns `buffer` afterward (an `Arc` clone) to merge its
/// spans into the request's real [`Context`].
pub async fn with_phases<F: std::future::Future>(
    buffer: Arc<Mutex<PhaseBuffer>>,
    fut: F,
) -> F::Output {
    PHASES.scope(buffer, fut).await
}

/// Records one real phase boundary of the ambient admission/settlement call
/// if telemetry is active for this request; otherwise a no-op. `try_lock`
/// only: a contended buffer (never expected, since one request's admission
/// and settlement never run concurrently with themselves) just drops this
/// one boundary rather than waiting.
pub(crate) fn mark_phase(name: SpanName) {
    let _ = PHASES.try_with(|buffer| {
        let Ok(mut buffer) = buffer.try_lock() else {
            return;
        };
        let now = now_unix_nanos();
        if let Some(span) = Span::new(name, buffer.trace, Some(buffer.parent), buffer.mark, now) {
            buffer.spans.push(span);
        }
        buffer.mark = now;
    });
}

fn set_shared_eligibility(request: Uuid, alias: &str) {
    let _ = PHASES.try_with(|buffer| {
        if let Ok(mut buffer) = buffer.try_lock() {
            buffer.eligibility = Some(SharedAdmission::new(request, alias.to_owned()));
        }
    });
}
/// Records the [`SharedAdmission`] an admission commit resolved for the
/// ambient request, if telemetry is active. `proof` is a
/// [`crate::governance::SharedEligibilityCommitted`] token: it is only
/// constructible inside `governance`'s own private `proof` submodule,
/// which `governance.rs`'s commit branch of
/// `admit_unobserved` - gated on the workspace being `team`/`project`,
/// after `tx.commit()` has succeeded, never personal, never from client
/// text - calls to produce one before calling this at all. The compiler
/// enforces that, not just a grep check;
/// `telemetry::tests::mark_shared_has_one_production_call_site` remains a
/// secondary, informational check of the same invariant.
pub(crate) fn mark_shared(
    _proof: crate::governance::SharedEligibilityCommitted,
    request: Uuid,
    alias: &str,
) {
    set_shared_eligibility(request, alias);
}
/// Test-only bypass of the [`mark_shared`] capability requirement, for
/// simulating a committed shared-workspace admission without a real
/// database (`inference::telemetry_tests`) or exercising this module's own
/// `PHASES`/[`with_phases`] mechanics directly (this file's own tests
/// below). Never used by production code.
#[cfg(test)]
pub(crate) fn mark_shared_for_tests(request: Uuid, alias: &str) {
    set_shared_eligibility(request, alias);
}

struct Exporter {
    url: reqwest::Url,
    client: crate::egress::HttpClient,
    headers: reqwest::header::HeaderMap,
    environment: crate::config::Environment,
}
impl Exporter {
    /// ExportTraceServiceRequest.resource_spans -> ResourceSpans.scope_spans ->
    /// ScopeSpans.spans. OTLP JSON uses lowerCamelCase, hex ID bytes and decimal
    /// strings for fixed64 timestamps and AnyValue.int_value. No discovery.
    fn body(&self, spans: &[Box<RawValue>]) -> Vec<u8> {
        serde_json::to_vec(&json!({"resourceSpans":[{
            "resource":{"attributes":crate::otlp::resource_attributes(self.environment, None, env!("CARGO_PKG_VERSION"))},
            "scopeSpans":[{"scope":{"name":"omg.inference","version":env!("CARGO_PKG_VERSION")},"spans":spans}]
        }]})).expect("bounded JSON values serialize")
    }
    async fn send(&self, body: Vec<u8>, count: usize) -> Result<u64, Delivery> {
        crate::otlp::post(
            &self.client,
            &self.url,
            &self.headers,
            body,
            count,
            "rejectedSpans",
            EXCHANGE,
        )
        .await
    }
}

/// Owns exactly one worker. No inference request waits for it, retries, disk
/// spool, readiness dependency, or per-span tasks.
pub struct Runtime {
    recorder: Recorder,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}
impl Runtime {
    pub fn start(config: crate::config::TraceConfig) -> Option<Self> {
        let (url, client) = config.endpoint?;
        let exporter = Exporter {
            url,
            client,
            headers: config.headers,
            environment: config.environment,
        };
        let (recorder, receiver) = Recorder::channel(config.sample_ratio);
        let (stop, stopping) = oneshot::channel();
        let counts = recorder.counts.clone();
        let task = tokio::spawn(worker(
            exporter,
            Pending {
                receiver,
                counts,
                in_flight: 0,
            },
            stopping,
        ));
        Some(Self {
            recorder,
            stop: Some(stop),
            task,
        })
    }
    pub fn recorder(&self) -> Recorder {
        self.recorder.clone()
    }
    pub async fn shutdown(mut self) {
        self.recorder.stopping.store(true, Ordering::Relaxed);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if tokio::time::timeout(DRAIN, &mut self.task).await.is_err() {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        self.recorder.stopping.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

struct Pending {
    receiver: mpsc::Receiver<Box<RawValue>>,
    counts: Arc<Counts>,
    in_flight: usize,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.receiver.close();
        let mut n = self.in_flight as u64;
        while self.receiver.try_recv().is_ok() {
            n += 1;
        }
        self.counts.drop_spans(DropReason::Shutdown, n);
    }
}
async fn worker(exporter: Exporter, mut pending: Pending, mut stop: oneshot::Receiver<()>) {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    // A slow exchange must not align the next two batches to adjacent old
    // tick boundaries and create a catch-up burst (also true while draining).
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut draining = false;
    // A separate typed-event transition (#294): no existing stderr diagnostic
    // for trace delivery outcomes is changed by this tracking.
    let mut ops_degraded = false;
    let overhead = exporter.body(&[]).len();
    loop {
        if draining {
            if pending.receiver.is_empty() {
                break;
            }
            interval.tick().await;
        } else {
            tokio::select! {
                _ = &mut stop => {
                    draining = true;
                    pending.receiver.close();
                    if pending.receiver.is_empty() { break; }
                    // Drain obeys the same cadence as ordinary delivery.
                    interval.tick().await;
                }
                _ = interval.tick() => {}
            }
        }
        let mut batch = Vec::with_capacity(MAX_BATCH);
        let mut size = overhead;
        while batch.len() < MAX_BATCH {
            // Reserve room for the largest possible next span before dequeue,
            // so no extra off-queue carry slot can escape shutdown accounting.
            if size + MAX_SPAN + usize::from(!batch.is_empty()) > MAX_BODY {
                break;
            }
            let Ok(span) = pending.receiver.try_recv() else {
                break;
            };
            size += span.get().len() + usize::from(!batch.is_empty());
            batch.push(span);
        }
        if batch.is_empty() {
            if draining {
                break;
            }
            continue;
        }
        let body = exporter.body(&batch);
        debug_assert!(body.len() <= MAX_BODY);
        pending.in_flight = batch.len();
        let failure = match exporter.send(body, batch.len()).await {
            Ok(rejected) => {
                pending.counts.delivery(Delivery::Accepted);
                pending.counts.reject(rejected);
                (rejected > 0).then_some(crate::ops_log::ExportFailure::Rejected)
            }
            Err(outcome) => {
                pending.counts.delivery(outcome);
                pending
                    .counts
                    .drop_spans(DropReason::Delivery, batch.len() as u64);
                Some(crate::ops_log::ExportFailure::from_delivery(outcome))
            }
        };
        match (failure, ops_degraded) {
            (Some(failure), false) => {
                crate::ops_log::emit(crate::ops_log::OpsEvent::ExporterDegraded {
                    signal: crate::ops_log::Signal::Traces,
                    failure,
                });
                ops_degraded = true;
            }
            (None, true) => {
                crate::ops_log::emit(crate::ops_log::OpsEvent::ExporterRecovered {
                    signal: crate::ops_log::Signal::Traces,
                });
                ops_degraded = false;
            }
            _ => {}
        }
        pending.in_flight = 0;
    }
}

#[cfg(test)]
#[path = "telemetry_tests.rs"]
mod tests;
