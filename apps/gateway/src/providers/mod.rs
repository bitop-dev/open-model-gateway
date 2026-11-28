use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;

use crate::inference::{
    error::InferenceError,
    types::{
        ApiProtocol, Capabilities, ChatRequest, Deployment, EmbeddingRequest, EmbeddingResponse,
        ImageRequest, ImageResponse, ProviderOutput, RerankRequest, RerankResponse, SpeechRequest,
        SpeechResponse, SystemoneRequest, SystemoneResponse, TranscriptionRequest,
        TranscriptionResponse,
    },
};
use crate::jobs::types::{
    BatchEndpoint, BatchRequest, ByteStream, ContentStream, NativeResult, UpstreamBatch,
    UpstreamId, UpstreamVideo, VideoAsset, VideoCreateKey, VideoRequest,
};

pub mod anthropic;
pub(crate) mod audio;
pub mod bedrock;
pub mod capabilities;
#[cfg(test)]
mod capability_tests;
#[cfg(test)]
pub(crate) mod contract;
pub(crate) mod embeddings;
#[cfg(test)]
mod envelope_class_tests;
mod error_envelope;
pub(crate) mod framing;
pub(crate) mod image_body;
pub(crate) mod images;
pub mod local;
pub(crate) mod messages;
pub(crate) mod metering;
pub mod openai;
pub mod openai_responses;
pub mod openrouter;
pub mod secrets;
#[cfg(all(test, feature = "integration-tests"))]
mod stream_class_e2e_tests;
#[cfg(test)]
pub(crate) mod stream_class_tests;
mod stream_error;
pub(crate) mod text_workloads;

#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    /// Largest generation maximum representable on this adapter's wire.
    /// Admission checks both client bounds and priced defaults before writes.
    fn generation_output_limit(&self) -> u32 {
        u32::MAX
    }
    /// Whether this adapter sends Messages `cache_control` hints to the
    /// upstream, which then bills cache writes and later cache reads.
    /// Admission and batch-line planning then require pinned cache read and
    /// TTL write prices and a finite hold before any write; an adapter that
    /// drops or refuses the hints returns `false` and its routes are priced
    /// without them. A constant per adapter, read from the adapter in hand.
    fn forwards_cache_controls(&self) -> bool {
        false
    }
    fn supports_chat_request(&self, request: &ChatRequest) -> bool {
        self.capabilities().supports(request)
    }
    /// Pure, deterministic admission-time check of one client chat request
    /// against this adapter's wire, run on every protocol/coarse-capability
    /// candidate before any durable admission (`Engine::execute_protocol`).
    /// The only allowed outcomes are `Ok(())`, `Err(InvalidRequest)` / `Err(InvalidField(_))` (the
    /// request is structurally malformed on this wire, e.g. unparseable tool
    /// call arguments) and `Err(Unsupported)` (this wire can never carry a
    /// capability the request uses, e.g. a strict tool or an out-of-range
    /// sampling parameter). Must not resolve credentials, touch the network,
    /// or read prices/endpoints: a route that would refuse this exact
    /// request deterministically must never create an execution or reserve
    /// budget for it. Default: conservative Messages field rules plus the
    /// coarse `supports_chat_request` bool (including local profile overrides).
    fn validate_chat_request(&self, request: &ChatRequest) -> Result<(), InferenceError> {
        messages::validate(request, messages::ProviderClass::Local)?;
        if self.supports_chat_request(request) {
            Ok(())
        } else {
            Err(InferenceError::Unsupported)
        }
    }
    fn supports_embedding_request(&self, _request: &EmbeddingRequest) -> bool {
        true
    }
    /// Deployment-aware embedding support (e.g. fixed upstream dimensions),
    /// evaluated before admission so unsupported requests never dispatch.
    fn supports_embedding_target(&self, _target: &Deployment, request: &EmbeddingRequest) -> bool {
        self.supports_embedding_request(request)
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        protocol == ApiProtocol::ChatCompletions
    }
    async fn execute_protocol(
        &self,
        target: &Deployment,
        request: ChatRequest,
        protocol: ApiProtocol,
    ) -> Result<ProviderOutput, InferenceError> {
        if !self.supports_protocol(protocol) {
            return Err(InferenceError::Unsupported);
        }
        self.execute(target, request).await
    }
    async fn execute_embeddings(
        &self,
        _target: &Deployment,
        _request: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// The provider's own input-token count for a Messages request
    /// (`POST /v1/messages/count_tokens`), or `None` when this adapter has no
    /// native counter and the gateway estimates instead
    /// (`inference::count`). A count is never generation: it creates no
    /// execution, reservation or ledger entry, and its result is never an
    /// admission bound. The upstream credential is resolved as for
    /// `execute`; the client's inference key is never forwarded. Dropping
    /// the future must cancel the upstream request.
    async fn count_input_tokens(
        &self,
        _target: &Deployment,
        _request: &ChatRequest,
    ) -> Result<Option<u64>, InferenceError> {
        Ok(None)
    }
    /// Whether `count_input_tokens` asks the provider. The engine spends the
    /// connection's per-minute count window only for such an adapter, and
    /// estimates without calling the adapter otherwise.
    fn counts_input_tokens(&self) -> bool {
        false
    }
    /// A Messages request reaches this provider as its own validated
    /// envelope (native Messages). Its image blocks go there without the
    /// deployment's `image_input` opt-in, which governs only the images an
    /// adapter translates into its own wire (`ProviderAdapter::route_takes`).
    fn forwards_native_messages(&self) -> bool {
        false
    }
    /// Whether `deployment`'s coarse capability takes `request` on
    /// `protocol`: the adapter takes the request, and a request with an
    /// image goes only to a route whose operator allows image input (0094),
    /// unless it is a Messages request to an adapter that forwards its native
    /// envelope, and one with a document only to a route whose operator
    /// allows documents (0102). The engine's route filter and every batch planning check
    /// call this one method, so a batch line is never planned or priced on a
    /// route the engine would skip at run time. Adapters do not override it:
    /// their own refusals belong in `supports_chat_request` and
    /// `validate_chat_request`.
    fn route_takes(
        &self,
        deployment: &Deployment,
        protocol: ApiProtocol,
        request: &ChatRequest,
    ) -> bool {
        self.supports_chat_request(request)
            && (deployment.image_input
                || (protocol == ApiProtocol::Messages && self.forwards_native_messages())
                || !request.has_images())
            && (deployment.document_input || !request.has_documents())
    }
    // Non-generation workloads (see `inference::workload`). Each is gated by
    // `supports_protocol` and defaults to an explicit `Unsupported`. Dropping
    // the future MUST cancel upstream work; never retry internally.
    /// Deployment-aware image support (model family, size/quality/seed),
    /// evaluated before admission so unsupported requests never dispatch.
    fn supports_image_request(&self, _target: &Deployment, _request: &ImageRequest) -> bool {
        false
    }
    async fn execute_images(
        &self,
        _target: &Deployment,
        _request: ImageRequest,
    ) -> Result<ImageResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Deployment-aware image edit support (`inference::image_edits`), evaluated
    /// before admission: a route whose adapter or upstream model cannot edit
    /// is never admitted or chosen for an edit.
    fn supports_image_edit(
        &self,
        _target: &Deployment,
        _request: &crate::inference::image_edits::ImageEditRequest,
    ) -> bool {
        false
    }
    async fn execute_image_edits(
        &self,
        _target: &Deployment,
        _request: crate::inference::image_edits::ImageEditRequest,
    ) -> Result<ImageResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Request-specific transcription support (e.g. `prompt`), evaluated
    /// before admission. Adapters opt in.
    fn supports_transcription_request(
        &self,
        _target: &Deployment,
        _request: &TranscriptionRequest,
    ) -> bool {
        false
    }
    /// Request-specific speech support (e.g. output format). Adapters opt in.
    fn supports_speech_request(&self, _target: &Deployment, _request: &SpeechRequest) -> bool {
        false
    }
    async fn execute_audio_transcription(
        &self,
        _target: &Deployment,
        _request: TranscriptionRequest,
    ) -> Result<TranscriptionResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn execute_audio_speech(
        &self,
        _target: &Deployment,
        _request: SpeechRequest,
    ) -> Result<SpeechResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn execute_rerank(
        &self,
        _target: &Deployment,
        _request: RerankRequest,
    ) -> Result<RerankResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn execute_systemone(
        &self,
        _target: &Deployment,
        _request: SystemoneRequest,
    ) -> Result<SystemoneResponse, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    // Async jobs (see `crate::jobs`), gated by `supports_protocol(Videos |
    // Batches)`. Each call is one bounded upstream request: no polling loops,
    // no retries; dropping the future cancels it. Upstream ids never leave
    // the gateway, and error/job messages are never read or returned.
    /// Request-specific video support (model family), before admission.
    fn supports_video_request(&self, _target: &Deployment, _request: &VideoRequest) -> bool {
        false
    }
    async fn create_video(
        &self,
        _target: &Deployment,
        _request: VideoRequest,
    ) -> Result<UpstreamVideo, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Whether this target's provider makes a create carrying the same
    /// [`VideoCreateKey`] the same job (idempotent create). Only then may the
    /// gateway resend a create whose outcome is unknown (`jobs::video`).
    fn idempotent_video_create(&self, _target: &Deployment) -> bool {
        false
    }
    /// The create the gateway calls: with the job's idempotency key. An
    /// adapter whose provider supports idempotent create overrides this and
    /// sends the key; the default creates without it. The default refuses,
    /// before sending anything, a target this adapter declares idempotent:
    /// a resend without the key would be a second job.
    async fn create_video_keyed(
        &self,
        target: &Deployment,
        request: VideoRequest,
        _key: &VideoCreateKey,
    ) -> Result<UpstreamVideo, InferenceError> {
        if self.idempotent_video_create(target) {
            return Err(InferenceError::Configuration);
        }
        self.create_video(target, request).await
    }
    async fn retrieve_video(
        &self,
        _target: &Deployment,
        _video: &UpstreamId,
    ) -> Result<UpstreamVideo, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Delete the provider's copy of a finished video; `NotOffered` when
    /// the provider has no delete (its copy is left to its own expiry).
    async fn delete_video(
        &self,
        _target: &Deployment,
        _video: &UpstreamId,
    ) -> Result<crate::jobs::types::VideoDeletion, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Asset body passed through unbuffered.
    async fn video_content(
        &self,
        _target: &Deployment,
        _video: &UpstreamId,
        _asset: VideoAsset,
    ) -> Result<ContentStream, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    // Native batch APIs (`jobs::native`, docs/batches.md). The engine never
    // switches on providers: an adapter opts in per target and endpoint and
    // translates canonical lines/results itself. Line ids sent upstream are
    // gateway ids (`l<n>`), never client `custom_id`s.
    /// Whether a batch of `endpoint` lines for this target can run on the
    /// provider's batch API.
    fn native_batch(&self, _target: &Deployment, _endpoint: BatchEndpoint) -> bool {
        false
    }
    /// One upstream batch input record for a validated line (no separator).
    fn encode_native_line(
        &self,
        _target: &Deployment,
        _endpoint: BatchEndpoint,
        _custom_id: &str,
        _request: &BatchRequest,
    ) -> Result<Vec<u8>, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Create the upstream batch from encoded records streamed in `records`
    /// (one item per record). An error item must abort the request so the
    /// provider never receives a complete batch. One attempt, no retries.
    async fn submit_native_batch(
        &self,
        _target: &Deployment,
        _endpoint: BatchEndpoint,
        _records: ByteStream,
    ) -> Result<UpstreamBatch, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Raw result lines (JSONL, successes and failures) of a finished batch;
    /// empty when the provider produced none.
    async fn native_batch_results(
        &self,
        _target: &Deployment,
        _batch: &UpstreamBatch,
    ) -> Result<ByteStream, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Decode one result line into a canonical result.
    fn decode_native_result(
        &self,
        _target: &Deployment,
        _endpoint: BatchEndpoint,
        _line: &[u8],
    ) -> Result<NativeResult, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Delete the provider's copies (input, results, batch) once the gateway
    /// stored the results. Best effort; never affects accounting.
    async fn delete_native_batch(
        &self,
        _target: &Deployment,
        _batch: &UpstreamBatch,
    ) -> Result<(), InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn retrieve_batch(
        &self,
        _target: &Deployment,
        _batch: &UpstreamId,
    ) -> Result<UpstreamBatch, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn cancel_batch(
        &self,
        _target: &Deployment,
        _batch: &UpstreamId,
    ) -> Result<UpstreamBatch, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Realtime (`inference::realtime`): connect one upstream session with the
    /// server credential and enforce `setup` (no automatic or out-of-band
    /// billable work; per-response output ceiling) before returning. Dropping
    /// the returned halves MUST close the upstream socket. Adapters opt in via
    /// `supports_protocol(ApiProtocol::Realtime)`.
    async fn connect_realtime(
        &self,
        _target: &Deployment,
        _setup: &crate::inference::realtime::RealtimeSetup,
    ) -> Result<crate::inference::realtime::RealtimeUpstream, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    /// Dropping this future or the returned stream MUST cancel upstream work.
    /// Do not spawn detached producers. Return only sanitized errors.
    async fn execute(
        &self,
        target: &Deployment,
        request: ChatRequest,
    ) -> Result<ProviderOutput, InferenceError>;
}

/// Every adapter the gateway serves, in registration order. The
/// composition root (`commands::serve`) registers exactly this list, and
/// `providers::capability_tests` checks the capabilities each one declares,
/// so a new adapter added here is checked there.
pub fn served_adapters(
    secrets: Arc<dyn secrets::SecretResolver>,
    openrouter: openrouter::OpenRouterConfig,
    approvals: local::endpoints::ApprovedEndpoints,
) -> anyhow::Result<Vec<Arc<dyn ProviderAdapter>>> {
    let mut adapters: Vec<Arc<dyn ProviderAdapter>> = vec![
        Arc::new(openai::OpenAiAdapter::new(secrets.clone())?),
        Arc::new(anthropic::AnthropicAdapter::new(secrets.clone())?),
        Arc::new(bedrock::BedrockAdapter::new()?),
        Arc::new(openrouter::OpenRouterAdapter::new(
            secrets.clone(),
            openrouter,
        )?),
    ];
    adapters.extend(local::adapters(secrets, approvals));
    Ok(adapters)
}

#[derive(Clone, Default)]
pub struct ProviderRegistry {
    adapters: BTreeMap<String, Arc<dyn ProviderAdapter>>,
}

impl ProviderRegistry {
    pub fn register(&mut self, adapter: Arc<dyn ProviderAdapter>) -> anyhow::Result<()> {
        let id = adapter.id();
        anyhow::ensure!(
            !id.is_empty()
                && id.len() <= 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "invalid provider adapter ID"
        );
        anyhow::ensure!(
            !self.adapters.contains_key(id),
            "duplicate provider adapter ID"
        );
        self.adapters.insert(id.to_owned(), adapter);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn ProviderAdapter>> {
        self.adapters.get(id).cloned()
    }

    /// Whether any registered adapter supports `protocol` at all.
    pub fn supports(&self, protocol: crate::inference::types::ApiProtocol) -> bool {
        self.adapters
            .values()
            .any(|a| a.supports_protocol(protocol))
    }
}
