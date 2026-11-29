//! The LLM judge's detector call (#844): a chat request through the
//! generation path (`Engine::generate`) under the guardrail purpose, as
//! `Engine::detect` is for the other workloads.
use super::*;

impl Engine {
    /// A judge's detector call for the client request `parent`: one chat
    /// request of its own root request (a fresh `root_request_id`), billed
    /// to the same principal and counted against every limit that applies
    /// to it. It differs from a client's request as `Engine::detect` does:
    /// it takes a permit of the guardrail pool, never the engine's; its
    /// candidates and admission
    /// leave out the key's model restriction; it carries no client labels;
    /// and it runs no guardrails itself. It is never streamed, and it
    /// returns by `deadline` at the latest, settlement included.
    #[cfg_attr(
        not(all(test, feature = "integration-tests")),
        expect(
            dead_code,
            reason = "the judge's model stage (#844, after #913) is its first caller"
        )
    )]
    pub(crate) async fn judge(
        &self,
        principal: Principal,
        parent: Uuid,
        request: ChatRequest,
        deadline: Instant,
    ) -> Result<types::ChatResponse, InferenceError> {
        // One bounded answer: a stream would hold a guardrail permit for its
        // life.
        if request.stream {
            return Err(InferenceError::Configuration);
        }
        let deadline = deadline.min(Instant::now() + self.limits.request_timeout);
        let permit = Arc::new(Mutex::new(Some(
            self.guardrail_capacity
                .clone()
                .try_acquire_owned()
                .map_err(|_| crate::metrics::guardrail_capacity_denied())?,
        )));
        let call = generation::Generation {
            permit,
            deadline,
            guardrail_parent: Some(parent),
        };
        // Through the interactive repository, whichever engine asks (as
        // `Engine::detect`).
        let engine = Engine {
            repository: self.detector_repository.clone(),
            ..self.clone()
        };
        let request_id = Uuid::now_v7();
        let call = engine.generate(
            call,
            principal,
            request,
            request_id,
            ApiProtocol::ChatCompletions,
        );
        match timeout_at(deadline, call).await {
            Ok(Ok(ProviderOutput::Complete(response))) => Ok(response),
            // Not streamed, so never a stream; a provider that answers one
            // anyway is not a judge.
            Ok(Ok(ProviderOutput::Stream(_))) => Err(InferenceError::InvalidUpstream),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(InferenceError::Timeout),
        }
    }
}
