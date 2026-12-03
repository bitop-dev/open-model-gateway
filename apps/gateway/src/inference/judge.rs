//! The LLM judge's detector call (#844): a chat request through the
//! generation path (`Engine::generate`) under the guardrail purpose, as
//! `Engine::try_detect` is for the other workloads.
use super::*;
use workload::DetectError;

impl Engine {
    /// A judge's detector call for the client request `parent`: one chat
    /// request of its own root request (a fresh `root_request_id`), billed
    /// to the same principal and counted against every limit that applies
    /// to it. It differs from a client's request as `Engine::try_detect`'s
    /// call does: it takes a permit of the guardrail pool, never the
    /// engine's, within its workspace's share of that pool; its candidates
    /// and admission leave out the key's model restriction; it carries no
    /// client labels; and it runs no guardrails itself. It is never
    /// streamed, and it returns by `deadline` at the latest, settlement
    /// included. [`DetectError::NotMade`] when the pool or the workspace's
    /// share is full: no call was made, nothing reserved or sent.
    pub(super) async fn try_judge(
        &self,
        principal: Principal,
        parent: super::guardrails::DetectorParent,
        request: ChatRequest,
        deadline: Instant,
    ) -> Result<types::ChatResponse, DetectError> {
        // One bounded answer: a stream would hold a guardrail permit for its
        // life.
        if request.stream {
            return Err(DetectError::Failed(InferenceError::Configuration));
        }
        let deadline = deadline.min(Instant::now() + self.limits.request_timeout);
        // At most its workspace's share of the pool (`guardrail_share`),
        // counted under `scope="guardrail_capacity"` either way.
        let not_made = || {
            crate::metrics::guardrail_capacity_denied();
            DetectError::NotMade
        };
        let Some(share) = self.guardrail_shares.take(principal.workspace_id) else {
            return Err(not_made());
        };
        let Ok(permit) = self.guardrail_capacity.clone().try_acquire_owned() else {
            return Err(not_made());
        };
        // The share travels with the permit (`guardrail_share::Held`): a
        // settlement that outlives the call keeps both.
        let call = generation::Generation {
            permit: Arc::new(Mutex::new(Some((permit, Some(share))))),
            deadline,
            guardrail_parent: Some(parent),
        };
        // Through the interactive repository, whichever engine asks (as
        // `Engine::try_detect`).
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
            Ok(Ok(ProviderOutput::Complete(response))) => Ok(*response),
            // Not streamed, so never a stream; a provider that answers one
            // anyway is not a judge.
            Ok(Ok(ProviderOutput::Stream(_))) => {
                Err(DetectError::Failed(InferenceError::InvalidUpstream))
            }
            Ok(Err(error)) => Err(DetectError::Failed(error)),
            Err(_) => Err(DetectError::Failed(InferenceError::Timeout)),
        }
    }
}
