//! Client-presence tracking for output guardrail checks: watched held checks
//! notify waiters immediately on disconnect via `tokio::sync::Notify`, while
//! unwatched monitor checks skip disconnect watching entirely.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

struct AudienceState {
    left: AtomicBool,
    notify: tokio::sync::Notify,
}

#[derive(Clone, Default)]
enum AudienceKind {
    /// Monitor-only check after the response: no client disconnect can cancel it.
    #[default]
    Unwatched,
    /// Already gone: the check starts no detector call.
    Gone,
    /// Held check with a live client: transitions once from present to left,
    /// waking waiters immediately without polling.
    Watched(Arc<AudienceState>),
}

/// Whether the client a check decides for is still there: a check whose
/// client left must not start work that costs money (a detector model's
/// call), and has `LEFT_BOUND` left.
#[derive(Clone, Default)]
pub(crate) struct Audience(AudienceKind);

impl Audience {
    /// A live client audience whose disconnect wakes waiters immediately.
    pub(crate) fn watched() -> Self {
        Self(AudienceKind::Watched(Arc::new(AudienceState {
            left: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })))
    }
    /// Record that the client left and wake any disconnect waiters.
    pub(crate) fn mark_left(&self) {
        if let AudienceKind::Watched(state) = &self.0 {
            state.left.store(true, Ordering::Release);
            state.notify.notify_waiters();
        }
    }
    pub(crate) fn left(&self) -> bool {
        match &self.0 {
            AudienceKind::Unwatched => false,
            AudienceKind::Gone => true,
            AudienceKind::Watched(state) => state.left.load(Ordering::Acquire),
        }
    }
    /// Whether this audience can transition to left while a check is running.
    pub(crate) fn is_watched(&self) -> bool {
        matches!(self.0, AudienceKind::Watched(_))
    }
    /// Wait until the client has left (`Watched` wakes on [`Self::mark_left`];
    /// `Gone` returns immediately; `Unwatched` never resolves).
    pub(crate) async fn wait_left(&self) {
        match &self.0 {
            AudienceKind::Unwatched => std::future::pending().await,
            AudienceKind::Gone => {}
            AudienceKind::Watched(state) => {
                // Register with `Notify` before reading `left` so a concurrent
                // `mark_left` cannot land between the check and `.await`.
                let notified = state.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if state.left.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        }
    }
    /// An audience that is gone already: the check starts no detector call.
    pub(crate) fn gone() -> Self {
        Self(AudienceKind::Gone)
    }
}
