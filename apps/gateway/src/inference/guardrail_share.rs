//! A workspace's share of the guardrail detector pool (#843): one workspace
//! holds at most a quarter of `GATEWAY_GUARDRAIL_MAX_CONCURRENT` (at least
//! one) of detector calls at once, so a busy workspace whose fail-closed
//! rules fill its share is `Busy` itself, while every other workspace's
//! detector calls still run, as the guardrail scan slots and output checks
//! bound a workspace.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use uuid::Uuid;

/// The detector calls each workspace holds now.
pub(crate) struct Shares {
    share: usize,
    held: Mutex<HashMap<Uuid, usize>>,
}
impl Shares {
    /// The shares of a pool of `pool` permits.
    pub(crate) fn new(pool: usize) -> Arc<Self> {
        Arc::new(Self {
            share: (pool / 4).max(1),
            held: Mutex::new(HashMap::new()),
        })
    }
    /// The detector calls one workspace may hold at once: one request's
    /// model rules run no more of them at once than this, so a policy never
    /// refuses its own request on an idle gateway.
    pub(crate) fn share(&self) -> usize {
        self.share
    }
    /// Whether `workspace` holds less than its share now (an output call
    /// waits for room without taking it: [`Shares::take`] still decides).
    pub(crate) fn has_room(&self, workspace: Uuid) -> bool {
        let held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        held.get(&workspace).is_none_or(|n| *n < self.share)
    }
    /// One more detector call for `workspace`, unless it holds its share.
    pub(crate) fn take(self: &Arc<Self>, workspace: Uuid) -> Option<Share> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let n = held.entry(workspace).or_insert(0);
        if *n >= self.share {
            return None;
        }
        *n += 1;
        Some(Share {
            shares: Arc::clone(self),
            workspace,
        })
    }
}

/// An engine pool's permit, with the workspace share a detector call holds
/// beside it: both are given back together, when the last holder (the
/// request, or its settlement in the background) lets go, so a workspace
/// never holds more of the pool than its share.
pub(crate) type Held = (tokio::sync::OwnedSemaphorePermit, Option<Share>);

/// A request's permit of `pool` (no share), or `capacity_denied`.
pub(super) fn pooled(
    pool: &Arc<tokio::sync::Semaphore>,
) -> Result<super::SharedPermit, super::error::InferenceError> {
    let permit = pool
        .clone()
        .try_acquire_owned()
        .map_err(|_| crate::metrics::capacity_denied())?;
    Ok(Arc::new(Mutex::new(Some((permit, None)))))
}

/// A detector call's place in its workspace's share, given back on drop.
pub(crate) struct Share {
    shares: Arc<Shares>,
    workspace: Uuid,
}
impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.shares.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = held.get_mut(&self.workspace) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.workspace);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_holds_a_quarter_of_the_pool_at_most() {
        let shares = Shares::new(8);
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let first = shares.take(a).unwrap();
        let second = shares.take(a).unwrap();
        assert!(shares.take(a).is_none(), "a is at its share of 2");
        assert!(shares.take(b).is_some(), "b still has its own");
        drop(first);
        assert!(shares.take(a).is_some(), "given back on drop");
        drop(second);
        assert_eq!(Shares::new(1).share, 1, "at least one");
        assert_eq!(Shares::new(32).share, 8);
    }
}
