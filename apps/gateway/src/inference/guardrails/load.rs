//! Per-workspace policy load serialization on a replica: concurrent cache
//! misses wait for the in-flight load instead of compiling duplicate copies.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use uuid::Uuid;

static LOADS: LazyLock<Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);

/// Holds a workspace's load lock; the map entry goes with its last holder or
/// waiter (an entry a dropped waiter leaves behind goes with the workspace's
/// next load).
pub(super) struct Load {
    workspace: Uuid,
    lock: Arc<tokio::sync::Mutex<()>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Load {
    pub(super) async fn enter(workspace: Uuid) -> Self {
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
