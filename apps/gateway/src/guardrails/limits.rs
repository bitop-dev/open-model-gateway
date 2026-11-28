//! Per-replica bounds on guardrail work, so one workspace or one key cannot
//! take the replica's inspection capacity from others (docs/guardrails-design.md
//! §4, "Capacity").
//!
//! - **Scan slots.** A scan that leaves the async workers (an input over
//!   64 KiB, or any input a custom pattern scans) takes a slot of one of two
//!   pools: scans of policies with local-layer (user-written) custom patterns
//!   use their own pool, so they never delay requests whose policy has none.
//!   A workspace holds at most `SHARE` slots of a pool at once and has at most
//!   `WAITERS` requests in the step (running or waiting); more are refused at
//!   once. The wait for a slot is bounded (`WAIT`), never the request
//!   deadline. Both end in a retryable `guardrail_unavailable`.
//! - **Unadmitted recorded requests.** A key with `RECORDED_PER_MINUTE`
//!   requests in the current minute on this replica whose decisions wrote
//!   rows and that were never admitted (a guardrail refusal is one; see
//!   `inference::guardrails::Unadmitted`) gets 429 `guardrail_rate_limited`
//!   before any scan, until the minute ends: the step runs before admission,
//!   so a key whose requests are refused could otherwise make the replica
//!   scan and write rows without bound. A request refused because no slot
//!   was free scanned and wrote nothing and does not count. Gateway-run batch
//!   lines are exempt (their batch was accepted with a bounded line count).
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

/// Slots of one pool per replica.
pub const SLOTS: usize = 8;
/// Slots of one pool a workspace may hold at once.
pub const SHARE: usize = 2;
/// Requests of one workspace in the guardrail step at once (running or
/// waiting) per pool.
pub const WAITERS: usize = 4;
/// The longest wait for a slot.
pub const WAIT: Duration = Duration::from_secs(1);

/// A pool of scan slots with per-workspace shares.
pub struct ScanSlots {
    pool: Arc<Semaphore>,
    share: usize,
    waiters: usize,
    wait: Duration,
    workspaces: Mutex<HashMap<Uuid, (usize, Arc<Semaphore>)>>,
}

/// No slot now: the scan cannot run (retryable).
#[derive(Debug, PartialEq, Eq)]
pub struct NoSlot;

/// A held slot: released when dropped (move it into the scan, so a dropped
/// request keeps it until the scan ends).
pub struct ScanSlot {
    _pool: OwnedSemaphorePermit,
    _share: OwnedSemaphorePermit,
    _entered: Entered,
}

/// One request of a workspace in the step; leaves on drop.
struct Entered {
    slots: Arc<ScanSlots>,
    workspace: Uuid,
}
impl Drop for Entered {
    fn drop(&mut self) {
        let mut map = self
            .slots
            .workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&self.workspace) {
            entry.0 -= 1;
            if entry.0 == 0 {
                map.remove(&self.workspace);
            }
        }
    }
}

impl ScanSlots {
    pub fn new(slots: usize, share: usize, waiters: usize, wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool: Arc::new(Semaphore::new(slots)),
            share,
            waiters,
            wait,
            workspaces: Mutex::new(HashMap::new()),
        })
    }
    /// A slot for a scan of `workspace`: refused at once when the workspace
    /// already has its bound of requests in the step, and after `wait` when
    /// no slot came free.
    pub async fn acquire(self: &Arc<Self>, workspace: Uuid) -> Result<ScanSlot, NoSlot> {
        let share = {
            let mut map = self
                .workspaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = map
                .entry(workspace)
                .or_insert_with(|| (0, Arc::new(Semaphore::new(self.share))));
            if entry.0 >= self.waiters {
                return Err(NoSlot);
            }
            entry.0 += 1;
            Arc::clone(&entry.1)
        };
        let entered = Entered {
            slots: Arc::clone(self),
            workspace,
        };
        let deadline = tokio::time::Instant::now() + self.wait;
        let share = tokio::time::timeout_at(deadline, share.acquire_owned())
            .await
            .map_err(|_| NoSlot)?
            .map_err(|_| NoSlot)?;
        let pool = tokio::time::timeout_at(deadline, Arc::clone(&self.pool).acquire_owned())
            .await
            .map_err(|_| NoSlot)?
            .map_err(|_| NoSlot)?;
        Ok(ScanSlot {
            _pool: pool,
            _share: share,
            _entered: entered,
        })
    }
    /// Requests of `workspace` in the step now, holding or waiting (tests).
    #[cfg(test)]
    pub fn in_step(&self, workspace: Uuid) -> usize {
        self.workspaces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace)
            .map_or(0, |e| e.0)
    }
    /// Slots free in the pool (tests).
    pub fn available(&self) -> usize {
        self.pool.available_permits()
    }
}

/// Scans of policies with local-layer custom patterns.
pub static LOCAL_SCANS: LazyLock<Arc<ScanSlots>> =
    LazyLock::new(|| ScanSlots::new(SLOTS, SHARE, WAITERS, WAIT));
/// Every other scan that leaves the async workers.
pub static SHARED_SCANS: LazyLock<Arc<ScanSlots>> =
    LazyLock::new(|| ScanSlots::new(SLOTS, SHARE, WAITERS, WAIT));

/// Output scans (`inference::output_check`), in pools of their own so they
/// never take an input scan's slot: a request's input check never waits for,
/// or is refused because of, another request's output. As on input, a
/// workspace holds at most `SHARE` slots and has at most `WAITERS` checks in
/// the step (running or waiting) per pool, and output rules with local-layer
/// (user-written) custom patterns or personal data use their own pool.
pub static OUTPUT_SCANS: LazyLock<Arc<ScanSlots>> =
    LazyLock::new(|| ScanSlots::new(OUTPUT_SLOTS, SHARE, WAITERS, WAIT));
pub static LOCAL_OUTPUT_SCANS: LazyLock<Arc<ScanSlots>> =
    LazyLock::new(|| ScanSlots::new(OUTPUT_SLOTS, SHARE, WAITERS, WAIT));
/// Output scan slots per replica and pool.
pub const OUTPUT_SLOTS: usize = 4;

/// Output checks a replica runs or waits for at once after their responses
/// ended (each holds its attempt's collected output), and of them at most
/// `OUTPUT_PENDING_PER_WORKSPACE` of one workspace, so one workspace's
/// traffic never takes every other workspace's checks. Beyond them an
/// output is neither scanned nor recorded, only counted
/// (`gateway_guardrail_output_unrecorded_total{reason="busy"}`).
pub const OUTPUT_PENDING: usize = 64;
pub const OUTPUT_PENDING_PER_WORKSPACE: usize = 4;
pub static OUTPUT_CHECKS: LazyLock<PendingChecks> = LazyLock::new(|| PendingChecks {
    total: Semaphore::new(OUTPUT_PENDING),
    per_workspace: Mutex::new(HashMap::new()),
    max_per_workspace: OUTPUT_PENDING_PER_WORKSPACE,
});

/// A bound on checks in flight, per replica and per workspace.
pub struct PendingChecks {
    total: Semaphore,
    per_workspace: Mutex<HashMap<Uuid, usize>>,
    max_per_workspace: usize,
}
/// One check in flight: leaves both bounds when dropped.
pub struct PendingCheck {
    _total: tokio::sync::SemaphorePermit<'static>,
    workspace: Uuid,
    of: &'static PendingChecks,
}
impl PendingChecks {
    /// A place for a check of `workspace` now, or `None` (never waits).
    pub fn try_enter(&'static self, workspace: Uuid) -> Option<PendingCheck> {
        // The workspace's share first, so a workspace at its share never
        // holds one of the replica's places, even for a moment.
        let mut map = self
            .per_workspace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .get(&workspace)
            .is_some_and(|n| *n >= self.max_per_workspace)
        {
            return None;
        }
        let total = self.total.try_acquire().ok()?;
        *map.entry(workspace).or_insert(0) += 1;
        Some(PendingCheck {
            _total: total,
            workspace,
            of: self,
        })
    }
    /// Checks of `workspace` in flight (tests).
    #[cfg(test)]
    pub fn in_flight(&self, workspace: Uuid) -> usize {
        self.per_workspace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace)
            .copied()
            .unwrap_or(0)
    }
}
impl Drop for PendingCheck {
    fn drop(&mut self) {
        let mut map = self
            .of
            .per_workspace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.workspace) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.workspace);
            }
        }
    }
}

/// Keys tracked at once; a key beyond them is not throttled (memory stays
/// bounded; the tracked set restarts every minute).
pub const TRACKED_KEYS: usize = 65_536;

/// Counts events per key in the current minute, within a bounded map.
pub struct KeyLimiter {
    limit: u32,
    capacity: usize,
    minute: Mutex<(u64, HashMap<Uuid, u32>)>,
}
impl KeyLimiter {
    pub fn new(limit: u32, capacity: usize) -> Self {
        Self {
            limit,
            capacity,
            minute: Mutex::new((0, HashMap::new())),
        }
    }
    fn at<T>(&self, now: u64, f: impl FnOnce(&mut HashMap<Uuid, u32>) -> T) -> T {
        let mut guard = self
            .minute
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 != now / 60 {
            *guard = (now / 60, HashMap::new());
        }
        f(&mut guard.1)
    }
    /// `Err(seconds)` until the minute ends when `key` reached the limit.
    pub fn check(&self, key: Uuid, now: u64) -> Result<(), u32> {
        let limit = self.limit;
        self.at(now, |map| match map.get(&key) {
            Some(n) if *n >= limit => Err(u32::try_from(60 - now % 60).unwrap_or(60)),
            _ => Ok(()),
        })
    }
    /// Events of `key` counted this minute (tests).
    #[cfg(test)]
    pub fn counted(&self, key: Uuid, now: u64) -> u32 {
        self.at(now, |map| map.get(&key).copied().unwrap_or(0))
    }
    /// Count one event of `key`.
    pub fn note(&self, key: Uuid, now: u64) {
        let capacity = self.capacity;
        self.at(now, |map| {
            if map.len() < capacity || map.contains_key(&key) {
                *map.entry(key).or_insert(0) += 1;
            }
        });
    }
}

/// Requests of a key whose decisions wrote rows and that were never admitted
/// (a guardrail refusal included), per minute on one replica: the one
/// per-key bound of the guardrail step.
pub const RECORDED_PER_MINUTE: u32 = 600;
/// This replica's unadmitted requests that wrote decision rows.
pub static RECORDED: LazyLock<KeyLimiter> =
    LazyLock::new(|| KeyLimiter::new(RECORDED_PER_MINUTE, TRACKED_KEYS));

/// Seconds since the epoch (the key limiter's clock).
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Decision rows written per request: the refused one first, then the
/// others; the rest are counted on the first row (`omitted`).
pub const MAX_EVENT_ROWS: usize = 16;

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
