//! Host-protecting concurrency governor and live runtime telemetry.
//!
//! Ensures that even when 1,000+ sandboxes are active simultaneously, only a
//! bounded number of OS processes execute CPU-heavy workloads at once while
//! reserving headroom for the host machine's interactive desktop & OS.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Snapshot of live Verso runtime metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStats {
    pub max_concurrent_execs: usize,
    pub active_execs: usize,
    pub peak_active_execs: usize,
    pub total_sandboxes_created: u64,
    pub active_sandboxes: usize,
    pub total_execs: u64,
    pub warm_pool_hits: u64,
    pub cold_execs: u64,
    pub total_vfs_ops: u64,
    pub unique_blobs: usize,
    pub deduplicated_blob_bytes: usize,
}

/// Adaptive execution concurrency governor using a fast `Condvar` semaphore.
#[derive(Debug)]
pub struct HostGovernor {
    max_concurrent: usize,
    state: Mutex<usize>,
    cvar: Condvar,
    peak_active: AtomicUsize,
    total_sandboxes_created: AtomicU64,
    active_sandboxes: AtomicUsize,
    total_execs: AtomicU64,
    warm_pool_hits: AtomicU64,
    cold_execs: AtomicU64,
    total_vfs_ops: AtomicU64,
}

impl HostGovernor {
    /// Create a governor with a host-safe default concurrency limit
    /// (`(cpus - 2).clamp(2, 16)` so interactive host UI stays smooth).
    pub fn host_friendly_default() -> Arc<Self> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let safe_max = cpus.saturating_sub(2).clamp(2, 16);
        Self::with_max_concurrent(safe_max)
    }

    pub fn with_max_concurrent(max_concurrent: usize) -> Arc<Self> {
        Arc::new(Self {
            max_concurrent: max_concurrent.max(1),
            state: Mutex::new(0),
            cvar: Condvar::new(),
            peak_active: AtomicUsize::new(0),
            total_sandboxes_created: AtomicU64::new(0),
            active_sandboxes: AtomicUsize::new(0),
            total_execs: AtomicU64::new(0),
            warm_pool_hits: AtomicU64::new(0),
            cold_execs: AtomicU64::new(0),
            total_vfs_ops: AtomicU64::new(0),
        })
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Block smoothly until an execution slot is available, returning an RAII permit.
    pub fn acquire(self: &Arc<Self>) -> GovernorPermit {
        let mut active = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *active >= self.max_concurrent {
            active = self.cvar.wait(active).unwrap_or_else(|e| e.into_inner());
        }
        *active += 1;
        let current = *active;
        drop(active);

        let mut peak = self.peak_active.load(Ordering::Relaxed);
        while current > peak {
            match self.peak_active.compare_exchange_weak(
                peak,
                current,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(p) => peak = p,
            }
        }
        self.total_execs.fetch_add(1, Ordering::Relaxed);
        GovernorPermit {
            gov: Arc::clone(self),
        }
    }

    pub fn record_sandbox_created(&self) {
        self.total_sandboxes_created.fetch_add(1, Ordering::Relaxed);
        self.active_sandboxes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sandbox_dropped(&self) {
        self.active_sandboxes.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_vfs_op(&self) {
        self.total_vfs_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_warm_hit(&self) {
        self.warm_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cold_exec(&self) {
        self.cold_execs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self, unique_blobs: usize, deduplicated_blob_bytes: usize) -> RuntimeStats {
        let active_execs = *self.state.lock().unwrap_or_else(|e| e.into_inner());
        RuntimeStats {
            max_concurrent_execs: self.max_concurrent,
            active_execs,
            peak_active_execs: self.peak_active.load(Ordering::Relaxed),
            total_sandboxes_created: self.total_sandboxes_created.load(Ordering::Relaxed),
            active_sandboxes: self.active_sandboxes.load(Ordering::Relaxed),
            total_execs: self.total_execs.load(Ordering::Relaxed),
            warm_pool_hits: self.warm_pool_hits.load(Ordering::Relaxed),
            cold_execs: self.cold_execs.load(Ordering::Relaxed),
            total_vfs_ops: self.total_vfs_ops.load(Ordering::Relaxed),
            unique_blobs,
            deduplicated_blob_bytes,
        }
    }
}

/// RAII execution concurrency permit.
pub struct GovernorPermit {
    gov: Arc<HostGovernor>,
}

impl Drop for GovernorPermit {
    fn drop(&mut self) {
        let mut active = self.gov.state.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.gov.cvar.notify_one();
    }
}
