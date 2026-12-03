//! Optional Tier-2 Hardware-Virtualized MicroVM Backend for Verso (`--features microvm`).
//!
//! - **macOS:** Apple `Virtualization.framework` via dedicated ad-hoc signed helper
//!   `verso-vm-macos` (zero `com.apple.security.virtualization` entitlement on `verso`!).
//! - **Linux:** Firecracker over `/dev/kvm` Unix API socket + optional `jailer`.
//! - **Warm Pool:** Optional [`MicroVmWarmPool`] pre-boots pristine, air-gapped,
//!   single-use disposable microVMs for sub-100ms checkout with seamless cold fallback.
//! - **Shared Guest Engine:** Static Linux PID 1 `verso-guest-init` speaking compact
//!   binary framing over `virtio-vsock` (port 5000 control/workspace + optional port 5001
//!   bounded egress relay -> host `EgressBroker`, zero guest NIC!).
//! - **Zero Bloat:** Lives in its own crate excluded from `default-members` and gated
//!   behind `--features microvm` (zero impact on default `NativeKernel` builds).

pub mod assets;
pub mod egress_relay;
pub mod linux_fc;
pub mod macos_vf;
pub mod protocol;
pub mod warm_pool;

pub use assets::{
    AssetFetcher, CurlHttpsFetcher, DEFAULT_RELEASE_REPO_URL, DownloadOptions, DownloadedVmAssets,
    MAX_ARCHIVE_BYTES, MAX_MANIFEST_BYTES, ReleaseVmAssetEntry, ReleaseVmManifest,
    ResolvedVmAssets, VmAssetManifest, VmStatus, default_cache_dir, download_and_install_assets,
    download_and_install_assets_with_fetcher, inspect_vm_status, validate_https_url,
    validate_release_tag,
};
pub use egress_relay::EgressTarget;
pub use protocol::{
    HARD_MAX_SYNC_ENTRIES, HARD_MAX_SYNC_TOTAL_BYTES, MAX_PATH_DEPTH, MAX_SYNC_ENTRIES,
    MAX_SYNC_TOTAL_BYTES, MAX_VM_FILE_BYTES, SyncDirEntry, SyncFileEntry, VmSyncLimits,
    WorkspaceBundle, WorkspaceDelta,
};
pub use warm_pool::{
    DEFAULT_WARM_VM_BOOT_TIMEOUT, DEFAULT_WARM_VM_MEM_MIB, DEFAULT_WARM_VM_VCPUS,
    MAX_VM_WARM_POOL_SIZE, MicroVmWarmPool, MicroVmWarmPoolConfig, WarmMicroVm, WarmVmResources,
    execute_on_ready_stream, parse_env_warm_pool_size,
};

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use verso_policy::SandboxPolicy;
use verso_sys::ExecOutput;

#[derive(Debug, Error)]
pub enum VmError {
    #[error("microVM unavailable: {0}")]
    Unavailable(String),
    #[error("microVM launch failed: {0}")]
    Launch(String),
    #[error("microVM protocol error: {0}")]
    Protocol(#[from] protocol::ProtoError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type VmResult<T> = Result<T, VmError>;

/// Specification for one single-use disposable MicroVM command execution.
#[derive(Debug, Clone)]
pub struct VmExecSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
    pub policy: SandboxPolicy,
    /// Present ONLY when the sandbox has an authorized `EgressLease`; `None` = hardware air-gap!
    pub egress_target: Option<EgressTarget>,
}

/// Outcome of one single-use disposable MicroVM command execution.
#[derive(Debug)]
pub struct VmExecOutcome {
    pub output: ExecOutput,
    pub delta: WorkspaceDelta,
    pub warm_hit: bool,
}

/// Host-side MicroVM executor dispatching to macOS `Virtualization.framework` or Linux Firecracker,
/// optionally backed by a pristine pre-booted disposable [`MicroVmWarmPool`].
#[derive(Debug, Default)]
pub struct MicroVmExecutor {
    warm_pool: Option<Arc<MicroVmWarmPool>>,
}

impl MicroVmExecutor {
    /// Construct a cold-boot MicroVM executor with no warm pool.
    pub fn new() -> Self {
        Self { warm_pool: None }
    }

    /// Construct a MicroVM executor backed by a [`MicroVmWarmPool`].
    ///
    /// If `config.size == 0`, returns a cold-boot executor without pre-booting any VMs.
    pub fn with_warm_pool(config: MicroVmWarmPoolConfig) -> VmResult<Self> {
        if config.size == 0 {
            return Ok(Self::new());
        }
        let pool = MicroVmWarmPool::start(config)?;
        Ok(Self {
            warm_pool: Some(pool),
        })
    }

    /// Wrap an already-started [`MicroVmWarmPool`] in a `MicroVmExecutor`.
    pub fn from_warm_pool(pool: Arc<MicroVmWarmPool>) -> Self {
        Self {
            warm_pool: Some(pool),
        }
    }

    pub fn warm_pool(&self) -> Option<&Arc<MicroVmWarmPool>> {
        self.warm_pool.as_ref()
    }

    pub fn warm_pool_size(&self) -> usize {
        self.warm_pool.as_ref().map_or(0, |p| p.target_size())
    }

    pub fn warm_pool_ready(&self) -> usize {
        self.warm_pool.as_ref().map_or(0, |p| p.ready_count())
    }

    pub fn wait_warm_pool_ready(&self, timeout: Duration) -> usize {
        self.warm_pool
            .as_ref()
            .map_or(0, |p| p.wait_until_ready(timeout))
    }

    pub fn parked_vm_pids(&self) -> Vec<u32> {
        self.warm_pool
            .as_ref()
            .map_or_else(Vec::new, |p| p.parked_pids())
    }

    pub fn engine_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos-virtualization-framework"
        }
        #[cfg(target_os = "linux")]
        {
            "linux-firecracker-kvm"
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            "unsupported"
        }
    }

    /// Execute one command inside a fresh, single-use disposable hardware microVM,
    /// using the warm pool fast path when eligible and falling back seamlessly to cold boot.
    pub fn exec_with_workspace_outcome(
        &self,
        scratch_root: &Path,
        bundle: &WorkspaceBundle,
        spec: &VmExecSpec,
    ) -> VmResult<VmExecOutcome> {
        if let Some(ref pool) = self.warm_pool
            && pool.is_eligible(spec)
            && let Some(vm) = pool.try_checkout()
        {
            let (output, delta) = vm.exec_once(bundle, spec)?;
            return Ok(VmExecOutcome {
                output,
                delta,
                warm_hit: true,
            });
        }

        let assets = assets::resolve_and_verify_assets().map_err(VmError::Unavailable)?;

        #[cfg(target_os = "macos")]
        {
            let (output, delta) = macos_vf::run_macos_microvm(&assets, scratch_root, bundle, spec)?;
            Ok(VmExecOutcome {
                output,
                delta,
                warm_hit: false,
            })
        }
        #[cfg(target_os = "linux")]
        {
            let (output, delta) =
                linux_fc::run_firecracker_microvm(&assets, scratch_root, bundle, spec)?;
            Ok(VmExecOutcome {
                output,
                delta,
                warm_hit: false,
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (assets, scratch_root, bundle, spec);
            Err(VmError::Unavailable(
                "IsolationTier::MicroVm is currently supported on macOS and Linux".into(),
            ))
        }
    }

    /// Execute one command inside a fresh, single-use disposable hardware microVM,
    /// syncing `bundle` in over vsock and returning `(ExecOutput, WorkspaceDelta)`.
    pub fn exec_with_workspace(
        &self,
        scratch_root: &Path,
        bundle: &WorkspaceBundle,
        spec: &VmExecSpec,
    ) -> VmResult<(ExecOutput, WorkspaceDelta)> {
        self.exec_with_workspace_outcome(scratch_root, bundle, spec)
            .map(|o| (o.output, o.delta))
    }
}
