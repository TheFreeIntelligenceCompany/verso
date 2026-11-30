//! Optional Tier-2 Hardware-Virtualized MicroVM Backend for Verso (`--features microvm`).
//!
//! - **macOS:** Apple `Virtualization.framework` via dedicated ad-hoc signed helper
//!   `verso-vm-macos` (zero `com.apple.security.virtualization` entitlement on `verso`!).
//! - **Linux:** Firecracker over `/dev/kvm` Unix API socket + optional `jailer`.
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

pub use assets::{
    ResolvedVmAssets, VmAssetManifest, VmStatus, default_cache_dir, inspect_vm_status,
};
pub use egress_relay::EgressTarget;
pub use protocol::{
    MAX_PATH_DEPTH, MAX_SYNC_ENTRIES, MAX_SYNC_TOTAL_BYTES, MAX_VM_FILE_BYTES, SyncDirEntry,
    SyncFileEntry, WorkspaceBundle, WorkspaceDelta,
};

use std::path::Path;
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

/// Host-side MicroVM executor dispatching to macOS `Virtualization.framework` or Linux Firecracker.
#[derive(Debug, Default)]
pub struct MicroVmExecutor;

impl MicroVmExecutor {
    pub fn new() -> Self {
        Self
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
    /// syncing `bundle` in over vsock and returning `(ExecOutput, WorkspaceDelta)`.
    pub fn exec_with_workspace(
        &self,
        scratch_root: &Path,
        bundle: &WorkspaceBundle,
        spec: &VmExecSpec,
    ) -> VmResult<(ExecOutput, WorkspaceDelta)> {
        let assets = assets::resolve_and_verify_assets().map_err(VmError::Unavailable)?;

        #[cfg(target_os = "macos")]
        {
            macos_vf::run_macos_microvm(&assets, scratch_root, bundle, spec)
        }
        #[cfg(target_os = "linux")]
        {
            linux_fc::run_firecracker_microvm(&assets, scratch_root, bundle, spec)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (assets, scratch_root, bundle, spec);
            Err(VmError::Unavailable(
                "IsolationTier::MicroVm is currently supported on macOS and Linux".into(),
            ))
        }
    }
}
