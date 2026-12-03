//! `verso-sys`: Cross-platform OS kernel sandbox backends and pluggable `IsolationBackend` trait.

pub mod process;
pub mod session;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    CgroupV2Guard, CgroupV2Info, confine_current_process_with_overlay, detect_delegated_cgroup_v2,
    detect_delegated_cgroup_v2_in, parse_proc_cgroup_v2, probe_unprivileged_overlayfs,
    probe_unprivileged_overlayfs_at,
};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use verso_policy::{IsolationTier, SandboxPolicy};

#[derive(Debug, Error)]
pub enum SysError {
    #[error("kernel confinement failed: {0}")]
    ConfinementFailed(String),
    #[error("overlayfs mount failed (eligible for CoW fallback): {0}")]
    OverlayMountFailed(std::io::Error),
    #[error("isolation tier {0:?} is not yet configured on this host")]
    UnsupportedTier(IsolationTier),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type SysResult<T> = Result<T, SysError>;

/// Private unprivileged userns OverlayFS mount specification (Linux Pillar 3.2).
#[derive(Debug, Clone)]
pub struct OverlayMountSpec {
    pub lower_dir: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_dir: PathBuf,
}

/// Output stream discriminator for live streaming execution callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Stdout,
    Stderr,
}

/// Callback function type receiving live stdout/stderr chunks as a command runs.
pub type StreamCallback = Arc<dyn Fn(StreamKind, &[u8]) + Send + Sync>;

/// Thread-safe callback sink receiving live stdout/stderr chunks as a command runs.
#[derive(Clone)]
pub struct StreamSink(pub StreamCallback);

impl std::fmt::Debug for StreamSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamSink(..)")
    }
}

/// Specification for executing a single command inside an isolated sandbox.
#[derive(Debug, Clone)]
pub struct ExecSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub workspace_root: PathBuf,
    pub tmp_dir: PathBuf,
    pub policy: SandboxPolicy,
    pub stdin: Option<Vec<u8>>,
    pub overlay: Option<OverlayMountSpec>,
    /// Optional live streaming callback invoked as stdout/stderr chunks arrive.
    pub on_output: Option<StreamSink>,
}

/// Structured output of a sandboxed execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_us: u64,
    pub truncated: bool,
    /// Optional reason if terminated by a host resource watchdog (e.g. `"max_memory"`, `"max_pids"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_exceeded: Option<String>,
}

impl ExecOutput {
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == 0
    }
}

/// Pluggable isolation backend interface.
///
/// Tier 1 (`NativeKernel`) ships out-of-the-box across macOS, Linux, and Windows.
/// Tier 2 (`MicroVm`: Firecracker / libkrun / Apple Virtualization.framework) and
/// Tier 3 (`Wasm`: Wasmtime) implement this exact trait cleanly.
pub trait IsolationBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn tier(&self) -> IsolationTier;
    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput>;
}

/// Return the default native OS kernel sandbox backend for the current platform.
pub fn default_native_backend() -> Arc<dyn IsolationBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsSeatbeltBackend)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxKernelBackend)
    }
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsJobBackend)
    }
}

/// Permanently confine the CURRENT process inside the OS kernel sandbox.
///
/// Used by `verso-worker` to pay Seatbelt/Landlock setup cost ONCE per warm slot,
/// reducing subsequent sandboxed command executions to ~1–2 ms!
pub fn confine_current_process(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    #[cfg(target_os = "macos")]
    {
        macos::confine_current_process(workspace_root, tmp_dir, policy, extra_rw_paths)
    }
    #[cfg(target_os = "linux")]
    {
        linux::confine_current_process(workspace_root, tmp_dir, policy, extra_rw_paths)
    }
    #[cfg(windows)]
    {
        windows::confine_current_process(workspace_root, tmp_dir, policy, extra_rw_paths)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn native_sandbox_runs_allowed_command_and_blocks_host_escape() {
        let backend = default_native_backend();
        let base = std::env::temp_dir().join(format!("verso-sys-test-{}", std::process::id()));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();

        let policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(5));

        // 1. Writing inside workspace succeeds
        let ok = backend
            .exec(&ExecSpec {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "echo hello-verso > out.txt && cat out.txt".into(),
                ],
                cwd: ws.clone(),
                workspace_root: ws.clone(),
                tmp_dir: tmp.clone(),
                policy: policy.clone(),
                stdin: None,
                overlay: None,
                on_output: None,
            })
            .unwrap();
        assert!(ok.success(), "stderr={}", ok.stderr_str());
        assert_eq!(ok.stdout_str().trim(), "hello-verso");

        // 2. Writing outside workspace (e.g. /tmp/verso-escape-check) is BLOCKED by kernel!
        let escape_target = format!("/tmp/verso-escape-check-{}", std::process::id());
        let _ = std::fs::remove_file(&escape_target);
        let blocked_write = backend
            .exec(&ExecSpec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), format!("echo pwn > {escape_target}")],
                cwd: ws.clone(),
                workspace_root: ws.clone(),
                tmp_dir: tmp.clone(),
                policy: policy.clone(),
                stdin: None,
                overlay: None,
                on_output: None,
            })
            .unwrap();
        assert!(
            !blocked_write.success(),
            "kernel sandbox must block writes outside workspace"
        );
        assert!(!Path::new(&escape_target).exists());

        // 3. Reading sensitive ~/.ssh is BLOCKED by kernel!
        if let Some(home) = std::env::var_os("HOME") {
            let ssh = PathBuf::from(home).join(".ssh");
            if ssh.exists() {
                let blocked_read = backend
                    .exec(&ExecSpec {
                        program: "/bin/ls".into(),
                        args: vec![ssh.to_string_lossy().into_owned()],
                        cwd: ws.clone(),
                        workspace_root: ws.clone(),
                        tmp_dir: tmp.clone(),
                        policy: policy.clone(),
                        stdin: None,
                        overlay: None,
                        on_output: None,
                    })
                    .unwrap();
                assert!(
                    !blocked_read.success(),
                    "kernel sandbox must block reading ~/.ssh"
                );
            }
        }

        // 4. Outbound network is BLOCKED in strict air-gapped mode!
        let blocked_net = backend
            .exec(&ExecSpec {
                program: "/usr/bin/curl".into(),
                args: vec![
                    "-sS".into(),
                    "--connect-timeout".into(),
                    "2".into(),
                    "http://1.1.1.1".into(),
                ],
                cwd: ws.clone(),
                workspace_root: ws.clone(),
                tmp_dir: tmp.clone(),
                policy,
                stdin: None,
                overlay: None,
                on_output: None,
            })
            .unwrap();
        assert!(
            !blocked_net.success(),
            "air-gapped sandbox must block outbound network"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
