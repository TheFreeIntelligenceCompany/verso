//! Pristine, pre-booted, single-use disposable MicroVM warm pool (`MicroVmWarmPool`).
//!
//! Security & lifecycle guarantees:
//! - **Zero state reuse enforced at the type level:** [`WarmMicroVm::exec_once`] consumes
//!   `self` by value and unconditionally kills/reaps the VM before returning.
//! - **Strictly air-gapped pre-boot:** Pooled VMs boot with zero network devices and zero
//!   egress relay sockets; requests requiring egress or more RAM seamlessly fall back to
//!   cold boot.
//! - **Boot vs. Exec watchdogs:** Boot timeouts are cancelled & joined BEFORE parking;
//!   execution watchdogs start ONLY upon checkout and are cancelled & joined BEFORE reaping
//!   any child PID (eliminating PID-reuse kill races).
//! - **Zero-orphan teardown:** On macOS, `liveness_pipe` stays open while parked so host
//!   crash/`SIGKILL` delivers EOF to `verso-vm-macos`. On Linux, all Firecracker spawns
//!   run on persistent replenisher threads so `PR_SET_PDEATHSIG(SIGKILL)` never fires
//!   prematurely while still reaping every parked VM on host crash.

use crate::protocol::{
    GuestExecMeta, GuestExecRequest, GuestReady, WorkspaceBundle, WorkspaceDelta,
    read_exec_response_bounded, read_workspace_delta, write_exec_request, write_workspace_bundle,
};
use crate::{VmError, VmExecSpec, VmResult};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use verso_sys::ExecOutput;

#[cfg(unix)]
use crate::egress_relay::VmEgressRelay;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Default memory ceiling (MiB) for pre-booted warm microVMs.
pub const DEFAULT_WARM_VM_MEM_MIB: u64 = 512;
/// Default vCPU count for pre-booted warm microVMs.
pub const DEFAULT_WARM_VM_VCPUS: u32 = 2;
/// Hard ceiling on warm microVM pool size to protect host RAM & hypervisor VM slots.
pub const MAX_VM_WARM_POOL_SIZE: usize = 16;
/// Default timeout waiting for a microVM to boot and emit `TAG_READY`.
pub const DEFAULT_WARM_VM_BOOT_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
const MAX_CONSECUTIVE_BOOT_FAILURES: u32 = 5;

/// Parse `VERSO_VM_WARM_POOL` env var (default `0`, clamped to `0..=MAX_VM_WARM_POOL_SIZE`).
pub fn parse_env_warm_pool_size() -> usize {
    parse_warm_pool_size_str(std::env::var("VERSO_VM_WARM_POOL").ok().as_deref())
}

pub(crate) fn parse_warm_pool_size_str(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.min(MAX_VM_WARM_POOL_SIZE))
        .unwrap_or(0)
}

/// Configuration for [`MicroVmWarmPool`].
#[derive(Debug, Clone)]
pub struct MicroVmWarmPoolConfig {
    /// Number of pristine pre-booted microVMs to keep parked (`1..=MAX_VM_WARM_POOL_SIZE`).
    pub size: usize,
    /// Guest RAM ceiling in MiB (default `512`, clamped to `128..=4096`).
    pub mem_mib: u64,
    /// Guest vCPU count (default `2`, clamped to `1..=8`).
    pub vcpus: u32,
    /// Maximum time allowed for each microVM to boot and emit `TAG_READY` (default `15s`).
    pub boot_timeout: Duration,
}

impl Default for MicroVmWarmPoolConfig {
    fn default() -> Self {
        Self {
            size: 1,
            mem_mib: DEFAULT_WARM_VM_MEM_MIB,
            vcpus: DEFAULT_WARM_VM_VCPUS,
            boot_timeout: DEFAULT_WARM_VM_BOOT_TIMEOUT,
        }
    }
}

impl MicroVmWarmPoolConfig {
    /// Convenience constructor with default memory, vCPUs, and boot timeout.
    pub fn with_size(size: usize) -> Self {
        Self {
            size: size.clamp(1, MAX_VM_WARM_POOL_SIZE),
            ..Self::default()
        }
    }
}

/// Remove a runtime or chroot directory tree without ever following symlinks.
///
/// If a compromised VMM or helper stripped write permissions on subdirectories inside
/// the tree, restores `0o700` ONLY on real directories (`symlink_metadata().file_type().is_dir()`)
/// before retrying `fs::remove_dir_all`.
pub(crate) fn remove_dir_all_safe(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            #[cfg(unix)]
            restore_dir_perms_nofollow(dir);
            match fs::remove_dir_all(dir) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
    }
}

#[cfg(unix)]
fn restore_dir_perms_nofollow(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            let child = entry.path();
            if let Ok(cmeta) = fs::symlink_metadata(&child)
                && !cmeta.file_type().is_symlink()
                && cmeta.file_type().is_dir()
            {
                restore_dir_perms_nofollow(&child);
            }
        }
    }
}

/// Check whether a host PID is still alive (`kill(pid, 0)` succeeds or returns `EPERM`).
#[cfg(unix)]
pub(crate) fn is_pid_alive(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Engine-specific host resources owned by a running [`WarmMicroVm`].
///
/// Dropping unconditionally closes the liveness pipe, kills & reaps all VMM/helper
/// processes (including process groups and `--new-pid-ns` children), tears down any
/// egress relay, removes the private runtime/chroot directory symlink-safely, and
/// joins the stderr drain thread.
pub struct WarmVmResources {
    pub(crate) child: Option<Child>,
    #[cfg(unix)]
    pub(crate) pgid: Option<libc::pid_t>,
    #[cfg(unix)]
    pub(crate) pid_ns_pid: Option<libc::pid_t>,
    pub(crate) liveness_pipe: Option<ChildStdin>,
    #[cfg(unix)]
    pub(crate) egress_relay: Option<VmEgressRelay>,
    pub(crate) cleanup_dir: Option<PathBuf>,
    pub(crate) stderr_thread: Option<JoinHandle<String>>,
    pub(crate) reaped: bool,
}

impl std::fmt::Debug for WarmVmResources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmVmResources")
            .field("pid", &self.pid())
            .field("cleanup_dir", &self.cleanup_dir)
            .field("reaped", &self.reaped)
            .finish()
    }
}

impl WarmVmResources {
    /// Construct a minimal resource handle (primarily for mock/stream-only testing).
    pub fn empty() -> Self {
        Self {
            child: None,
            #[cfg(unix)]
            pgid: None,
            #[cfg(unix)]
            pid_ns_pid: None,
            liveness_pipe: None,
            #[cfg(unix)]
            egress_relay: None,
            cleanup_dir: None,
            stderr_thread: None,
            reaped: false,
        }
    }

    /// Host PID of the running VMM/helper process (or `0` when no child process is attached).
    pub fn pid(&self) -> u32 {
        #[cfg(unix)]
        if let Some(pid) = self.pid_ns_pid
            && pid > 0
        {
            return pid as u32;
        }
        self.child.as_ref().map_or(0, Child::id)
    }

    /// Returns `true` if this VM was booted with an active port-5001 egress relay.
    pub fn has_egress_relay(&self) -> bool {
        #[cfg(unix)]
        {
            self.egress_relay.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Non-blocking check that the backing VMM/helper process has not exited.
    pub fn is_process_alive(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        #[cfg(unix)]
        if let Some(pid) = self.pid_ns_pid {
            return is_pid_alive(pid);
        }
        match self.child {
            Some(ref mut child) => matches!(child.try_wait(), Ok(None)),
            None => true,
        }
    }

    /// Idempotently terminate and reap all backing processes, tear down any egress relay,
    /// remove the runtime/chroot directory, and return any captured stderr output.
    pub fn teardown_and_collect_stderr(&mut self) -> String {
        // 1. Closing the parent-liveness pipe triggers immediate stop inside `verso-vm-macos`.
        self.liveness_pipe = None;

        // 2. Kill and reap VMM/helper processes before releasing sockets or chroot files.
        if !self.reaped {
            #[cfg(unix)]
            {
                if let Some(pgid) = self.pgid
                    && pgid > 0
                {
                    unsafe {
                        let _ = libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                if let Some(pid) = self.pid_ns_pid
                    && pid > 0
                {
                    unsafe {
                        let _ = libc::kill(pid, libc::SIGKILL);
                    }
                }
            }

            if let Some(ref mut child) = self.child {
                let _ = child.kill();
                let _ = child.wait();
            }

            #[cfg(unix)]
            if let Some(pid) = self.pid_ns_pid
                && pid > 0
            {
                let deadline = Instant::now() + Duration::from_millis(500);
                while is_pid_alive(pid) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            self.reaped = true;
        }

        // 3. Tear down egress relay BEFORE deleting runtime/chroot directory.
        #[cfg(unix)]
        {
            self.egress_relay = None;
        }

        // 4. Symlink-safe removal of runtime/chroot directory.
        if let Some(dir) = self.cleanup_dir.take() {
            let _ = remove_dir_all_safe(&dir);
        }

        // 5. Join stderr drain thread (pipes closed once child is dead).
        self.stderr_thread
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for WarmVmResources {
    fn drop(&mut self) {
        let _ = self.teardown_and_collect_stderr();
    }
}

/// Stream `SyncIn -> ExecRequest -> ExecResponse -> SyncOut` over an already-connected
/// control stream that has completed the `TAG_READY` handshake.
pub fn execute_on_ready_stream<S: Read + Write>(
    stream: &mut S,
    bundle: &WorkspaceBundle,
    spec: &VmExecSpec,
    enable_egress_relay: bool,
) -> VmResult<(ExecOutput, WorkspaceDelta)> {
    write_workspace_bundle(stream, bundle)?;

    let mut env = spec
        .policy
        .build_child_env(Path::new("/workspace"), Path::new("/tmp"));
    env.insert(
        "PATH".into(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
    );
    let req = GuestExecRequest {
        meta: GuestExecMeta {
            program: spec.program.clone(),
            args: spec.args.clone(),
            env,
            timeout_ms: spec.policy.limits.timeout_ms,
            max_cpu_secs: spec.policy.limits.max_cpu_secs,
            max_open_files: spec.policy.limits.max_open_files,
            max_output_bytes: spec.policy.limits.max_output_bytes,
            strip_ansi: spec.policy.limits.strip_ansi_output,
            enable_egress_relay,
            host_broker_port: spec.policy.network.proxy_port,
        },
        stdin: spec.stdin.clone(),
    };
    write_exec_request(stream, &req)?;

    let out = read_exec_response_bounded(stream, spec.policy.limits.max_output_bytes)?;
    let delta = read_workspace_delta(stream)?;
    Ok((out, delta))
}

#[cfg(unix)]
#[derive(Clone, Copy)]
struct WatchdogKillTargets {
    child_pid: Option<libc::pid_t>,
    pgid: Option<libc::pid_t>,
    pid_ns_pid: Option<libc::pid_t>,
}

#[cfg(unix)]
impl WatchdogKillTargets {
    fn kill_all(self) {
        if let Some(pgid) = self.pgid
            && pgid > 0
        {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        if let Some(pid) = self.pid_ns_pid
            && pid > 0
        {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        if let Some(pid) = self.child_pid
            && pid > 0
        {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// One booted, pristine, single-use microVM parked after `TAG_READY` on vsock port 5000.
///
/// Consuming `self` by value in [`WarmMicroVm::exec_once`] makes VM state reuse impossible
/// at compile time. Dropping tears down all processes, relays, and runtime directories.
pub struct WarmMicroVm {
    mem_mib: u64,
    vcpus: u32,
    ready: GuestReady,
    #[cfg(unix)]
    stream: Option<UnixStream>,
    resources: WarmVmResources,
    engine_label: &'static str,
}

impl std::fmt::Debug for WarmMicroVm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmMicroVm")
            .field("pid", &self.pid())
            .field("mem_mib", &self.mem_mib)
            .field("vcpus", &self.vcpus)
            .field("engine_label", &self.engine_label)
            .finish()
    }
}

impl WarmMicroVm {
    /// Construct a ready-to-execute `WarmMicroVm` after the guest `TAG_READY` handshake.
    #[cfg(unix)]
    pub(crate) fn new(
        mem_mib: u64,
        vcpus: u32,
        ready: GuestReady,
        stream: UnixStream,
        resources: WarmVmResources,
        engine_label: &'static str,
    ) -> Self {
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        Self {
            mem_mib,
            vcpus,
            ready,
            stream: Some(stream),
            resources,
            engine_label,
        }
    }

    pub fn pid(&self) -> u32 {
        self.resources.pid()
    }

    pub fn mem_mib(&self) -> u64 {
        self.mem_mib
    }

    pub fn vcpus(&self) -> u32 {
        self.vcpus
    }

    pub fn ready_banner(&self) -> &GuestReady {
        &self.ready
    }

    pub fn engine_label(&self) -> &'static str {
        self.engine_label
    }

    /// Non-blocking liveness check verifying that the backing VMM/helper is still running
    /// AND the parked control stream has neither closed nor received unsolicited bytes.
    pub fn is_alive(&mut self) -> bool {
        if !self.resources.is_process_alive() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let Some(ref stream) = self.stream else {
                return false;
            };
            let mut pfd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            loop {
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return false;
                }
                return rc == 0;
            }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Consume this microVM for its ONE AND ONLY command execution.
    ///
    /// Starts a checkout-only host watchdog (`timeout_ms + 10_000` ms), streams
    /// `SyncIn -> ExecReq -> ExecResp -> SyncOut`, cancels & joins the watchdog BEFORE
    /// reaping the child PID, and tears down all VM resources before returning.
    pub fn exec_once(
        mut self,
        bundle: &WorkspaceBundle,
        spec: &VmExecSpec,
    ) -> VmResult<(ExecOutput, WorkspaceDelta)> {
        #[cfg(unix)]
        {
            let enable_egress = self.resources.has_egress_relay();
            let exec_deadline_ms = spec.policy.limits.timeout_ms.saturating_add(10_000);
            let targets = WatchdogKillTargets {
                child_pid: self.resources.child.as_ref().map(|c| c.id() as libc::pid_t),
                pgid: self.resources.pgid,
                pid_ns_pid: self.resources.pid_ns_pid,
            };

            // Start execution-only host watchdog AFTER checkout.
            // Watchdog MUST be cancelled & joined BEFORE `resources` reaps any child PID
            // so the OS can never recycle a PID into an unrelated process!
            let wd_state = Arc::new((Mutex::new(false), Condvar::new()));
            let timed_out_host = Arc::new(AtomicBool::new(false));
            let wd_bg = Arc::clone(&wd_state);
            let to_bg = Arc::clone(&timed_out_host);
            let watchdog = thread::spawn(move || {
                let (lock, cvar) = &*wd_bg;
                let deadline = Instant::now() + Duration::from_millis(exec_deadline_ms);
                let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
                while !*done {
                    let now = Instant::now();
                    if now >= deadline {
                        to_bg.store(true, Ordering::Release);
                        targets.kill_all();
                        break;
                    }
                    let (g, _) = cvar
                        .wait_timeout(done, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    done = g;
                }
            });

            let result = (|| -> VmResult<(ExecOutput, WorkspaceDelta)> {
                let mut stream = self.stream.take().ok_or_else(|| {
                    VmError::Launch("warm microVM control stream already consumed".into())
                })?;
                let io_timeout = Duration::from_millis(exec_deadline_ms);
                let _ = stream.set_read_timeout(Some(io_timeout));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let res = execute_on_ready_stream(&mut stream, bundle, spec, enable_egress);
                let _ = stream.shutdown(std::net::Shutdown::Both);
                drop(stream);
                res
            })();

            // Cancel & join watchdog BEFORE reaping `child` (eliminates PID-reuse kill race!)
            {
                let (lock, cvar) = &*wd_state;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cvar.notify_all();
            }
            let _ = watchdog.join();

            // Drop any remaining stream before tearing down processes & directories.
            self.stream = None;
            let vm_stderr = self.resources.teardown_and_collect_stderr();

            if timed_out_host.load(Ordering::Acquire) {
                return Ok((
                    ExecOutput {
                        exit_code: 124,
                        timed_out: true,
                        stdout: Vec::new(),
                        stderr: format!(
                            "verso {} host watchdog killed timed-out VM\n",
                            self.engine_label
                        )
                        .into_bytes(),
                        duration_us: spec.policy.limits.timeout_ms.saturating_mul(1000),
                        truncated: false,
                        limit_exceeded: None,
                    },
                    WorkspaceDelta::default(),
                ));
            }

            result.map_err(|e| {
                if vm_stderr.trim().is_empty() {
                    e
                } else {
                    VmError::Launch(format!(
                        "{e}\n--- {} stderr ---\n{}",
                        self.engine_label,
                        vm_stderr.trim()
                    ))
                }
            })
        }

        #[cfg(not(unix))]
        {
            let _ = (bundle, spec);
            let _ = self.resources.teardown_and_collect_stderr();
            Err(VmError::Unavailable(
                "IsolationTier::MicroVm is currently supported on macOS and Linux".into(),
            ))
        }
    }
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
struct VmPoolState {
    ready: VecDeque<WarmMicroVm>,
    inflight: usize,
    consecutive_failures: u32,
    last_error: Option<String>,
    halted_on_errors: bool,
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
struct VmPoolInner {
    target_size: usize,
    mem_mib: u64,
    vcpus: u32,
    boot_timeout: Duration,
    stop: AtomicBool,
    state: Mutex<VmPoolState>,
    wake_replenish: Condvar,
    wake_waiters: Condvar,
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
type VmBootFn =
    dyn Fn(u64, u32, Duration, &AtomicBool) -> VmResult<WarmMicroVm> + Send + Sync + 'static;

/// Pre-booted pool of pristine, air-gapped, single-use disposable MicroVMs.
pub struct MicroVmWarmPool {
    inner: Arc<VmPoolInner>,
    replenishers: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for MicroVmWarmPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MicroVmWarmPool")
            .field("target_size", &self.target_size())
            .field("ready_count", &self.ready_count())
            .field("mem_mib", &self.vm_memory_mib())
            .field("vcpus", &self.vcpus())
            .finish()
    }
}

impl MicroVmWarmPool {
    /// Verify guest assets once (SHA-256) and launch persistent replenisher threads that
    /// asynchronously pre-boot `config.size` pristine air-gapped microVMs.
    pub fn start(config: MicroVmWarmPoolConfig) -> VmResult<Arc<Self>> {
        if config.size == 0 {
            return Err(VmError::Unavailable(
                "MicroVmWarmPool size must be at least 1".into(),
            ));
        }

        let assets =
            Arc::new(crate::assets::resolve_and_verify_assets().map_err(VmError::Unavailable)?);

        #[cfg(target_os = "macos")]
        {
            if !Path::new("/System/Library/Frameworks/Virtualization.framework").exists() {
                return Err(VmError::Unavailable(
                    "Apple Virtualization.framework is unavailable on this host".into(),
                ));
            }
            if assets.macos_helper.is_none() {
                return Err(VmError::Unavailable(
                    "macOS helper `verso-vm-macos` not found (run `verso vm init` or `scripts/build-vm-assets.sh`)"
                        .into(),
                ));
            }
            let assets_bg = Arc::clone(&assets);
            Self::start_with_booter(config, move |mem_mib, vcpus, boot_timeout, cancel| {
                crate::macos_vf::boot_macos_microvm(
                    &assets_bg,
                    mem_mib,
                    vcpus,
                    None,
                    boot_timeout,
                    Some(cancel),
                )
            })
        }

        #[cfg(target_os = "linux")]
        {
            if assets.firecracker_bin.is_none() {
                return Err(VmError::Unavailable(
                    "`firecracker` binary not found in PATH or VERSO_FIRECRACKER_BIN".into(),
                ));
            }
            if fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/kvm")
                .is_err()
            {
                return Err(VmError::Unavailable(
                    "/dev/kvm is unavailable or lacks read/write permission".into(),
                ));
            }
            // Validate jailer configuration fail-closed up front before launching replenishers.
            let _ = crate::linux_fc::resolve_jailer_config(&assets)?;

            let assets_bg = Arc::clone(&assets);
            Self::start_with_booter(config, move |mem_mib, vcpus, boot_timeout, cancel| {
                crate::linux_fc::boot_firecracker_microvm(
                    &assets_bg,
                    mem_mib,
                    vcpus,
                    None,
                    boot_timeout,
                    Some(cancel),
                )
            })
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = assets;
            Err(VmError::Unavailable(
                "MicroVmWarmPool is currently supported on macOS and Linux".into(),
            ))
        }
    }

    /// Internal constructor accepting a custom boot closure (used by [`Self::start`] and
    /// deterministic mock-stream unit tests).
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub(crate) fn start_with_booter<F>(
        config: MicroVmWarmPoolConfig,
        booter: F,
    ) -> VmResult<Arc<Self>>
    where
        F: Fn(u64, u32, Duration, &AtomicBool) -> VmResult<WarmMicroVm> + Send + Sync + 'static,
    {
        if config.size == 0 {
            return Err(VmError::Unavailable(
                "MicroVmWarmPool size must be at least 1".into(),
            ));
        }

        let target_size = config.size.clamp(1, MAX_VM_WARM_POOL_SIZE);
        let mem_mib = config.mem_mib.clamp(128, 4096);
        let vcpus = config.vcpus.clamp(1, 8);
        let boot_timeout = if config.boot_timeout.is_zero() {
            DEFAULT_WARM_VM_BOOT_TIMEOUT
        } else {
            config.boot_timeout
        };

        let inner = Arc::new(VmPoolInner {
            target_size,
            mem_mib,
            vcpus,
            boot_timeout,
            stop: AtomicBool::new(false),
            state: Mutex::new(VmPoolState {
                ready: VecDeque::with_capacity(target_size),
                inflight: 0,
                consecutive_failures: 0,
                last_error: None,
                halted_on_errors: false,
            }),
            wake_replenish: Condvar::new(),
            wake_waiters: Condvar::new(),
        });

        let booter: Arc<VmBootFn> = Arc::new(booter);
        // Spawn persistent replenisher threads (up to 2 concurrent booters) so Linux
        // `PR_SET_PDEATHSIG(SIGKILL)` never fires on initial pre-warm thread exit.
        let num_workers = target_size.min(2);
        let mut handles = Vec::with_capacity(num_workers);
        for idx in 0..num_workers {
            let inner_bg = Arc::clone(&inner);
            let booter_bg = Arc::clone(&booter);
            let handle = thread::Builder::new()
                .name(format!("verso-vm-warm-{idx}"))
                .spawn(move || replenisher_loop(inner_bg, booter_bg))
                .map_err(|e| {
                    inner.stop.store(true, Ordering::Release);
                    inner.wake_replenish.notify_all();
                    VmError::Launch(format!("failed to spawn warm VM replenisher thread: {e}"))
                })?;
            handles.push(handle);
        }

        Ok(Arc::new(Self {
            inner,
            replenishers: Mutex::new(handles),
        }))
    }

    pub fn target_size(&self) -> usize {
        self.inner.target_size
    }

    pub fn ready_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready
            .len()
    }

    pub fn vm_memory_mib(&self) -> u64 {
        self.inner.mem_mib
    }

    pub fn vcpus(&self) -> u32 {
        self.inner.vcpus
    }

    pub fn parked_pids(&self) -> Vec<u32> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready
            .iter()
            .map(WarmMicroVm::pid)
            .filter(|&pid| pid > 0)
            .collect()
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_error
            .clone()
    }

    /// Wait up to `timeout` until at least `target_size` VMs are parked (or the pool stops
    /// or halts after consecutive boot failures). Returns the current ready count.
    pub fn wait_until_ready(&self, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.ready.len() < self.inner.target_size
            && !self.inner.stop.load(Ordering::Acquire)
            && !st.halted_on_errors
        {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (g, _) = self
                .inner
                .wake_waiters
                .wait_timeout(st, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            st = g;
        }
        st.ready.len()
    }

    /// Non-blocking checkout of a verified-live pristine [`WarmMicroVm`], immediately
    /// waking background replenishers. Returns `None` if the queue is empty (caller
    /// falls back seamlessly to cold boot).
    pub fn try_checkout(&self) -> Option<WarmMicroVm> {
        loop {
            let popped = {
                let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if self.inner.stop.load(Ordering::Acquire) {
                    return None;
                }
                if st.halted_on_errors {
                    st.halted_on_errors = false;
                    st.consecutive_failures = 0;
                }
                let vm = st.ready.pop_front();
                self.inner.wake_replenish.notify_all();
                vm
            };
            let mut vm = popped?;
            if vm.is_alive() {
                return Some(vm);
            }
            // Discard dead/tainted VM immediately (Drop cleans up child & run dir).
            drop(vm);
        }
    }

    /// Returns `true` if `spec` is strictly eligible to run on a pooled air-gapped warm VM.
    pub fn is_eligible(&self, spec: &VmExecSpec) -> bool {
        let effective_mem_mib = spec.policy.limits.max_memory_mib.clamp(128, 4096);
        spec.egress_target.is_none()
            && spec.policy.network.proxy_port.is_none()
            && spec.policy.network.proxy_socket_path.is_none()
            && !spec.policy.network.allow_direct_network
            && effective_mem_mib <= self.inner.mem_mib
    }
}

impl Drop for MicroVmWarmPool {
    fn drop(&mut self) {
        // 1. Signal replenishers & in-flight boot loops to abort immediately.
        self.inner.stop.store(true, Ordering::Release);

        // 2. Drain and reap all parked VMs BEFORE joining replenishers.
        let parked: Vec<WarmMicroVm> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            self.inner.wake_replenish.notify_all();
            self.inner.wake_waiters.notify_all();
            st.ready.drain(..).collect()
        };
        drop(parked);

        // 3. Join all replenisher threads.
        let handles = {
            let mut g = self.replenishers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.join();
        }

        // 4. Final sweep in case a VM raced in right before stop was observed.
        let leftovers: Vec<WarmMicroVm> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.ready.drain(..).collect()
        };
        drop(leftovers);
    }
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn replenisher_loop(inner: Arc<VmPoolInner>, booter: Arc<VmBootFn>) {
    loop {
        // Wait until the pool needs another VM or stops.
        {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if inner.stop.load(Ordering::Acquire) {
                    return;
                }
                let need = st.ready.len() + st.inflight < inner.target_size;
                if need && !st.halted_on_errors {
                    st.inflight += 1;
                    break;
                }
                st = inner
                    .wake_replenish
                    .wait(st)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }

        // Boot outside the pool lock so checkout & drop stay non-blocking.
        let boot_res = booter(inner.mem_mib, inner.vcpus, inner.boot_timeout, &inner.stop);

        let backoff: Option<Duration> = {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.inflight = st.inflight.saturating_sub(1);
            if inner.stop.load(Ordering::Acquire) {
                drop(st);
                drop(boot_res);
                return;
            }
            match boot_res {
                Ok(vm) => {
                    st.consecutive_failures = 0;
                    st.last_error = None;
                    st.halted_on_errors = false;
                    if st.ready.len() < inner.target_size {
                        st.ready.push_back(vm);
                        inner.wake_waiters.notify_all();
                        None
                    } else {
                        drop(st);
                        drop(vm);
                        continue;
                    }
                }
                Err(e) => {
                    st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                    st.last_error = Some(e.to_string());
                    if st.consecutive_failures >= MAX_CONSECUTIVE_BOOT_FAILURES {
                        st.halted_on_errors = true;
                        inner.wake_waiters.notify_all();
                        None
                    } else {
                        let shift = (st.consecutive_failures - 1).min(6);
                        let ms = 100u64.saturating_mul(1u64 << shift).min(5_000);
                        Some(Duration::from_millis(ms))
                    }
                }
            }
        };

        if let Some(delay) = backoff {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = Instant::now() + delay;
            while !inner.stop.load(Ordering::Acquire) {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (g, _) = inner
                    .wake_replenish
                    .wait_timeout(st, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
                st = g;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_warm_pool_size_handles_unset_zero_valid_clamped_and_invalid() {
        assert_eq!(parse_warm_pool_size_str(None), 0);
        assert_eq!(parse_warm_pool_size_str(Some("")), 0);
        assert_eq!(parse_warm_pool_size_str(Some("  ")), 0);
        assert_eq!(parse_warm_pool_size_str(Some("0")), 0);
        assert_eq!(parse_warm_pool_size_str(Some("2")), 2);
        assert_eq!(parse_warm_pool_size_str(Some(" 8 ")), 8);
        assert_eq!(parse_warm_pool_size_str(Some("999")), MAX_VM_WARM_POOL_SIZE);
        assert_eq!(parse_warm_pool_size_str(Some("-1")), 0);
        assert_eq!(parse_warm_pool_size_str(Some("abc")), 0);
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use crate::egress_relay::EgressTarget;
        use crate::protocol::{
            SyncFileEntry, read_exec_request, read_ready, read_workspace_bundle,
            write_exec_response, write_ready, write_workspace_delta,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::process::{Command, Stdio};
        use std::sync::atomic::AtomicUsize;
        use verso_policy::SandboxPolicy;

        fn mock_ready_banner() -> GuestReady {
            GuestReady {
                protocol_version: 1,
                arch: std::env::consts::ARCH.to_string(),
                kernel_release: "mock-6.6".to_string(),
            }
        }

        /// Spawn a mock guest thread speaking the exact `verso-vm::protocol` wire format
        /// over a `UnixStream::pair()`, paired with an optional real sleeper child process
        /// so `WarmVmResources` PID liveness, watchdog kill, and `Drop` reaping are exercised.
        fn spawn_mock_warm_vm(
            with_child: bool,
            run_dir: Option<PathBuf>,
            exec_delay: Duration,
        ) -> (WarmMicroVm, JoinHandle<()>) {
            let (mut host_stream, mut guest_stream) = UnixStream::pair().unwrap();

            let guest_thread = thread::spawn(move || {
                write_ready(&mut guest_stream, &mock_ready_banner()).unwrap();
                let Ok(bundle) = read_workspace_bundle(&mut guest_stream) else {
                    return;
                };
                let Ok(req) = read_exec_request(&mut guest_stream) else {
                    return;
                };
                if !exec_delay.is_zero() {
                    thread::sleep(exec_delay);
                }
                let out = ExecOutput {
                    exit_code: 0,
                    timed_out: false,
                    stdout: format!("mock:{} files={}", req.meta.program, bundle.files.len())
                        .into_bytes(),
                    stderr: Vec::new(),
                    duration_us: 120,
                    truncated: false,
                    limit_exceeded: None,
                };
                let delta = WorkspaceDelta {
                    deleted: Vec::new(),
                    dirs: Vec::new(),
                    files: vec![SyncFileEntry {
                        path: "out.txt".into(),
                        mode: 0o644,
                        bytes: b"from-mock-guest\n".to_vec(),
                    }],
                };
                let _ = write_exec_response(&mut guest_stream, &out, None);
                let _ = write_workspace_delta(&mut guest_stream, &delta);
            });

            let ready = read_ready(&mut host_stream).unwrap();

            let child = if with_child {
                Some(
                    Command::new("/bin/sleep")
                        .arg("60")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap(),
                )
            } else {
                None
            };

            let resources = WarmVmResources {
                child,
                pgid: None,
                pid_ns_pid: None,
                liveness_pipe: None,
                egress_relay: None,
                cleanup_dir: run_dir,
                stderr_thread: None,
                reaped: false,
            };

            let vm = WarmMicroVm::new(
                DEFAULT_WARM_VM_MEM_MIB,
                DEFAULT_WARM_VM_VCPUS,
                ready,
                host_stream,
                resources,
                "mock-vm",
            );
            (vm, guest_thread)
        }

        fn basic_spec(timeout_ms: u64) -> VmExecSpec {
            let mut policy = SandboxPolicy::strict();
            policy.limits.timeout_ms = timeout_ms;
            VmExecSpec {
                program: "/bin/echo".into(),
                args: vec!["hi".into()],
                stdin: None,
                policy,
                egress_target: None,
            }
        }

        #[test]
        fn eligibility_matrix_enforces_airgap_and_memory_ceiling() {
            let pool = MicroVmWarmPool::start_with_booter(
                MicroVmWarmPoolConfig {
                    size: 1,
                    mem_mib: 512,
                    vcpus: 2,
                    boot_timeout: Duration::from_secs(2),
                },
                |_m, _v, _t, _c| {
                    let (vm, _h) = spawn_mock_warm_vm(false, None, Duration::ZERO);
                    Ok(vm)
                },
            )
            .unwrap();

            // 1. Default strict air-gapped policy (512 MiB) -> eligible
            let strict_spec = basic_spec(5_000);
            assert!(pool.is_eligible(&strict_spec));

            // 2. Lower memory request (256 MiB <= 512 MiB) -> eligible
            let mut low_mem = basic_spec(5_000);
            low_mem.policy.limits.max_memory_mib = 256;
            assert!(pool.is_eligible(&low_mem));

            // 3. Oversized memory request (1024 MiB > 512 MiB) -> ineligible (cold fallback)
            let mut high_mem = basic_spec(5_000);
            high_mem.policy.limits.max_memory_mib = 1024;
            assert!(!pool.is_eligible(&high_mem));

            // 4. Authorized egress target -> ineligible
            let mut with_egress = basic_spec(5_000);
            with_egress.egress_target = Some(EgressTarget::Tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                8080,
            )));
            assert!(!pool.is_eligible(&with_egress));

            // 5. Proxy port set -> ineligible
            let mut with_proxy_port = basic_spec(5_000);
            with_proxy_port.policy.network.proxy_port = Some(9090);
            assert!(!pool.is_eligible(&with_proxy_port));

            // 6. Direct network allowed -> ineligible
            let mut with_direct_net = basic_spec(5_000);
            with_direct_net.policy.network.allow_direct_network = true;
            assert!(!pool.is_eligible(&with_direct_net));

            drop(pool);
        }

        #[test]
        fn warm_vm_parks_beyond_timeout_executes_once_and_cleans_up() {
            let run_dir =
                std::env::temp_dir().join(format!("verso-warm-unit-{}-1", std::process::id()));
            let _ = fs::remove_dir_all(&run_dir);
            fs::create_dir_all(&run_dir).unwrap();

            let (mut vm, guest_thread) =
                spawn_mock_warm_vm(true, Some(run_dir.clone()), Duration::ZERO);
            let child_pid = vm.pid() as libc::pid_t;
            assert!(child_pid > 0);
            assert!(vm.is_alive());

            // Park longer than spec's 50 ms timeout: idle VMs MUST NOT have a watchdog!
            thread::sleep(Duration::from_millis(90));
            assert!(vm.is_alive());

            let bundle = WorkspaceBundle {
                dirs: Vec::new(),
                files: vec![SyncFileEntry {
                    path: "in.txt".into(),
                    mode: 0o644,
                    bytes: b"hello".to_vec(),
                }],
            };
            let (out, delta) = vm.exec_once(&bundle, &basic_spec(50)).unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "mock:/bin/echo files=1"
            );
            assert_eq!(delta.files.len(), 1);
            assert_eq!(delta.files[0].path, "out.txt");

            guest_thread.join().unwrap();

            // Child must be reaped and run_dir removed!
            assert!(!is_pid_alive(child_pid));
            assert!(!run_dir.exists());
        }

        #[test]
        fn is_alive_detects_closed_peer_unsolicited_bytes_and_dead_child() {
            // 1. Closed peer stream -> is_alive() == false
            let (mut host, mut guest) = UnixStream::pair().unwrap();
            write_ready(&mut guest, &mock_ready_banner()).unwrap();
            let ready = read_ready(&mut host).unwrap();
            drop(guest);
            let mut vm = WarmMicroVm::new(512, 2, ready, host, WarmVmResources::empty(), "mock-vm");
            assert!(!vm.is_alive(), "closed peer must report not alive");

            // 2. Unsolicited bytes on parked stream -> is_alive() == false
            let (mut host2, mut guest2) = UnixStream::pair().unwrap();
            write_ready(&mut guest2, &mock_ready_banner()).unwrap();
            let ready2 = read_ready(&mut host2).unwrap();
            guest2.write_all(b"taint").unwrap();
            let mut vm2 =
                WarmMicroVm::new(512, 2, ready2, host2, WarmVmResources::empty(), "mock-vm");
            assert!(!vm2.is_alive(), "unsolicited bytes must taint parked VM");
            drop(guest2);

            // 3. Exited child process -> is_alive() == false
            let (mut host3, mut guest3) = UnixStream::pair().unwrap();
            write_ready(&mut guest3, &mock_ready_banner()).unwrap();
            let ready3 = read_ready(&mut host3).unwrap();
            let quick = Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .spawn()
                .unwrap();
            let mut vm3 = WarmMicroVm::new(
                512,
                2,
                ready3,
                host3,
                WarmVmResources {
                    child: Some(quick),
                    pgid: None,
                    pid_ns_pid: None,
                    liveness_pipe: None,
                    egress_relay: None,
                    cleanup_dir: None,
                    stderr_thread: None,
                    reaped: false,
                },
                "mock-vm",
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while vm3.is_alive() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(!vm3.is_alive(), "exited child must report not alive");
            drop(guest3);
        }

        #[test]
        fn pool_prewarms_replenishes_skips_dead_vms_and_cancels_fast_on_drop() {
            let booted = Arc::new(AtomicUsize::new(0));
            let booted_bg = Arc::clone(&booted);

            let pool = MicroVmWarmPool::start_with_booter(
                MicroVmWarmPoolConfig {
                    size: 2,
                    mem_mib: 512,
                    vcpus: 2,
                    boot_timeout: Duration::from_secs(5),
                },
                move |_m, _v, _t, _cancel| {
                    let seq = booted_bg.fetch_add(1, Ordering::AcqRel);
                    let (host, mut guest) = UnixStream::pair().unwrap();
                    write_ready(&mut guest, &mock_ready_banner()).unwrap();
                    let mut h = host;
                    let ready = read_ready(&mut h).unwrap();
                    if seq == 0 {
                        // First VM dies immediately after boot so `try_checkout` must skip it!
                        drop(guest);
                    } else {
                        // Keep live mock guest waiting for one session.
                        thread::spawn(move || {
                            if read_workspace_bundle(&mut guest).is_ok()
                                && read_exec_request(&mut guest).is_ok()
                            {
                                let out = ExecOutput {
                                    exit_code: 0,
                                    timed_out: false,
                                    stdout: b"alive-vm".to_vec(),
                                    stderr: Vec::new(),
                                    duration_us: 10,
                                    truncated: false,
                                    limit_exceeded: None,
                                };
                                let _ = write_exec_response(&mut guest, &out, None);
                                let _ =
                                    write_workspace_delta(&mut guest, &WorkspaceDelta::default());
                            }
                        });
                    }
                    let child = Command::new("/bin/sleep")
                        .arg("60")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    Ok(WarmMicroVm::new(
                        512,
                        2,
                        ready,
                        h,
                        WarmVmResources {
                            child: Some(child),
                            pgid: None,
                            pid_ns_pid: None,
                            liveness_pipe: None,
                            egress_relay: None,
                            cleanup_dir: None,
                            stderr_thread: None,
                            reaped: false,
                        },
                        "mock-vm",
                    ))
                },
            )
            .unwrap();

            assert_eq!(pool.wait_until_ready(Duration::from_secs(5)), 2);

            // Checkout skips dead VM #0 and returns a live VM!
            let vm = pool.try_checkout().expect("expected live warm VM");
            let (out, _) = vm
                .exec_once(&WorkspaceBundle::default(), &basic_spec(2_000))
                .unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, b"alive-vm");

            // Pool automatically replenishes back to 2.
            assert_eq!(pool.wait_until_ready(Duration::from_secs(5)), 2);
            let parked_pids = pool.parked_pids();
            assert_eq!(parked_pids.len(), 2);

            // Dropping the pool must reap every parked child with zero orphans!
            drop(pool);
            for pid in parked_pids {
                assert!(
                    !is_pid_alive(pid as libc::pid_t),
                    "pid {pid} leaked after pool drop"
                );
            }
        }

        #[test]
        fn pool_drop_cancels_slow_inflight_boot_quickly() {
            let pool = MicroVmWarmPool::start_with_booter(
                MicroVmWarmPoolConfig {
                    size: 1,
                    mem_mib: 512,
                    vcpus: 2,
                    boot_timeout: Duration::from_secs(15),
                },
                move |_m, _v, _t, cancel| {
                    while !cancel.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(VmError::Launch("cancelled".into()))
                },
            )
            .unwrap();

            thread::sleep(Duration::from_millis(20));
            let started = Instant::now();
            drop(pool);
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "pool drop took too long: {:?}",
                started.elapsed()
            );
        }
    }
}
