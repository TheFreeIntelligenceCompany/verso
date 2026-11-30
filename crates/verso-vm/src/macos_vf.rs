//! macOS Apple `Virtualization.framework` MicroVM host launcher.
//!
//! Spawns the dedicated `verso-vm-macos` helper binary (ad-hoc signed with
//! `com.apple.security.virtualization` so `verso` itself needs zero entitlements),
//! keeps an open STDIN parent-liveness pipe (so host crash/SIGKILL immediately
//! tears down the VM), exchanges binary `SyncIn -> Exec -> SyncOut` frames over
//! a private `0600` control Unix socket, and unconditionally reaps the helper on drop.

#[cfg(target_os = "macos")]
use crate::assets::ResolvedVmAssets;
#[cfg(target_os = "macos")]
use crate::egress_relay::VmEgressRelay;
#[cfg(target_os = "macos")]
use crate::protocol::{
    GuestExecMeta, GuestExecRequest, WorkspaceBundle, WorkspaceDelta, read_exec_response_bounded,
    read_ready, read_workspace_delta, write_exec_request, write_workspace_bundle,
};
#[cfg(target_os = "macos")]
use crate::{VmError, VmExecSpec, VmResult};
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::io::{self, Read};
#[cfg(target_os = "macos")]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(target_os = "macos")]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "macos")]
use std::thread;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
#[cfg(target_os = "macos")]
use verso_sys::ExecOutput;

#[cfg(target_os = "macos")]
struct RunDirGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for RunDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "macos")]
fn create_private_run_dir() -> io::Result<RunDirGuard> {
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        let rc = unsafe { libc::getentropy(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        // macOS `sun_path` limit is 104 bytes (`$TMPDIR` is ~50 bytes), so place per-VM
        // private `0700` Unix sockets under `/tmp/vvm-<16hex>/` (~26 bytes total)!
        let run_dir = PathBuf::from(format!("/tmp/vvm-{hex}"));
        match fs::DirBuilder::new().mode(0o700).create(&run_dir) {
            Ok(()) => {
                fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
                return Ok(RunDirGuard(run_dir));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique private microVM runtime directory",
    ))
}

#[cfg(target_os = "macos")]
struct HelperGuard {
    child: Child,
    _liveness_pipe: Option<std::process::ChildStdin>,
}

#[cfg(target_os = "macos")]
impl Drop for HelperGuard {
    fn drop(&mut self) {
        // Closing liveness pipe triggers immediate graceful stop inside `verso-vm-macos`
        self._liveness_pipe = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "macos")]
fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut Child,
    timeout: Duration,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(Some(st)) = child.try_wait() {
                    return Err(io::Error::other(format!(
                        "verso-vm-macos exited prematurely with status {st}"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for microVM guest vsock connection",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Execute one single-use disposable Linux microVM via Apple `Virtualization.framework`.
#[cfg(target_os = "macos")]
pub fn run_macos_microvm(
    assets: &ResolvedVmAssets,
    scratch_root: &Path,
    bundle: &WorkspaceBundle,
    spec: &VmExecSpec,
) -> VmResult<(ExecOutput, WorkspaceDelta)> {
    let helper = assets.macos_helper.as_ref().ok_or_else(|| {
        VmError::Unavailable(
            "macOS helper `verso-vm-macos` not found (run `verso vm init` or `scripts/build-vm-assets.sh`)"
                .into(),
        )
    })?;

    let _ = scratch_root;
    let run_dir_guard = create_private_run_dir()?;
    let run_dir = run_dir_guard.0.clone();

    let ctrl_sock = run_dir.join("c.sock");
    let ctrl_listener = UnixListener::bind(&ctrl_sock)?;
    fs::set_permissions(&ctrl_sock, fs::Permissions::from_mode(0o600))?;

    // Only start port-5001 egress relay when an authorized egress target is supplied!
    let _egress_relay = if let Some(ref target) = spec.egress_target {
        let esock = run_dir.join("e.sock");
        Some(VmEgressRelay::start(esock, target.clone())?)
    } else {
        None
    };

    let mem_mib = spec.policy.limits.max_memory_mib.clamp(128, 4096);
    let mut cmd = Command::new(helper);
    cmd.arg("--kernel")
        .arg(&assets.kernel)
        .arg("--control-sock")
        .arg(&ctrl_sock)
        .arg("--mem-mib")
        .arg(mem_mib.to_string())
        .arg("--vcpus")
        .arg("2")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    if let Some(ref initrd) = assets.initrd {
        cmd.arg("--initrd").arg(initrd);
    } else if assets.rootfs.is_some() {
        cmd.arg("--boot-args")
            .arg("console=hvc0 root=/dev/vda ro init=/init quiet loglevel=3 panic=-1");
    }
    if let Some(ref rootfs) = assets.rootfs {
        cmd.arg("--rootfs").arg(rootfs);
    }
    if let Some(ref relay) = _egress_relay {
        cmd.arg("--egress-sock").arg(relay.sock_path());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| VmError::Launch(format!("failed to spawn {}: {e}", helper.display())))?;
    let liveness_pipe = child.stdin.take();
    let stderr_pipe = child.stderr.take();
    let helper_pid = child.id();

    // Drain bounded helper stderr (including guest serial console) for actionable errors
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(32 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut guard = HelperGuard {
        child,
        _liveness_pipe: liveness_pipe,
    };

    // Independent host-side deadline covering boot + sync-in + exec + sync-out.
    // Watchdog MUST be cancelled & joined BEFORE `guard` reaps `helper_pid` so the
    // OS can never recycle `helper_pid` into an unrelated process!
    let total_deadline_ms = spec.policy.limits.timeout_ms.saturating_add(15_000);
    let wd_state = Arc::new((Mutex::new(false), Condvar::new()));
    let timed_out_host = Arc::new(AtomicBool::new(false));
    let wd_bg = Arc::clone(&wd_state);
    let to_bg = Arc::clone(&timed_out_host);
    let watchdog = thread::spawn(move || {
        let (lock, cvar) = &*wd_bg;
        let deadline = Instant::now() + Duration::from_millis(total_deadline_ms);
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                to_bg.store(true, Ordering::Release);
                if helper_pid > 0 {
                    unsafe {
                        let _ = libc::kill(helper_pid as libc::pid_t, libc::SIGKILL);
                    }
                }
                break;
            }
            let (g, _) = cvar
                .wait_timeout(done, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            done = g;
        }
    });

    let result = (|| -> VmResult<(ExecOutput, WorkspaceDelta)> {
        let mut stream =
            accept_with_timeout(&ctrl_listener, &mut guard.child, Duration::from_secs(15))?;
        let io_timeout =
            Duration::from_millis(spec.policy.limits.timeout_ms.saturating_add(10_000));
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let _ready = read_ready(&mut stream)?;
        write_workspace_bundle(&mut stream, bundle)?;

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
                enable_egress_relay: _egress_relay.is_some(),
                host_broker_port: spec.policy.network.proxy_port,
            },
            stdin: spec.stdin.clone(),
        };
        write_exec_request(&mut stream, &req)?;

        let out = read_exec_response_bounded(&mut stream, spec.policy.limits.max_output_bytes)?;
        let delta = read_workspace_delta(&mut stream)?;
        Ok((out, delta))
    })();

    // Cancel & join watchdog BEFORE dropping `guard` (eliminates PID-reuse kill race!)
    {
        let (lock, cvar) = &*wd_state;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
    }
    let _ = watchdog.join();
    drop(guard._liveness_pipe.take());
    drop(guard);
    drop(_egress_relay);
    drop(run_dir_guard);
    let helper_stderr = stderr_thread.join().unwrap_or_default();

    if timed_out_host.load(Ordering::Acquire) {
        return Ok((
            ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr: b"verso microVM host watchdog killed timed-out VM\n".to_vec(),
                duration_us: spec.policy.limits.timeout_ms.saturating_mul(1000),
                truncated: false,
            },
            WorkspaceDelta::default(),
        ));
    }

    result.map_err(|e| {
        if helper_stderr.trim().is_empty() {
            e
        } else {
            VmError::Launch(format!(
                "{e}\n--- verso-vm-macos / guest serial log ---\n{}",
                helper_stderr.trim()
            ))
        }
    })
}

/// Compile and ad-hoc sign `verso-vm-macos` into `dest_path` using `/usr/bin/swiftc` + `codesign`.
#[cfg(target_os = "macos")]
pub fn build_and_sign_macos_helper(
    swift_src: &Path,
    entitlements: &Path,
    dest_path: &Path,
) -> VmResult<()> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = Command::new("/usr/bin/swiftc")
        .arg("-O")
        .arg("-framework")
        .arg("Virtualization")
        .arg(swift_src)
        .arg("-o")
        .arg(dest_path)
        .output()
        .map_err(|e| VmError::Launch(format!("failed to invoke swiftc: {e}")))?;
    if !out.status.success() {
        return Err(VmError::Launch(format!(
            "swiftc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(entitlements)
        .arg(dest_path)
        .output()
        .map_err(|e| VmError::Launch(format!("failed to invoke codesign: {e}")))?;
    if !sign.status.success() {
        return Err(VmError::Launch(format!(
            "codesign failed:\n{}",
            String::from_utf8_lossy(&sign.stderr)
        )));
    }
    Ok(())
}

/// Compile-time helper stub on non-macOS targets.
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn _macos_vf_unused() {}
