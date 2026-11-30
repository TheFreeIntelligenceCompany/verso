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
use crate::egress_relay::{EgressTarget, VmEgressRelay};
#[cfg(target_os = "macos")]
use crate::protocol::{WorkspaceBundle, WorkspaceDelta, read_ready};
#[cfg(target_os = "macos")]
use crate::warm_pool::{
    DEFAULT_WARM_VM_BOOT_TIMEOUT, DEFAULT_WARM_VM_VCPUS, WarmMicroVm, WarmVmResources,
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
const EMBEDDED_MACOS_HELPER_SWIFT: &str = include_str!("../helpers/verso-vm-macos.swift");
#[cfg(target_os = "macos")]
const EMBEDDED_MACOS_HELPER_ENTITLEMENTS: &str =
    include_str!("../helpers/verso-vm-macos.entitlements");

#[cfg(target_os = "macos")]
struct RunDirGuard(Option<PathBuf>);

#[cfg(target_os = "macos")]
impl RunDirGuard {
    fn path(&self) -> &Path {
        self.0.as_deref().expect("run dir guard active")
    }

    fn take(&mut self) -> PathBuf {
        self.0.take().expect("run dir guard already taken")
    }
}

#[cfg(target_os = "macos")]
impl Drop for RunDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(target_os = "macos")]
struct TempFileGuard(Option<PathBuf>);

#[cfg(target_os = "macos")]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(&p);
        }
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
                return Ok(RunDirGuard(Some(run_dir)));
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
fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut Child,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "microVM boot cancelled",
            ));
        }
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

/// Boot one pristine Linux microVM via Apple `Virtualization.framework` up to the
/// `TAG_READY` handshake on vsock port 5000, returning a single-use [`WarmMicroVm`].
///
/// The boot-only watchdog is cancelled and joined BEFORE returning so parked VMs
/// never time out while idle. `cancel` is polled every 5 ms so pool shutdown aborts
/// in-flight boots promptly.
#[cfg(target_os = "macos")]
pub(crate) fn boot_macos_microvm(
    assets: &ResolvedVmAssets,
    mem_mib: u64,
    vcpus: u32,
    egress_target: Option<&EgressTarget>,
    boot_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> VmResult<WarmMicroVm> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(VmError::Launch("microVM boot cancelled".into()));
    }

    let helper = assets.macos_helper.as_ref().ok_or_else(|| {
        VmError::Unavailable(
            "macOS helper `verso-vm-macos` not found (run `verso vm init` or `scripts/build-vm-assets.sh`)"
                .into(),
        )
    })?;

    let mem_mib = mem_mib.clamp(128, 4096);
    let vcpus = vcpus.clamp(1, 8);
    let boot_timeout = if boot_timeout.is_zero() {
        DEFAULT_WARM_VM_BOOT_TIMEOUT
    } else {
        boot_timeout
    };

    let mut run_dir_guard = create_private_run_dir()?;
    let run_dir = run_dir_guard.path().to_path_buf();

    let ctrl_sock = run_dir.join("c.sock");
    let ctrl_listener = UnixListener::bind(&ctrl_sock)?;
    fs::set_permissions(&ctrl_sock, fs::Permissions::from_mode(0o600))?;

    // Only start port-5001 egress relay when an authorized egress target is supplied!
    let egress_relay = if let Some(target) = egress_target {
        let esock = run_dir.join("e.sock");
        Some(VmEgressRelay::start(esock, target.clone())?)
    } else {
        None
    };

    let mut cmd = Command::new(helper);
    cmd.arg("--kernel")
        .arg(&assets.kernel)
        .arg("--control-sock")
        .arg(&ctrl_sock)
        .arg("--mem-mib")
        .arg(mem_mib.to_string())
        .arg("--vcpus")
        .arg(vcpus.to_string())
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
    if let Some(ref relay) = egress_relay {
        cmd.arg("--egress-sock").arg(relay.sock_path());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| VmError::Launch(format!("failed to spawn {}: {e}", helper.display())))?;
    let liveness_pipe = child.stdin.take();
    let stderr_pipe = child.stderr.take();
    let helper_pid = child.id();

    // Drain bounded helper stderr (including guest serial console) from boot so serial
    // output can never fill the stderr pipe and deadlock a parked VM.
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(32 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    // Transfer all teardown ownership into `WarmVmResources` immediately so any error
    // during boot cleanly reaps `child`, drops `egress_relay`, and removes `run_dir`.
    let mut resources = WarmVmResources {
        child: Some(child),
        pgid: None,
        pid_ns_pid: None,
        liveness_pipe,
        egress_relay,
        cleanup_dir: Some(run_dir_guard.take()),
        stderr_thread: Some(stderr_thread),
        reaped: false,
    };

    // Boot-only host watchdog covering `spawn -> accept -> TAG_READY`.
    // Cancelled and joined BEFORE parking or reaping `helper_pid`!
    let boot_started = Instant::now();
    let wd_state = Arc::new((Mutex::new(false), Condvar::new()));
    let wd_bg = Arc::clone(&wd_state);
    let wd_timeout = boot_timeout.saturating_add(Duration::from_secs(2));
    let watchdog = thread::spawn(move || {
        let (lock, cvar) = &*wd_bg;
        let deadline = Instant::now() + wd_timeout;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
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

    let boot_res = (|| -> VmResult<(UnixStream, crate::protocol::GuestReady)> {
        let child_ref = resources
            .child
            .as_mut()
            .expect("macos helper child present during boot");
        let mut stream = accept_with_timeout(&ctrl_listener, child_ref, boot_timeout, cancel)?;
        // Drop listening socket immediately so parked VMs don't hold unnecessary FDs.
        drop(ctrl_listener);

        let remaining = boot_timeout
            .saturating_sub(boot_started.elapsed())
            .max(Duration::from_millis(250));
        let _ = stream.set_read_timeout(Some(remaining));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let ready = read_ready(&mut stream)?;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(VmError::Launch("microVM boot cancelled".into()));
        }
        Ok((stream, ready))
    })();

    // Always cancel & join boot watchdog BEFORE parking OR tearing down `resources`!
    {
        let (lock, cvar) = &*wd_state;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cvar.notify_all();
    }
    let _ = watchdog.join();

    match boot_res {
        Ok((stream, ready)) => Ok(WarmMicroVm::new(
            mem_mib,
            vcpus,
            ready,
            stream,
            resources,
            "verso-vm-macos",
        )),
        Err(e) => {
            let helper_stderr = resources.teardown_and_collect_stderr();
            if helper_stderr.trim().is_empty() {
                Err(e)
            } else {
                Err(VmError::Launch(format!(
                    "{e}\n--- verso-vm-macos / guest serial log ---\n{}",
                    helper_stderr.trim()
                )))
            }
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
    let _ = scratch_root;
    let mem_mib = spec.policy.limits.max_memory_mib.clamp(128, 4096);
    let vm = boot_macos_microvm(
        assets,
        mem_mib,
        DEFAULT_WARM_VM_VCPUS,
        spec.egress_target.as_ref(),
        DEFAULT_WARM_VM_BOOT_TIMEOUT,
        None,
    )?;
    vm.exec_once(bundle, spec)
}

/// Compile and ad-hoc sign `verso-vm-macos` into `dest_path` using `/usr/bin/swiftc` + `codesign`.
#[cfg(target_os = "macos")]
pub fn build_and_sign_macos_helper(
    swift_src: &Path,
    entitlements: &Path,
    dest_path: &Path,
) -> VmResult<()> {
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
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

/// Compile and ad-hoc sign the embedded `verso-vm-macos` Swift helper into `dest_path`.
///
/// Uses sources embedded via `include_str!` so `verso vm init` works from any installed
/// binary without needing a local git checkout of `crates/verso-vm/helpers/`.
#[cfg(target_os = "macos")]
pub fn build_and_sign_embedded_macos_helper(dest_path: &Path) -> VmResult<()> {
    let staging = create_private_run_dir()?;
    let swift_src = staging.path().join("verso-vm-macos.swift");
    let entitlements = staging.path().join("verso-vm-macos.entitlements");
    fs::write(&swift_src, EMBEDDED_MACOS_HELPER_SWIFT)?;
    fs::write(&entitlements, EMBEDDED_MACOS_HELPER_ENTITLEMENTS)?;

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut rnd = [0u8; 8];
    let rc = unsafe { libc::getentropy(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len()) };
    if rc != 0 {
        return Err(VmError::Io(io::Error::last_os_error()));
    }
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_dest = parent.join(format!(".verso-vm-macos.tmp-{hex}"));
    let mut tmp_guard = TempFileGuard(Some(tmp_dest.clone()));

    build_and_sign_macos_helper(&swift_src, &entitlements, &tmp_dest)?;
    fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp_dest, dest_path)?;
    tmp_guard.0 = None;
    Ok(())
}

/// Compile-time helper stub on non-macOS targets.
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn _macos_vf_unused() {}
