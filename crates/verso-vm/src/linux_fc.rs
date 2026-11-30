//! Linux Firecracker (+ optional `jailer`) MicroVM host launcher.
//!
//! Zero external HTTP crates: talks directly to Firecracker's Unix domain API
//! socket (`PUT /machine-config`, `/boot-source`, `/drives/rootfs`, `/vsock`,
//! `/actions`) using `std::os::unix::net::UnixStream`.
//!
//! Firecracker guest-initiated vsock UDS convention:
//! - Configure `PUT /vsock` with `{"guest_cid": 3, "uds_path": "<run_dir>/v.sock"}`.
//! - Host binds Unix listeners at `<run_dir>/v.sock_5000` (control/workspace) and
//!   optionally `<run_dir>/v.sock_5001` (egress relay) BEFORE starting the VM.
//! - Guest connects to `AF_VSOCK(CID=2, port=5000)` -> Firecracker connects straight
//!   to `<run_dir>/v.sock_5000` with raw stream framing!
//! - Zero `/network-interfaces` configured = hardware-enforced air-gap!

#[cfg(unix)]
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

#[cfg(target_os = "linux")]
use crate::assets::ResolvedVmAssets;
#[cfg(target_os = "linux")]
use crate::egress_relay::VmEgressRelay;
#[cfg(target_os = "linux")]
use crate::protocol::{
    GuestExecMeta, GuestExecRequest, VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, WorkspaceBundle,
    WorkspaceDelta, read_exec_response_bounded, read_ready, read_workspace_delta,
    write_exec_request, write_workspace_bundle,
};
#[cfg(target_os = "linux")]
use crate::{VmError, VmExecSpec, VmResult};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixListener;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Instant;
#[cfg(target_os = "linux")]
use verso_sys::ExecOutput;

/// Send a single HTTP/1.1 `PUT <path>` JSON request over Firecracker's Unix API socket
/// and require a `2xx` status code.
///
/// Parses the HTTP status line and response headers directly (respecting `204 No Content`
/// and `Content-Length`) so keep-alive connections never block waiting for peer EOF.
#[cfg(unix)]
pub fn firecracker_api_put(api_sock: &Path, path: &str, json_body: &str) -> io::Result<()> {
    let mut stream = UnixStream::connect(api_sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = (&mut reader).take(4096).read_line(&mut status_line)?;
    if n == 0 || !status_line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("Firecracker PUT {path}: malformed or empty HTTP status line"),
        ));
    }
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = (&mut reader).take(4096).read_line(&mut line)?;
        if n == 0 {
            break;
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > 16 * 1024 {
            return Err(io::Error::other(format!(
                "Firecracker PUT {path}: response headers exceeded 16 KiB"
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(len) = val.trim().parse::<usize>()
        {
            content_length = Some(len);
        }
    }

    let mut body = Vec::new();
    if code != 204 && code != 304 {
        if let Some(len) = content_length {
            let cap = len.min(64 * 1024);
            let mut buf = vec![0u8; cap];
            if cap > 0 {
                reader.read_exact(&mut buf)?;
                body = buf;
            }
        } else if !(200..300).contains(&code) {
            let _ = (&mut reader).take(64 * 1024).read_to_end(&mut body);
        }
    }

    if !(200..300).contains(&code) {
        return Err(io::Error::other(format!(
            "Firecracker PUT {path} failed ({}): {}",
            status_line.trim(),
            String::from_utf8_lossy(&body)
        )));
    }
    Ok(())
}

/// Host-initiated Firecracker vsock dial helper (`CONNECT <port>\n` -> `OK <host_port>\n`),
/// returning a `BufReader<UnixStream>` so any payload bytes buffered past `\n` are preserved!
#[cfg(unix)]
pub fn firecracker_vsock_connect(
    vsock_uds: &Path,
    guest_port: u32,
    timeout: Duration,
) -> io::Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(vsock_uds)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    writeln!(stream, "CONNECT {guest_port}")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = (&mut reader).take(128).read_line(&mut line)?;
    if n == 0 || !line.ends_with('\n') || !line.starts_with("OK ") {
        return Err(io::Error::other(format!(
            "Firecracker vsock CONNECT {guest_port} rejected: '{}'",
            line.trim()
        )));
    }
    Ok(reader)
}

#[cfg(target_os = "linux")]
struct FcRunDirGuard(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for FcRunDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn create_private_fc_run_dir() -> io::Result<FcRunDirGuard> {
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        let rc = unsafe { libc::getentropy(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let run_dir = PathBuf::from(format!("/tmp/vfc-{hex}"));
        match fs::DirBuilder::new().mode(0o700).create(&run_dir) {
            Ok(()) => {
                fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
                return Ok(FcRunDirGuard(run_dir));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique private Firecracker runtime directory",
    ))
}

#[cfg(target_os = "linux")]
struct FcGuard {
    child: Child,
}

#[cfg(target_os = "linux")]
impl Drop for FcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
fn wait_for_socket(path: &Path, child: &mut Child, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() && UnixStream::connect(path).is_ok() {
            return Ok(());
        }
        if let Ok(Some(st)) = child.try_wait() {
            return Err(io::Error::other(format!(
                "firecracker exited prematurely with status {st}"
            )));
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Firecracker API socket '{}' did not appear", path.display()),
    ))
}

#[cfg(target_os = "linux")]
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
                        "firecracker exited prematurely with status {st}"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for Firecracker guest vsock connection",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Execute one single-use disposable Linux microVM via Firecracker (`/dev/kvm`).
#[cfg(target_os = "linux")]
pub fn run_firecracker_microvm(
    assets: &ResolvedVmAssets,
    scratch_root: &Path,
    bundle: &WorkspaceBundle,
    spec: &VmExecSpec,
) -> VmResult<(ExecOutput, WorkspaceDelta)> {
    if assets.firecracker_jailer.is_some()
        || std::env::var("VERSO_FIRECRACKER_JAILER")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    {
        return Err(VmError::Unavailable(
            "VERSO_FIRECRACKER_JAILER is set, but jailer wrapping is not yet implemented; unset VERSO_FIRECRACKER_JAILER to launch firecracker directly"
                .into(),
        ));
    }

    let fc_bin = assets.firecracker_bin.as_ref().ok_or_else(|| {
        VmError::Unavailable(
            "`firecracker` binary not found in PATH or VERSO_FIRECRACKER_BIN".into(),
        )
    })?;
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

    let _ = scratch_root;
    let run_dir_guard = create_private_fc_run_dir()?;
    let run_dir = run_dir_guard.0.clone();

    let api_sock = run_dir.join("api.sock");
    let vsock_base = run_dir.join("v.sock");
    let ctrl_sock = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_CONTROL_PORT));
    let ctrl_listener = UnixListener::bind(&ctrl_sock)?;
    fs::set_permissions(&ctrl_sock, fs::Permissions::from_mode(0o600))?;

    let _egress_relay = if let Some(ref target) = spec.egress_target {
        let esock = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_EGRESS_PORT));
        Some(VmEgressRelay::start(esock, target.clone())?)
    } else {
        None
    };

    let mut cmd = Command::new(fc_bin);
    // Modern Firecracker (>= 1.x) enables full seccomp filtering by default without `--seccomp-level`.
    cmd.arg("--api-sock")
        .arg(&api_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setpgid(0, 0);
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| VmError::Launch(format!("failed to spawn firecracker: {e}")))?;
    let fc_pid = child.id();
    let stderr_pipe = child.stderr.take();
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(32 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut guard = FcGuard { child };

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
                if fc_pid > 0 {
                    unsafe {
                        let _ = libc::kill(fc_pid as libc::pid_t, libc::SIGKILL);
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
        wait_for_socket(&api_sock, &mut guard.child, Duration::from_secs(5))?;

        let mem_mib = spec.policy.limits.max_memory_mib.clamp(128, 4096);
        let machine_cfg = serde_json::json!({
            "vcpu_count": 2,
            "mem_size_mib": mem_mib,
            "smt": false
        });
        firecracker_api_put(&api_sock, "/machine-config", &machine_cfg.to_string())?;

        let boot_args = if assets.initrd.is_some() {
            "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init quiet"
        } else {
            "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/init quiet"
        };
        let mut boot_src = serde_json::json!({
            "kernel_image_path": assets.kernel.display().to_string(),
            "boot_args": boot_args
        });
        if let Some(ref initrd) = assets.initrd {
            boot_src["initrd_path"] = serde_json::json!(initrd.display().to_string());
        }
        firecracker_api_put(&api_sock, "/boot-source", &boot_src.to_string())?;

        if let Some(ref rootfs) = assets.rootfs {
            let drive = serde_json::json!({
                "drive_id": "rootfs",
                "path_on_host": rootfs.display().to_string(),
                "is_root_device": true,
                "is_read_only": true
            });
            firecracker_api_put(&api_sock, "/drives/rootfs", &drive.to_string())?;
        }

        let vsock = serde_json::json!({
            "guest_cid": 3,
            "uds_path": vsock_base.display().to_string()
        });
        firecracker_api_put(&api_sock, "/vsock", &vsock.to_string())?;

        // Hardware-enforced air-gap: NEVER configure `/network-interfaces`!
        firecracker_api_put(&api_sock, "/actions", r#"{"action_type":"InstanceStart"}"#)?;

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
    drop(guard);
    drop(_egress_relay);
    drop(run_dir_guard);
    let fc_stderr = stderr_thread.join().unwrap_or_default();

    if timed_out_host.load(Ordering::Acquire) {
        return Ok((
            ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr: b"verso firecracker host watchdog killed timed-out VM\n".to_vec(),
                duration_us: spec.policy.limits.timeout_ms.saturating_mul(1000),
                truncated: false,
            },
            WorkspaceDelta::default(),
        ));
    }

    result.map_err(|e| {
        if fc_stderr.trim().is_empty() {
            e
        } else {
            VmError::Launch(format!(
                "{e}\n--- firecracker stderr ---\n{}",
                fc_stderr.trim()
            ))
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn firecracker_api_put_and_vsock_connect_preserve_buffered_bytes() {
        let dir = std::env::temp_dir().join(format!("verso-fc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Test Firecracker HTTP/1.1 PUT client against mock Unix API socket
        let api_sock = dir.join("api.sock");
        let listener = UnixListener::bind(&api_sock).unwrap();
        let t1 = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let n = s.read(&mut req).unwrap();
            let text = String::from_utf8_lossy(&req[..n]);
            assert!(text.starts_with("PUT /machine-config HTTP/1.1\r\n"));
            assert!(text.contains("\"vcpu_count\":2"));
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        });
        firecracker_api_put(&api_sock, "/machine-config", r#"{"vcpu_count":2}"#).unwrap();
        t1.join().unwrap();

        // 2. Test Firecracker vsock CONNECT preserves trailing payload bytes past `\n`!
        let vsock = dir.join("v.sock");
        let vlistener = UnixListener::bind(&vsock).unwrap();
        let t2 = thread::spawn(move || {
            let (mut s, _) = vlistener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert_eq!(line, "CONNECT 5000\n");
            s.write_all(b"OK 1073741824\nPAYLOAD_AFTER_NL").unwrap();
        });
        let mut reader = firecracker_vsock_connect(&vsock, 5000, Duration::from_secs(2)).unwrap();
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "PAYLOAD_AFTER_NL");
        t2.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn firecracker_api_put_does_not_hang_on_keep_alive_204() {
        use std::sync::{Arc, Condvar, Mutex};
        let dir = std::env::temp_dir().join(format!("verso-fc-ka-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let api_sock = dir.join("api.sock");
        let listener = UnixListener::bind(&api_sock).unwrap();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let rel_bg = Arc::clone(&release);
        let t = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).unwrap();
            // Send 204 No Content and DELIBERATELY keep the connection open until test signals!
            s.write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n")
                .unwrap();
            s.flush().unwrap();
            let (lock, cv) = &*rel_bg;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = cv.wait(done).unwrap();
            }
        });

        // Must return immediately without waiting for peer EOF!
        firecracker_api_put(&api_sock, "/actions", r#"{"action_type":"InstanceStart"}"#).unwrap();

        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
