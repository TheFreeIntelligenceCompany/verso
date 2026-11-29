//! Minimal static Linux PID 1 guest agent (`verso-guest-init`) for Verso MicroVMs.
//!
//! Responsibilities:
//! 1. When running as PID 1 inside a Linux microVM: mounts `/proc`, `/sys`, `/dev`,
//!    `/tmp` (`tmpfs`), and `/workspace` (`tmpfs`), brings up private loopback `lo`,
//!    and installs a `SIGCHLD` zombie reaper (`waitpid(-1, WNOHANG)`).
//! 2. Connects to the host over `AF_VSOCK` (`CID = 2`, port `5000`) — or a Unix socket
//!    when invoked with `--unix-control <path>` for local host-side unit testing!
//! 3. Receives `SyncIn` workspace files/dirs into `/workspace` and records a SHA-256 +
//!    masked-mode (`0o777`) pre-exec baseline (including empty dirs).
//! 4. Optionally launches an in-guest `127.0.0.1:<ephemeral>` TCP -> `AF_VSOCK(2, 5001)`
//!    relay for authorized `EgressBroker` traffic (zero guest NIC!).
//! 5. Runs the requested command with `RLIMIT_*`, timeout, bounded output capture,
//!    terminates all descendants before diffing, computes an exact SHA-256 + mode diff
//!    (skipping symlinks/FIFOs), streams `ExecResp + SyncOut`, and halts cleanly.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use verso_sys::ExecOutput;
use verso_sys::process::wait_with_limits;
#[cfg(target_os = "linux")]
use verso_vm::protocol::{VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, VSOCK_HOST_CID};
use verso_vm::protocol::{
    GuestExecRequest, GuestReady, MAX_SYNC_ENTRIES, MAX_SYNC_TOTAL_BYTES, MAX_VM_FILE_BYTES,
    SyncDirEntry, SyncFileEntry, WorkspaceBundle, WorkspaceDelta, read_exec_request,
    read_workspace_bundle, write_error, write_exec_response, write_ready, write_workspace_delta,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    is_dir: bool,
    mode: u32,
    sha256: [u8; 32],
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut unix_control: Option<PathBuf> = None;
    let mut unix_egress: Option<PathBuf> = None;
    let mut workspace_dir = PathBuf::from("/workspace");
    let mut tmp_dir = PathBuf::from("/tmp");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--unix-control" if i + 1 < args.len() => {
                unix_control = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--unix-egress" if i + 1 < args.len() => {
                unix_egress = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--workspace" if i + 1 < args.len() => {
                workspace_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--tmp" if i + 1 < args.len() => {
                tmp_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }

    let is_pid1 = std::process::id() == 1;
    if is_pid1 {
        #[cfg(target_os = "linux")]
        bootstrap_linux_pid1();
    }

    let _ = fs::create_dir_all(&workspace_dir);
    let _ = fs::create_dir_all(&tmp_dir);

    let res = if let Some(ref ctrl_sock) = unix_control {
        run_unix_session(ctrl_sock, unix_egress.as_deref(), &workspace_dir, &tmp_dir)
    } else {
        #[cfg(target_os = "linux")]
        {
            run_vsock_session(&workspace_dir, &tmp_dir)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK guest mode is Linux-only (pass --unix-control for local testing)",
            ))
        }
    };

    if let Err(e) = res {
        let _ = writeln!(io::stderr(), "verso-guest-init error: {e}");
    }

    if is_pid1 {
        #[cfg(target_os = "linux")]
        power_off_linux();
    }
}

#[cfg(unix)]
fn run_unix_session(
    ctrl_sock: &Path,
    egress_sock: Option<&Path>,
    workspace_dir: &Path,
    tmp_dir: &Path,
) -> io::Result<()> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(ctrl_sock)?;
    handle_session(&mut stream, workspace_dir, tmp_dir, move || {
        egress_sock.map(|p| {
            let p = p.to_path_buf();
            Box::new(move || -> io::Result<Box<dyn ReadWriteStream>> {
                let s = UnixStream::connect(&p)?;
                Ok(Box::new(s))
            }) as EgressDialer
        })
    })
}

#[cfg(not(unix))]
fn run_unix_session(
    _ctrl_sock: &Path,
    _egress_sock: Option<&Path>,
    _workspace_dir: &Path,
    _tmp_dir: &Path,
) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "unix only"))
}

trait ReadWriteStream: Read + Write + Send + 'static {
    fn try_clone_box(&self) -> io::Result<Box<dyn ReadWriteStream>>;
    fn shutdown_write(&self);
}

#[cfg(unix)]
impl ReadWriteStream for std::os::unix::net::UnixStream {
    fn try_clone_box(&self) -> io::Result<Box<dyn ReadWriteStream>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

type EgressDialer = Box<dyn Fn() -> io::Result<Box<dyn ReadWriteStream>> + Send + Sync>;

#[cfg(target_os = "linux")]
struct VsockStream {
    fd: std::os::unix::io::OwnedFd,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    fn connect(cid: u32, port: u32) -> io::Result<Self> {
        use std::os::unix::io::FromRawFd;
        const AF_VSOCK: libc::c_int = 40;
        #[repr(C)]
        struct SockAddrVm {
            svm_family: libc::sa_family_t,
            svm_reserved1: u16,
            svm_port: u32,
            svm_cid: u32,
            svm_flags: u8,
            svm_zero: [u8; 3],
        }
        let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) };
        let addr = SockAddrVm {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        };
        let rc = unsafe {
            libc::connect(
                std::os::unix::io::AsRawFd::as_raw_fd(&owned),
                &addr as *const SockAddrVm as *const libc::sockaddr,
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd: owned })
    }
}

#[cfg(target_os = "linux")]
impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg(target_os = "linux")]
impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl ReadWriteStream for VsockStream {
    fn try_clone_box(&self) -> io::Result<Box<dyn ReadWriteStream>> {
        Ok(Box::new(Self {
            fd: self.fd.try_clone()?,
        }))
    }
    fn shutdown_write(&self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR);
        }
    }
}

#[cfg(target_os = "linux")]
fn run_vsock_session(workspace_dir: &Path, tmp_dir: &Path) -> io::Result<()> {
    // Retry connecting to host port 5000 while host finishes attaching listener
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match VsockStream::connect(VSOCK_HOST_CID, VSOCK_CONTROL_PORT) {
            Ok(s) => break s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    };
    handle_session(&mut stream, workspace_dir, tmp_dir, || {
        Some(Box::new(|| -> io::Result<Box<dyn ReadWriteStream>> {
            Ok(Box::new(VsockStream::connect(
                VSOCK_HOST_CID,
                VSOCK_EGRESS_PORT,
            )?))
        }))
    })
}

fn kernel_release_string() -> String {
    #[cfg(unix)]
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) == 0 {
            return std::ffi::CStr::from_ptr(uts.release.as_ptr())
                .to_string_lossy()
                .into_owned();
        }
    }
    "unknown".to_string()
}

fn handle_session<S, F>(
    stream: &mut S,
    workspace_dir: &Path,
    tmp_dir: &Path,
    make_egress_dialer: F,
) -> io::Result<()>
where
    S: Read + Write,
    F: FnOnce() -> Option<EgressDialer>,
{
    let ready = GuestReady {
        protocol_version: 1,
        arch: std::env::consts::ARCH.to_string(),
        kernel_release: kernel_release_string(),
    };
    write_ready(stream, &ready).map_err(|e| io::Error::other(e.to_string()))?;

    let bundle = match read_workspace_bundle(stream) {
        Ok(b) => b,
        Err(e) => {
            let _ = write_error(stream, &format!("sync-in failed: {e}"));
            return Err(io::Error::other(e.to_string()));
        }
    };

    if let Err(e) = materialize_bundle(workspace_dir, &bundle) {
        let _ = write_error(stream, &format!("materialize failed: {e}"));
        return Err(e);
    }

    let baseline = scan_workspace_stamps(workspace_dir)?;

    let mut req = match read_exec_request(stream) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_error(stream, &format!("exec request failed: {e}"));
            return Err(io::Error::other(e.to_string()));
        }
    };

    // Start optional in-guest loopback proxy forwarding to host vsock port 5001
    let mut _egress_guard: Option<GuestLoopbackRelay> = None;
    if req.meta.enable_egress_relay
        && let Some(dialer) = make_egress_dialer()
        && let Ok(relay) = GuestLoopbackRelay::start(dialer)
    {
        if let Some(host_port) = req.meta.host_broker_port {
            let from = format!("127.0.0.1:{host_port}");
            let to = format!("127.0.0.1:{}", relay.port);
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
                "VERSO_HTTPS_GATEWAY",
                "VERSO_BUS_URL",
            ] {
                if let Some(val) = req.meta.env.get_mut(key) {
                    *val = val.replace(&from, &to);
                }
            }
        }
        _egress_guard = Some(relay);
    }

    // Rewrite HOME and TMPDIR to guest paths
    req.meta
        .env
        .insert("HOME".into(), workspace_dir.display().to_string());
    req.meta
        .env
        .insert("TMPDIR".into(), tmp_dir.display().to_string());

    let out = run_command_in_guest(workspace_dir, &req);

    // Reap & kill any detached descendants before scanning workspace diff
    if std::process::id() == 1 {
        #[cfg(target_os = "linux")]
        terminate_all_guest_descendants();
    }

    drop(_egress_guard);

    match out {
        Ok(exec_out) => {
            let delta = compute_delta(workspace_dir, &baseline)?;
            write_exec_response(stream, &exec_out, None)
                .map_err(|e| io::Error::other(e.to_string()))?;
            write_workspace_delta(stream, &delta)
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(())
        }
        Err(err_msg) => {
            let dummy = ExecOutput {
                exit_code: -1,
                timed_out: false,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_us: 0,
                truncated: false,
            };
            let _ = write_exec_response(stream, &dummy, Some(err_msg.clone()));
            Err(io::Error::other(err_msg))
        }
    }
}

fn materialize_bundle(workspace_dir: &Path, bundle: &WorkspaceBundle) -> io::Result<()> {
    for d in &bundle.dirs {
        let p = workspace_dir.join(&d.path);
        fs::create_dir_all(&p)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(d.mode & 0o777));
        }
    }
    for f in &bundle.files {
        let p = workspace_dir.join(&f.path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, &f.bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(f.mode & 0o777));
        }
    }
    Ok(())
}

fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn scan_workspace_stamps(root: &Path) -> io::Result<BTreeMap<String, FileStamp>> {
    let mut out = BTreeMap::new();
    scan_dir_rec(root, root, &mut out, 0)?;
    Ok(out)
}

fn scan_dir_rec(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, FileStamp>,
    depth: usize,
) -> io::Result<()> {
    if depth > 64 {
        return Ok(());
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for entry in rd.flatten() {
        if out.len() >= MAX_SYNC_ENTRIES {
            break;
        }
        let path = entry.path();
        let Ok(rel_os) = path.strip_prefix(root) else {
            continue;
        };
        let Some(rel) = rel_os.to_str() else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // Skip symlinks, FIFOs, sockets, device nodes
        if meta.file_type().is_symlink() {
            continue;
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = if meta.is_dir() { 0o755 } else { 0o644 };

        if meta.is_dir() {
            out.insert(
                rel.to_string(),
                FileStamp {
                    is_dir: true,
                    mode,
                    sha256: [0u8; 32],
                },
            );
            scan_dir_rec(root, &path, out, depth + 1)?;
        } else if meta.is_file() && (meta.len() as usize) <= MAX_VM_FILE_BYTES {
            if let Ok(bytes) = fs::read(&path) {
                out.insert(
                    rel.to_string(),
                    FileStamp {
                        is_dir: false,
                        mode,
                        sha256: hash_bytes(&bytes),
                    },
                );
            }
        }
    }
    Ok(())
}

fn compute_delta(root: &Path, baseline: &BTreeMap<String, FileStamp>) -> io::Result<WorkspaceDelta> {
    let current = scan_workspace_stamps(root)?;
    let mut delta = WorkspaceDelta::default();
    let mut total_bytes = 0usize;

    // 1. Deleted entries (or type flips)
    for (rel, prev) in baseline {
        match current.get(rel) {
            None => delta.deleted.push(rel.clone()),
            Some(now) if now.is_dir != prev.is_dir => delta.deleted.push(rel.clone()),
            _ => {}
        }
    }

    // 2. Created / modified / chmod'd dirs & files
    for (rel, now) in &current {
        if baseline.get(rel) == Some(now) {
            continue;
        }
        if now.is_dir {
            delta.dirs.push(SyncDirEntry {
                path: rel.clone(),
                mode: now.mode,
            });
        } else {
            let bytes = fs::read(root.join(rel))?;
            if bytes.len() > MAX_VM_FILE_BYTES
                || total_bytes.saturating_add(bytes.len()) > MAX_SYNC_TOTAL_BYTES
            {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    format!("workspace diff exceeds {MAX_SYNC_TOTAL_BYTES} byte budget"),
                ));
            }
            total_bytes += bytes.len();
            delta.files.push(SyncFileEntry {
                path: rel.clone(),
                mode: now.mode,
                bytes,
            });
        }
    }
    Ok(delta)
}

fn run_command_in_guest(workspace_dir: &Path, req: &GuestExecRequest) -> Result<ExecOutput, String> {
    let started = Instant::now();
    let mut cmd = Command::new(&req.meta.program);
    cmd.args(&req.meta.args)
        .current_dir(workspace_dir)
        .env_clear()
        .envs(&req.meta.env)
        .stdin(if req.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let max_cpu = req.meta.max_cpu_secs;
        let max_nofile = req.meta.max_open_files;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    let _ = libc::setpgid(0, 0);
                }
                if max_cpu > 0 {
                    let cpu = libc::rlimit {
                        rlim_cur: max_cpu,
                        rlim_max: max_cpu.saturating_add(5),
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);
                }
                if max_nofile > 0 {
                    let nf = libc::rlimit {
                        rlim_cur: max_nofile,
                        rlim_max: max_nofile,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nf);
                }
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(ExecOutput {
                exit_code: 127,
                timed_out: false,
                stdout: Vec::new(),
                stderr: format!("spawn failed: {e}\n").into_bytes(),
                duration_us: started.elapsed().as_micros() as u64,
                truncated: false,
            });
        }
    };

    let stdin_writer = if let Some(ref input) = req.stdin
        && let Some(mut pipe) = child.stdin.take()
    {
        let data = input.clone();
        Some(thread::spawn(move || {
            let _ = pipe.write_all(&data);
            drop(pipe);
        }))
    } else {
        None
    };

    let out = wait_with_limits(
        child,
        Duration::from_millis(req.meta.timeout_ms),
        req.meta.max_output_bytes,
        req.meta.strip_ansi,
        started,
    )
    .map_err(|e| e.to_string());

    if let Some(t) = stdin_writer {
        let _ = t.join();
    }
    out
}

struct GuestLoopbackRelay {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl GuestLoopbackRelay {
    fn start(dialer: EgressDialer) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let dialer = Arc::new(dialer);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_nodelay(true);
                        let d = Arc::clone(&dialer);
                        thread::spawn(move || {
                            if let Ok(mut up) = d()
                                && let Ok(mut up_write) = up.try_clone_box()
                                && let Ok(mut c_read) = client.try_clone()
                            {
                                let t = thread::spawn(move || {
                                    let _ = io::copy(&mut c_read, &mut up_write);
                                    up_write.shutdown_write();
                                });
                                let _ = io::copy(&mut up, &mut client);
                                let _ = client.shutdown(std::net::Shutdown::Write);
                                let _ = t.join();
                            }
                        });
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for GuestLoopbackRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn bootstrap_linux_pid1() {
    use std::ffi::CString;

    fn do_mount(src: &str, target: &str, fstype: &str, data: Option<&str>) {
        let _ = fs::create_dir_all(target);
        let c_src = CString::new(src).unwrap();
        let c_tgt = CString::new(target).unwrap();
        let c_fs = CString::new(fstype).unwrap();
        let c_data = data.map(|d| CString::new(d).unwrap());
        unsafe {
            let _ = libc::mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ptr(),
                0,
                c_data
                    .as_ref()
                    .map(|c| c.as_ptr() as *const libc::c_void)
                    .unwrap_or(std::ptr::null()),
            );
        }
    }

    do_mount("proc", "/proc", "proc", None);
    do_mount("sysfs", "/sys", "sysfs", None);
    do_mount("devtmpfs", "/dev", "devtmpfs", None);
    do_mount("tmpfs", "/tmp", "tmpfs", Some("mode=1777,size=128m"));
    do_mount("tmpfs", "/workspace", "tmpfs", Some("mode=0755,size=128m"));

    // Bring up private loopback `lo` (`127.0.0.1`)
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock >= 0 {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name[0] = b'l' as libc::c_char;
            ifr.ifr_name[1] = b'o' as libc::c_char;
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
                ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr);
            }
            libc::close(sock);
        }
    }

    // Note: Do NOT install a SIGCHLD `waitpid(-1, WNOHANG)` handler here — it would race
    // with `wait_with_limits` calling `child.try_wait()` on our direct child (returning ECHILD).
    // All orphaned grandchildren are reaped deterministically in `terminate_all_guest_descendants()`
    // immediately after the child exits!

    // If the Linux kernel built virtio/vsock as loadable modules (e.g. Alpine linux-virt),
    // load any pre-ordered `.ko` files from `/lib/modules/vsock/`!
    load_vsock_modules_if_needed();
}

#[cfg(target_os = "linux")]
fn load_vsock_modules_if_needed() {
    const AF_VSOCK: libc::c_int = 40;
    let probe = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if probe >= 0 {
        unsafe { libc::close(probe) };
        return;
    }
    let mod_dir = Path::new("/lib/modules/vsock");
    if let Ok(rd) = fs::read_dir(mod_dir) {
        let mut mods: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ko"))
            .collect();
        mods.sort();
        for m in mods {
            let _ = Command::new("/bin/busybox")
                .arg("insmod")
                .arg(&m)
                .status();
        }
    }
}

#[cfg(target_os = "linux")]
fn terminate_all_guest_descendants() {
    // Signal every process except PID 1 (`kill(-1, SIGKILL)` skips PID 1 on Linux!)
    unsafe {
        let _ = libc::kill(-1, libc::SIGKILL);
        let mut status: libc::c_int = 0;
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if libc::waitpid(-1, &mut status, libc::WNOHANG) <= 0 {
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn power_off_linux() {
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
}
