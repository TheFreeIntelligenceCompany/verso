//! `verso-worker`: Ultra-lightweight, permanently kernel-confined disposable micro-exec worker.
//!
//! Spawned pristine by `WarmWorkerPool`:
//! 1. Permanently enters OS kernel confinement (macOS hardened Seatbelt / Linux
//!    Landlock+Seccomp+NS / Windows Job Object) ONCE before reading any tenant input.
//! 2. Prints `VERSO_WORKER_READY` to confirm fail-closed confinement is active.
//! 3. In `--one-shot` mode (default for Pristine Disposable Warm Pool), executes
//!    EXACTLY ONE `WorkerExecRequest` and exits immediately so zero state can ever
//!    leak across sandbox leases!

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use verso_policy::SandboxPolicy;
use verso_runtime::{WorkerExecRequest, WorkerExecResponse};
use verso_sys::process::{ProcessWatchdogLimits, wait_with_limits_streaming};
use verso_sys::{StreamKind, StreamSink};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_POLICY_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKER_LINE_BYTES: usize = 32 * 1024 * 1024;

fn expand_equals_args(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    for arg in raw {
        if arg.starts_with("--")
            && let Some((flag, val)) = arg.split_once('=')
        {
            out.push(flag.to_string());
            out.push(val.to_string());
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn read_line_capped<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<bool> {
    out.clear();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(!out.is_empty());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("worker stdin line exceeded {max_bytes} byte limit"),
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(true);
        }
        let n = buf.len();
        if out.len().saturating_add(n) > max_bytes {
            // Drain through newline or EOF so stream remains framed
            reader.consume(n);
            loop {
                let rest = reader.fill_buf()?;
                if rest.is_empty() {
                    break;
                }
                if let Some(pos) = rest.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let m = rest.len();
                reader.consume(m);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("worker stdin line exceeded {max_bytes} byte limit"),
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(n);
    }
}

fn print_worker_help() {
    println!(
        r#"verso-worker {VERSION} - Internal permanently kernel-confined disposable micro-exec worker

USAGE:
  verso-worker --workspace <DIR> --tmp <DIR> [--policy-stdin | --policy-json <JSON>] [--one-shot]
               [--overlay-lower <DIR> --overlay-upper <DIR> --overlay-work <DIR>]

OPTIONS:
  --workspace <DIR>         Confined sandbox workspace directory (required)
  --tmp <DIR>               Confined private temp directory (required)
  --policy-stdin            Read serialized SandboxPolicy JSON from line 1 of stdin
  --policy-json <JSON>      Inline serialized SandboxPolicy JSON (defaults to SandboxPolicy::strict)
  --one-shot                Serve exactly one WorkerExecRequest and exit immediately
  --overlay-lower <DIR>     (Linux) Lower read-only directory for private userns OverlayFS mount
  --overlay-upper <DIR>     (Linux) Upper writable directory for private userns OverlayFS mount
  --overlay-work <DIR>      (Linux) Work directory for private userns OverlayFS mount
  -h, --help                Print this help message
  -V, --version             Print version information

NOTE:
  `verso-worker` is spawned automatically by `verso` / `WarmWorkerPool` and is not normally
  invoked directly. After entering fail-closed OS kernel confinement, it writes
  `VERSO_WORKER_READY` to stdout and processes JSONL WorkerExecRequest lines on stdin."#
    );
}

fn worker_next_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> &'a str {
    match args.get(idx + 1) {
        Some(v) if !v.starts_with("--") && v != "-h" && v != "-V" => v.as_str(),
        Some(v) => {
            eprintln!(
                "verso-worker error: option '{flag}' requires a value, got flag '{v}' (run `verso-worker --help`)"
            );
            std::process::exit(2);
        }
        None => {
            eprintln!(
                "verso-worker error: option '{flag}' requires a value (run `verso-worker --help`)"
            );
            std::process::exit(2);
        }
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let args = expand_equals_args(&raw_args);
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        print_worker_help();
        return;
    }
    if args.iter().skip(1).any(|a| a == "-V" || a == "--version") {
        println!("verso-worker {VERSION}");
        return;
    }

    // Put this worker in its own process group immediately so the parent can spawn
    // us via O(1) `posix_spawn`/`vfork` (without `pre_exec` copying 1+ GiB page tables
    // at 500k sandboxes!) while still guaranteeing `killpg(pid)` reaps our entire tree.
    #[cfg(unix)]
    unsafe {
        let _ = libc::setpgid(0, 0);
        // Close any non-CLOEXEC inherited host FDs >= 3 before reading policy or tenant input!
        let max_fd = compute_max_fd_to_scan();
        for fd in 3..=max_fd {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::close(fd);
            }
        }
    }

    let mut workspace: Option<PathBuf> = None;
    let mut tmp: Option<PathBuf> = None;
    let mut policy_json: Option<String> = None;
    let mut policy_stdin = false;
    let mut one_shot = false;
    let mut overlay_lower: Option<PathBuf> = None;
    let mut overlay_upper: Option<PathBuf> = None;
    let mut overlay_work: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => {
                workspace = Some(PathBuf::from(worker_next_arg(&args, i, "--workspace")));
                i += 2;
            }
            "--tmp" => {
                tmp = Some(PathBuf::from(worker_next_arg(&args, i, "--tmp")));
                i += 2;
            }
            "--policy-json" => {
                policy_json = Some(worker_next_arg(&args, i, "--policy-json").to_string());
                i += 2;
            }
            "--policy-stdin" => {
                policy_stdin = true;
                i += 1;
            }
            "--one-shot" => {
                one_shot = true;
                i += 1;
            }
            "--overlay-lower" => {
                overlay_lower = Some(PathBuf::from(worker_next_arg(&args, i, "--overlay-lower")));
                i += 2;
            }
            "--overlay-upper" => {
                overlay_upper = Some(PathBuf::from(worker_next_arg(&args, i, "--overlay-upper")));
                i += 2;
            }
            "--overlay-work" => {
                overlay_work = Some(PathBuf::from(worker_next_arg(&args, i, "--overlay-work")));
                i += 2;
            }
            other => {
                eprintln!(
                    "verso-worker error: unknown option '{other}' (run `verso-worker --help`)"
                );
                std::process::exit(2);
            }
        }
    }

    let overlay_spec: Option<verso_sys::OverlayMountSpec> = match (
        overlay_lower,
        overlay_upper,
        overlay_work,
    ) {
        (None, None, None) => None,
        (Some(lower_dir), Some(upper_dir), Some(work_dir)) => {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (lower_dir, upper_dir, work_dir);
                eprintln!("verso-worker error: --overlay-* options are only supported on Linux");
                std::process::exit(2);
            }
            #[cfg(target_os = "linux")]
            {
                let Some(ref ws) = workspace else {
                    eprintln!(
                        "verso-worker error: missing required --workspace <DIR> (run `verso-worker --help`)"
                    );
                    std::process::exit(2);
                };
                Some(verso_sys::OverlayMountSpec {
                    lower_dir,
                    upper_dir,
                    work_dir,
                    merged_dir: ws.clone(),
                })
            }
        }
        _ => {
            eprintln!(
                "verso-worker error: --overlay-lower, --overlay-upper, and --overlay-work must all be provided together"
            );
            std::process::exit(2);
        }
    };

    if policy_stdin && policy_json.is_some() {
        eprintln!(
            "verso-worker error: --policy-stdin and --policy-json are mutually exclusive (run `verso-worker --help`)"
        );
        std::process::exit(2);
    }

    let Some(workspace) = workspace else {
        eprintln!(
            "verso-worker error: missing required --workspace <DIR> (run `verso-worker --help`)"
        );
        std::process::exit(2);
    };
    let Some(tmp) = tmp else {
        eprintln!("verso-worker error: missing required --tmp <DIR> (run `verso-worker --help`)");
        std::process::exit(2);
    };
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let policy: SandboxPolicy = if policy_stdin {
        let mut raw_policy = Vec::with_capacity(1024);
        match read_line_capped(&mut stdin_lock, MAX_POLICY_LINE_BYTES, &mut raw_policy) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("verso-worker error: EOF before policy line on stdin");
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("verso-worker error: failed to read policy line from stdin: {e}");
                std::process::exit(2);
            }
        }
        let line = match std::str::from_utf8(&raw_policy) {
            Ok(s) => s,
            Err(_) => {
                eprintln!("verso-worker error: invalid UTF-8 in policy line on stdin");
                std::process::exit(2);
            }
        };
        match serde_json::from_str(line.trim()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("verso-worker error: invalid policy JSON on stdin: {e}");
                std::process::exit(2);
            }
        }
    } else {
        match policy_json.as_deref() {
            Some(s) => match serde_json::from_str(s) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("verso-worker error: invalid --policy-json: {e}");
                    std::process::exit(2);
                }
            },
            None => SandboxPolicy::strict(),
        }
    };

    // Fail-closed: permanently enter OS kernel confinement BEFORE accepting any command!
    #[cfg(target_os = "linux")]
    let confine_res = verso_sys::confine_current_process_with_overlay(
        &workspace,
        &tmp,
        &policy,
        &[],
        overlay_spec.as_ref(),
    );
    #[cfg(not(target_os = "linux"))]
    let confine_res = {
        let _ = &overlay_spec;
        verso_sys::confine_current_process(&workspace, &tmp, &policy, &[])
    };
    if let Err(e) = confine_res {
        if let verso_sys::SysError::OverlayMountFailed(ref io_err) = e {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            let _ = writeln!(out, "VERSO_OVERLAY_MOUNT_FAILED: {io_err}");
            let _ = out.flush();
        }
        eprintln!("verso-worker confinement failed: {e}");
        std::process::exit(2);
    }

    // On Linux with private `CLONE_NEWNET` + host Unix egress socket, bridge the private
    // loopback `127.0.0.1:<proxy_port>` to the host `EgressBroker` Unix socket so tools
    // (`typo`, `curl`, `node`, `cargo`) get BOTH $HTTP_PROXY/$VERSO_HTTPS_GATEWAY AND
    // full private `127.0.0.1:*` test servers with ZERO access to host localhost or internet!
    #[cfg(target_os = "linux")]
    if let (Some(sock_path), Some(port)) = (
        policy.network.proxy_socket_path.clone(),
        policy.network.proxy_port,
    ) && let Err(e) = start_netns_egress_bridge(sock_path, port)
    {
        eprintln!("verso-worker netns egress bridge failed: {e}");
        std::process::exit(3);
    }

    // Not locked for the whole loop: a streaming request writes its chunks from other threads.
    let mut out = io::stdout();
    if writeln!(out, "VERSO_WORKER_READY").is_err() || out.flush().is_err() {
        std::process::exit(1);
    }

    let mut raw_line = Vec::with_capacity(1024);
    loop {
        match read_line_capped(&mut stdin_lock, MAX_WORKER_LINE_BYTES, &mut raw_line) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => {
                let resp = WorkerExecResponse {
                    exit_code: -1,
                    timed_out: false,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_us: 0,
                    truncated: false,
                    error: Some(e.to_string()),
                };
                if let Ok(json) = serde_json::to_string(&resp) {
                    let _ = writeln!(out, "{json}");
                    let _ = out.flush();
                }
                if one_shot {
                    break;
                }
                continue;
            }
        }
        let line = match std::str::from_utf8(&raw_line) {
            Ok(s) => s,
            Err(_) => {
                let resp = WorkerExecResponse {
                    exit_code: -1,
                    timed_out: false,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_us: 0,
                    truncated: false,
                    error: Some("invalid UTF-8 on worker stdin".into()),
                };
                if let Ok(json) = serde_json::to_string(&resp) {
                    let _ = writeln!(out, "{json}");
                    let _ = out.flush();
                }
                if one_shot {
                    break;
                }
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<WorkerExecRequest>(trimmed) {
            Ok(req) => run_request(&workspace, req),
            Err(e) => WorkerExecResponse {
                exit_code: -1,
                timed_out: false,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_us: 0,
                truncated: false,
                error: Some(format!("bad request: {e}")),
            },
        };
        if let Ok(json) = serde_json::to_string(&resp) {
            let _ = writeln!(out, "{json}");
            let _ = out.flush();
        }
        if raw_line.capacity() > 64 * 1024 {
            raw_line = Vec::with_capacity(1024);
        }
        if one_shot {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
fn start_netns_egress_bridge(sock_path: PathBuf, port: u16) -> io::Result<()> {
    use std::net::{Shutdown, TcpListener};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    const MAX_BRIDGE_CONNS: usize = 32;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("verso-netns-bridge".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut tcp) = incoming else {
                    continue;
                };
                if active.fetch_add(1, Ordering::AcqRel) >= MAX_BRIDGE_CONNS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    drop(tcp);
                    continue;
                }
                let _ = tcp.set_nodelay(true);
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(35)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(35)));
                let sp = sock_path.clone();
                let act = Arc::clone(&active);
                if std::thread::Builder::new()
                    .spawn(move || {
                        struct ConnGuard(Arc<AtomicUsize>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _g = ConnGuard(act);
                        let Ok(mut unix) = UnixStream::connect(&sp) else {
                            return;
                        };
                        let _ = unix.set_read_timeout(Some(Duration::from_secs(35)));
                        let _ = unix.set_write_timeout(Some(Duration::from_secs(35)));
                        let (Ok(mut tcp_r), Ok(mut unix_w)) = (tcp.try_clone(), unix.try_clone())
                        else {
                            return;
                        };
                        let Ok(t) = std::thread::Builder::new().spawn(move || {
                            let _ = io::copy(&mut tcp_r, &mut unix_w);
                            let _ = unix_w.shutdown(Shutdown::Write);
                        }) else {
                            return;
                        };
                        let _ = io::copy(&mut unix, &mut tcp);
                        let _ = tcp.shutdown(Shutdown::Write);
                        let _ = t.join();
                    })
                    .is_err()
                {
                    active.fetch_sub(1, Ordering::AcqRel);
                }
            }
        })?;
    Ok(())
}

fn run_request(workspace: &PathBuf, req: WorkerExecRequest) -> WorkerExecResponse {
    let started = Instant::now();
    let cwd = if req.rel_cwd.is_empty() {
        workspace.clone()
    } else {
        if req.rel_cwd.starts_with('/') {
            return WorkerExecResponse {
                exit_code: -1,
                timed_out: false,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_us: started.elapsed().as_micros() as u64,
                truncated: false,
                error: Some(format!(
                    "invalid rel_cwd '{}': must be relative to workspace",
                    req.rel_cwd
                )),
            };
        }
        match verso_vfs::normalize_vpath(&req.rel_cwd) {
            Ok(norm) if norm.is_empty() => workspace.clone(),
            Ok(norm) => {
                let cand = workspace.join(norm);
                // Reject workspace symlinks pointing outside `workspace`!
                if let (Ok(canon_ws), Ok(canon_cand)) = (
                    std::fs::canonicalize(workspace),
                    std::fs::canonicalize(&cand),
                ) && !canon_cand.starts_with(&canon_ws)
                {
                    return WorkerExecResponse {
                        exit_code: -1,
                        timed_out: false,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        duration_us: started.elapsed().as_micros() as u64,
                        truncated: false,
                        error: Some(format!(
                            "invalid rel_cwd '{}': resolves outside workspace",
                            req.rel_cwd
                        )),
                    };
                }
                cand
            }
            Err(e) => {
                return WorkerExecResponse {
                    exit_code: -1,
                    timed_out: false,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    duration_us: started.elapsed().as_micros() as u64,
                    truncated: false,
                    error: Some(format!("invalid rel_cwd: {e}")),
                };
            }
        }
    };

    let mut cmd = Command::new(&req.program);
    cmd.args(&req.args)
        .current_dir(&cwd)
        .env_clear()
        .envs(&req.env)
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
        let max_fd = compute_max_fd_to_scan();
        unsafe {
            cmd.pre_exec(move || {
                // Keep child in worker's own process group so host `killpg(worker_pid, SIGKILL)`
                // reaps BOTH worker AND every descendant atomically! On Linux, also bind
                // PR_SET_PDEATHSIG(SIGKILL) so even `kill -9 $PPID` kills the child instantly.
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                }
                for fd in 3..=max_fd {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                        let _ = libc::close(fd);
                    }
                }
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return WorkerExecResponse {
                exit_code: 127,
                timed_out: false,
                stdout: Vec::new(),
                stderr: format!("spawn failed: {e}\n").into_bytes(),
                duration_us: started.elapsed().as_micros() as u64,
                truncated: false,
                error: None,
            };
        }
    };

    let stdin_writer = if let Some(ref input) = req.stdin
        && let Some(mut pipe) = child.stdin.take()
    {
        let data = input.clone();
        Some(std::thread::spawn(move || {
            let _ = pipe.write_all(&data);
            drop(pipe);
        }))
    } else {
        None
    };

    let on_output = req.stream.then(|| {
        StreamSink(std::sync::Arc::new(|kind, bytes| {
            let tag = match kind {
                StreamKind::Stdout => 1,
                StreamKind::Stderr => 2,
            };
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{tag} {}", verso_policy::base64::encode(bytes));
            let _ = out.flush();
        }))
    });
    let res = wait_with_limits_streaming(
        child,
        Duration::from_millis(req.timeout_ms),
        req.max_output_bytes,
        req.strip_ansi,
        started,
        ProcessWatchdogLimits::default(),
        on_output,
        || {},
    );
    if let Some(t) = stdin_writer {
        let _ = t.join();
    }

    match res {
        Ok(o) => WorkerExecResponse {
            exit_code: o.exit_code,
            timed_out: o.timed_out,
            stdout: o.stdout,
            stderr: o.stderr,
            duration_us: o.duration_us,
            truncated: o.truncated,
            error: None,
        },
        Err(e) => WorkerExecResponse {
            exit_code: -1,
            timed_out: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration_us: started.elapsed().as_micros() as u64,
            truncated: false,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(unix)]
fn compute_max_fd_to_scan() -> i32 {
    let mut highest: i32 = 1024;
    let fd_dir = if cfg!(target_os = "macos") {
        "/dev/fd"
    } else {
        "/proc/self/fd"
    };
    if let Ok(entries) = std::fs::read_dir(fd_dir) {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str()
                && let Ok(fd) = s.parse::<i32>()
                && fd > highest
            {
                highest = fd;
            }
        }
    }
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    let rlim_cap = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
        rlim.rlim_cur.clamp(1024, 65_536) as i32
    } else {
        4096
    };
    highest.saturating_add(256).min(rlim_cap).max(1024)
}
