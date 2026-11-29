//! `vessel-worker`: Ultra-lightweight, permanently kernel-confined disposable micro-exec worker.
//!
//! Spawned pristine by `WarmWorkerPool`:
//! 1. Permanently enters OS kernel confinement (macOS hardened Seatbelt / Linux
//!    Landlock+Seccomp+NS / Windows Job Object) ONCE before reading any tenant input.
//! 2. Prints `VESSEL_WORKER_READY` to confirm fail-closed confinement is active.
//! 3. In `--one-shot` mode (default for Pristine Disposable Warm Pool), executes
//!    EXACTLY ONE `WorkerExecRequest` and exits immediately so zero state can ever
//!    leak across sandbox leases!

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vessel_policy::SandboxPolicy;
use vessel_runtime::{WorkerExecRequest, WorkerExecResponse};
use vessel_sys::process::wait_with_limits;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_worker_help() {
    println!(
        r#"vessel-worker {VERSION} - Internal permanently kernel-confined disposable micro-exec worker

USAGE:
  vessel-worker --workspace <DIR> --tmp <DIR> [--policy-stdin | --policy-json <JSON>] [--one-shot]

OPTIONS:
  --workspace <DIR>         Confined sandbox workspace directory (required)
  --tmp <DIR>               Confined private temp directory (required)
  --policy-stdin            Read serialized SandboxPolicy JSON from line 1 of stdin
  --policy-json <JSON>      Inline serialized SandboxPolicy JSON (defaults to SandboxPolicy::strict)
  --one-shot                Serve exactly one WorkerExecRequest and exit immediately
  -h, --help                Print this help message
  -V, --version             Print version information

NOTE:
  `vessel-worker` is spawned automatically by `vessel` / `WarmWorkerPool` and is not normally
  invoked directly. After entering fail-closed OS kernel confinement, it writes
  `VESSEL_WORKER_READY` to stdout and processes JSONL WorkerExecRequest lines on stdin."#
    );
}

fn worker_next_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> &'a str {
    match args.get(idx + 1) {
        Some(v) if !v.starts_with("--") => v.as_str(),
        Some(v) => {
            eprintln!(
                "vessel-worker error: option '{flag}' requires a value, got flag '{v}' (run `vessel-worker --help`)"
            );
            std::process::exit(2);
        }
        None => {
            eprintln!("vessel-worker error: option '{flag}' requires a value (run `vessel-worker --help`)");
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        print_worker_help();
        return;
    }
    if args.iter().skip(1).any(|a| a == "-V" || a == "--version") {
        println!("vessel-worker {VERSION}");
        return;
    }

    // Put this worker in its own process group immediately so the parent can spawn
    // us via O(1) `posix_spawn`/`vfork` (without `pre_exec` copying 1+ GiB page tables
    // at 500k sandboxes!) while still guaranteeing `killpg(pid)` reaps our entire tree.
    #[cfg(unix)]
    unsafe {
        let _ = libc::setpgid(0, 0);
        // Close any non-CLOEXEC inherited host FDs >= 3 before reading policy or tenant input!
        for fd in 3..4096 {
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
            other => {
                eprintln!(
                    "vessel-worker error: unknown option '{other}' (run `vessel-worker --help`)"
                );
                std::process::exit(2);
            }
        }
    }

    let Some(workspace) = workspace else {
        eprintln!("vessel-worker error: missing required --workspace <DIR> (run `vessel-worker --help`)");
        std::process::exit(2);
    };
    let Some(tmp) = tmp else {
        eprintln!("vessel-worker error: missing required --tmp <DIR> (run `vessel-worker --help`)");
        std::process::exit(2);
    };
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let policy: SandboxPolicy = if policy_stdin {
        let mut line = String::new();
        if let Err(e) = stdin_lock.read_line(&mut line) {
            eprintln!("vessel-worker error: failed to read policy line from stdin: {e}");
            std::process::exit(2);
        }
        match serde_json::from_str(line.trim()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("vessel-worker error: invalid policy JSON on stdin: {e}");
                std::process::exit(2);
            }
        }
    } else {
        match policy_json.as_deref() {
            Some(s) => match serde_json::from_str(s) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("vessel-worker error: invalid --policy-json: {e}");
                    std::process::exit(2);
                }
            },
            None => SandboxPolicy::strict(),
        }
    };

    // Fail-closed: permanently enter OS kernel confinement BEFORE accepting any command!
    if let Err(e) = vessel_sys::confine_current_process(&workspace, &tmp, &policy, &[]) {
        eprintln!("vessel-worker confinement failed: {e}");
        std::process::exit(2);
    }

    // On Linux with private `CLONE_NEWNET` + host Unix egress socket, bridge the private
    // loopback `127.0.0.1:<proxy_port>` to the host `EgressBroker` Unix socket so tools
    // (`typo`, `curl`, `node`, `cargo`) get BOTH $HTTP_PROXY/$VESSEL_HTTPS_GATEWAY AND
    // full private `127.0.0.1:*` test servers with ZERO access to host localhost or internet!
    #[cfg(target_os = "linux")]
    if let (Some(sock_path), Some(port)) = (
        policy.network.proxy_socket_path.clone(),
        policy.network.proxy_port,
    ) {
        if let Err(e) = start_netns_egress_bridge(sock_path, port) {
            eprintln!("vessel-worker netns egress bridge failed: {e}");
            std::process::exit(3);
        }
    }

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if writeln!(out, "VESSEL_WORKER_READY").is_err() || out.flush().is_err() {
        std::process::exit(1);
    }

    let mut raw_line = Vec::with_capacity(1024);
    loop {
        raw_line.clear();
        match stdin_lock.read_until(b'\n', &mut raw_line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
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
        if one_shot {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
fn start_netns_egress_bridge(sock_path: PathBuf, port: u16) -> io::Result<()> {
    use std::net::{Shutdown, TcpListener};
    use std::os::unix::net::UnixStream;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut tcp) = incoming else {
                continue;
            };
            let sp = sock_path.clone();
            std::thread::spawn(move || {
                let Ok(mut unix) = UnixStream::connect(&sp) else {
                    return;
                };
                let (Ok(mut tcp_r), Ok(mut unix_w)) = (tcp.try_clone(), unix.try_clone()) else {
                    return;
                };
                let t = std::thread::spawn(move || {
                    let _ = io::copy(&mut tcp_r, &mut unix_w);
                    let _ = unix_w.shutdown(Shutdown::Write);
                });
                let _ = io::copy(&mut unix, &mut tcp);
                let _ = tcp.shutdown(Shutdown::Write);
                let _ = t.join();
            });
        }
    });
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
        match vessel_vfs::normalize_vpath(&req.rel_cwd) {
            Ok(norm) if norm.is_empty() => workspace.clone(),
            Ok(norm) => {
                let cand = workspace.join(norm);
                // Reject workspace symlinks pointing outside `workspace`!
                if let (Ok(canon_ws), Ok(canon_cand)) =
                    (std::fs::canonicalize(workspace), std::fs::canonicalize(&cand))
                    && !canon_cand.starts_with(&canon_ws)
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

    let res = wait_with_limits(
        child,
        Duration::from_millis(req.timeout_ms),
        req.max_output_bytes,
        req.strip_ansi,
        started,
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
        (rlim.rlim_cur as i32).clamp(1024, 65_536)
    } else {
        4096
    };
    highest.saturating_add(256).min(rlim_cap).max(1024)
}
