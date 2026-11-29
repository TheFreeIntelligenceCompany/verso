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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut workspace: Option<PathBuf> = None;
    let mut tmp: Option<PathBuf> = None;
    let mut policy_json: Option<String> = None;
    let mut one_shot = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--tmp" if i + 1 < args.len() => {
                tmp = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--policy-json" if i + 1 < args.len() => {
                policy_json = Some(args[i + 1].clone());
                i += 2;
            }
            "--one-shot" => {
                one_shot = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let workspace = workspace.expect("missing --workspace");
    let tmp = tmp.expect("missing --tmp");
    let policy: SandboxPolicy = policy_json
        .as_deref()
        .map(|s| serde_json::from_str(s).expect("invalid --policy-json"))
        .unwrap_or_else(SandboxPolicy::strict);

    // Fail-closed: permanently enter OS kernel confinement BEFORE accepting any command!
    if let Err(e) = vessel_sys::confine_current_process(&workspace, &tmp, &policy, &[]) {
        eprintln!("vessel-worker confinement failed: {e}");
        std::process::exit(2);
    }

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if writeln!(out, "VESSEL_WORKER_READY").is_err() || out.flush().is_err() {
        std::process::exit(1);
    }

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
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

fn run_request(workspace: &PathBuf, req: WorkerExecRequest) -> WorkerExecResponse {
    let started = Instant::now();
    let cwd = if req.rel_cwd.is_empty() {
        workspace.clone()
    } else {
        workspace.join(&req.rel_cwd)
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
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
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

    if let Some(ref input) = req.stdin
        && let Some(mut pipe) = child.stdin.take()
    {
        let _ = pipe.write_all(input);
    }

    match wait_with_limits(
        child,
        Duration::from_millis(req.timeout_ms),
        req.max_output_bytes,
        req.strip_ansi,
        started,
    ) {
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
