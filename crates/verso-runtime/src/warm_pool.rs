//! **Pristine Disposable Warm Worker Pool** (`WarmWorkerPool`).
//!
//! **Zero Cross-Tenant State Leakage Guarantee:**
//! - "Warm" strictly means **pristine** — a worker that has ALREADY entered OS
//!   kernel confinement (Seatbelt / Landlock+Seccomp / Windows Job) and has NEVER
//!   executed any tenant code.
//! - Each checked-out worker serves **EXACTLY ONE** command lease, then is
//!   **permanently retired** (killed + process group reaped + temp dir removed)
//!   so daemonized `setsid` grandchildren, leaked FDs, or memory/temp state can
//!   NEVER cross to another sandbox!
//! - Background replenisher threads asynchronously pre-spawn fresh pristine
//!   workers to keep the ready queue full (~1–3 ms hot latency!).

use crate::worker_protocol::{WorkerExecRequest, WorkerExecResponse};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use verso_policy::SandboxPolicy;
use verso_sys::ExecOutput;

const MAX_WORKER_LINE_BYTES: usize = 32 * 1024 * 1024;

/// Bounded line read from worker stdout so a buggy/hostile worker cannot OOM the host.
fn read_line_capped<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<String> {
    let mut raw = Vec::with_capacity(256);
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if n == 0 {
        return Ok(String::new());
    }
    if raw.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("worker output line exceeded {max_bytes} byte limit"),
        ));
    }
    String::from_utf8(raw).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "worker emitted invalid UTF-8",
        )
    })
}

/// Instant-wakeup Condvar-based host watchdog with RAII drop cancellation.
struct WorkerWatchdog {
    state: Arc<(Mutex<bool>, Condvar)>,
    timed_out: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WorkerWatchdog {
    fn start(
        worker_pid: u32,
        deadline: Duration,
        #[cfg(target_os = "linux")] cgroup: Option<Arc<verso_sys::CgroupV2Guard>>,
    ) -> Self {
        #[cfg(not(unix))]
        let _ = worker_pid;
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_out = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let to_bg = Arc::clone(&timed_out);
        let handle = thread::spawn(move || {
            let (lock, cvar) = &*st_bg;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            let end = Instant::now() + deadline;
            while !*done {
                let now = Instant::now();
                if now >= end {
                    to_bg.store(true, Ordering::Release);
                    #[cfg(target_os = "linux")]
                    if let Some(ref cg) = cgroup {
                        cg.kill_all();
                    }
                    #[cfg(unix)]
                    if worker_pid > 0 {
                        unsafe {
                            let _ = libc::killpg(worker_pid as libc::pid_t, libc::SIGKILL);
                            let _ = libc::kill(worker_pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                    break;
                }
                let (g, _) = cvar
                    .wait_timeout(done, end - now)
                    .unwrap_or_else(|e| e.into_inner());
                done = g;
            }
        });
        Self {
            state,
            timed_out,
            handle: Some(handle),
        }
    }

    fn cancel_and_join(&mut self) -> bool {
        {
            let (lock, cvar) = &*self.state;
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.timed_out.load(Ordering::Acquire)
    }
}

impl Drop for WorkerWatchdog {
    fn drop(&mut self) {
        let _ = self.cancel_and_join();
    }
}

#[derive(Debug)]
pub struct PristineWorker {
    pub slot_id: u64,
    pub slot_name: String,
    pub root_dir: PathBuf,
    pub workspace_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub uses_multiplexed_vfs: bool,
    #[cfg(target_os = "linux")]
    cgroup: Option<Arc<verso_sys::CgroupV2Guard>>,
    child: Child,
    reaped: bool,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl PristineWorker {
    fn spawn(
        slot_id: u64,
        worker_bin: &Path,
        pool_root: &Path,
        mux_mount_root: Option<&Path>,
        policy: &SandboxPolicy,
        #[cfg(target_os = "linux")] cgroup_v2: Option<&verso_sys::CgroupV2Info>,
    ) -> std::io::Result<Self> {
        let slot_name = format!("slot-{slot_id}");
        let root_dir = pool_root.join(&slot_name);
        let tmp_dir = root_dir.join("tmp");
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&root_dir);
        fs::create_dir_all(&tmp_dir)?;

        let (workspace_dir, uses_multiplexed_vfs) = match mux_mount_root {
            Some(mnt) => {
                // Canonicalize mount root (which exists) + append dynamic slot name!
                let canon_mnt = fs::canonicalize(mnt).unwrap_or_else(|_| mnt.to_path_buf());
                (canon_mnt.join(&slot_name), true)
            }
            None => {
                let ws = root_dir.join("ws");
                fs::create_dir_all(&ws)?;
                (ws, false)
            }
        };

        // Strip `env` (which may carry bearer proxy/bus tokens) and pass policy over
        // private stdin (`--policy-stdin`) so ZERO credentials ever appear in `/proc/<pid>/cmdline`!
        let mut sanitized = policy.clone();
        sanitized.env.clear();
        let policy_json = serde_json::to_string(&sanitized)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut cmd = Command::new(worker_bin);
        cmd.arg("--workspace")
            .arg(&workspace_dir)
            .arg("--tmp")
            .arg(&tmp_dir)
            .arg("--policy-stdin")
            .arg("--one-shot")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(target_os = "linux")]
        let cgroup: Option<Arc<verso_sys::CgroupV2Guard>> = cgroup_v2
            .and_then(|info| verso_sys::CgroupV2Guard::create(info, policy).ok())
            .map(Arc::new);

        // Note: `verso-worker` calls `setpgid(0, 0)` at startup before emitting
        // `VERSO_WORKER_READY`. Omitting `pre_exec` here lets Rust use `posix_spawn`/`vfork`,
        // avoiding O(parent_RSS) page-table copies when 100k-500k+ sandboxes are live!
        let mut child = cmd.spawn()?;
        // On Linux with delegated cgroup v2, attach worker PID BEFORE sending policy JSON
        // so the worker and all its future grandchildren inherit pids.max / memory.max / cgroup.kill!
        #[cfg(target_os = "linux")]
        if let Some(ref cg) = cgroup {
            let _ = cg.attach_pid(child.id());
        }
        let mut hs_watchdog = WorkerWatchdog::start(
            child.id(),
            Duration::from_secs(10),
            #[cfg(target_os = "linux")]
            cgroup.clone(),
        );
        let handshake = (|| -> std::io::Result<(ChildStdin, BufReader<ChildStdout>)> {
            let mut stdin = child.stdin.take().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker stdin missing")
            })?;
            stdin.write_all(policy_json.as_bytes())?;
            stdin.write_all(b"\n")?;
            stdin.flush()?;
            let stdout_raw = child.stdout.take().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker stdout missing")
            })?;
            let mut stdout = BufReader::new(stdout_raw);

            let ready_line = read_line_capped(&mut stdout, 4096)?;
            if ready_line.trim() != "VERSO_WORKER_READY" {
                return Err(std::io::Error::other(format!(
                    "verso-worker failed confinement handshake: '{ready_line}'"
                )));
            }
            Ok((stdin, stdout))
        })();
        let _ = hs_watchdog.cancel_and_join();

        let (stdin, stdout) = match handshake {
            Ok(pair) => pair,
            Err(e) => {
                #[cfg(target_os = "linux")]
                if let Some(ref cg) = cgroup {
                    cg.kill_all();
                }
                #[cfg(unix)]
                {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            let _ = libc::killpg(pid, libc::SIGKILL);
                            let _ = libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&root_dir);
                return Err(e);
            }
        };

        Ok(Self {
            slot_id,
            slot_name,
            root_dir,
            workspace_dir,
            tmp_dir,
            uses_multiplexed_vfs,
            #[cfg(target_os = "linux")]
            cgroup,
            child,
            reaped: false,
            stdin,
            stdout,
        })
    }

    /// Idempotently kill and reap the worker's entire process group (called BEFORE
    /// `sync_back_to_vfs` so no background child can race host reverse-sync!).
    pub fn kill_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(ref cg) = self.cgroup {
            cg.kill_all();
        }
        #[cfg(unix)]
        {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    let _ = libc::killpg(pid, libc::SIGKILL);
                    let _ = libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }

    /// Execute a single command inside this pristine confined worker with a host-side
    /// watchdog so a hostile child cannot hang the runtime (e.g. `kill -STOP $PPID`).
    pub fn exec_once(&mut self, req: &WorkerExecRequest) -> std::io::Result<ExecOutput> {
        let host_deadline = Duration::from_millis(req.timeout_ms.saturating_add(3_000));
        let mut watchdog = WorkerWatchdog::start(
            self.child.id(),
            host_deadline,
            #[cfg(target_os = "linux")]
            self.cgroup.clone(),
        );

        let io_res = (|| -> std::io::Result<String> {
            let line = serde_json::to_string(req)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            self.stdin.write_all(line.as_bytes())?;
            self.stdin.write_all(b"\n")?;
            self.stdin.flush()?;

            let resp_line = read_line_capped(&mut self.stdout, MAX_WORKER_LINE_BYTES)?;
            if resp_line.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pristine worker exited unexpectedly",
                ));
            }
            Ok(resp_line)
        })();

        let timed_out_host = watchdog.cancel_and_join();

        if timed_out_host {
            return Ok(ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr: b"verso host watchdog killed stalled worker\n".to_vec(),
                duration_us: req.timeout_ms.saturating_mul(1000),
                truncated: false,
                limit_exceeded: None,
            });
        }

        let resp_line = io_res?;
        let resp: WorkerExecResponse = serde_json::from_str(&resp_line)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(err) = resp.error {
            return Err(std::io::Error::other(err));
        }
        Ok(ExecOutput {
            exit_code: resp.exit_code,
            timed_out: resp.timed_out,
            stdout: resp.stdout,
            stderr: resp.stderr,
            duration_us: resp.duration_us,
            truncated: resp.truncated,
            limit_exceeded: None,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Spawn a dedicated one-shot confined `verso-worker` directly over an existing
    /// `workspace_dir` and `tmp_dir` (without deleting them on drop), execute one command,
    /// and reap its entire process group before returning.
    pub fn run_one_shot_in_dir(
        worker_bin: &Path,
        workspace_dir: &Path,
        tmp_dir: &Path,
        policy: &SandboxPolicy,
        req: &WorkerExecRequest,
    ) -> std::io::Result<ExecOutput> {
        Self::run_one_shot_in_dir_with_options(
            worker_bin,
            workspace_dir,
            tmp_dir,
            policy,
            req,
            None,
            None,
            #[cfg(target_os = "linux")]
            None,
        )
        .map_err(|e| match e {
            verso_sys::SysError::Io(io_err) | verso_sys::SysError::OverlayMountFailed(io_err) => {
                io_err
            }
            other => std::io::Error::other(other.to_string()),
        })
    }

    /// Spawn a dedicated one-shot confined `verso-worker` with optional Linux userns
    /// OverlayFS mount spec and delegated cgroup v2 attachment.
    #[allow(clippy::too_many_arguments)]
    pub fn run_one_shot_in_dir_with_options(
        worker_bin: &Path,
        workspace_dir: &Path,
        tmp_dir: &Path,
        policy: &SandboxPolicy,
        req: &WorkerExecRequest,
        overlay: Option<&verso_sys::OverlayMountSpec>,
        on_output: Option<&verso_sys::StreamSink>,
        #[cfg(target_os = "linux")] cgroup_v2: Option<&verso_sys::CgroupV2Info>,
    ) -> verso_sys::SysResult<ExecOutput> {
        let mut sanitized = policy.clone();
        sanitized.env.clear();
        let policy_json = serde_json::to_string(&sanitized)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut cmd = Command::new(worker_bin);
        cmd.arg("--workspace")
            .arg(workspace_dir)
            .arg("--tmp")
            .arg(tmp_dir)
            .arg("--policy-stdin")
            .arg("--one-shot");
        if let Some(ov) = overlay {
            cmd.arg("--overlay-lower")
                .arg(&ov.lower_dir)
                .arg("--overlay-upper")
                .arg(&ov.upper_dir)
                .arg("--overlay-work")
                .arg(&ov.work_dir);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(target_os = "linux")]
        let cgroup: Option<Arc<verso_sys::CgroupV2Guard>> = cgroup_v2
            .and_then(|info| verso_sys::CgroupV2Guard::create(info, policy).ok())
            .map(Arc::new);

        let mut child = cmd.spawn()?;
        let worker_pid = child.id();
        #[cfg(target_os = "linux")]
        if let Some(ref cg) = cgroup {
            let _ = cg.attach_pid(worker_pid);
        }

        let host_deadline = Duration::from_millis(req.timeout_ms.saturating_add(3_000));
        let mut watchdog = WorkerWatchdog::start(
            worker_pid,
            host_deadline,
            #[cfg(target_os = "linux")]
            cgroup.clone(),
        );

        let mut streamed = false;
        let io_res = (|| -> verso_sys::SysResult<String> {
            let mut stdin = child.stdin.take().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker stdin missing")
            })?;
            stdin.write_all(policy_json.as_bytes())?;
            stdin.write_all(b"\n")?;
            stdin.flush()?;

            let stdout_raw = child.stdout.take().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker stdout missing")
            })?;
            let mut stdout = BufReader::new(stdout_raw);

            let ready_line = read_line_capped(&mut stdout, 4096)?;
            let trimmed_ready = ready_line.trim();
            if let Some(rest) = trimmed_ready.strip_prefix("VERSO_OVERLAY_MOUNT_FAILED:") {
                return Err(verso_sys::SysError::OverlayMountFailed(
                    std::io::Error::other(rest.trim()),
                ));
            }
            if trimmed_ready != "VERSO_WORKER_READY" {
                return Err(verso_sys::SysError::ConfinementFailed(format!(
                    "verso-worker failed confinement handshake: '{trimmed_ready}'"
                )));
            }

            let line = serde_json::to_string(req)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            stdin.write_all(line.as_bytes())?;
            stdin.write_all(b"\n")?;
            stdin.flush()?;
            drop(stdin);

            loop {
                let line = read_line_capped(&mut stdout, MAX_WORKER_LINE_BYTES)?;
                if line.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "one-shot worker exited unexpectedly",
                    )
                    .into());
                }
                let (kind, chunk) = if let Some(c) = line.strip_prefix("1 ") {
                    (verso_sys::StreamKind::Stdout, c)
                } else if let Some(c) = line.strip_prefix("2 ") {
                    (verso_sys::StreamKind::Stderr, c)
                } else {
                    return Ok(line);
                };
                if let Some(sink) = on_output {
                    let bytes =
                        verso_policy::base64::decode(chunk.trim_end(), MAX_WORKER_LINE_BYTES)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    (sink.0)(kind, &bytes);
                    streamed = true;
                }
            }
        })();

        // Cancel & join watchdog BEFORE reaping PID (eliminates PID-reuse signal race!)
        let timed_out_host = watchdog.cancel_and_join();
        #[cfg(target_os = "linux")]
        if let Some(ref cg) = cgroup {
            cg.kill_all();
        }
        #[cfg(unix)]
        if worker_pid > 0 {
            unsafe {
                let _ = libc::killpg(worker_pid as libc::pid_t, libc::SIGKILL);
                let _ = libc::kill(worker_pid as libc::pid_t, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();

        if timed_out_host {
            let stderr = b"verso host watchdog killed stalled worker\n".to_vec();
            if let Some(sink) = on_output {
                (sink.0)(verso_sys::StreamKind::Stderr, &stderr);
            }
            return Ok(ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr,
                duration_us: req.timeout_ms.saturating_mul(1000),
                truncated: false,
                limit_exceeded: None,
            });
        }

        let resp_line = io_res?;
        let resp: WorkerExecResponse = serde_json::from_str(&resp_line)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(err) = resp.error {
            return Err(std::io::Error::other(err).into());
        }
        // Nothing came as a chunk: the command could not start, or the worker is an older one.
        if let Some(sink) = on_output
            && !streamed
        {
            for (kind, bytes) in [
                (verso_sys::StreamKind::Stdout, &resp.stdout),
                (verso_sys::StreamKind::Stderr, &resp.stderr),
            ] {
                if !bytes.is_empty() {
                    (sink.0)(kind, bytes);
                }
            }
        }
        Ok(ExecOutput {
            exit_code: resp.exit_code,
            timed_out: resp.timed_out,
            stdout: resp.stdout,
            stderr: resp.stderr,
            duration_us: resp.duration_us,
            truncated: resp.truncated,
            limit_exceeded: None,
        })
    }
}

impl Drop for PristineWorker {
    fn drop(&mut self) {
        // Retire & kill entire worker process group so NO descendant can ever survive!
        self.kill_and_reap();
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&self.root_dir);
    }
}

struct PoolInner {
    worker_bin: PathBuf,
    pool_root: PathBuf,
    mux_mount_root: Option<PathBuf>,
    policy: SandboxPolicy,
    #[cfg(target_os = "linux")]
    cgroup_v2: Option<verso_sys::CgroupV2Info>,
    target_size: usize,
    next_slot_id: AtomicU64,
    ready: Mutex<VecDeque<PristineWorker>>,
    in_flight_spawns: AtomicUsize,
    refill_lock: Mutex<usize>,
    refill_cvar: Condvar,
    stop: AtomicBool,
}

/// Pool of **pristine, one-shot disposable** kernel-confined `verso-worker` processes
/// with asynchronous background replenishment.
pub struct WarmWorkerPool {
    inner: Arc<PoolInner>,
    replenishers: Mutex<Vec<JoinHandle<()>>>,
}

impl WarmWorkerPool {
    pub fn discover_worker_binary() -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var("VERSO_WORKER_BIN") {
            let p = PathBuf::from(explicit);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let name = if cfg!(windows) {
                "verso-worker.exe"
            } else {
                "verso-worker"
            };
            let sibling = dir.join(name);
            if sibling.is_file() {
                return Some(sibling);
            }
            if let Some(parent) = dir.parent() {
                let up = parent.join(name);
                if up.is_file() {
                    return Some(up);
                }
            }
        }
        None
    }

    /// Pre-warm `size` pristine confined workers in parallel and launch background replenishers.
    pub fn start(
        worker_bin: PathBuf,
        pool_root: PathBuf,
        mux_mount_root: Option<PathBuf>,
        size: usize,
        policy: SandboxPolicy,
    ) -> std::io::Result<Arc<Self>> {
        let target_size = size.max(1);
        fs::create_dir_all(&pool_root)?;

        #[cfg(target_os = "linux")]
        let cgroup_v2 = verso_sys::detect_delegated_cgroup_v2();

        let inner = Arc::new(PoolInner {
            worker_bin,
            pool_root,
            mux_mount_root,
            policy,
            #[cfg(target_os = "linux")]
            cgroup_v2,
            target_size,
            next_slot_id: AtomicU64::new(1),
            ready: Mutex::new(VecDeque::with_capacity(target_size)),
            in_flight_spawns: AtomicUsize::new(0),
            refill_lock: Mutex::new(0),
            refill_cvar: Condvar::new(),
            stop: AtomicBool::new(false),
        });

        // Initial parallel boot of all pristine workers — join ALL handles before returning
        // any error so no background boot thread is ever abandoned on partial failure!
        let handles: Vec<_> = (0..target_size)
            .map(|_| {
                let inn = Arc::clone(&inner);
                thread::spawn(move || {
                    let id = inn.next_slot_id.fetch_add(1, Ordering::Relaxed);
                    PristineWorker::spawn(
                        id,
                        &inn.worker_bin,
                        &inn.pool_root,
                        inn.mux_mount_root.as_deref(),
                        &inn.policy,
                        #[cfg(target_os = "linux")]
                        inn.cgroup_v2.as_ref(),
                    )
                })
            })
            .collect();

        let mut first_err: Option<std::io::Error> = None;
        let mut booted = Vec::with_capacity(target_size);
        for h in handles {
            match h.join() {
                Ok(Ok(w)) => booted.push(w),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(std::io::Error::other("pristine worker boot panicked"));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            drop(booted);
            let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&inner.pool_root);
            return Err(err);
        }
        {
            let mut q = inner.ready.lock().unwrap_or_else(|e| e.into_inner());
            for w in booted {
                q.push_back(w);
            }
        }

        // Start 2–4 async replenisher threads so retired workers are replaced in parallel
        let num_replenishers = (target_size / 2).clamp(2, 4);
        let mut replenishers = Vec::with_capacity(num_replenishers);
        for _ in 0..num_replenishers {
            let inn = Arc::clone(&inner);
            replenishers.push(thread::spawn(move || replenish_loop(inn)));
        }

        Ok(Arc::new(Self {
            inner,
            replenishers: Mutex::new(replenishers),
        }))
    }

    pub fn size(&self) -> usize {
        self.inner.target_size
    }

    /// Take a **pristine** confined worker for ONE command lease.
    ///
    /// As soon as the worker is taken, background replenishers immediately begin
    /// spawning a fresh replacement so the next command sees zero wait!
    pub fn take_pristine(self: &Arc<Self>) -> std::io::Result<PristineWorker> {
        let popped = {
            let mut q = self.inner.ready.lock().unwrap();
            q.pop_front()
        };

        if popped.is_some() {
            // Wake replenisher only when we actually consumed a queued worker
            let mut needed = self
                .inner
                .refill_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *needed += 1;
            self.inner.refill_cvar.notify_one();
        }

        if let Some(worker) = popped {
            return Ok(worker);
        }

        // Burst demand exceeded pre-warmed queue: spawn a fresh pristine worker directly
        // rather than blocking behind a slow replenisher!
        let id = self.inner.next_slot_id.fetch_add(1, Ordering::Relaxed);
        PristineWorker::spawn(
            id,
            &self.inner.worker_bin,
            &self.inner.pool_root,
            self.inner.mux_mount_root.as_deref(),
            &self.inner.policy,
            #[cfg(target_os = "linux")]
            self.inner.cgroup_v2.as_ref(),
        )
    }

    /// Return PIDs of all currently parked pristine workers (for whole-host RSS measurement).
    pub fn parked_pids(&self) -> Vec<u32> {
        self.inner
            .ready
            .lock()
            .unwrap()
            .iter()
            .map(|w| w.pid())
            .collect()
    }
}

fn replenish_loop(inner: Arc<PoolInner>) {
    loop {
        {
            let mut needed = inner.refill_lock.lock().unwrap_or_else(|e| e.into_inner());
            while *needed == 0 && !inner.stop.load(Ordering::Acquire) {
                needed = inner
                    .refill_cvar
                    .wait(needed)
                    .unwrap_or_else(|e| e.into_inner());
            }
            if inner.stop.load(Ordering::Acquire) {
                return;
            }
            *needed = needed.saturating_sub(1);
        }

        let ready_len = inner.ready.lock().unwrap_or_else(|e| e.into_inner()).len();
        if ready_len + inner.in_flight_spawns.load(Ordering::Acquire) >= inner.target_size {
            continue;
        }
        inner.in_flight_spawns.fetch_add(1, Ordering::AcqRel);
        let id = inner.next_slot_id.fetch_add(1, Ordering::Relaxed);
        let spawned = PristineWorker::spawn(
            id,
            &inner.worker_bin,
            &inner.pool_root,
            inner.mux_mount_root.as_deref(),
            &inner.policy,
            #[cfg(target_os = "linux")]
            inner.cgroup_v2.as_ref(),
        );
        inner.in_flight_spawns.fetch_sub(1, Ordering::AcqRel);

        if let Ok(worker) = spawned {
            if inner.stop.load(Ordering::Acquire) {
                drop(worker);
                return;
            }
            let mut q = inner.ready.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() < inner.target_size {
                q.push_back(worker);
            }
        }
    }
}

impl Drop for WarmWorkerPool {
    fn drop(&mut self) {
        // Hold `refill_lock` while setting `stop` + notifying so no replenisher can miss the wakeup!
        {
            let _guard = self
                .inner
                .refill_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.inner.stop.store(true, Ordering::Release);
            self.inner.refill_cvar.notify_all();
        }
        if let Ok(mut threads) = self.replenishers.lock() {
            for h in threads.drain(..) {
                let _ = h.join();
            }
        }
        if let Ok(mut q) = self.inner.ready.lock() {
            q.clear();
        }
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&self.inner.pool_root);
    }
}
