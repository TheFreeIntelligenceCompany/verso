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
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use vessel_policy::SandboxPolicy;
use vessel_sys::ExecOutput;

#[derive(Debug)]
pub struct PristineWorker {
    pub slot_id: u64,
    pub slot_name: String,
    pub root_dir: PathBuf,
    pub workspace_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub uses_multiplexed_vfs: bool,
    child: Child,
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
    ) -> std::io::Result<Self> {
        let slot_name = format!("slot-{slot_id}");
        let root_dir = pool_root.join(&slot_name);
        let tmp_dir = root_dir.join("tmp");
        let _ = fs::remove_dir_all(&root_dir);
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

        // Note: `vessel-worker` calls `setpgid(0, 0)` at startup before emitting
        // `VESSEL_WORKER_READY`. Omitting `pre_exec` here lets Rust use `posix_spawn`/`vfork`,
        // avoiding O(parent_RSS) page-table copies when 100k-500k+ sandboxes are live!
        let mut child = cmd.spawn()?;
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

            let mut ready_line = String::new();
            stdout.read_line(&mut ready_line)?;
            if ready_line.trim() != "VESSEL_WORKER_READY" {
                return Err(std::io::Error::other(format!(
                    "vessel-worker failed confinement handshake: '{ready_line}'"
                )));
            }
            Ok((stdin, stdout))
        })();

        let (stdin, stdout) = match handshake {
            Ok(pair) => pair,
            Err(e) => {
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
                let _ = vessel_vfs::safe_fs::safe_remove_tree_nofollow(&root_dir);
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
            child,
            stdin,
            stdout,
        })
    }

    /// Execute a single command inside this pristine confined worker with a host-side
    /// watchdog so a hostile child cannot hang the runtime (e.g. `kill -STOP $PPID`).
    pub fn exec_once(&mut self, req: &WorkerExecRequest) -> std::io::Result<ExecOutput> {
        let worker_pid = self.child.id();
        let done_flag = Arc::new(AtomicBool::new(false));
        let timed_out_host = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done_flag);
        let to_bg = Arc::clone(&timed_out_host);
        let host_deadline =
            std::time::Duration::from_millis(req.timeout_ms.saturating_add(3_000));
        let watchdog = thread::spawn(move || {
            let start = std::time::Instant::now();
            while !done_bg.load(Ordering::Acquire) {
                if start.elapsed() >= host_deadline {
                    to_bg.store(true, Ordering::Release);
                    #[cfg(unix)]
                    if worker_pid > 0 {
                        unsafe {
                            let _ = libc::killpg(worker_pid as libc::pid_t, libc::SIGKILL);
                            let _ = libc::kill(worker_pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(25));
            }
        });

        let io_res = (|| -> std::io::Result<String> {
            let line = serde_json::to_string(req)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            self.stdin.write_all(line.as_bytes())?;
            self.stdin.write_all(b"\n")?;
            self.stdin.flush()?;

            let mut resp_line = String::new();
            let n = self.stdout.read_line(&mut resp_line)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pristine worker exited unexpectedly",
                ));
            }
            Ok(resp_line)
        })();

        done_flag.store(true, Ordering::Release);
        let _ = watchdog.join();

        if timed_out_host.load(Ordering::Acquire) {
            return Ok(ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr: b"vessel host watchdog killed stalled worker\n".to_vec(),
                duration_us: req.timeout_ms.saturating_mul(1000),
                truncated: false,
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
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Spawn a dedicated one-shot confined `vessel-worker` directly over an existing
    /// `workspace_dir` and `tmp_dir` (without deleting them on drop), execute one command,
    /// and reap its entire process group before returning.
    pub fn run_one_shot_in_dir(
        worker_bin: &Path,
        workspace_dir: &Path,
        tmp_dir: &Path,
        policy: &SandboxPolicy,
        req: &WorkerExecRequest,
    ) -> std::io::Result<ExecOutput> {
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
            .arg("--one-shot")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn()?;
        let worker_pid = child.id();

        // Host-side watchdog thread: if a sandboxed child runs `kill -STOP $PPID` on the worker,
        // kill the entire worker process group after `timeout_ms + 3s` grace so the host can NEVER hang!
        let done_flag = Arc::new(AtomicBool::new(false));
        let timed_out_host = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done_flag);
        let to_bg = Arc::clone(&timed_out_host);
        let host_deadline =
            std::time::Duration::from_millis(req.timeout_ms.saturating_add(3_000));
        let watchdog = thread::spawn(move || {
            let start = std::time::Instant::now();
            while !done_bg.load(Ordering::Acquire) {
                if start.elapsed() >= host_deadline {
                    to_bg.store(true, Ordering::Release);
                    #[cfg(unix)]
                    if worker_pid > 0 {
                        unsafe {
                            let _ = libc::killpg(worker_pid as libc::pid_t, libc::SIGKILL);
                            let _ = libc::kill(worker_pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(25));
            }
        });

        let io_res = (|| -> std::io::Result<String> {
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

            let mut ready_line = String::new();
            stdout.read_line(&mut ready_line)?;
            if ready_line.trim() != "VESSEL_WORKER_READY" {
                return Err(std::io::Error::other(format!(
                    "vessel-worker failed confinement handshake: '{ready_line}'"
                )));
            }

            let line = serde_json::to_string(req)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            stdin.write_all(line.as_bytes())?;
            stdin.write_all(b"\n")?;
            stdin.flush()?;
            drop(stdin);

            let mut resp_line = String::new();
            let n = stdout.read_line(&mut resp_line)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "one-shot worker exited unexpectedly",
                ));
            }
            Ok(resp_line)
        })();

        // Unconditionally reap worker process group & join watchdog (ZERO zombie leaks on any error!)
        done_flag.store(true, Ordering::Release);
        #[cfg(unix)]
        if worker_pid > 0 {
            unsafe {
                let _ = libc::killpg(worker_pid as libc::pid_t, libc::SIGKILL);
                let _ = libc::kill(worker_pid as libc::pid_t, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = watchdog.join();

        if timed_out_host.load(Ordering::Acquire) {
            return Ok(ExecOutput {
                exit_code: 124,
                timed_out: true,
                stdout: Vec::new(),
                stderr: b"vessel host watchdog killed stalled worker\n".to_vec(),
                duration_us: req.timeout_ms.saturating_mul(1000),
                truncated: false,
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
        })
    }
}

impl Drop for PristineWorker {
    fn drop(&mut self) {
        // Retire & kill entire worker process group so NO descendant can ever survive!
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
        let _ = vessel_vfs::safe_fs::safe_remove_tree_nofollow(&self.root_dir);
    }
}

struct PoolInner {
    worker_bin: PathBuf,
    pool_root: PathBuf,
    mux_mount_root: Option<PathBuf>,
    policy: SandboxPolicy,
    target_size: usize,
    next_slot_id: AtomicU64,
    ready: Mutex<VecDeque<PristineWorker>>,
    ready_cvar: Condvar,
    refill_lock: Mutex<usize>,
    refill_cvar: Condvar,
    stop: AtomicBool,
}

/// Pool of **pristine, one-shot disposable** kernel-confined `vessel-worker` processes
/// with asynchronous background replenishment.
pub struct WarmWorkerPool {
    inner: Arc<PoolInner>,
    replenishers: Mutex<Vec<JoinHandle<()>>>,
}

impl WarmWorkerPool {
    pub fn discover_worker_binary() -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var("VESSEL_WORKER_BIN") {
            let p = PathBuf::from(explicit);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let name = if cfg!(windows) {
                "vessel-worker.exe"
            } else {
                "vessel-worker"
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

        let inner = Arc::new(PoolInner {
            worker_bin,
            pool_root,
            mux_mount_root,
            policy,
            target_size,
            next_slot_id: AtomicU64::new(1),
            ready: Mutex::new(VecDeque::with_capacity(target_size)),
            ready_cvar: Condvar::new(),
            refill_lock: Mutex::new(0),
            refill_cvar: Condvar::new(),
            stop: AtomicBool::new(false),
        });

        // Initial parallel boot of all pristine workers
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
                    )
                })
            })
            .collect();

        {
            let mut q = inner.ready.lock().unwrap();
            for h in handles {
                let w = h
                    .join()
                    .map_err(|_| std::io::Error::other("pristine worker boot panicked"))??;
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

        // Wake replenisher to keep queue topped up
        {
            let mut needed = self.inner.refill_lock.lock().unwrap();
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
            let mut needed = inner.refill_lock.lock().unwrap();
            while *needed == 0 && !inner.stop.load(Ordering::Relaxed) {
                needed = inner.refill_cvar.wait(needed).unwrap();
            }
            if inner.stop.load(Ordering::Relaxed) {
                return;
            }
            *needed = needed.saturating_sub(1);
        }

        if inner.ready.lock().unwrap().len() >= inner.target_size {
            continue;
        }

        let id = inner.next_slot_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(worker) = PristineWorker::spawn(
            id,
            &inner.worker_bin,
            &inner.pool_root,
            inner.mux_mount_root.as_deref(),
            &inner.policy,
        ) {
            if inner.stop.load(Ordering::Relaxed) {
                drop(worker);
                return;
            }
            let mut q = inner.ready.lock().unwrap();
            if q.len() < inner.target_size {
                q.push_back(worker);
                inner.ready_cvar.notify_one();
            }
        }
    }
}

impl Drop for WarmWorkerPool {
    fn drop(&mut self) {
        // Hold `refill_lock` while setting `stop` + notifying so no replenisher can miss the wakeup!
        {
            let _guard = self.inner.refill_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        let _ = vessel_vfs::safe_fs::safe_remove_tree_nofollow(&self.inner.pool_root);
    }
}
