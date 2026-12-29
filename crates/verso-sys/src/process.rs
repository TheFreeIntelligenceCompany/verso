//! Deadlock-free bounded process output capture, live streaming callbacks,
//! ANSI sanitization, timeout enforcement, macOS `libproc` physical memory /
//! PID-tree watchdog enforcement, and guaranteed process-group tree reaping.

use crate::{ExecOutput, StreamKind, StreamSink, SysError, SysResult};
use std::io::Read;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use verso_policy::strip_ansi_escapes;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Async-signal-safe hook for CLI `SIGINT`/`SIGTERM` handlers to abort active child
/// waits cleanly so `Drop` runs (unmounting NFS and cleaning up scratch dirs).
pub fn request_interrupt() {
    INTERRUPTED.store(true, Ordering::Release);
}

/// Returns `true` if `request_interrupt()` has been triggered.
pub fn is_interrupted() -> bool {
    INTERRUPTED.load(Ordering::Acquire)
}

/// Optional host-side watchdog ceilings enforced while waiting on a confined child tree.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessWatchdogLimits {
    /// Maximum summed physical memory footprint across all processes in the tree (`0` = disabled).
    pub max_memory_bytes: u64,
    /// Maximum live process count across the process tree (`0` = disabled).
    pub max_pids: u64,
}

#[cfg(target_os = "macos")]
mod macos_proc {
    use std::collections::{HashMap, HashSet, VecDeque};

    const PROC_PGRP_ONLY: u32 = 2;
    const PROC_PPID_ONLY: u32 = 6;
    const RUSAGE_INFO_V4: libc::c_int = 4;
    // Verified against macOS SDK `<sys/resource.h>` via clang offsetof():
    // sizeof(struct rusage_info_v4) == 296 (37 * 8),
    // offsetof(ri_phys_footprint) == 72 (u64 index 9),
    // offsetof(ri_proc_start_abstime) == 80 (u64 index 10).
    const RUSAGE_INFO_V4_U64S: usize = 37;
    const RI_PHYS_FOOTPRINT_IDX: usize = 9;
    const RI_PROC_START_ABSTIME_IDX: usize = 10;
    const MAX_TRACKED_PIDS: usize = 8192;

    unsafe extern "C" {
        fn proc_listpids(
            kind: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
        ) -> libc::c_int;
    }

    fn read_pid_rusage(pid: i32) -> Option<(u64, u64)> {
        if pid <= 0 {
            return None;
        }
        let mut raw = [0u64; RUSAGE_INFO_V4_U64S];
        let rc = unsafe {
            proc_pid_rusage(pid, RUSAGE_INFO_V4, raw.as_mut_ptr().cast::<libc::c_void>())
        };
        if rc == 0 {
            Some((raw[RI_PHYS_FOOTPRINT_IDX], raw[RI_PROC_START_ABSTIME_IDX]))
        } else {
            None
        }
    }

    /// Dynamically sized `proc_listpids` query that grows beyond 256 PIDs up to `MAX_TRACKED_PIDS`.
    fn list_pids_raw(kind: u32, typeinfo: u32) -> Vec<i32> {
        let needed_bytes = unsafe { proc_listpids(kind, typeinfo, std::ptr::null_mut(), 0) };
        let initial_cap = if needed_bytes > 0 {
            ((needed_bytes as usize) / std::mem::size_of::<i32>() + 32).clamp(64, MAX_TRACKED_PIDS)
        } else {
            256
        };
        let mut cap = initial_cap;
        loop {
            let mut buf = vec![0i32; cap];
            let bytes = unsafe {
                proc_listpids(
                    kind,
                    typeinfo,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    (buf.len() * std::mem::size_of::<i32>()) as libc::c_int,
                )
            };
            if bytes <= 0 {
                return Vec::new();
            }
            let count = (bytes as usize) / std::mem::size_of::<i32>();
            if count >= cap && cap < MAX_TRACKED_PIDS {
                cap = (cap * 2).min(MAX_TRACKED_PIDS);
                continue;
            }
            buf.truncate(count.min(buf.len()));
            buf.retain(|&p| p > 0);
            return buf;
        }
    }

    /// Persistent macOS descendant tracker that records `(pid -> ri_proc_start_abstime)`
    /// across polling intervals so double-forked / `setsid()` grandchildren whose parent
    /// already exited remain tracked WITHOUT ever signaling a recycled PID!
    #[derive(Default)]
    pub struct TreeTracker {
        known: HashMap<i32, u64>,
    }

    impl TreeTracker {
        pub fn new() -> Self {
            Self {
                known: HashMap::new(),
            }
        }

        /// Refresh tracked descendants of `root_pid` and return `(live_pid_count, total_phys_footprint_bytes)`.
        pub fn sample(&mut self, root_pid: i32) -> (u64, u64) {
            if root_pid <= 0 {
                return (0, 0);
            }
            let mut seen = HashSet::new();
            let mut queue = VecDeque::new();
            seen.insert(root_pid);
            queue.push_back(root_pid);

            for p in list_pids_raw(PROC_PGRP_ONLY, root_pid as u32) {
                if seen.insert(p) {
                    queue.push_back(p);
                }
            }
            // Also seed BFS from any previously observed descendants still alive with matching start_abstime!
            let prev: Vec<(i32, u64)> = self.known.iter().map(|(&p, &t)| (p, t)).collect();
            for (pid, expected_start) in prev {
                if let Some((_, cur_start)) = read_pid_rusage(pid)
                    && cur_start == expected_start
                {
                    if seen.insert(pid) {
                        queue.push_back(pid);
                    }
                } else {
                    self.known.remove(&pid);
                }
            }

            while let Some(parent) = queue.pop_front() {
                if seen.len() >= MAX_TRACKED_PIDS {
                    break;
                }
                for child in list_pids_raw(PROC_PPID_ONLY, parent as u32) {
                    if seen.insert(child) {
                        queue.push_back(child);
                    }
                }
            }

            let mut live_count = 0u64;
            let mut total_bytes = 0u64;
            for pid in seen {
                if let Some((phys, start_t)) = read_pid_rusage(pid) {
                    // If we already recorded this PID with a different start time, skip it (PID recycled)
                    if let Some(&prev_t) = self.known.get(&pid)
                        && prev_t != start_t
                    {
                        self.known.remove(&pid);
                        continue;
                    }
                    if self.known.len() < MAX_TRACKED_PIDS {
                        self.known.insert(pid, start_t);
                    }
                    live_count += 1;
                    total_bytes = total_bytes.saturating_add(phys);
                }
            }
            (live_count, total_bytes)
        }

        /// Repeatedly kill all verified tracked descendants and `root_pid`'s process group
        /// until none remain (up to 5 passes, validating `ri_proc_start_abstime` before every `kill`).
        pub fn kill_all(&mut self, root_pid: i32) {
            if root_pid <= 0 {
                return;
            }
            for _ in 0..5 {
                let (live, _) = self.sample(root_pid);
                unsafe {
                    let _ = libc::killpg(root_pid, libc::SIGKILL);
                }
                let targets: Vec<(i32, u64)> = self.known.iter().map(|(&p, &t)| (p, t)).collect();
                for (pid, expected_start) in targets {
                    if let Some((_, cur_start)) = read_pid_rusage(pid)
                        && cur_start == expected_start
                    {
                        unsafe {
                            let _ = libc::kill(pid, libc::SIGKILL);
                        }
                    } else {
                        self.known.remove(&pid);
                    }
                }
                if live == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    /// One-shot kill for `root_pid`'s process group and current descendant tree.
    pub fn kill_tree(root_pid: i32) {
        let mut tracker = TreeTracker::new();
        tracker.kill_all(root_pid);
    }
}

/// On macOS, stateful process-tree tracker (tracks `(pid, start_abstime)` across polls).
#[cfg(target_os = "macos")]
pub use macos_proc::TreeTracker as MacOsTreeTracker;

/// On macOS, kill every PID in `root_pid`'s process group and descendant tree.
#[cfg(target_os = "macos")]
pub fn kill_macos_tree(root_pid: i32) {
    macos_proc::kill_tree(root_pid);
}

#[allow(clippy::too_many_arguments)]
fn read_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
    stream_kind: StreamKind,
    sink: Option<StreamSink>,
    in_sink: Arc<AtomicBool>,
    strip_ansi_live: bool,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if detached.load(Ordering::Acquire) {
                    // Caller already timed out waiting for an escaped grandchild holding
                    // this pipe open; drain without retaining or allocating memory.
                    continue;
                }
                if let Some(ref cb) = sink {
                    in_sink.store(true, Ordering::Release);
                    if strip_ansi_live {
                        let clean = strip_ansi_escapes(&buf[..n]);
                        if !clean.is_empty() {
                            (cb.0)(stream_kind, &clean);
                        }
                    } else {
                        (cb.0)(stream_kind, &buf[..n]);
                    }
                    in_sink.store(false, Ordering::Release);
                }
                if let Ok(mut guard) = shared.lock() {
                    if detached.load(Ordering::Acquire) {
                        continue;
                    }
                    let (ref mut out, ref mut truncated) = *guard;
                    if out.len() < max_bytes {
                        let remaining = max_bytes - out.len();
                        let take = n.min(remaining);
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            *truncated = true;
                        }
                    } else {
                        *truncated = true;
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Join a pipe-reader thread up to `grace`; prevents an escaped `setsid` grandchild
/// holding stdout/stderr open from hanging the host runtime or leaking a governor permit,
/// while STILL preserving all output captured before the grace deadline!
/// Time spent in the output callback does not count: the reader then waits for a slow
/// consumer, and the end of the output is still in the pipe.
fn join_with_timeout(
    handle: thread::JoinHandle<()>,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
    in_sink: Arc<AtomicBool>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    let mut waited = Duration::ZERO;
    while !handle.is_finished() {
        if waited >= grace {
            detached.store(true, Ordering::Release);
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            let out = std::mem::take(&mut guard.0);
            return (out, true);
        }
        let tick = Instant::now();
        let consuming = in_sink.load(Ordering::Acquire);
        thread::sleep(Duration::from_millis(1));
        if !consuming {
            waited += tick.elapsed();
        }
    }
    let _ = handle.join();
    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
    let out = std::mem::take(&mut guard.0);
    (out, guard.1)
}

/// Kill an entire process group cleanly (`SIGKILL` to `-pgid` on Unix, `libproc` tree
/// sweep on macOS, `child.kill()` fallback).
pub fn kill_process_tree(child: &mut Child) {
    #[cfg(target_os = "macos")]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            macos_proc::kill_tree(pid);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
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
}

/// Wait for a spawned child with bounded stdout/stderr capture, wall-clock timeout,
/// optional ANSI escape stripping, and guaranteed process-group cleanup.
pub fn wait_with_limits(
    child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    strip_ansi: bool,
    started: Instant,
) -> SysResult<ExecOutput> {
    wait_with_limits_streaming(
        child,
        timeout,
        max_output_bytes,
        strip_ansi,
        started,
        ProcessWatchdogLimits::default(),
        None,
        || {},
    )
}

/// Wait for a spawned child with bounded stdout/stderr capture, wall-clock timeout,
/// optional ANSI escape stripping, process-group cleanup, and an `on_kill_tree` hook
/// (e.g. Linux cgroup v2 `cgroup.kill`) invoked on exit/timeout/interrupt BEFORE joining
/// stdout/stderr pipe reader threads so even `setsid` grandchildren cannot hold pipes open.
pub fn wait_with_limits_and_reap<F: FnMut()>(
    child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    strip_ansi: bool,
    started: Instant,
    on_kill_tree: F,
) -> SysResult<ExecOutput> {
    wait_with_limits_streaming(
        child,
        timeout,
        max_output_bytes,
        strip_ansi,
        started,
        ProcessWatchdogLimits::default(),
        None,
        on_kill_tree,
    )
}

/// Full-featured wait loop supporting live streaming callbacks, host-side macOS physical
/// memory & PID-tree watchdog enforcement, wall-clock timeouts, and guaranteed reaping.
#[allow(clippy::too_many_arguments)]
pub fn wait_with_limits_streaming<F: FnMut()>(
    mut child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    strip_ansi: bool,
    started: Instant,
    watchdog: ProcessWatchdogLimits,
    on_output: Option<StreamSink>,
    mut on_kill_tree: F,
) -> SysResult<ExecOutput> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_cap = if max_output_bytes == 1 {
        1
    } else {
        max_output_bytes / 2
    };
    let stderr_cap = max_output_bytes.saturating_sub(stdout_cap);

    let out_buf = Arc::new(Mutex::new((Vec::new(), false)));
    let err_buf = Arc::new(Mutex::new((Vec::new(), false)));
    let out_detached = Arc::new(AtomicBool::new(false));
    let err_detached = Arc::new(AtomicBool::new(false));
    let out_in_sink = Arc::new(AtomicBool::new(false));
    let err_in_sink = Arc::new(AtomicBool::new(false));
    let (out_busy, err_busy) = (Arc::clone(&out_in_sink), Arc::clone(&err_in_sink));
    let out_shared = Arc::clone(&out_buf);
    let err_shared = Arc::clone(&err_buf);
    let out_det = Arc::clone(&out_detached);
    let err_det = Arc::clone(&err_detached);
    let out_sink = on_output.clone();
    let err_sink = on_output;

    let out_handle = thread::spawn(move || {
        if let Some(r) = stdout_pipe {
            read_bounded(
                r,
                stdout_cap,
                out_shared,
                out_det,
                StreamKind::Stdout,
                out_sink,
                out_busy,
                strip_ansi,
            );
        }
    });
    let err_handle = thread::spawn(move || {
        if let Some(r) = stderr_pipe {
            read_bounded(
                r,
                stderr_cap,
                err_shared,
                err_det,
                StreamKind::Stderr,
                err_sink,
                err_busy,
                strip_ansi,
            );
        }
    });

    let mut timed_out = false;
    let mut interrupted = false;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut limit_exceeded: Option<String> = None;
    #[cfg(target_os = "macos")]
    let mut last_watchdog_check = Instant::now();
    #[cfg(target_os = "macos")]
    let mut mac_tracker = macos_proc::TreeTracker::new();
    #[cfg(not(target_os = "macos"))]
    let _ = watchdog;

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if INTERRUPTED.load(Ordering::Acquire) {
                    interrupted = true;
                    #[cfg(target_os = "macos")]
                    mac_tracker.kill_all(child.id() as i32);
                    kill_process_tree(&mut child);
                    on_kill_tree();
                    let _ = child.wait();
                    break None;
                }
                if started.elapsed() >= timeout {
                    timed_out = true;
                    #[cfg(target_os = "macos")]
                    mac_tracker.kill_all(child.id() as i32);
                    kill_process_tree(&mut child);
                    on_kill_tree();
                    let _ = child.wait();
                    break None;
                }
                #[cfg(target_os = "macos")]
                if (watchdog.max_memory_bytes > 0 || watchdog.max_pids > 0)
                    && last_watchdog_check.elapsed() >= Duration::from_millis(10)
                {
                    last_watchdog_check = Instant::now();
                    let root_pid = child.id() as i32;
                    let (live_pids, phys_bytes) = mac_tracker.sample(root_pid);
                    if watchdog.max_pids > 0 && live_pids > watchdog.max_pids {
                        limit_exceeded = Some(format!(
                            "max_pids exceeded ({live_pids} > {})",
                            watchdog.max_pids
                        ));
                        mac_tracker.kill_all(root_pid);
                        kill_process_tree(&mut child);
                        on_kill_tree();
                        let _ = child.wait();
                        break None;
                    }
                    if watchdog.max_memory_bytes > 0 && phys_bytes > watchdog.max_memory_bytes {
                        limit_exceeded = Some(format!(
                            "max_memory exceeded ({} MiB > {} MiB)",
                            phys_bytes / (1024 * 1024),
                            watchdog.max_memory_bytes / (1024 * 1024)
                        ));
                        mac_tracker.kill_all(root_pid);
                        kill_process_tree(&mut child);
                        on_kill_tree();
                        let _ = child.wait();
                        break None;
                    }
                }
                let elapsed = started.elapsed();
                if elapsed < Duration::from_millis(10) {
                    thread::sleep(Duration::from_micros(200));
                } else if elapsed < Duration::from_millis(100) {
                    thread::sleep(Duration::from_millis(1));
                } else {
                    thread::sleep(Duration::from_millis(3));
                }
            }
            Err(e) => {
                #[cfg(target_os = "macos")]
                mac_tracker.kill_all(child.id() as i32);
                kill_process_tree(&mut child);
                on_kill_tree();
                let _ = child.wait();
                let _ = join_with_timeout(
                    out_handle,
                    out_buf,
                    out_detached,
                    out_in_sink,
                    Duration::from_millis(50),
                );
                let _ = join_with_timeout(
                    err_handle,
                    err_buf,
                    err_detached,
                    err_in_sink,
                    Duration::from_millis(50),
                );
                return Err(SysError::Io(e));
            }
        }
    };

    #[cfg(target_os = "macos")]
    mac_tracker.kill_all(child.id() as i32);
    kill_process_tree(&mut child);
    // Reap any surviving descendants (including `setsid()` grandchildren) BEFORE joining
    // pipe reader threads so stdout/stderr reach EOF immediately.
    on_kill_tree();

    let (raw_stdout, out_trunc) = join_with_timeout(
        out_handle,
        out_buf,
        out_detached,
        out_in_sink,
        Duration::from_millis(150),
    );
    let (raw_stderr, err_trunc) = join_with_timeout(
        err_handle,
        err_buf,
        err_detached,
        err_in_sink,
        Duration::from_millis(150),
    );

    let stdout = if strip_ansi {
        strip_ansi_escapes(&raw_stdout)
    } else {
        raw_stdout
    };
    let stderr = if strip_ansi {
        strip_ansi_escapes(&raw_stderr)
    } else {
        raw_stderr
    };

    let exit_code = if interrupted {
        130
    } else if timed_out {
        124
    } else if limit_exceeded.is_some() {
        137
    } else if let Some(st) = status {
        #[cfg(unix)]
        {
            st.code().unwrap_or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                st.signal().map(|s| 128 + s).unwrap_or(-1)
            })
        }
        #[cfg(not(unix))]
        {
            st.code().unwrap_or(-1)
        }
    } else {
        -1
    };

    Ok(ExecOutput {
        exit_code,
        timed_out,
        stdout,
        stderr,
        duration_us: started.elapsed().as_micros() as u64,
        truncated: out_trunc || err_trunc,
        limit_exceeded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_slow_consumer_still_gets_the_end_of_the_output() {
        let started = Instant::now();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "head -c 60000 /dev/zero"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let got = Arc::new(Mutex::new(0usize));
        let seen = Arc::clone(&got);
        let sink = StreamSink(Arc::new(move |_, bytes: &[u8]| {
            let mut n = seen.lock().unwrap();
            if *n == 0 {
                thread::sleep(Duration::from_millis(600));
            }
            *n += bytes.len();
        }));
        let out = wait_with_limits_streaming(
            child,
            Duration::from_secs(20),
            1 << 20,
            false,
            started,
            ProcessWatchdogLimits::default(),
            Some(sink),
            || {},
        )
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(*got.lock().unwrap(), 60_000);
    }
}
