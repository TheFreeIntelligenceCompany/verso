//! Deadlock-free bounded process output capture, ANSI sanitization, timeout
//! enforcement, and guaranteed process-group tree reaping.

use crate::{ExecOutput, SysError, SysResult};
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

fn read_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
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
fn join_with_timeout(
    handle: thread::JoinHandle<()>,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    let deadline = Instant::now() + grace;
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            detached.store(true, Ordering::Release);
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            let out = std::mem::take(&mut guard.0);
            return (out, true);
        }
        thread::sleep(Duration::from_millis(1));
    }
    let _ = handle.join();
    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
    let out = std::mem::take(&mut guard.0);
    (out, guard.1)
}

/// Kill an entire process group cleanly (`SIGKILL` to `-pgid` on Unix, `child.kill()` fallback).
pub fn kill_process_tree(child: &mut Child) {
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
    wait_with_limits_and_reap(child, timeout, max_output_bytes, strip_ansi, started, || {})
}

/// Wait for a spawned child with bounded stdout/stderr capture, wall-clock timeout,
/// optional ANSI escape stripping, process-group cleanup, and an `on_kill_tree` hook
/// (e.g. Linux cgroup v2 `cgroup.kill`) invoked on exit/timeout/interrupt BEFORE joining
/// stdout/stderr pipe reader threads so even `setsid` grandchildren cannot hold pipes open.
pub fn wait_with_limits_and_reap<F: FnMut()>(
    mut child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    strip_ansi: bool,
    started: Instant,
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
    let out_shared = Arc::clone(&out_buf);
    let err_shared = Arc::clone(&err_buf);
    let out_det = Arc::clone(&out_detached);
    let err_det = Arc::clone(&err_detached);

    let out_handle = thread::spawn(move || {
        if let Some(r) = stdout_pipe {
            read_bounded(r, stdout_cap, out_shared, out_det);
        }
    });
    let err_handle = thread::spawn(move || {
        if let Some(r) = stderr_pipe {
            read_bounded(r, stderr_cap, err_shared, err_det);
        }
    });

    let mut timed_out = false;
    let mut interrupted = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if INTERRUPTED.load(Ordering::Acquire) {
                    interrupted = true;
                    kill_process_tree(&mut child);
                    on_kill_tree();
                    let _ = child.wait();
                    break None;
                }
                if started.elapsed() >= timeout {
                    timed_out = true;
                    kill_process_tree(&mut child);
                    on_kill_tree();
                    let _ = child.wait();
                    break None;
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
                kill_process_tree(&mut child);
                on_kill_tree();
                let _ = child.wait();
                let _ =
                    join_with_timeout(out_handle, out_buf, out_detached, Duration::from_millis(50));
                let _ =
                    join_with_timeout(err_handle, err_buf, err_detached, Duration::from_millis(50));
                return Err(SysError::Io(e));
            }
        }
    };

    #[cfg(unix)]
    {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                let _ = libc::killpg(pid, libc::SIGKILL);
            }
        }
    }
    // Reap any surviving descendants (including `setsid()` grandchildren) BEFORE joining
    // pipe reader threads so stdout/stderr reach EOF immediately.
    on_kill_tree();

    let (raw_stdout, out_trunc) = join_with_timeout(
        out_handle,
        out_buf,
        out_detached,
        Duration::from_millis(150),
    );
    let (raw_stderr, err_trunc) = join_with_timeout(
        err_handle,
        err_buf,
        err_detached,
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
    })
}
