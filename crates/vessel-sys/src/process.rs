//! Deadlock-free bounded process output capture, ANSI sanitization, timeout
//! enforcement, and guaranteed process-group tree reaping.

use crate::{ExecOutput, SysError, SysResult};
use std::io::Read;
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};
use vessel_policy::strip_ansi_escapes;

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let remaining = max_bytes - out.len();
                    let take = n.min(remaining);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Join a pipe-reader thread up to `grace`; prevents an escaped `setsid` grandchild
/// holding stdout/stderr open from hanging the host runtime or leaking a governor permit!
fn join_with_timeout(
    handle: thread::JoinHandle<(Vec<u8>, bool)>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    let deadline = Instant::now() + grace;
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return (Vec::new(), true);
        }
        thread::sleep(Duration::from_millis(1));
    }
    handle.join().unwrap_or_default()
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
    mut child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    strip_ansi: bool,
    started: Instant,
) -> SysResult<ExecOutput> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let half_cap = (max_output_bytes / 2).max(4096);

    let out_handle = thread::spawn(move || {
        stdout_pipe
            .map(|r| read_bounded(r, half_cap))
            .unwrap_or_default()
    });
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, half_cap))
            .unwrap_or_default()
    });

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    kill_process_tree(&mut child);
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
            Err(e) => return Err(SysError::Io(e)),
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

    let (raw_stdout, out_trunc) = join_with_timeout(out_handle, Duration::from_millis(150));
    let (raw_stderr, err_trunc) = join_with_timeout(err_handle, Duration::from_millis(150));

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

    let exit_code = if timed_out {
        124
    } else if let Some(st) = status {
        st.code().unwrap_or_else(|| {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                st.signal().map(|s| 128 + s).unwrap_or(-1)
            }
            #[cfg(not(unix))]
            {
                -1
            }
        })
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
