//! Confined long-lived / interactive / opt-in PTY process sessions (`ConfinedSession`).
//!
//! Enables background services (dev servers, language servers, file watchers) and
//! live interactive stdin/stdout or PTY terminal sessions inside a Verso sandbox
//! while preserving full OS kernel confinement, macOS/Linux resource watchdogs,
//! race-free unreaped-PID signaling, non-blocking bounded stdin queuing, O(1)
//! ring-buffer output capture, and clean teardown on `Drop`.

#[cfg(unix)]
use crate::StreamKind;
#[cfg(unix)]
use crate::process::{ProcessWatchdogLimits, kill_process_tree};
use crate::{StreamSink, SysError, SysResult};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Child;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::mpsc::{self, SyncSender, TrySendError};
#[cfg(unix)]
use std::sync::{Condvar, Mutex};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
use verso_policy::SandboxPolicy;
#[cfg(unix)]
use verso_policy::strip_ansi_escapes;

/// Callback invoked once when a confined session exits.
pub type SessionExitCallback = Arc<dyn Fn(&SessionSnapshot) + Send + Sync>;

/// Configuration for spawning a confined interactive or background session.
#[derive(Clone)]
pub struct SessionSpawnSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub workspace_root: PathBuf,
    pub tmp_dir: PathBuf,
    pub policy: SandboxPolicy,
    /// Optional wall-clock lifetime ceiling (`None` = runs until exit, kill, or sandbox drop).
    pub max_duration: Option<Duration>,
    /// Allocate a dedicated host-opened PTY (requires `policy.limits.allow_pty == true`, Unix only).
    pub pty: bool,
    /// Initial PTY rows (when `pty == true`, clamped to `1..=512`).
    pub rows: u16,
    /// Initial PTY cols (when `pty == true`, clamped to `1..=512`).
    pub cols: u16,
    /// Optional live output callback invoked as stdout/stderr/PTY bytes arrive.
    pub on_output: Option<StreamSink>,
    /// Optional callback invoked once when the session exits.
    pub on_exit: Option<SessionExitCallback>,
}

/// Snapshot of a session's current state and bounded output tail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub pid: u32,
    pub running: bool,
    pub pty: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub limit_exceeded: Option<String>,
    pub duration_us: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

#[cfg(unix)]
#[derive(Default)]
struct SessionSharedState {
    running: bool,
    exit_code: Option<i32>,
    timed_out: bool,
    limit_exceeded: Option<String>,
    duration_us: u64,
    stdout: VecDeque<u8>,
    stderr: VecDeque<u8>,
    truncated: bool,
}

#[cfg(unix)]
enum StdinCmd {
    Data(Vec<u8>),
    Eof,
}

#[cfg(unix)]
const STDIN_QUEUE_CAP: usize = 256;

/// A live, kernel-confined long-running process inside a sandbox.
///
/// Signals and kills are strictly serialized against process reaping (`unreaped`),
/// guaranteeing a finished/reaped PID can NEVER be signaled after OS PID reuse.
pub struct ConfinedSession {
    #[cfg(unix)]
    pid: u32,
    #[cfg(unix)]
    pty: bool,
    #[cfg(unix)]
    started: Instant,
    #[cfg(unix)]
    stdin_tx: Mutex<Option<SyncSender<StdinCmd>>>,
    #[cfg(unix)]
    pty_resize_fd: Mutex<Option<std::os::unix::io::OwnedFd>>,
    #[cfg(unix)]
    state: Arc<(Mutex<SessionSharedState>, Condvar)>,
    #[cfg(unix)]
    unreaped: Arc<Mutex<bool>>,
    #[cfg(unix)]
    stop_flag: Arc<AtomicBool>,
    #[cfg(unix)]
    monitor_handle: Mutex<Option<JoinHandle<()>>>,
    #[cfg(not(unix))]
    _unsupported: (),
}

#[cfg(unix)]
struct PtyPair {
    master_fd: std::os::unix::io::OwnedFd,
    slave_fd: std::os::unix::io::OwnedFd,
    slave_path: PathBuf,
}

#[cfg(unix)]
fn open_pty_pair(rows: u16, cols: u16) -> SysResult<PtyPair> {
    use std::ffi::CStr;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }
    let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };

    if unsafe { libc::grantpt(master_fd.as_raw_fd()) } != 0
        || unsafe { libc::unlockpt(master_fd.as_raw_fd()) } != 0
    {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }

    let slave_path = {
        let _guard = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ptr = unsafe { libc::ptsname(master_fd.as_raw_fd()) };
        if ptr.is_null() {
            return Err(SysError::Io(std::io::Error::last_os_error()));
        }
        let s = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        PathBuf::from(s)
    };

    let c_slave = std::ffi::CString::new(slave_path.as_os_str().as_encoded_bytes())
        .map_err(|_| SysError::ConfinementFailed("nul byte in PTY slave path".into()))?;
    let slave_raw = unsafe {
        libc::open(
            c_slave.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    let ws = libc::winsize {
        ws_row: rows.clamp(1, 512),
        ws_col: cols.clamp(1, 512),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
    }

    Ok(PtyPair {
        master_fd,
        slave_fd,
        slave_path,
    })
}

/// O(1)-amortized ring-buffer append so high-frequency tiny writes never burn O(N) CPU.
#[cfg(unix)]
fn append_capped_ring(buf: &mut VecDeque<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    if cap == 0 {
        *truncated = true;
        return;
    }
    if chunk.len() >= cap {
        *truncated = true;
        buf.clear();
        buf.extend(&chunk[chunk.len() - cap..]);
        return;
    }
    let excess = (buf.len() + chunk.len()).saturating_sub(cap);
    if excess > 0 {
        *truncated = true;
        buf.drain(..excess);
    }
    buf.extend(chunk);
}

#[cfg(unix)]
fn ring_to_vec(buf: &VecDeque<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    let (a, b) = buf.as_slices();
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

#[cfg(unix)]
fn read_session_stream<R: Read>(
    mut reader: R,
    kind: StreamKind,
    cap: usize,
    strip_ansi: bool,
    sink: Option<StreamSink>,
    state: Arc<(Mutex<SessionSharedState>, Condvar)>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice: std::borrow::Cow<'_, [u8]> = if strip_ansi {
                    std::borrow::Cow::Owned(strip_ansi_escapes(&buf[..n]))
                } else {
                    std::borrow::Cow::Borrowed(&buf[..n])
                };
                if slice.is_empty() {
                    continue;
                }
                if let Some(ref cb) = sink {
                    (cb.0)(kind, &slice);
                }
                let mut guard = state.0.lock().unwrap_or_else(|e| e.into_inner());
                let st = &mut *guard;
                let trunc = &mut st.truncated;
                match kind {
                    StreamKind::Stdout => append_capped_ring(&mut st.stdout, &slice, cap, trunc),
                    StreamKind::Stderr => append_capped_ring(&mut st.stderr, &slice, cap, trunc),
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
enum StdinTarget {
    Pipe(std::process::ChildStdin),
    PtyMaster(std::fs::File),
}

#[cfg(unix)]
fn spawn_stdin_writer_thread(mut target: StdinTarget) -> SyncSender<StdinCmd> {
    let (tx, rx) = mpsc::sync_channel::<StdinCmd>(STDIN_QUEUE_CAP);
    thread::spawn(move || {
        for cmd in rx {
            match cmd {
                StdinCmd::Data(bytes) => {
                    let res = match &mut target {
                        StdinTarget::Pipe(p) => p.write_all(&bytes).and_then(|_| p.flush()),
                        StdinTarget::PtyMaster(m) => m.write_all(&bytes).and_then(|_| m.flush()),
                    };
                    if res.is_err() {
                        break;
                    }
                }
                StdinCmd::Eof => match &mut target {
                    StdinTarget::Pipe(_) => {
                        // Breaking drops `ChildStdin`, sending immediate EOF on the pipe.
                        break;
                    }
                    StdinTarget::PtyMaster(m) => {
                        let _ = m.write_all(&[0x04]);
                        let _ = m.flush();
                    }
                },
            }
        }
    });
    tx
}

impl ConfinedSession {
    /// Spawn a new kernel-confined interactive or background session.
    ///
    /// Fails closed on Windows until AppContainer + Job Object session spawning is implemented.
    pub fn spawn(spec: SessionSpawnSpec) -> SysResult<Self> {
        #[cfg(not(unix))]
        {
            let _ = spec;
            Err(SysError::ConfinementFailed(
                "long-lived sessions are not yet supported on Windows (use bash/exec for AppContainer+JobObject confined execution)".into(),
            ))
        }

        #[cfg(unix)]
        {
            spec.policy
                .validate()
                .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

            if spec.pty && !spec.policy.limits.allow_pty {
                return Err(SysError::ConfinementFailed(
                    "PTY session requested, but policy.limits.allow_pty is false (opt-in required)"
                        .into(),
                ));
            }

            let started = Instant::now();
            let max_output = spec.policy.limits.max_output_bytes;
            let strip_ansi = spec.policy.limits.strip_ansi_output;
            let watchdog = ProcessWatchdogLimits {
                max_memory_bytes: spec
                    .policy
                    .limits
                    .max_memory_mib
                    .saturating_mul(1024 * 1024),
                max_pids: spec.policy.limits.max_pids,
            };

            let pty_pair = if spec.pty {
                Some(open_pty_pair(spec.rows, spec.cols)?)
            } else {
                None
            };

            #[cfg(target_os = "macos")]
            let (mut child, cgroup_guard): (Child, Option<()>) = {
                use std::os::unix::io::AsRawFd;
                let c = crate::macos::spawn_confined_child(
                    &spec.program,
                    &spec.args,
                    &spec.cwd,
                    &spec.workspace_root,
                    &spec.tmp_dir,
                    &spec.policy,
                    pty_pair.as_ref().map(|p| p.slave_path.as_path()),
                    pty_pair.as_ref().map(|p| p.slave_fd.as_raw_fd()),
                )?;
                (c, None)
            };

            #[cfg(target_os = "linux")]
            let (mut child, cgroup_guard): (
                Child,
                Option<crate::linux::CgroupV2Guard>,
            ) = {
                use std::os::unix::io::AsRawFd;
                crate::linux::spawn_confined_child(
                    &spec.program,
                    &spec.args,
                    &spec.cwd,
                    &spec.workspace_root,
                    &spec.tmp_dir,
                    &spec.policy,
                    pty_pair.as_ref().map(|p| p.slave_path.as_path()),
                    pty_pair.as_ref().map(|p| p.slave_fd.as_raw_fd()),
                )?
            };

            let pid = child.id();
            let state = Arc::new((
                Mutex::new(SessionSharedState {
                    running: true,
                    ..Default::default()
                }),
                Condvar::new(),
            ));
            let unreaped = Arc::new(Mutex::new(true));
            let stop_flag = Arc::new(AtomicBool::new(false));

            let mut reader_handles: Vec<JoinHandle<()>> = Vec::new();
            let stdout_cap = if max_output == 1 { 1 } else { max_output / 2 };
            let stderr_cap = max_output.saturating_sub(stdout_cap);

            let (stdin_tx, pty_resize_fd) = if let Some(pair) = pty_pair {
                use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
                // Close parent's copy of slave FD immediately so master reads EOF on child exit!
                drop(pair.slave_fd);

                let dup_read =
                    unsafe { libc::fcntl(pair.master_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                let dup_resize =
                    unsafe { libc::fcntl(pair.master_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if dup_read < 0 || dup_resize < 0 {
                    if dup_read >= 0 {
                        unsafe { libc::close(dup_read) };
                    }
                    if dup_resize >= 0 {
                        unsafe { libc::close(dup_resize) };
                    }
                    kill_process_tree(&mut child);
                    let _ = child.wait();
                    return Err(SysError::Io(std::io::Error::last_os_error()));
                }
                let master_reader = unsafe { std::fs::File::from_raw_fd(dup_read) };
                let resize_owned = unsafe { OwnedFd::from_raw_fd(dup_resize) };
                let master_writer = std::fs::File::from(pair.master_fd);

                let st_r = Arc::clone(&state);
                let sink_r = spec.on_output.clone();
                reader_handles.push(thread::spawn(move || {
                    read_session_stream(
                        master_reader,
                        StreamKind::Stdout,
                        max_output,
                        strip_ansi,
                        sink_r,
                        st_r,
                    );
                }));
                let tx = spawn_stdin_writer_thread(StdinTarget::PtyMaster(master_writer));
                (Some(tx), Some(resize_owned))
            } else {
                let tx = child
                    .stdin
                    .take()
                    .map(|p| spawn_stdin_writer_thread(StdinTarget::Pipe(p)));
                if let Some(out) = child.stdout.take() {
                    let st = Arc::clone(&state);
                    let sink = spec.on_output.clone();
                    reader_handles.push(thread::spawn(move || {
                        read_session_stream(
                            out,
                            StreamKind::Stdout,
                            stdout_cap,
                            strip_ansi,
                            sink,
                            st,
                        );
                    }));
                }
                if let Some(err) = child.stderr.take() {
                    let st = Arc::clone(&state);
                    let sink = spec.on_output.clone();
                    reader_handles.push(thread::spawn(move || {
                        read_session_stream(
                            err,
                            StreamKind::Stderr,
                            stderr_cap,
                            strip_ansi,
                            sink,
                            st,
                        );
                    }));
                }
                (tx, None)
            };

            let st_mon = Arc::clone(&state);
            let unreaped_mon = Arc::clone(&unreaped);
            let stop_mon = Arc::clone(&stop_flag);
            let max_duration = spec.max_duration;
            let on_exit = spec.on_exit;
            let pty_flag = spec.pty;
            let monitor = thread::spawn(move || {
                let mut timed_out = false;
                #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
                let mut limit_exceeded: Option<String> = None;
                #[cfg(target_os = "macos")]
                let mut last_watchdog = Instant::now();
                #[cfg(target_os = "macos")]
                let mut mac_tracker = crate::process::MacOsTreeTracker::new();
                #[cfg(not(target_os = "macos"))]
                let _ = watchdog;

                // Helper to kill & reap strictly while holding `unreaped_mon` so no external
                // caller can ever signal a recycled PID!
                let reap_killed = |child: &mut Child,
                                   #[cfg(target_os = "macos")]
                                   tracker: &mut crate::process::MacOsTreeTracker| {
                    let mut alive = unreaped_mon.lock().unwrap_or_else(|e| e.into_inner());
                    if *alive {
                        #[cfg(target_os = "macos")]
                        tracker.kill_all(child.id() as i32);
                        kill_process_tree(child);
                        #[cfg(target_os = "linux")]
                        if let Some(ref cg) = cgroup_guard {
                            cg.kill_all();
                        }
                        let _ = child.wait();
                        *alive = false;
                    }
                };

                let exit_status = loop {
                    if stop_mon.load(Ordering::Acquire) {
                        reap_killed(
                            &mut child,
                            #[cfg(target_os = "macos")]
                            &mut mac_tracker,
                        );
                        break None;
                    }
                    let try_res = {
                        let mut alive = unreaped_mon.lock().unwrap_or_else(|e| e.into_inner());
                        match child.try_wait() {
                            Ok(Some(st)) => {
                                // Clean up any lingering descendants BEFORE marking reaped
                                #[cfg(target_os = "macos")]
                                mac_tracker.kill_all(child.id() as i32);
                                #[cfg(target_os = "linux")]
                                if let Some(ref cg) = cgroup_guard {
                                    cg.kill_all();
                                }
                                *alive = false;
                                Ok(Some(st))
                            }
                            Ok(None) => Ok(None),
                            Err(e) => Err(e),
                        }
                    };
                    match try_res {
                        Ok(Some(st)) => break Some(st),
                        Ok(None) => {
                            if let Some(limit_dur) = max_duration
                                && started.elapsed() >= limit_dur
                            {
                                timed_out = true;
                                reap_killed(
                                    &mut child,
                                    #[cfg(target_os = "macos")]
                                    &mut mac_tracker,
                                );
                                break None;
                            }
                            #[cfg(target_os = "macos")]
                            if (watchdog.max_memory_bytes > 0 || watchdog.max_pids > 0)
                                && last_watchdog.elapsed() >= Duration::from_millis(15)
                            {
                                last_watchdog = Instant::now();
                                let (live_pids, phys_bytes) = mac_tracker.sample(child.id() as i32);
                                if watchdog.max_pids > 0 && live_pids > watchdog.max_pids {
                                    limit_exceeded = Some(format!(
                                        "max_pids exceeded ({live_pids} > {})",
                                        watchdog.max_pids
                                    ));
                                    reap_killed(&mut child, &mut mac_tracker);
                                    break None;
                                }
                                if watchdog.max_memory_bytes > 0
                                    && phys_bytes > watchdog.max_memory_bytes
                                {
                                    limit_exceeded = Some(format!(
                                        "max_memory exceeded ({} MiB > {} MiB)",
                                        phys_bytes / (1024 * 1024),
                                        watchdog.max_memory_bytes / (1024 * 1024)
                                    ));
                                    reap_killed(&mut child, &mut mac_tracker);
                                    break None;
                                }
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            reap_killed(
                                &mut child,
                                #[cfg(target_os = "macos")]
                                &mut mac_tracker,
                            );
                            break None;
                        }
                    }
                };

                #[cfg(target_os = "linux")]
                drop(cgroup_guard);
                #[cfg(not(target_os = "linux"))]
                let _ = cgroup_guard;

                // Drain readers cleanly (bounded grace so an escaped FD can never hang monitor)
                let drain_deadline = Instant::now() + Duration::from_millis(250);
                for h in reader_handles {
                    while !h.is_finished() && Instant::now() < drain_deadline {
                        thread::sleep(Duration::from_millis(2));
                    }
                    if h.is_finished() {
                        let _ = h.join();
                    }
                }

                let exit_code = if timed_out {
                    124
                } else if limit_exceeded.is_some() {
                    137
                } else if let Some(st) = exit_status {
                    st.code().unwrap_or_else(|| {
                        use std::os::unix::process::ExitStatusExt;
                        st.signal().map(|s| 128 + s).unwrap_or(-1)
                    })
                } else {
                    137
                };

                let snap = {
                    let mut g = st_mon.0.lock().unwrap_or_else(|e| e.into_inner());
                    g.running = false;
                    g.exit_code = Some(exit_code);
                    g.timed_out = timed_out;
                    g.limit_exceeded = limit_exceeded;
                    g.duration_us = started.elapsed().as_micros() as u64;
                    SessionSnapshot {
                        pid,
                        running: false,
                        pty: pty_flag,
                        exit_code: g.exit_code,
                        timed_out: g.timed_out,
                        limit_exceeded: g.limit_exceeded.clone(),
                        duration_us: g.duration_us,
                        stdout: ring_to_vec(&g.stdout),
                        stderr: ring_to_vec(&g.stderr),
                        truncated: g.truncated,
                    }
                };
                st_mon.1.notify_all();
                if let Some(cb) = on_exit {
                    cb(&snap);
                }
            });

            Ok(Self {
                pid,
                pty: spec.pty,
                started,
                stdin_tx: Mutex::new(stdin_tx),
                pty_resize_fd: Mutex::new(pty_resize_fd),
                state,
                unreaped,
                stop_flag,
                monitor_handle: Mutex::new(Some(monitor)),
            })
        }
    }

    pub fn pid(&self) -> u32 {
        #[cfg(unix)]
        {
            self.pid
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    pub fn is_pty(&self) -> bool {
        #[cfg(unix)]
        {
            self.pty
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub fn is_running(&self) -> bool {
        #[cfg(unix)]
        {
            self.state
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .running
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Queue raw bytes to the running session's stdin pipe or PTY master without blocking.
    pub fn write_stdin(&self, data: &[u8]) -> SysResult<()> {
        #[cfg(unix)]
        {
            let guard = self.stdin_tx.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref tx) = *guard else {
                return Err(SysError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "session stdin is closed",
                )));
            };
            match tx.try_send(StdinCmd::Data(data.to_vec())) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(_)) => Err(SysError::ConfinementFailed(
                    "session stdin buffer full (process is not reading stdin)".into(),
                )),
                Err(TrySendError::Disconnected(_)) => Err(SysError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "session stdin is closed",
                ))),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = data;
            Err(SysError::ConfinementFailed("unsupported on Windows".into()))
        }
    }

    /// Close stdin (sending EOF to piped processes, or Ctrl-D `0x04` to PTYs).
    pub fn close_stdin(&self) {
        #[cfg(unix)]
        {
            let mut guard = self.stdin_tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref tx) = *guard {
                let _ = tx.try_send(StdinCmd::Eof);
            }
            if !self.pty {
                let _ = guard.take();
            }
        }
    }

    /// Resize a PTY session (`TIOCSWINSZ`). Fails on non-PTY sessions.
    pub fn resize(&self, rows: u16, cols: u16) -> SysResult<()> {
        #[cfg(unix)]
        {
            if !self.pty {
                return Err(SysError::ConfinementFailed(
                    "resize is only valid for PTY sessions".into(),
                ));
            }
            use std::os::unix::io::AsRawFd;
            let guard = self.pty_resize_fd.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref fd) = *guard else {
                return Err(SysError::ConfinementFailed("PTY handle is closed".into()));
            };
            let ws = libc::winsize {
                ws_row: rows.clamp(1, 512),
                ws_col: cols.clamp(1, 512),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
            if rc != 0 {
                return Err(SysError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (rows, cols);
            Err(SysError::ConfinementFailed(
                "PTY resize is only supported on Unix".into(),
            ))
        }
    }

    /// Send a POSIX signal to the session's process group ONLY while unreaped (zero PID-reuse risk).
    pub fn send_signal(&self, sig: i32) -> SysResult<()> {
        #[cfg(unix)]
        {
            if sig == libc::SIGKILL {
                self.kill();
                return Ok(());
            }
            let alive = self.unreaped.lock().unwrap_or_else(|e| e.into_inner());
            if !*alive {
                return Ok(());
            }
            let pid = self.pid as libc::pid_t;
            if pid <= 0 {
                return Ok(());
            }
            let rc = unsafe { libc::killpg(pid, sig) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(SysError::Io(err));
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = sig;
            Ok(())
        }
    }

    /// Return a non-blocking snapshot of the session's status and buffered output.
    pub fn snapshot(&self) -> SessionSnapshot {
        #[cfg(unix)]
        {
            let g = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
            SessionSnapshot {
                pid: self.pid,
                running: g.running,
                pty: self.pty,
                exit_code: g.exit_code,
                timed_out: g.timed_out,
                limit_exceeded: g.limit_exceeded.clone(),
                duration_us: if g.running {
                    self.started.elapsed().as_micros() as u64
                } else {
                    g.duration_us
                },
                stdout: ring_to_vec(&g.stdout),
                stderr: ring_to_vec(&g.stderr),
                truncated: g.truncated,
            }
        }
        #[cfg(not(unix))]
        {
            SessionSnapshot {
                pid: 0,
                running: false,
                pty: false,
                exit_code: None,
                timed_out: false,
                limit_exceeded: None,
                duration_us: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                truncated: false,
            }
        }
    }

    /// Block until the session exits (or until `timeout` elapses), returning its snapshot.
    pub fn wait(&self, timeout: Option<Duration>) -> SessionSnapshot {
        #[cfg(unix)]
        {
            let (lock, cvar) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(dur) = timeout {
                let deadline = Instant::now() + dur;
                while g.running {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let (next_g, res) =
                        cvar.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
                    g = next_g;
                    if res.timed_out() {
                        break;
                    }
                }
            } else {
                while g.running {
                    g = cvar.wait(g).unwrap_or_else(|e| e.into_inner());
                }
            }
            SessionSnapshot {
                pid: self.pid,
                running: g.running,
                pty: self.pty,
                exit_code: g.exit_code,
                timed_out: g.timed_out,
                limit_exceeded: g.limit_exceeded.clone(),
                duration_us: if g.running {
                    self.started.elapsed().as_micros() as u64
                } else {
                    g.duration_us
                },
                stdout: ring_to_vec(&g.stdout),
                stderr: ring_to_vec(&g.stderr),
                truncated: g.truncated,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = timeout;
            self.snapshot()
        }
    }

    /// Force-kill the session and its entire process tree ONLY while unreaped (zero PID-reuse risk),
    /// and join the monitor thread (skipping self-join if called from `on_exit`).
    pub fn kill(&self) {
        #[cfg(unix)]
        {
            self.stop_flag.store(true, Ordering::Release);
            let _ = self
                .stdin_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            {
                let alive = self.unreaped.lock().unwrap_or_else(|e| e.into_inner());
                if *alive {
                    #[cfg(target_os = "macos")]
                    {
                        crate::process::kill_macos_tree(self.pid as i32);
                    }
                    #[cfg(all(unix, not(target_os = "macos")))]
                    {
                        let pid = self.pid as libc::pid_t;
                        if pid > 0 {
                            unsafe {
                                let _ = libc::killpg(pid, libc::SIGKILL);
                                let _ = libc::kill(pid, libc::SIGKILL);
                            }
                        }
                    }
                }
            }
            if let Some(h) = self
                .monitor_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                && h.thread().id() != thread::current().id()
            {
                let _ = h.join();
            }
            let _ = self
                .pty_resize_fd
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
    }
}

impl Drop for ConfinedSession {
    fn drop(&mut self) {
        self.kill();
    }
}
