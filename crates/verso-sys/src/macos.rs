//! Hardened macOS Native Kernel Sandbox Backend:
//! - TrustedBSD Seatbelt MAC with **minimal named `mach-lookup` allowlist**
//!   (blocks LaunchServices `open`, pasteboard `pbcopy`/`pbpaste`, Keychain
//!   `SecurityServer`, `tccd`, `iokit-open`, and cross-sandbox signals).
//! - **Chromium-style Precompiled Seatbelt Profile Cache** (`sandbox_compile_string` +
//!   `sandbox_apply` + `sandbox_extension_issue_file` / `sandbox_extension_consume`),
//!   eliminating the ~8–12 ms per-launch SBPL compilation cost (with safe fallback
//!   to `sandbox_init`).
//! - **Apple Silicon E-Core Pinning & I/O Throttling** (`pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND)`
//!   + `setiopolicy_np(IOPOL_THROTTLE)` + `setpriority`) so foreground host UI stays smooth.
//! - Inherited FD closure (`close` ≥ 3) + `setrlimit` guardrails + `setpgid`/`killpg`.

use crate::process::{ProcessWatchdogLimits, wait_with_limits_streaming};
use crate::{ExecOutput, ExecSpec, IsolationBackend, SysError, SysResult};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use verso_policy::{IsolationTier, SandboxPolicy};

// QOS_CLASS_BACKGROUND = 0x09 (pins threads to Apple Silicon E-cores)
const QOS_CLASS_BACKGROUND: libc::c_uint = 0x09;
const IOPOL_TYPE_DISK: libc::c_int = 0;
const IOPOL_SCOPE_PROCESS: libc::c_int = 0;
const IOPOL_THROTTLE: libc::c_int = 3;

unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
    fn sandbox_extension_issue_file(
        ext_class: *const libc::c_char,
        path: *const libc::c_char,
        flags: u32,
    ) -> *mut libc::c_char;
    fn sandbox_extension_consume(token: *const libc::c_char) -> i64;
    fn pthread_set_qos_class_self_np(
        qos_class: libc::c_uint,
        relative_priority: libc::c_int,
    ) -> libc::c_int;
    fn setiopolicy_np(
        iopol_type: libc::c_int,
        scope: libc::c_int,
        policy: libc::c_int,
    ) -> libc::c_int;
}

type CompileStringFn = unsafe extern "C" fn(
    *const libc::c_char,
    *const libc::c_void,
    *mut *mut libc::c_char,
) -> *mut libc::c_void;
type ApplyFn = unsafe extern "C" fn(*mut libc::c_void) -> libc::c_int;
type FreeProfileFn = unsafe extern "C" fn(*mut libc::c_void);

struct LibSandboxApi {
    compile_string: CompileStringFn,
    apply: ApplyFn,
    free_profile: Option<FreeProfileFn>,
}

unsafe impl Send for LibSandboxApi {}
unsafe impl Sync for LibSandboxApi {}

fn libsandbox_api() -> Option<&'static LibSandboxApi> {
    static API: OnceLock<Option<LibSandboxApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let path = CString::new("/usr/lib/libsandbox.1.dylib").ok()?;
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if handle.is_null() {
            return None;
        }
        let s_compile = CString::new("sandbox_compile_string").ok()?;
        let s_apply = CString::new("sandbox_apply").ok()?;
        let s_free = CString::new("sandbox_free_profile").ok()?;
        let p_compile = libc::dlsym(handle, s_compile.as_ptr());
        let p_apply = libc::dlsym(handle, s_apply.as_ptr());
        let p_free = libc::dlsym(handle, s_free.as_ptr());
        if p_compile.is_null() || p_apply.is_null() {
            return None;
        }
        let free_profile = if p_free.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*mut libc::c_void, FreeProfileFn>(
                p_free,
            ))
        };
        Some(LibSandboxApi {
            compile_string: std::mem::transmute::<*mut libc::c_void, CompileStringFn>(p_compile),
            apply: std::mem::transmute::<*mut libc::c_void, ApplyFn>(p_apply),
            free_profile,
        })
    })
    .as_ref()
}

/// Process-wide cache of precompiled Seatbelt bytecode handles (`sandbox_compile_string`).
/// Compiled handles are reused across executions so `sandbox_apply` takes ~0.3 ms.
/// Bounded to 128 entries; once full, returns `None` so callers fall back to `sandbox_init`
/// without leaking handles.
fn compiled_profile_handle(profile: &str) -> Option<usize> {
    static CACHE: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    let api = libsandbox_api()?;
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if let Ok(g) = cache.lock() {
        if let Some(&ptr) = g.get(profile) {
            return Some(ptr);
        }
        if g.len() >= 128 {
            return None;
        }
    }

    let c_prof = CString::new(profile).ok()?;
    let mut err_buf: *mut libc::c_char = std::ptr::null_mut();
    let compiled = unsafe { (api.compile_string)(c_prof.as_ptr(), std::ptr::null(), &mut err_buf) };
    if compiled.is_null() {
        if !err_buf.is_null() {
            unsafe { sandbox_free_error(err_buf) };
        }
        return None;
    }
    let addr = compiled as usize;
    if let Ok(mut g) = cache.lock() {
        if let Some(&existing) = g.get(profile) {
            if let Some(free_fn) = api.free_profile {
                unsafe { free_fn(compiled) };
            }
            return Some(existing);
        }
        if g.len() < 128 {
            g.insert(profile.to_string(), addr);
            return Some(addr);
        }
    }
    // Cache filled while we were compiling: free and fall back to `sandbox_init`
    if let Some(free_fn) = api.free_profile {
        unsafe { free_fn(compiled) };
    }
    None
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    // Avoid probing unborn dynamic NFS slot paths (which would populate negative caches)
    if path.to_string_lossy().starts_with("/private/")
        && let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && parent.exists()
    {
        return fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| path.to_path_buf());
    }
    fs::canonicalize(path).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(cp) = fs::canonicalize(parent)
        {
            return cp.join(name);
        }
        path.to_path_buf()
    })
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Issue a macOS Seatbelt read-write file sandbox extension token for `path`.
fn issue_rw_extension(path: &Path) -> Option<CString> {
    let real = canonical_or_raw(path);
    let ext_class = CString::new("com.apple.app-sandbox.read-write").ok()?;
    let c_path = CString::new(real.as_os_str().as_bytes()).ok()?;
    unsafe {
        let raw = sandbox_extension_issue_file(ext_class.as_ptr(), c_path.as_ptr(), 0);
        if raw.is_null() {
            return None;
        }
        let tok = CStr::from_ptr(raw).to_owned();
        libc::free(raw as *mut libc::c_void);
        Some(tok)
    }
}

/// Generate a hardened default-deny macOS Seatbelt (SBPL) policy profile.
///
/// When `use_extensions` is `true`, workspace/tmp read-write permissions are granted
/// via `(extension "com.apple.app-sandbox.read-write")` so ONE single precompiled
/// Seatbelt bytecode handle can be reused across thousands of distinct workspaces!
pub fn generate_sbpl_profile(
    workspace_root: Option<&Path>,
    tmp_dir: Option<&Path>,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
    use_extensions: bool,
) -> String {
    generate_sbpl_profile_with_pty(
        workspace_root,
        tmp_dir,
        policy,
        extra_rw_paths,
        use_extensions,
        None,
    )
}

/// Generate a hardened default-deny macOS Seatbelt (SBPL) policy profile, optionally
/// granting scoped read/write/ioctl access to a single host-allocated slave PTY device
/// when `policy.limits.allow_pty` is explicitly enabled.
pub fn generate_sbpl_profile_with_pty(
    workspace_root: Option<&Path>,
    tmp_dir: Option<&Path>,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
    use_extensions: bool,
    pty_slave_path: Option<&Path>,
) -> String {
    let mut sb = String::with_capacity(2560);
    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n");

    // Process primitives (strictly same-sandbox signals & process-info; cross-sandbox DENIED!)
    // Blocking `process-info*` for `(target others)` is REQUIRED on macOS XNU to block
    // `sysctl(KERN_PROCARGS2)` / `proc_pidinfo` from scraping host & sibling argv/env/secrets!
    sb.push_str("(allow process-exec)\n");
    sb.push_str("(allow process-fork)\n");
    sb.push_str("(allow signal (target same-sandbox))\n");
    sb.push_str("(deny signal (target others))\n");
    sb.push_str("(deny process-info*)\n");
    sb.push_str("(allow process-info* (target same-sandbox))\n");
    sb.push_str("(deny iokit-open)\n");
    // Minimal safe sysctl-read allowlist: permits hardware/OS/runtime queries needed by
    // dyld/libSystem/Python/Git/Rust/Node while EXPLICITLY BLOCKING `kern.proc*` /
    // `KERN_PROCARGS2` (which would otherwise expose host & sibling process argv/env/secrets!).
    sb.push_str(
        "(allow sysctl-read\n\
           (sysctl-name-prefix \"hw.\")\n\
           (sysctl-name-prefix \"machdep.\")\n\
           (sysctl-name-prefix \"vm.\")\n\
           (sysctl-name-prefix \"user.\")\n\
           (sysctl-name-prefix \"kern.os\")\n\
           (sysctl-name-prefix \"kern.max\")\n\
           (sysctl-name-prefix \"kern.sysv.\")\n\
           (sysctl-name-prefix \"security.mac.sandbox\")\n\
           (sysctl-name \"kern.argmax\")\n\
           (sysctl-name \"kern.boottime\")\n\
           (sysctl-name \"kern.clockrate\")\n\
           (sysctl-name \"kern.hostname\")\n\
           (sysctl-name \"kern.hostid\")\n\
           (sysctl-name \"kern.ngroups\")\n\
           (sysctl-name \"kern.nisdomainname\")\n\
           (sysctl-name \"kern.posix1version\")\n\
           (sysctl-name \"kern.saved_ids\")\n\
           (sysctl-name \"kern.secure_kernel\")\n\
           (sysctl-name \"kern.usrstack\")\n\
           (sysctl-name \"kern.usrstack64\")\n\
           (sysctl-name \"kern.version\")\n\
           (sysctl-name \"kern.willshutdown\")\n\
           (sysctl-name \"kern.monotonicclock_usecs\")\n\
           (sysctl-name \"kern.waketime\")\n\
           (sysctl-name \"kern.hv_vmm_present\")\n\
           (sysctl-name \"kern.tcsm_available\")\n\
           (sysctl-name \"kern.tcsm_enable\")\n\
           (sysctl-name \"kern.thread_groups_supported\")\n\
           (sysctl-name \"kern.safeboot\")\n\
           (sysctl-name \"kern.singleuser\")\n\
         )\n",
    );
    sb.push_str("(deny sysctl-read (sysctl-name-prefix \"kern.proc\"))\n");
    // Do NOT allow `/dev/tty` ioctl or write (blocks TIOCSTI host terminal injection!)
    sb.push_str("(allow file-ioctl (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n");

    // Minimal empirically verified Mach service allowlist!
    // Explicitly EXCLUDES LaunchServices (open), Pasteboard (pbcopy/pbpaste),
    // SecurityServer (Keychain), tccd, cfprefsd, and AppleEvents!
    sb.push_str(
        "(allow mach-lookup\n\
           (global-name \"com.apple.system.logger\")\n\
           (global-name \"com.apple.system.notification_center\")\n\
           (global-name \"com.apple.system.opendirectoryd.libinfo\")\n\
           (global-name \"com.apple.bsd.dirhelper\")\n\
           (global-name \"com.apple.logd\")\n\
         )\n",
    );

    // Metadata traversal required for dyld/realpath resolution
    sb.push_str("(allow file-read-metadata)\n");

    // Read-only system toolchains & runtime libraries
    if policy.fs.allow_system_toolchain {
        for sys_path in [
            "/usr",
            "/bin",
            "/sbin",
            "/System",
            "/Library/Frameworks",
            "/Library/Developer",
            "/Applications/Xcode.app",
            "/opt/homebrew",
            "/private/etc",
            "/private/var/db",
            "/dev/fd",
        ] {
            sb.push_str(&format!(
                "(allow file-read* (subpath \"{}\"))\n",
                escape_sbpl(sys_path)
            ));
        }
        // Explicitly allow ONLY safe device nodes (NOT `(subpath "/dev")`, which would
        // permit reading host user interactive PTYs under `/dev/ttys*`!).
        for dev_lit in [
            "/dev",
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/dtracehelper",
            "/dev/stdin",
            "/dev/stdout",
            "/dev/stderr",
        ] {
            sb.push_str(&format!(
                "(allow file-read* (literal \"{}\"))\n",
                escape_sbpl(dev_lit)
            ));
        }
        for lit in [
            "/",
            "/etc",
            "/var",
            "/tmp",
            "/private",
            "/private/tmp",
            "/private/var",
        ] {
            sb.push_str(&format!(
                "(allow file-read* (literal \"{}\"))\n",
                escape_sbpl(lit)
            ));
        }
    }

    for ro in &policy.fs.read_only_paths {
        let p = canonical_or_raw(ro);
        sb.push_str(&format!(
            "(allow file-read* (subpath \"{}\"))\n",
            escape_sbpl(&p.to_string_lossy())
        ));
    }

    if use_extensions {
        sb.push_str("(allow file-read* (extension \"com.apple.app-sandbox.read-write\"))\n");
        sb.push_str("(allow file-write* (extension \"com.apple.app-sandbox.read-write\"))\n");
    }

    if let Some(ws) = workspace_root {
        let p = canonical_or_raw(ws);
        let esc = escape_sbpl(&p.to_string_lossy());
        sb.push_str(&format!("(allow file-read* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(allow file-write* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(deny file-write-unlink (literal \"{esc}\"))\n"));
        sb.push_str(&format!("(deny file-write-create (literal \"{esc}\"))\n"));
    }
    if let Some(tmp) = tmp_dir {
        let p = canonical_or_raw(tmp);
        let esc = escape_sbpl(&p.to_string_lossy());
        sb.push_str(&format!("(allow file-read* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(allow file-write* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(deny file-write-unlink (literal \"{esc}\"))\n"));
        sb.push_str(&format!("(deny file-write-create (literal \"{esc}\"))\n"));
    }

    for rw in policy
        .fs
        .read_write_paths
        .iter()
        .chain(extra_rw_paths.iter())
    {
        let p = canonical_or_raw(rw);
        let esc = escape_sbpl(&p.to_string_lossy());
        sb.push_str(&format!("(allow file-read* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(allow file-write* (subpath \"{esc}\"))\n"));
    }

    sb.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\"))\n");

    // Opt-in dedicated slave PTY: grants access ONLY to the host-allocated slave PTY
    // and `/dev/tty` (which binds strictly to this session's controlling slave PTY after
    // `setsid()` + `TIOCSCTTY`), while keeping all other `/dev/ttys*` and `/dev/ptmx` denied!
    if policy.limits.allow_pty
        && let Some(pty_path) = pty_slave_path
    {
        let p = canonical_or_raw(pty_path);
        let esc = escape_sbpl(&p.to_string_lossy());
        sb.push_str(&format!(
            "(allow file-read* (literal \"{esc}\") (literal \"/dev/tty\"))\n"
        ));
        sb.push_str(&format!(
            "(allow file-write* (literal \"{esc}\") (literal \"/dev/tty\"))\n"
        ));
        sb.push_str(&format!(
            "(allow file-ioctl (literal \"{esc}\") (literal \"/dev/tty\"))\n"
        ));
    }

    // High-priority explicit deny list for sensitive host directories (last-match wins in Seatbelt!)
    for deny in &policy.fs.deny_paths {
        let p = canonical_or_raw(deny);
        let esc = escape_sbpl(&p.to_string_lossy());
        sb.push_str(&format!("(deny file-read* (subpath \"{esc}\"))\n"));
        sb.push_str(&format!("(deny file-write* (subpath \"{esc}\"))\n"));
    }

    // Network policy: strictly default-deny unless explicitly enabled
    if policy.network.allow_direct_network {
        sb.push_str("(allow network*)\n");
    } else {
        if let Some(ref sock) = policy.network.proxy_socket_path {
            let p = canonical_or_raw(sock);
            let esc = escape_sbpl(&p.to_string_lossy());
            sb.push_str(&format!("(allow network-outbound (literal \"{esc}\"))\n"));
        } else if let Some(port) = policy.network.proxy_port {
            sb.push_str(&format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
            ));
        } else if policy.network.allow_loopback {
            sb.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
        }

        // Opt-in localhost inbound/bind rules for dev/preview servers (never opens 0.0.0.0 or internet!)
        if !policy.network.allowed_bind_ports.is_empty() {
            for &port in &policy.network.allowed_bind_ports {
                sb.push_str(&format!(
                    "(allow network-bind (local ip \"localhost:{port}\"))\n"
                ));
                sb.push_str(&format!(
                    "(allow network-inbound (local ip \"localhost:{port}\"))\n"
                ));
            }
        } else if policy.network.allow_loopback_bind {
            sb.push_str("(allow network-bind (local ip \"localhost:*\"))\n");
            sb.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
        }
    }

    sb
}

fn setrlimit_clamped(resource: libc::c_int, soft: u64, hard: u64) {
    unsafe {
        let mut cur: libc::rlimit = std::mem::zeroed();
        let (eff_soft, eff_hard) = if libc::getrlimit(resource, &mut cur) == 0 {
            let h = hard.min(cur.rlim_max);
            (soft.min(h), h)
        } else {
            (soft, hard)
        };
        let lim = libc::rlimit {
            rlim_cur: eff_soft,
            rlim_max: eff_hard,
        };
        let _ = libc::setrlimit(resource, &lim);
    }
}

/// Apply POSIX `setrlimit`, Apple Silicon E-core background QoS, and disk I/O throttling.
pub fn apply_resource_limits(policy: &SandboxPolicy) {
    unsafe {
        if policy.limits.background_qos {
            // Pin sandbox process to Apple Silicon Efficiency cores + throttle disk I/O!
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
            let _ = setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE);
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }
    }
    if policy.limits.max_cpu_secs > 0 {
        setrlimit_clamped(
            libc::RLIMIT_CPU,
            policy.limits.max_cpu_secs,
            policy.limits.max_cpu_secs.saturating_add(5),
        );
    }
    setrlimit_clamped(
        libc::RLIMIT_NOFILE,
        policy.limits.max_open_files,
        policy.limits.max_open_files,
    );
    setrlimit_clamped(libc::RLIMIT_CORE, 0, 0);
}

/// Inspect `/dev/fd` in the parent (before `fork()`) to determine the highest open FD,
/// adding headroom for concurrent threads while avoiding blind scans past `65_536` or
/// truncating `RLIM_INFINITY` via `as i32`.
fn compute_max_fd_to_scan() -> i32 {
    let mut highest: i32 = 1024;
    if let Ok(entries) = fs::read_dir("/dev/fd") {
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

/// Close any extra inheritable file descriptors >= 3 before running tenant code,
/// preserving `FD_CLOEXEC` descriptors (such as Rust `std::process`'s internal
/// exec-error reporting pipe so confinement failures are never masked!).
/// Async-signal-safe (zero heap allocations).
fn close_extra_fds(max_fd: i32) {
    unsafe {
        for fd in 3..=max_fd {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::close(fd);
            }
        }
    }
}

/// Apply hardened macOS Seatbelt confinement + E-core QoS + `setrlimit` to the CURRENT process permanently.
pub fn confine_current_process(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;
    for (label, path) in [("workspace_root", workspace_root), ("tmp_dir", tmp_dir)] {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink {label}: {}",
                path.display()
            )));
        }
    }
    let max_fd = compute_max_fd_to_scan();
    close_extra_fds(max_fd);
    apply_resource_limits(policy);

    let profile = generate_sbpl_profile(
        Some(workspace_root),
        Some(tmp_dir),
        policy,
        extra_rw_paths,
        false,
    );

    // Try fast precompiled `sandbox_apply` first; fall back to `sandbox_init`
    if let (Some(api), Some(handle)) = (libsandbox_api(), compiled_profile_handle(&profile)) {
        let rc = unsafe { (api.apply)(handle as *mut libc::c_void) };
        if rc == 0 {
            return Ok(());
        }
    }

    let c_profile = CString::new(profile)
        .map_err(|_| SysError::ConfinementFailed("nul byte in SBPL profile".into()))?;
    let mut err_buf: *mut libc::c_char = std::ptr::null_mut();

    let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut err_buf) };
    if rc != 0 {
        let msg = if !err_buf.is_null() {
            let s = unsafe { CStr::from_ptr(err_buf).to_string_lossy().into_owned() };
            unsafe { sandbox_free_error(err_buf) };
            s
        } else {
            format!("sandbox_init returned {rc}")
        };
        return Err(SysError::ConfinementFailed(msg));
    }
    Ok(())
}

/// Hardened macOS NativeKernel backend using Chromium-style precompiled Seatbelt
/// bytecode + sandbox extensions (with automatic fallback to `sandbox_init`).
#[derive(Debug, Default)]
pub struct MacOsSeatbeltBackend;

impl IsolationBackend for MacOsSeatbeltBackend {
    fn name(&self) -> &'static str {
        "macos-seatbelt-precompiled"
    }

    fn tier(&self) -> IsolationTier {
        IsolationTier::NativeKernel
    }

    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput> {
        let started = Instant::now();
        spec.policy
            .validate()
            .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

        let is_nfs_mount = is_network_fs(&spec.workspace_root)
            || spec
                .workspace_root
                .parent()
                .map(is_network_fs)
                .unwrap_or(false);
        if !is_nfs_mount {
            if let Ok(meta) = fs::symlink_metadata(&spec.workspace_root)
                && meta.file_type().is_symlink()
            {
                return Err(SysError::ConfinementFailed(format!(
                    "refusing symlink workspace_root: {}",
                    spec.workspace_root.display()
                )));
            }
            fs::create_dir_all(&spec.workspace_root)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&spec.tmp_dir)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink tmp_dir: {}",
                spec.tmp_dir.display()
            )));
        }
        fs::create_dir_all(&spec.tmp_dir)?;

        // Precompiled Seatbelt plan:
        // - Non-NFS: ONE generic bytecode profile + sandbox extensions for BOTH workspace_root & tmp_dir.
        // - NFS mount (bucket `s{i}`): ONE per-bucket cached bytecode profile for workspace_root +
        //   per-lease sandbox extension for fresh local `tmp_dir` (zero per-exec compile & zero tmp reuse!).
        let ext_plan = if !is_nfs_mount {
            let base_prof = generate_sbpl_profile(None, None, &spec.policy, &[], true);
            match (
                libsandbox_api(),
                compiled_profile_handle(&base_prof),
                issue_rw_extension(&spec.workspace_root),
                issue_rw_extension(&spec.tmp_dir),
            ) {
                (Some(api), Some(handle), Some(ws_tok), Some(tmp_tok)) => {
                    Some((api, handle, Some(ws_tok), tmp_tok))
                }
                _ => None,
            }
        } else {
            let nfs_prof =
                generate_sbpl_profile(Some(&spec.workspace_root), None, &spec.policy, &[], true);
            match (
                libsandbox_api(),
                compiled_profile_handle(&nfs_prof),
                issue_rw_extension(&spec.tmp_dir),
            ) {
                (Some(api), Some(handle), Some(tmp_tok)) => Some((api, handle, None, tmp_tok)),
                _ => None,
            }
        };

        let fallback_profile = if ext_plan.is_none() {
            let prof = generate_sbpl_profile(
                Some(&spec.workspace_root),
                Some(&spec.tmp_dir),
                &spec.policy,
                &[],
                false,
            );
            let cached =
                libsandbox_api().and_then(|api| compiled_profile_handle(&prof).map(|h| (api, h)));
            let c_prof = CString::new(prof)
                .map_err(|_| SysError::ConfinementFailed("nul byte in SBPL profile".into()))?;
            Some((cached, c_prof))
        } else {
            None
        };

        // Use `&spec.cwd` for HOME (which equals the writable lease dir on multiplexed NFS,
        // and equals `workspace_root` on all other paths) so tools writing `$HOME/.cache` succeed.
        let mut env = spec.policy.build_child_env(&spec.cwd, &spec.tmp_dir);
        // Point Apple xcrun cache inside sandbox tmp so `/usr/bin/git` and `/usr/bin/python3` work!
        env.insert(
            "XCRUN_CACHE_PATH".into(),
            spec.tmp_dir.join("xcrun_db").display().to_string(),
        );
        let policy_clone = spec.policy.clone();
        let max_fd = compute_max_fd_to_scan();

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&env)
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                // Start a new session + process group so the child has NO controlling TTY
                // (blocks `/dev/tty` / TIOCSTI) and can be cleanly reaped via `killpg(-pid)`.
                if libc::setsid() < 0 {
                    let _ = libc::setpgid(0, 0);
                }
                close_extra_fds(max_fd);
                apply_resource_limits(&policy_clone);

                if let Some((api, handle, ref ws_tok, ref tmp_tok)) = ext_plan {
                    let rc = (api.apply)(handle as *mut libc::c_void);
                    if rc != 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "precompiled sandbox_apply failed",
                        ));
                    }
                    if let Some(ws) = ws_tok
                        && sandbox_extension_consume(ws.as_ptr()) < 0
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "sandbox_extension_consume(workspace) failed",
                        ));
                    }
                    if sandbox_extension_consume(tmp_tok.as_ptr()) < 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "sandbox_extension_consume(tmp) failed",
                        ));
                    }
                    return Ok(());
                }

                if let Some((cached, ref c_prof)) = fallback_profile {
                    if let Some((api, handle)) = cached
                        && (api.apply)(handle as *mut libc::c_void) == 0
                    {
                        return Ok(());
                    }
                    let mut err_buf: *mut libc::c_char = std::ptr::null_mut();
                    let rc = sandbox_init(c_prof.as_ptr(), 0, &mut err_buf);
                    if rc != 0 {
                        if !err_buf.is_null() {
                            sandbox_free_error(err_buf);
                        }
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "sandbox_init failed",
                        ));
                    }
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        let stdin_writer = if let Some(ref input) = spec.stdin
            && let Some(mut stdin_pipe) = child.stdin.take()
        {
            let data = input.clone();
            Some(std::thread::spawn(move || {
                let _ = stdin_pipe.write_all(&data);
                drop(stdin_pipe);
            }))
        } else {
            None
        };

        let watchdog = ProcessWatchdogLimits {
            max_memory_bytes: spec
                .policy
                .limits
                .max_memory_mib
                .saturating_mul(1024 * 1024),
            max_pids: spec.policy.limits.max_pids,
        };
        let out = wait_with_limits_streaming(
            child,
            Duration::from_millis(spec.policy.limits.timeout_ms),
            spec.policy.limits.max_output_bytes,
            spec.policy.limits.strip_ansi_output,
            started,
            watchdog,
            spec.on_output.clone(),
            || {},
        );
        if let Some(t) = stdin_writer {
            let _ = t.join();
        }
        out
    }
}

/// Spawn a confined long-lived child process under macOS Seatbelt, optionally attached to a
/// dedicated host-opened slave PTY (`pty_slave_path` + `pty_slave_fd`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_confined_child(
    program: &str,
    args: &[String],
    cwd: &Path,
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    pty_slave_path: Option<&Path>,
    pty_slave_fd: Option<i32>,
) -> SysResult<std::process::Child> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

    let is_nfs_mount = is_network_fs(workspace_root)
        || workspace_root.parent().map(is_network_fs).unwrap_or(false);
    if !is_nfs_mount {
        if let Ok(meta) = fs::symlink_metadata(workspace_root)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink workspace_root: {}",
                workspace_root.display()
            )));
        }
        fs::create_dir_all(workspace_root)?;
    }
    if let Ok(meta) = fs::symlink_metadata(tmp_dir)
        && meta.file_type().is_symlink()
    {
        return Err(SysError::ConfinementFailed(format!(
            "refusing symlink tmp_dir: {}",
            tmp_dir.display()
        )));
    }
    fs::create_dir_all(tmp_dir)?;

    let prof = generate_sbpl_profile_with_pty(
        Some(workspace_root),
        Some(tmp_dir),
        policy,
        &[],
        false,
        pty_slave_path,
    );
    // Precompile SBPL bytecode BEFORE `fork()` so `pre_exec` only calls async-signal-safe
    // `sandbox_apply` (avoiding post-fork libsandbox compilation / Mach locks in threaded hosts!).
    let precompiled =
        libsandbox_api().and_then(|api| compiled_profile_handle(&prof).map(|h| (api, h)));
    let c_prof = CString::new(prof)
        .map_err(|_| SysError::ConfinementFailed("nul byte in SBPL profile".into()))?;

    let mut env = policy.build_child_env(cwd, tmp_dir);
    env.insert(
        "XCRUN_CACHE_PATH".into(),
        tmp_dir.join("xcrun_db").display().to_string(),
    );
    let policy_clone = policy.clone();
    let max_fd = compute_max_fd_to_scan();

    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(cwd).env_clear().envs(&env);
    if pty_slave_fd.is_some() {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                let _ = libc::setpgid(0, 0);
            }
            if let Some(sfd) = pty_slave_fd {
                if libc::ioctl(sfd, libc::TIOCSCTTY as libc::c_ulong, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(sfd, 0) < 0 || libc::dup2(sfd, 1) < 0 || libc::dup2(sfd, 2) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if sfd > 2 {
                    let _ = libc::close(sfd);
                }
            }
            close_extra_fds(max_fd);
            apply_resource_limits(&policy_clone);

            if let Some((api, handle)) = precompiled
                && (api.apply)(handle as *mut libc::c_void) == 0
            {
                return Ok(());
            }

            let mut err_buf: *mut libc::c_char = std::ptr::null_mut();
            let rc = sandbox_init(c_prof.as_ptr(), 0, &mut err_buf);
            if rc != 0 {
                if !err_buf.is_null() {
                    sandbox_free_error(err_buf);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "sandbox_init failed",
                ));
            }
            Ok(())
        });
    }

    Ok(cmd.spawn()?)
}

/// Detect whether `path` resides on a non-local filesystem (e.g. our loopback NFSv3 mount).
fn is_network_fs(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(cpath.as_ptr(), &mut st) != 0 {
            return false;
        }
        let fstype = CStr::from_ptr(st.f_fstypename.as_ptr()).to_string_lossy();
        fstype.eq_ignore_ascii_case("nfs")
    }
}
