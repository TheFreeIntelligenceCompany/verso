//! Fail-Closed Linux Native Kernel Sandbox Backend:
//! - Dynamic Landlock LSM ABI v1–v6 detection (FS + ABI v4 TCP + ABI v6 scoped
//!   signals & abstract Unix sockets) — **FAILS CLOSED** if Landlock fails!
//! - Compiled Seccomp-BPF syscall filter blocking dangerous kernel attack surface
//!   (`io_uring_*`, `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `kexec_load`, `mount`, `perf_event_open`).
//! - Unprivileged Namespaces (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`)
//!   with UID/GID map setup — **FAILS CLOSED** when air-gapped!
//! - Inherited FD hygiene (fd close loop preserving `FD_CLOEXEC`) + `PR_SET_NO_NEW_PRIVS`
//!   + `setrlimit` (`DATA`, `CPU`, `NOFILE`) + `setpriority(10)` background QoS.

use crate::process::{ProcessWatchdogLimits, wait_with_limits_streaming};
use crate::{ExecOutput, ExecSpec, IsolationBackend, OverlayMountSpec, SysError, SysResult};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use verso_policy::{IsolationTier, SandboxPolicy};

// Landlock constants (Linux >= 5.13)
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0; // ABI v6
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1; // ABI v6

const ALL_FS_V1: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const RO_FS: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

// Seccomp-BPF structures
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

fn blocked_syscalls() -> Option<&'static [u32]> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(&[
            libc::SYS_ptrace as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_open_by_handle_at as u32,
            libc::SYS_reboot as u32,
            libc::SYS_swapon as u32,
            libc::SYS_swapoff as u32,
            libc::SYS_kexec_load as u32,
            320, // kexec_file_load (x86_64)
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_bpf as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_keyctl as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            libc::SYS_kcmp as u32,
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            428, // open_tree
            429, // move_mount
            430, // fsopen
            431, // fsconfig
            432, // fsmount
            433, // fspick
            438, // pidfd_getfd
            442, // mount_setattr
        ])
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(&[
            libc::SYS_ptrace as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_open_by_handle_at as u32,
            libc::SYS_reboot as u32,
            libc::SYS_swapon as u32,
            libc::SYS_swapoff as u32,
            libc::SYS_kexec_load as u32,
            294, // kexec_file_load (not exported by libc on aarch64-musl)
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_bpf as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_keyctl as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            libc::SYS_kcmp as u32,
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            428, // open_tree
            429, // move_mount
            430, // fsopen
            431, // fsconfig
            432, // fsmount
            433, // fspick
            438, // pidfd_getfd
            442, // mount_setattr
        ])
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

const LANDLOCK_RULE_NET_PORT: u32 = 2; // ABI v4
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0; // ABI v4
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1; // ABI v4

const RO_FILE_FS: u64 = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;

#[repr(C, packed)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

fn expected_audit_arch() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(AUDIT_ARCH_X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(AUDIT_ARCH_AARCH64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

fn build_seccomp_bpf() -> std::io::Result<Vec<SockFilter>> {
    let Some(blocked) = blocked_syscalls() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Linux seccomp-BPF denylist is only implemented for x86_64 and aarch64 (fail-closed)",
        ));
    };
    let Some(arch) = expected_audit_arch() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Linux seccomp-BPF architecture audit check unsupported (fail-closed)",
        ));
    };
    let mut prog = Vec::with_capacity(blocked.len() + 6);

    // 1. Validate seccomp_data.arch (offset 4) first to defeat compat/x32 ABI bypasses!
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4, // offsetof(seccomp_data, arch)
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: arch,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });

    // 2. Load seccomp_data.nr (offset 0)
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // Reject x32 ABI syscalls (nr >= 0x4000_0000) on x86_64!
    #[cfg(target_arch = "x86_64")]
    {
        const BPF_JGE: u16 = 0x30;
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: (blocked.len() + 1) as u8,
            jf: 0,
            k: X32_SYSCALL_BIT,
        });
    }
    let total = blocked.len();
    for (idx, &nr) in blocked.iter().enumerate() {
        let jump_to_deny = (total - idx) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_deny,
            jf: 0,
            k: nr,
        });
    }
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });
    Ok(prog)
}

/// Async-signal-safe seccomp-BPF installation from a prebuilt program slice (zero allocations!).
fn install_precomputed_seccomp_bpf(prog: &[SockFilter]) -> std::io::Result<()> {
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

struct PrecomputedLandlockPath {
    cpath: CString,
    is_dir: bool,
    is_rw: bool,
    nofollow: bool,
    allow_ioctl_dev: bool,
}

struct PrecomputedOverlayMount {
    merged_cpath: CString,
    cwd_cpath: CString,
    mount_data: CString,
}

struct PrecomputedLinuxPlan {
    enter_netns: bool,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    overlay: Option<PrecomputedOverlayMount>,
    paths: Vec<PrecomputedLandlockPath>,
    allow_direct_network: bool,
    proxy_port: Option<u16>,
    has_proxy_socket: bool,
    seccomp_prog: Vec<SockFilter>,
    max_fd: i32,
}

enum ApplyPlanError {
    OverlayMount(std::io::Error),
    Other(std::io::Error),
}

impl From<std::io::Error> for ApplyPlanError {
    fn from(e: std::io::Error) -> Self {
        Self::Other(e)
    }
}

fn is_safe_overlay_path(p: &Path) -> bool {
    let bytes = p.as_os_str().as_bytes();
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|&b| matches!(b, b',' | b':' | b'\\' | b'\n' | b'\r' | 0))
}

fn build_overlay_mount_data(spec: &OverlayMountSpec) -> std::io::Result<CString> {
    if !is_safe_overlay_path(&spec.lower_dir)
        || !is_safe_overlay_path(&spec.upper_dir)
        || !is_safe_overlay_path(&spec.work_dir)
        || !is_safe_overlay_path(&spec.merged_dir)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "overlayfs path contains forbidden mount-option delimiter",
        ));
    }
    let mut data = Vec::with_capacity(
        spec.lower_dir.as_os_str().len()
            + spec.upper_dir.as_os_str().len()
            + spec.work_dir.as_os_str().len()
            + 48,
    );
    data.extend_from_slice(b"lowerdir=");
    data.extend_from_slice(spec.lower_dir.as_os_str().as_bytes());
    data.extend_from_slice(b",upperdir=");
    data.extend_from_slice(spec.upper_dir.as_os_str().as_bytes());
    data.extend_from_slice(b",workdir=");
    data.extend_from_slice(spec.work_dir.as_os_str().as_bytes());
    data.extend_from_slice(b",userxattr");
    CString::new(data).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "nul byte in overlayfs mount options",
        )
    })
}

fn create_cloexec_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn report_overlay_errno(err_fd: Option<RawFd>, errno: i32) {
    if let Some(fd) = err_fd {
        let bytes = errno.to_ne_bytes();
        unsafe {
            let _ = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
            let _ = libc::close(fd);
        }
    }
}

fn read_overlay_errno(read_fd: &OwnedFd) -> Option<i32> {
    let mut buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = unsafe {
            libc::read(
                read_fd.as_raw_fd(),
                buf[filled..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - filled,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        filled += n as usize;
    }
    if filled == 4 {
        Some(i32::from_ne_bytes(buf))
    } else {
        None
    }
}

fn canonical_best_effort(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(cp) = fs::canonicalize(parent)
        {
            return cp.join(name);
        }
        path.to_path_buf()
    })
}

fn check_not_overlapping_deny_paths(allowed: &Path, deny_paths: &[PathBuf]) -> std::io::Result<()> {
    let canon_allowed = canonical_best_effort(allowed);
    for deny in deny_paths {
        let canon_deny = canonical_best_effort(deny);
        // Landlock is purely allowlist-based and cannot carve out negative subtrees:
        // fail closed if an allowed path equals or contains any denied sensitive path!
        if canon_deny.starts_with(&canon_allowed) || canon_allowed.starts_with(&canon_deny) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Linux Landlock cannot enforce deny_path '{}' beneath/overlapping allowed path '{}' (fail-closed)",
                    deny.display(),
                    allowed.display()
                ),
            ));
        }
    }
    Ok(())
}

fn push_precomputed_path_with_ioctl(
    out: &mut Vec<PrecomputedLandlockPath>,
    path: &Path,
    is_rw: bool,
    nofollow: bool,
    allow_ioctl_dev: bool,
) -> std::io::Result<()> {
    let meta = match if nofollow {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    } {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if nofollow && meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing symlink in Landlock allowlist: {}", path.display()),
        ));
    }
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
    out.push(PrecomputedLandlockPath {
        cpath,
        is_dir: meta.is_dir(),
        is_rw,
        nofollow,
        allow_ioctl_dev,
    });
    Ok(())
}

fn push_precomputed_path(
    out: &mut Vec<PrecomputedLandlockPath>,
    path: &Path,
    is_rw: bool,
    nofollow: bool,
) -> std::io::Result<()> {
    push_precomputed_path_with_ioctl(out, path, is_rw, nofollow, false)
}

fn precompute_linux_plan(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw: &[PathBuf],
    overlay: Option<&OverlayMountSpec>,
    overlay_cwd: Option<&Path>,
) -> std::io::Result<PrecomputedLinuxPlan> {
    // Fail closed on Linux for localhost bind/port preview without direct network:
    // disabling CLONE_NEWNET to share the host network namespace would open UDP/DNS
    // exfiltration and 0.0.0.0 exposure because Landlock only restricts TCP ports.
    let wants_host_bind =
        policy.network.allow_loopback_bind || !policy.network.allowed_bind_ports.is_empty();
    if wants_host_bind && !policy.network.allow_direct_network {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "allow_loopback_bind / allowed_bind_ports are not yet supported on Linux without a private-netns host relay (fail-closed to preserve CLONE_NEWNET air-gap)",
        ));
    }

    // Enter private network/user/IPC/UTS namespaces whenever direct network is denied
    // AND we are not relying on host-loopback TCP proxy_port.
    let enter_netns = !policy.network.allow_direct_network
        && (policy.network.proxy_socket_path.is_some() || policy.network.proxy_port.is_none());

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();

    // Fail closed if any user-requested allowed path overlaps a configured deny_path.
    for ro in &policy.fs.read_only_paths {
        check_not_overlapping_deny_paths(ro, &policy.fs.deny_paths)?;
    }
    check_not_overlapping_deny_paths(workspace_root, &policy.fs.deny_paths)?;
    check_not_overlapping_deny_paths(tmp_dir, &policy.fs.deny_paths)?;
    for rw in policy.fs.read_write_paths.iter().chain(extra_rw.iter()) {
        check_not_overlapping_deny_paths(rw, &policy.fs.deny_paths)?;
    }

    let precomputed_overlay = if let Some(ov) = overlay {
        // Defense-in-depth: fail closed if overlay lowerdir or merged_dir overlaps deny_paths,
        // or if any overlay layer path is a symlink or non-directory.
        for (label, dir) in [
            ("lower_dir", &ov.lower_dir),
            ("upper_dir", &ov.upper_dir),
            ("work_dir", &ov.work_dir),
            ("merged_dir", &ov.merged_dir),
        ] {
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink or non-directory overlay {label}: {}",
                        dir.display()
                    ),
                ));
            }
        }
        check_not_overlapping_deny_paths(&ov.lower_dir, &policy.fs.deny_paths)?;
        check_not_overlapping_deny_paths(&ov.merged_dir, &policy.fs.deny_paths)?;
        let mount_data = build_overlay_mount_data(ov)?;
        let merged_cpath = CString::new(ov.merged_dir.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
        let target_cwd = overlay_cwd.unwrap_or(&ov.merged_dir);
        let cwd_cpath = CString::new(target_cwd.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
        Some(PrecomputedOverlayMount {
            merged_cpath,
            cwd_cpath,
            mount_data,
        })
    } else {
        None
    };

    let mut paths = Vec::new();
    if policy.fs.allow_system_toolchain {
        for p in [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
            "/proc",
        ] {
            push_precomputed_path(&mut paths, Path::new(p), false, false)?;
        }
        push_precomputed_path(&mut paths, Path::new("/dev/null"), true, false)?;
    }
    for ro in &policy.fs.read_only_paths {
        push_precomputed_path(&mut paths, ro, false, false)?;
    }
    push_precomputed_path(&mut paths, workspace_root, true, true)?;
    if let Some(ov) = overlay
        && ov.merged_dir != workspace_root
    {
        push_precomputed_path(&mut paths, &ov.merged_dir, true, true)?;
    }
    push_precomputed_path(&mut paths, tmp_dir, true, true)?;
    for rw in &policy.fs.read_write_paths {
        push_precomputed_path(&mut paths, rw, true, false)?;
    }
    for rw in extra_rw {
        // Grant ioctl on explicitly passed PTY slave/tty device paths only (when policy.limits.allow_pty)
        let is_pty_dev =
            policy.limits.allow_pty && (rw == Path::new("/dev/tty") || rw.starts_with("/dev/pts/"));
        push_precomputed_path_with_ioctl(&mut paths, rw, true, false, is_pty_dev)?;
    }
    if let Some(ref sock) = policy.network.proxy_socket_path {
        push_precomputed_path(&mut paths, sock, true, true)?;
    }

    let seccomp_prog = build_seccomp_bpf()?;
    let max_fd = compute_max_fd_to_scan();

    Ok(PrecomputedLinuxPlan {
        enter_netns,
        uid_map,
        gid_map,
        overlay: precomputed_overlay,
        paths,
        allow_direct_network: policy.network.allow_direct_network,
        proxy_port: policy.network.proxy_port,
        has_proxy_socket: policy.network.proxy_socket_path.is_some(),
        seccomp_prog,
        max_fd,
    })
}

fn write_proc_raw(path_nul: &[u8], data: &[u8]) -> std::io::Result<()> {
    unsafe {
        let fd = libc::open(
            path_nul.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = libc::write(fd, data.as_ptr() as *const libc::c_void, data.len());
        let saved = if n < 0 {
            std::io::Error::last_os_error()
        } else {
            std::io::Error::from_raw_os_error(libc::EIO)
        };
        libc::close(fd);
        if n != data.len() as isize {
            return Err(saved);
        }
        Ok(())
    }
}

fn add_landlock_precomputed(
    ruleset_fd: i32,
    entry: &PrecomputedLandlockPath,
    rw_access: u64,
    handled_fs: u64,
) -> std::io::Result<()> {
    let base_access = if entry.is_rw { rw_access } else { RO_FS };
    let effective_access = if entry.is_dir {
        base_access & handled_fs
    } else {
        let mut file_mask =
            RO_FILE_FS | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
        if entry.allow_ioctl_dev {
            file_mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }
        (base_access
            | if entry.allow_ioctl_dev {
                LANDLOCK_ACCESS_FS_IOCTL_DEV
            } else {
                0
            })
            & handled_fs
            & file_mask
    };
    if effective_access == 0 {
        return Ok(());
    }
    unsafe {
        let mut open_flags = libc::O_PATH | libc::O_CLOEXEC;
        if entry.nofollow {
            open_flags |= libc::O_NOFOLLOW;
        }
        let fd = libc::open(entry.cpath.as_ptr(), open_flags);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let attr = LandlockPathBeneathAttr {
            allowed_access: effective_access,
            parent_fd: fd,
        };
        let rc = libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        );
        let saved = std::io::Error::last_os_error();
        libc::close(fd);
        if rc != 0 {
            return Err(saved);
        }
    }
    Ok(())
}

/// Async-signal-safe application of namespaces + optional userns OverlayFS + Landlock + seccomp-BPF
/// (zero heap allocations after `fork()`!).
fn apply_precomputed_plan(plan: &PrecomputedLinuxPlan) -> Result<(), ApplyPlanError> {
    let need_userns = plan.enter_netns || plan.overlay.is_some();
    if need_userns {
        let mut flags = libc::CLONE_NEWUSER;
        if plan.overlay.is_some() {
            flags |= libc::CLONE_NEWNS;
        }
        if plan.enter_netns {
            flags |= libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
        }
        unsafe {
            if libc::unshare(flags) != 0 {
                return Err(ApplyPlanError::Other(std::io::Error::last_os_error()));
            }
        }
        write_proc_raw(b"/proc/self/setgroups\0", b"deny\n")?;
        write_proc_raw(b"/proc/self/uid_map\0", &plan.uid_map)?;
        write_proc_raw(b"/proc/self/gid_map\0", &plan.gid_map)?;
        if plan.enter_netns {
            bring_up_loopback();
        }
    }

    if let Some(ref ov) = plan.overlay {
        unsafe {
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(ApplyPlanError::Other(std::io::Error::last_os_error()));
            }
            if libc::mount(
                c"overlay".as_ptr(),
                ov.merged_cpath.as_ptr(),
                c"overlay".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID,
                ov.mount_data.as_ptr() as *const libc::c_void,
            ) != 0
            {
                return Err(ApplyPlanError::OverlayMount(std::io::Error::last_os_error()));
            }
            // Re-resolve cwd onto the newly mounted overlayfs root/subdir inode
            // (Rust's `Command::current_dir` runs `chdir` BEFORE `pre_exec`!).
            if libc::chdir(ov.cwd_cpath.as_ptr()) != 0 {
                return Err(ApplyPlanError::Other(std::io::Error::last_os_error()));
            }
        }
    }

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(ApplyPlanError::Other(std::io::Error::last_os_error()));
        }
        let abi = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if abi < 1 {
            return Err(ApplyPlanError::Other(std::io::Error::from_raw_os_error(
                libc::ENOSYS,
            )));
        }

        // Fail closed if host-netns TCP proxy_port confinement is required without a private
        // netns and the kernel lacks Landlock ABI v4.
        let need_tcp_proxy_port =
            !plan.allow_direct_network && plan.proxy_port.is_some() && !plan.has_proxy_socket;
        if need_tcp_proxy_port && abi < 4 {
            return Err(ApplyPlanError::Other(std::io::Error::from_raw_os_error(
                libc::EOPNOTSUPP,
            )));
        }

        let mut handled_fs = ALL_FS_V1;
        if abi >= 2 {
            handled_fs |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if abi >= 5 {
            handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
        }
        let scoped = if abi >= 6 {
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        } else {
            0
        };

        let handled_net = if need_tcp_proxy_port {
            LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        let attr_size = if abi >= 6 {
            std::mem::size_of::<LandlockRulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };

        let ruleset_fd = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        ) as i32;
        if ruleset_fd < 0 {
            return Err(ApplyPlanError::Other(std::io::Error::last_os_error()));
        }

        let mut rw_access = ALL_FS_V1;
        if abi >= 2 {
            rw_access |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            rw_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }

        let res = (|| -> std::io::Result<()> {
            for entry in &plan.paths {
                add_landlock_precomputed(ruleset_fd, entry, rw_access, handled_fs)?;
            }
            if need_tcp_proxy_port && let Some(port) = plan.proxy_port {
                let net_attr = LandlockNetPortAttr {
                    allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                    port: port as u64,
                };
                if libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &net_attr as *const LandlockNetPortAttr,
                    0u32,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })();

        libc::close(ruleset_fd);
        res?;
    }

    install_precomputed_seccomp_bpf(&plan.seccomp_prog).map_err(ApplyPlanError::Other)
}

fn bring_up_loopback() {
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock >= 0 {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name[0] = b'l' as libc::c_char;
            ifr.ifr_name[1] = b'o' as libc::c_char;
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
                ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr);
            }
            libc::close(sock);
        }
    }
}

fn compute_max_fd_to_scan() -> i32 {
    let mut highest: i32 = 1024;
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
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

fn close_extra_fds(max_fd: i32) {
    unsafe {
        // Preserve FD_CLOEXEC descriptors (such as Rust std's internal exec-error pipe!)
        for fd in 3..=max_fd {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::close(fd);
            }
        }
    }
}

#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

fn setrlimit_clamped(resource: RlimitResource, soft: u64, hard: u64) {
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

pub fn apply_resource_limits(policy: &SandboxPolicy) {
    unsafe {
        if policy.limits.background_qos {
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

    // NOTE: Do NOT clamp per-UID `RLIMIT_NPROC` to a low `max_pids` value!
    // On Linux, `RLIMIT_NPROC` counts ALL processes AND threads owned by the same
    // real UID across the entire host (even across user namespaces), so setting 64
    // breaks any multi-threaded host runtime or parallel sandbox burst with EAGAIN.
    // Per-sandbox process trees are reaped via dedicated process groups (`killpg`)
    // and bounded wall-clock timeouts (and cgroup v2 `pids.max` when delegated).

    // Use `RLIMIT_DATA` rather than tight `RLIMIT_AS` for default limits so runtimes
    // that reserve multi-GiB `PROT_NONE` virtual address arenas (Node.js V8 pointer
    // compression cage, Go runtime, rustc/LLVM) run cleanly inside Landlock+Seccomp!
    let mem_bytes = policy.limits.max_memory_mib.saturating_mul(1024 * 1024);
    if mem_bytes > 0 {
        setrlimit_clamped(libc::RLIMIT_DATA, mem_bytes, mem_bytes);
    }
}

// ============================================================================
// Pillar 3.1: Linux Delegated cgroup v2 (`pids.max`, `memory.max`, `cgroup.kill`)
// ============================================================================

const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// Detected delegated Linux cgroup v2 hierarchy usable for per-sandbox leaf cgroups.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CgroupV2Info {
    pub parent_dir: PathBuf,
    pub rel_path: String,
    pub pids_available: bool,
    pub memory_available: bool,
    pub cgroup_kill: bool,
    #[serde(skip)]
    pub needs_host_evacuation: bool,
}

/// Parse `/proc/self/cgroup` content and extract the validated unified cgroup v2 (`0::`)
/// relative path, rejecting relative paths, NUL bytes, and `..` traversal segments.
pub fn parse_proc_cgroup_v2(proc_self_cgroup: &str) -> Option<String> {
    for line in proc_self_cgroup.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rel) = line.strip_prefix("0::") {
            if !rel.starts_with('/') || rel.contains('\0') {
                return None;
            }
            if rel.split('/').any(|seg| seg == "..") {
                return None;
            }
            return Some(rel.to_string());
        }
    }
    None
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

fn access_ok(path: &Path, mode: libc::c_int) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cpath.as_ptr(), mode) == 0 }
}

fn read_cgroup_controllers(path: &Path) -> (bool, bool) {
    let Ok(text) = fs::read_to_string(path) else {
        return (false, false);
    };
    let mut pids = false;
    let mut memory = false;
    for tok in text.split_whitespace() {
        if tok == "pids" {
            pids = true;
        } else if tok == "memory" {
            memory = true;
        }
    }
    (pids, memory)
}

fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_part = parts.next()?;
    let minor_digits: String = minor_part
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

fn kernel_version_at_least(req_major: u32, req_minor: u32) -> bool {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return false;
    }
    let rel = unsafe { CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy();
    parse_kernel_version(&rel).is_some_and(|(maj, min)| (maj, min) >= (req_major, req_minor))
}

fn detect_cgroup_kill_support(dir: &Path, is_root: bool) -> bool {
    if dir.join("cgroup.kill").exists() {
        return true;
    }
    is_root && kernel_version_at_least(5, 14)
}

fn is_cgroup2_filesystem(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    {
        (st.f_type as u64) == CGROUP2_SUPER_MAGIC
    }
}

/// Read-only detection of delegated cgroup v2 under a given `cgroup_root` and `/proc/self/cgroup`
/// contents (supports all 3 Linux delegation topologies; safe for `verso info` and unit testing).
pub fn detect_delegated_cgroup_v2_in(
    cgroup_root: &Path,
    proc_self_cgroup: &str,
) -> Option<CgroupV2Info> {
    let rel_path = parse_proc_cgroup_v2(proc_self_cgroup)?;
    if !is_real_dir(cgroup_root) {
        return None;
    }
    let mut current_dir = cgroup_root.to_path_buf();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return None;
        }
        current_dir.push(seg);
        if !is_real_dir(&current_dir) {
            return None;
        }
    }

    let is_root = rel_path == "/";
    let cur_writable = access_ok(&current_dir, libc::W_OK | libc::X_OK);
    let cur_procs_writable = access_ok(&current_dir.join("cgroup.procs"), libc::W_OK);
    let (sub_pids, sub_mem) = read_cgroup_controllers(&current_dir.join("cgroup.subtree_control"));
    let (avail_pids, avail_mem) = read_cgroup_controllers(&current_dir.join("cgroup.controllers"));

    // Topology 1: Root cgroup or current_dir already has controllers enabled in subtree_control.
    if cur_writable && cur_procs_writable && (is_root || sub_pids || sub_mem) {
        let (pids_available, memory_available) = if sub_pids || sub_mem {
            (sub_pids, sub_mem)
        } else if is_root && access_ok(&current_dir.join("cgroup.subtree_control"), libc::W_OK) {
            (avail_pids, avail_mem)
        } else {
            (false, false)
        };
        let cgroup_kill = detect_cgroup_kill_support(&current_dir, is_root);
        if pids_available || memory_available || cgroup_kill {
            return Some(CgroupV2Info {
                parent_dir: current_dir,
                rel_path,
                pids_available,
                memory_available,
                cgroup_kill,
                needs_host_evacuation: false,
            });
        }
    }

    // Topology 2: Supervisor-placed leaf (e.g. systemd `DelegateSubgroup=`), where parent_dir
    // strictly under `cgroup_root` is writable, has writable `cgroup.procs`, and enables
    // controllers in `parent_dir/cgroup.subtree_control`.
    if !is_root
        && let Some(parent_dir) = current_dir.parent()
        && parent_dir != cgroup_root
        && parent_dir.starts_with(cgroup_root)
        && is_real_dir(parent_dir)
        && access_ok(parent_dir, libc::W_OK | libc::X_OK)
        && access_ok(&parent_dir.join("cgroup.procs"), libc::W_OK)
    {
        let (p_sub_pids, p_sub_mem) =
            read_cgroup_controllers(&parent_dir.join("cgroup.subtree_control"));
        if p_sub_pids || p_sub_mem {
            let cgroup_kill = detect_cgroup_kill_support(&current_dir, false)
                || parent_dir.join("cgroup.kill").exists();
            return Some(CgroupV2Info {
                parent_dir: parent_dir.to_path_buf(),
                rel_path,
                pids_available: p_sub_pids,
                memory_available: p_sub_mem,
                cgroup_kill,
                needs_host_evacuation: false,
            });
        }
    }

    // Topology 3: Direct delegated scope where host `verso` sits directly in `D/cgroup.procs`
    // (e.g. `systemd-run --user --scope -p Delegate=yes verso ...`). Remains strictly read-only
    // here; `CgroupV2Guard::create` evacuates host `verso` once into `D/verso-host`.
    if cur_writable && cur_procs_writable {
        let can_enable_subtree = access_ok(&current_dir.join("cgroup.subtree_control"), libc::W_OK);
        let cgroup_kill = detect_cgroup_kill_support(&current_dir, false);
        if can_enable_subtree && (avail_pids || avail_mem) {
            return Some(CgroupV2Info {
                parent_dir: current_dir,
                rel_path,
                pids_available: avail_pids,
                memory_available: avail_mem,
                cgroup_kill,
                needs_host_evacuation: true,
            });
        }
        if cgroup_kill {
            return Some(CgroupV2Info {
                parent_dir: current_dir,
                rel_path,
                pids_available: false,
                memory_available: false,
                cgroup_kill: true,
                needs_host_evacuation: false,
            });
        }
    }

    None
}

/// Detect whether the host provides a writable delegated Linux cgroup v2 hierarchy.
/// Strictly read-only (safe to call from `verso info` and falls back cleanly to `None`).
pub fn detect_delegated_cgroup_v2() -> Option<CgroupV2Info> {
    let root = Path::new("/sys/fs/cgroup");
    if !is_cgroup2_filesystem(root) {
        return None;
    }
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup").ok()?;
    detect_delegated_cgroup_v2_in(root, &proc_cgroup)
}

fn cached_delegated_cgroup_v2() -> &'static Option<CgroupV2Info> {
    static CGROUP_INFO: OnceLock<Option<CgroupV2Info>> = OnceLock::new();
    CGROUP_INFO.get_or_init(detect_delegated_cgroup_v2)
}

fn format_cgroup_pids_max(max_pids: u64) -> Option<String> {
    if max_pids > 0 {
        Some(format!("{max_pids}\n"))
    } else {
        None
    }
}

fn format_cgroup_memory_max(max_memory_mib: u64) -> Option<String> {
    let bytes = max_memory_mib.saturating_mul(1024 * 1024);
    if bytes > 0 {
        Some(format!("{bytes}\n"))
    } else {
        None
    }
}

fn format_cgroup_cpu_weight(background_qos: bool) -> Option<&'static str> {
    if background_qos { Some("20\n") } else { None }
}

fn ensure_host_evacuated(parent_dir: &Path) {
    static EVACUATED: OnceLock<()> = OnceLock::new();
    EVACUATED.get_or_init(|| {
        let host_dir = parent_dir.join("verso-host");
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        if let Err(e) = builder.create(&host_dir)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return;
        }
        let pid_line = format!("{}\n", std::process::id());
        let _ = fs::write(host_dir.join("cgroup.procs"), pid_line);
        let subtree = parent_dir.join("cgroup.subtree_control");
        let _ = fs::write(&subtree, "+pids\n");
        let _ = fs::write(&subtree, "+memory\n");
    });
}

fn ensure_root_subtree_control(parent_dir: &Path) {
    static ENABLED: OnceLock<()> = OnceLock::new();
    ENABLED.get_or_init(|| {
        let subtree = parent_dir.join("cgroup.subtree_control");
        let _ = fs::write(&subtree, "+pids\n");
        let _ = fs::write(&subtree, "+memory\n");
    });
}

/// RAII per-execution Linux cgroup v2 leaf enforcing `pids.max`, `memory.max`,
/// `memory.swap.max`, `cpu.weight`, and atomic whole-tree reaping via `cgroup.kill`.
#[derive(Debug)]
pub struct CgroupV2Guard {
    leaf_dir: PathBuf,
    has_cgroup_kill: bool,
}

impl CgroupV2Guard {
    pub fn create(info: &CgroupV2Info, policy: &SandboxPolicy) -> std::io::Result<Self> {
        static LEAF_SEQ: AtomicU64 = AtomicU64::new(1);

        if info.needs_host_evacuation {
            ensure_host_evacuated(&info.parent_dir);
        } else if info.rel_path == "/" && (info.pids_available || info.memory_available) {
            ensure_root_subtree_control(&info.parent_dir);
        }

        let seq = LEAF_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf_dir = info
            .parent_dir
            .join(format!("verso-{}-{seq}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&leaf_dir)?;

        // Configure resource controllers BEFORE any child process enters the leaf cgroup.
        if let Some(pids_val) = format_cgroup_pids_max(policy.limits.max_pids) {
            let pids_path = leaf_dir.join("pids.max");
            if pids_path.exists() {
                let _ = fs::write(&pids_path, pids_val);
            }
        }
        if let Some(mem_val) = format_cgroup_memory_max(policy.limits.max_memory_mib) {
            let mem_path = leaf_dir.join("memory.max");
            if mem_path.exists() {
                let _ = fs::write(&mem_path, mem_val);
                let swap_path = leaf_dir.join("memory.swap.max");
                if swap_path.exists() {
                    let _ = fs::write(&swap_path, "0\n");
                }
            }
        }
        if let Some(cpu_val) = format_cgroup_cpu_weight(policy.limits.background_qos) {
            let cpu_path = leaf_dir.join("cpu.weight");
            if cpu_path.exists() {
                let _ = fs::write(&cpu_path, cpu_val);
            }
        }

        let has_cgroup_kill = info.cgroup_kill || leaf_dir.join("cgroup.kill").exists();
        Ok(Self {
            leaf_dir,
            has_cgroup_kill,
        })
    }

    /// Pre-open `leaf/cgroup.procs` with `O_WRONLY | O_CLOEXEC | O_NOFOLLOW` so a forked
    /// child can execute async-signal-safe `write(fd, "0\n", 2)` inside `pre_exec`.
    pub fn open_procs_fd(&self) -> std::io::Result<OwnedFd> {
        let procs = self.leaf_dir.join("cgroup.procs");
        let cpath = CString::new(procs.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Move a spawned child PID into this leaf cgroup from the parent process
    /// (preserves `posix_spawn`/`vfork` for `verso-worker` before sending policy JSON).
    pub fn attach_pid(&self, pid: u32) -> std::io::Result<()> {
        fs::write(self.leaf_dir.join("cgroup.procs"), format!("{pid}\n"))
    }

    /// Atomically terminate every process/thread inside this leaf cgroup (including
    /// `setsid()` / double-forked daemonized grandchildren).
    pub fn kill_all(&self) {
        if self.has_cgroup_kill && fs::write(self.leaf_dir.join("cgroup.kill"), "1\n").is_ok() {
            return;
        }
        let self_pid = std::process::id() as libc::pid_t;
        let procs_path = self.leaf_dir.join("cgroup.procs");
        for _ in 0..16 {
            let Ok(content) = fs::read_to_string(&procs_path) else {
                break;
            };
            let mut killed_any = false;
            for line in content.lines() {
                if let Ok(pid) = line.trim().parse::<libc::pid_t>()
                    && pid > 0
                    && pid != self_pid
                {
                    unsafe {
                        let _ = libc::kill(pid, libc::SIGKILL);
                    }
                    killed_any = true;
                }
            }
            if !killed_any {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    pub fn leaf_dir(&self) -> &Path {
        &self.leaf_dir
    }
}

impl Drop for CgroupV2Guard {
    fn drop(&mut self) {
        self.kill_all();
        const BACKOFFS_MS: [u64; 6] = [0, 1, 2, 4, 8, 10];
        for attempt in 0..25usize {
            match fs::remove_dir(&self.leaf_dir) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                    if attempt > 0 && attempt.is_multiple_of(4) {
                        self.kill_all();
                    }
                    let ms = BACKOFFS_MS[attempt.min(BACKOFFS_MS.len() - 1)];
                    if ms > 0 {
                        std::thread::sleep(Duration::from_millis(ms));
                    } else {
                        std::thread::yield_now();
                    }
                }
                Err(_) => return,
            }
        }
    }
}

// ============================================================================
// Pillar 3.2: Linux Unprivileged Userns OverlayFS Capability Probe
// ============================================================================

struct ProbeDirGuard(PathBuf);

impl Drop for ProbeDirGuard {
    fn drop(&mut self) {
        // Kernel overlayfs creates `work/work` with mode 0o000; restore 0o700 before removal.
        let work_sub = self.0.join("work").join("work");
        if let Ok(c) = CString::new(work_sub.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chmod(c.as_ptr(), 0o700);
            }
        }
        let work_dir = self.0.join("work");
        if let Ok(c) = CString::new(work_dir.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chmod(c.as_ptr(), 0o700);
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Cached probe of unprivileged userns OverlayFS (`userxattr` + Landlock) on `std::env::temp_dir()`.
pub fn probe_unprivileged_overlayfs() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_unprivileged_overlayfs_at(&std::env::temp_dir()))
}

/// Probe whether unprivileged userns OverlayFS (`CLONE_NEWUSER | CLONE_NEWNS`, `userxattr`,
/// and Landlock copy-up compatibility) works with `upperdir`/`workdir` under `scratch_root`.
pub fn probe_unprivileged_overlayfs_at(scratch_root: &Path) -> bool {
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

    if fs::create_dir_all(scratch_root).is_err() {
        return false;
    }
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_dir = scratch_root.join(format!(".verso-ovl-probe-{}-{seq}", std::process::id()));
    let _guard = ProbeDirGuard(probe_dir.clone());

    let lower = probe_dir.join("lower");
    let upper = probe_dir.join("upper");
    let work = probe_dir.join("work");
    let merged = probe_dir.join("merged");
    if fs::create_dir_all(&lower).is_err()
        || fs::create_dir_all(&upper).is_err()
        || fs::create_dir_all(&work).is_err()
        || fs::create_dir_all(&merged).is_err()
    {
        return false;
    }
    if fs::write(lower.join("hello.txt"), b"hello").is_err() {
        return false;
    }

    let spec = OverlayMountSpec {
        lower_dir: lower,
        upper_dir: upper.clone(),
        work_dir: work,
        merged_dir: merged.clone(),
    };
    let Ok(mount_data) = build_overlay_mount_data(&spec) else {
        return false;
    };
    let Ok(merged_cpath) = CString::new(merged.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(hello_cpath) = CString::new(merged.join("hello.txt").as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(written_cpath) = CString::new(merged.join("written.txt").as_os_str().as_bytes()) else {
        return false;
    };

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();

    // All allocations complete BEFORE fork(); child executes strictly async-signal-safe syscalls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(1);
            }
            if write_proc_raw(b"/proc/self/setgroups\0", b"deny\n").is_err() {
                libc::_exit(2);
            }
            if write_proc_raw(b"/proc/self/uid_map\0", &uid_map).is_err() {
                libc::_exit(3);
            }
            if write_proc_raw(b"/proc/self/gid_map\0", &gid_map).is_err() {
                libc::_exit(4);
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                libc::_exit(5);
            }
            if libc::mount(
                c"overlay".as_ptr(),
                merged_cpath.as_ptr(),
                c"overlay".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID,
                mount_data.as_ptr() as *const libc::c_void,
            ) != 0
            {
                libc::_exit(6);
            }

            let abi = libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            );
            if abi >= 1 {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(7);
                }
                let mut handled_fs = ALL_FS_V1;
                if abi >= 2 {
                    handled_fs |= LANDLOCK_ACCESS_FS_REFER;
                }
                if abi >= 3 {
                    handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
                }
                let attr = LandlockRulesetAttr {
                    handled_access_fs: handled_fs,
                    handled_access_net: 0,
                    scoped: 0,
                };
                let ruleset_fd = libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &attr as *const LandlockRulesetAttr,
                    8usize,
                    0u32,
                ) as i32;
                if ruleset_fd < 0 {
                    libc::_exit(7);
                }
                let mfd = libc::open(
                    merged_cpath.as_ptr(),
                    libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                );
                if mfd < 0 {
                    libc::close(ruleset_fd);
                    libc::_exit(7);
                }
                let pb = LandlockPathBeneathAttr {
                    allowed_access: handled_fs,
                    parent_fd: mfd,
                };
                let rc_add = libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &pb as *const LandlockPathBeneathAttr,
                    0u32,
                );
                libc::close(mfd);
                if rc_add != 0 {
                    libc::close(ruleset_fd);
                    libc::_exit(7);
                }
                let rc_restrict = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
                libc::close(ruleset_fd);
                if rc_restrict != 0 {
                    libc::_exit(7);
                }
            }

            // Read lowerdir file through overlayfs mount
            let rfd = libc::open(hello_cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if rfd < 0 {
                libc::_exit(8);
            }
            let mut rbuf = [0u8; 8];
            let rn = libc::read(rfd, rbuf.as_mut_ptr() as *mut libc::c_void, rbuf.len());
            libc::close(rfd);
            if rn != 5 || &rbuf[..5] != b"hello" {
                libc::_exit(8);
            }

            // Write new file through overlayfs mount (lands in upperdir)
            let file_mode: libc::c_uint = 0o644;
            let wfd = libc::open(
                written_cpath.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                file_mode,
            );
            if wfd < 0 {
                libc::_exit(9);
            }
            let wn = libc::write(wfd, b"ok".as_ptr() as *const libc::c_void, 2);
            libc::close(wfd);
            if wn != 2 {
                libc::_exit(9);
            }
            libc::_exit(0);
        }
    }

    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        break;
    }

    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return false;
    }
    fs::read(upper.join("written.txt")).ok().as_deref() == Some(b"ok")
}

pub fn confine_current_process(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    confine_current_process_with_overlay(workspace_root, tmp_dir, policy, extra_rw_paths, None)
}

/// Permanently confine the current Linux process, optionally mounting an unprivileged userns
/// OverlayFS on `overlay.merged_dir` BEFORE Landlock and Seccomp-BPF are installed.
pub fn confine_current_process_with_overlay(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
    overlay: Option<&OverlayMountSpec>,
) -> SysResult<()> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;
    let plan = precompute_linux_plan(
        workspace_root,
        tmp_dir,
        policy,
        extra_rw_paths,
        overlay,
        None,
    )
    .map_err(|e| SysError::ConfinementFailed(format!("linux confinement plan failed: {e}")))?;
    close_extra_fds(plan.max_fd);
    apply_resource_limits(policy);
    match apply_precomputed_plan(&plan) {
        Ok(()) => Ok(()),
        Err(ApplyPlanError::OverlayMount(e)) => Err(SysError::OverlayMountFailed(e)),
        Err(ApplyPlanError::Other(e)) => Err(SysError::ConfinementFailed(format!(
            "linux confinement failed: {e}"
        ))),
    }
}

#[derive(Debug, Default)]
pub struct LinuxKernelBackend;

impl IsolationBackend for LinuxKernelBackend {
    fn name(&self) -> &'static str {
        "linux-landlock-seccomp-ns"
    }

    fn tier(&self) -> IsolationTier {
        IsolationTier::NativeKernel
    }

    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput> {
        let started = Instant::now();
        spec.policy
            .validate()
            .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

        if let Ok(meta) = fs::symlink_metadata(&spec.workspace_root)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink workspace_root: {}",
                spec.workspace_root.display()
            )));
        }
        if let Ok(meta) = fs::symlink_metadata(&spec.tmp_dir)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink tmp_dir: {}",
                spec.tmp_dir.display()
            )));
        }
        fs::create_dir_all(&spec.workspace_root)?;
        fs::create_dir_all(&spec.tmp_dir)?;

        let cgroup_guard = cached_delegated_cgroup_v2()
            .as_ref()
            .and_then(|info| CgroupV2Guard::create(info, &spec.policy).ok());
        let cgroup_procs_fd = cgroup_guard
            .as_ref()
            .and_then(|guard| guard.open_procs_fd().ok());
        let cgroup_procs_raw = cgroup_procs_fd.as_ref().map(|fd| fd.as_raw_fd());

        let env = spec.policy.build_child_env(&spec.cwd, &spec.tmp_dir);
        let plan = precompute_linux_plan(
            &spec.workspace_root,
            &spec.tmp_dir,
            &spec.policy,
            &[],
            spec.overlay.as_ref(),
            Some(&spec.cwd),
        )
        .map_err(|e| SysError::ConfinementFailed(format!("linux confinement plan failed: {e}")))?;
        let policy = spec.policy.clone();

        let (overlay_err_read, overlay_err_write) = if spec.overlay.is_some() {
            let (r, w) = create_cloexec_pipe()?;
            (Some(r), Some(w))
        } else {
            (None, None)
        };
        let overlay_err_write_raw = overlay_err_write.as_ref().map(|fd| fd.as_raw_fd());

        // When using OverlayFS, `spec.cwd` may be a subdirectory inside `merged_dir` that
        // does not exist until `mount("overlay")` runs in `pre_exec`. Start in `merged_dir`
        // and let `apply_precomputed_plan` `chdir` to `spec.cwd` immediately after mounting.
        let initial_cwd = spec
            .overlay
            .as_ref()
            .map_or(spec.cwd.as_path(), |ov| ov.merged_dir.as_path());

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(initial_cwd)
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
                // Async-signal-safe confinement: ZERO heap allocations after fork()!
                // 1. Place child into its leaf cgroup BEFORE close_extra_fds, unshare, Landlock, Seccomp.
                if let Some(cg_fd) = cgroup_procs_raw {
                    let _ = libc::write(cg_fd, b"0\n".as_ptr() as *const libc::c_void, 2);
                    let _ = libc::close(cg_fd);
                }
                if libc::setsid() < 0 {
                    let _ = libc::setpgid(0, 0);
                }
                close_extra_fds(plan.max_fd);
                apply_resource_limits(&policy);
                match apply_precomputed_plan(&plan) {
                    Ok(()) => Ok(()),
                    Err(ApplyPlanError::OverlayMount(e)) => {
                        report_overlay_errno(
                            overlay_err_write_raw,
                            e.raw_os_error().unwrap_or(libc::EIO),
                        );
                        Err(e)
                    }
                    Err(ApplyPlanError::Other(e)) => Err(e),
                }
            });
        }

        let spawn_res = cmd.spawn();
        // Drop parent copies of pre_exec write fds immediately so EOF / cgroup rmdir never block.
        drop(cgroup_procs_fd);
        drop(overlay_err_write);

        let mut child = match spawn_res {
            Ok(child) => {
                drop(overlay_err_read);
                child
            }
            Err(spawn_err) => {
                if let Some(ref read_fd) = overlay_err_read
                    && let Some(errno) = read_overlay_errno(read_fd)
                {
                    return Err(SysError::OverlayMountFailed(
                        std::io::Error::from_raw_os_error(errno),
                    ));
                }
                return Err(SysError::Io(spawn_err));
            }
        };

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

        let out = wait_with_limits_streaming(
            child,
            Duration::from_millis(spec.policy.limits.timeout_ms),
            spec.policy.limits.max_output_bytes,
            spec.policy.limits.strip_ansi_output,
            started,
            ProcessWatchdogLimits::default(),
            spec.on_output.clone(),
            || {
                if let Some(ref guard) = cgroup_guard {
                    guard.kill_all();
                }
            },
        );
        if let Some(t) = stdin_writer {
            let _ = t.join();
        }
        drop(cgroup_guard);
        out
    }
}

/// Spawn a confined long-lived child process under Linux Landlock + Seccomp + Namespaces
/// (+ delegated cgroup v2 when available), optionally attached to a dedicated host-opened
/// slave PTY (`pty_slave_path` + `pty_slave_fd`).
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
) -> SysResult<(std::process::Child, Option<CgroupV2Guard>)> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

    // Fail closed if egress broker relies on verso-worker's netns Unix-socket relay, which
    // direct session spawning does not start inside the child's private netns.
    if policy.network.proxy_socket_path.is_some() {
        return Err(SysError::ConfinementFailed(
            "long-lived sessions on Linux do not yet support egress-broker proxy_socket_path (use bash/exec for allowed_domains/secrets/bus on Linux)".into(),
        ));
    }

    for (label, dir) in [("workspace_root", workspace_root), ("tmp_dir", tmp_dir)] {
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return Err(SysError::ConfinementFailed(format!(
                "refusing symlink {label}: {}",
                dir.display()
            )));
        }
        fs::create_dir_all(dir)?;
    }

    let mut extra_rw: Vec<PathBuf> = Vec::new();
    if policy.limits.allow_pty
        && let Some(p) = pty_slave_path
    {
        extra_rw.push(p.to_path_buf());
        extra_rw.push(PathBuf::from("/dev/tty"));
    }

    let plan = precompute_linux_plan(workspace_root, tmp_dir, policy, &extra_rw, None, Some(cwd))
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;
    let cgroup_guard = cached_delegated_cgroup_v2()
        .as_ref()
        .and_then(|info| CgroupV2Guard::create(info, policy).ok());
    let cgroup_procs_fd = cgroup_guard
        .as_ref()
        .and_then(|guard| guard.open_procs_fd().ok());
    let cgroup_procs_raw = cgroup_procs_fd.as_ref().map(|fd| fd.as_raw_fd());

    let env = policy.build_child_env(cwd, tmp_dir);
    let policy_clone = policy.clone();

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
            if let Some(cg_fd) = cgroup_procs_raw {
                let _ = libc::write(cg_fd, b"0\n".as_ptr().cast(), 2);
                let _ = libc::close(cg_fd);
            }
            // Do NOT set PR_SET_PDEATHSIG here: sessions can be spawned from short-lived
            // RPC worker threads whose exit would otherwise SIGKILL the running session!
            if libc::setsid() < 0 {
                let _ = libc::setpgid(0, 0);
            }
            if let Some(sfd) = pty_slave_fd {
                if libc::ioctl(sfd, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(sfd, 0) < 0 || libc::dup2(sfd, 1) < 0 || libc::dup2(sfd, 2) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if sfd > 2 {
                    let _ = libc::close(sfd);
                }
            }
            close_extra_fds(plan.max_fd);
            apply_resource_limits(&policy_clone);
            apply_precomputed_plan(&plan).map_err(|e| match e {
                ApplyPlanError::OverlayMount(io) | ApplyPlanError::Other(io) => io,
            })
        });
    }

    let spawn_res = cmd.spawn();
    drop(cgroup_procs_fd);
    let child = spawn_res?;
    Ok((child, cgroup_guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_cgroup_v2_valid_and_invalid_cases() {
        assert_eq!(
            parse_proc_cgroup_v2("0::/user.slice/user-1000.slice/session-1.scope\n"),
            Some("/user.slice/user-1000.slice/session-1.scope".to_string())
        );
        assert_eq!(parse_proc_cgroup_v2("0::/\n"), Some("/".to_string()));
        assert_eq!(
            parse_proc_cgroup_v2(
                "12:pids:/user.slice\n1:name=systemd:/user.slice\n0::/user.slice/app.scope\n"
            ),
            Some("/user.slice/app.scope".to_string())
        );
        assert_eq!(parse_proc_cgroup_v2("1:name=systemd:/foo\n"), None);
        assert_eq!(parse_proc_cgroup_v2(""), None);
        assert_eq!(parse_proc_cgroup_v2("0::/../etc\n"), None);
        assert_eq!(parse_proc_cgroup_v2("0::/user.slice/../etc\n"), None);
        assert_eq!(parse_proc_cgroup_v2("0::/user\0slice\n"), None);
        assert_eq!(parse_proc_cgroup_v2("0::user.slice\n"), None);
    }

    #[test]
    fn cgroup_limit_formatting_matches_kernel_interface() {
        assert_eq!(format_cgroup_pids_max(64).as_deref(), Some("64\n"));
        assert_eq!(format_cgroup_pids_max(0), None);
        assert_eq!(
            format_cgroup_memory_max(512).as_deref(),
            Some("536870912\n")
        );
        assert_eq!(format_cgroup_memory_max(0), None);
        assert_eq!(format_cgroup_cpu_weight(true), Some("20\n"));
        assert_eq!(format_cgroup_cpu_weight(false), None);
    }

    #[test]
    fn detect_delegated_cgroup_v2_in_topologies() {
        let base = std::env::temp_dir().join(format!("verso-cg2-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // Topology 1: pre-enabled subtree_control in current_dir
        let t1 = base.join("t1");
        let t1_cur = t1.join("user.slice/app.scope");
        fs::create_dir_all(&t1_cur).unwrap();
        fs::write(t1_cur.join("cgroup.procs"), "").unwrap();
        fs::write(t1_cur.join("cgroup.subtree_control"), "pids memory\n").unwrap();
        fs::write(t1_cur.join("cgroup.kill"), "").unwrap();
        let info1 = detect_delegated_cgroup_v2_in(&t1, "0::/user.slice/app.scope\n").unwrap();
        assert_eq!(info1.parent_dir, t1_cur);
        assert!(info1.pids_available);
        assert!(info1.memory_available);
        assert!(info1.cgroup_kill);
        assert!(!info1.needs_host_evacuation);

        // Topology 2: supervisor-placed leaf under writable delegated parent
        let t2 = base.join("t2");
        let t2_parent = t2.join("user.slice/app.service");
        let t2_leaf = t2_parent.join("supervisor");
        fs::create_dir_all(&t2_leaf).unwrap();
        fs::write(t2_parent.join("cgroup.procs"), "").unwrap();
        fs::write(t2_parent.join("cgroup.subtree_control"), "pids memory\n").unwrap();
        fs::write(t2_leaf.join("cgroup.subtree_control"), "").unwrap();
        fs::write(t2_leaf.join("cgroup.kill"), "").unwrap();
        let info2 =
            detect_delegated_cgroup_v2_in(&t2, "0::/user.slice/app.service/supervisor\n").unwrap();
        assert_eq!(info2.parent_dir, t2_parent);
        assert!(info2.pids_available);
        assert!(info2.memory_available);
        assert!(info2.cgroup_kill);
        assert!(!info2.needs_host_evacuation);

        // Topology 3: direct scope with empty subtree_control & controllers available
        let t3 = base.join("t3");
        let t3_cur = t3.join("user.slice/direct.scope");
        fs::create_dir_all(&t3_cur).unwrap();
        fs::write(t3_cur.join("cgroup.procs"), "").unwrap();
        fs::write(t3_cur.join("cgroup.subtree_control"), "").unwrap();
        fs::write(t3_cur.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(t3_cur.join("cgroup.kill"), "").unwrap();
        let info3 = detect_delegated_cgroup_v2_in(&t3, "0::/user.slice/direct.scope\n").unwrap();
        assert_eq!(info3.parent_dir, t3_cur);
        assert!(info3.pids_available);
        assert!(info3.memory_available);
        assert!(info3.cgroup_kill);
        assert!(info3.needs_host_evacuation);

        // Non-delegated / missing cgroup.procs -> None
        let t4 = base.join("t4");
        let t4_cur = t4.join("user.slice/nodeleg.scope");
        fs::create_dir_all(&t4_cur).unwrap();
        assert!(detect_delegated_cgroup_v2_in(&t4, "0::/user.slice/nodeleg.scope\n").is_none());

        // Symlinked cgroup directory rejected -> None
        let t5 = base.join("t5");
        fs::create_dir_all(t5.join("real")).unwrap();
        std::os::unix::fs::symlink(t5.join("real"), t5.join("link")).unwrap();
        assert!(detect_delegated_cgroup_v2_in(&t5, "0::/link\n").is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn overlay_mount_option_injection_is_rejected() {
        assert!(is_safe_overlay_path(Path::new("/tmp/verso/run-1/merged")));
        assert!(!is_safe_overlay_path(Path::new("/tmp/a,b/merged")));
        assert!(!is_safe_overlay_path(Path::new("/tmp/a:b/merged")));
        assert!(!is_safe_overlay_path(Path::new("/tmp/a\\b/merged")));
        assert!(!is_safe_overlay_path(Path::new("/tmp/a\nb/merged")));
        assert!(!is_safe_overlay_path(Path::new("")));
    }
}
