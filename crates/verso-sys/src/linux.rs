//! Fail-Closed Linux Native Kernel Sandbox Backend:
//! - Dynamic Landlock LSM ABI v1–v6 detection (FS + ABI v4 TCP + ABI v6 scoped
//!   signals & abstract Unix sockets) — **FAILS CLOSED** if Landlock fails!
//! - Compiled Seccomp-BPF syscall filter blocking dangerous kernel attack surface
//!   (`io_uring_*`, `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `kexec_load`, `mount`, `perf_event_open`).
//! - Unprivileged Namespaces (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`)
//!   with UID/GID map setup — **FAILS CLOSED** when air-gapped!
//! - Inherited FD hygiene (fd close loop preserving `FD_CLOEXEC`) + `PR_SET_NO_NEW_PRIVS`
//!   + `setrlimit` (`DATA`, `CPU`, `NOFILE`) + `setpriority(10)` background QoS.

use crate::process::wait_with_limits;
use crate::{ExecOutput, ExecSpec, IsolationBackend, SysError, SysResult};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
}

struct PrecomputedLinuxPlan {
    enter_netns: bool,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    paths: Vec<PrecomputedLandlockPath>,
    allow_direct_network: bool,
    proxy_port: Option<u16>,
    has_proxy_socket: bool,
    seccomp_prog: Vec<SockFilter>,
    max_fd: i32,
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

fn push_precomputed_path(
    out: &mut Vec<PrecomputedLandlockPath>,
    path: &Path,
    is_rw: bool,
    nofollow: bool,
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
    });
    Ok(())
}

fn precompute_linux_plan(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw: &[PathBuf],
) -> std::io::Result<PrecomputedLinuxPlan> {
    // Enter private network/user/IPC/UTS namespaces whenever direct network is denied
    // AND we are not relying on host-loopback TCP proxy_port (so both airgapped AND
    // allow_loopback-only AND Unix-socket proxy policies run in an isolated netns!).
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
    push_precomputed_path(&mut paths, tmp_dir, true, true)?;
    for rw in policy.fs.read_write_paths.iter().chain(extra_rw.iter()) {
        push_precomputed_path(&mut paths, rw, true, false)?;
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
        base_access
            & handled_fs
            & (RO_FILE_FS | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE)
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

/// Async-signal-safe application of namespaces + Landlock + seccomp-BPF (zero allocations!).
fn apply_precomputed_plan(plan: &PrecomputedLinuxPlan) -> std::io::Result<()> {
    if plan.enter_netns {
        unsafe {
            if libc::unshare(
                libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        write_proc_raw(b"/proc/self/setgroups\0", b"deny\n")?;
        write_proc_raw(b"/proc/self/uid_map\0", &plan.uid_map)?;
        write_proc_raw(b"/proc/self/gid_map\0", &plan.gid_map)?;
        bring_up_loopback();
    }

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let abi = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if abi < 1 {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }

        // Fail closed if TCP proxy port confinement is required without a private netns
        // and the kernel lacks Landlock ABI v4 (otherwise outbound TCP would be unrestricted!).
        let need_tcp_proxy_port =
            !plan.allow_direct_network && plan.proxy_port.is_some() && !plan.has_proxy_socket;
        if need_tcp_proxy_port && abi < 4 {
            return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP));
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

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: if need_tcp_proxy_port {
                LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP
            } else {
                0
            },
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
            return Err(std::io::Error::last_os_error());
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

    install_precomputed_seccomp_bpf(&plan.seccomp_prog)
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

fn setrlimit_clamped(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) {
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
    setrlimit_clamped(
        libc::RLIMIT_CPU,
        policy.limits.max_cpu_secs,
        policy.limits.max_cpu_secs.saturating_add(5),
    );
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

pub fn confine_current_process(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;
    let plan = precompute_linux_plan(workspace_root, tmp_dir, policy, extra_rw_paths)
        .map_err(|e| SysError::ConfinementFailed(format!("linux confinement plan failed: {e}")))?;
    close_extra_fds(plan.max_fd);
    apply_resource_limits(policy);
    apply_precomputed_plan(&plan)
        .map_err(|e| SysError::ConfinementFailed(format!("linux confinement failed: {e}")))?;
    Ok(())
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

        let env = spec.policy.build_child_env(&spec.cwd, &spec.tmp_dir);
        let plan = precompute_linux_plan(&spec.workspace_root, &spec.tmp_dir, &spec.policy, &[])
            .map_err(|e| {
                SysError::ConfinementFailed(format!("linux confinement plan failed: {e}"))
            })?;
        let policy = spec.policy.clone();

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
                // Async-signal-safe confinement: ZERO heap allocations after fork()!
                if libc::setsid() < 0 {
                    let _ = libc::setpgid(0, 0);
                }
                close_extra_fds(plan.max_fd);
                apply_resource_limits(&policy);
                apply_precomputed_plan(&plan)?;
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

        let out = wait_with_limits(
            child,
            Duration::from_millis(spec.policy.limits.timeout_ms),
            spec.policy.limits.max_output_bytes,
            spec.policy.limits.strip_ansi_output,
            started,
        );
        if let Some(t) = stdin_writer {
            let _ = t.join();
        }
        out
    }
}
