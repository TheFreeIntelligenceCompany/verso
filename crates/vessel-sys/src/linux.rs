//! Fail-Closed Linux Native Kernel Sandbox Backend:
//! - Dynamic Landlock LSM ABI v1–v6 detection (FS + ABI v4 TCP + ABI v6 scoped
//!   signals & abstract Unix sockets) — **FAILS CLOSED** if Landlock fails!
//! - Compiled Seccomp-BPF syscall filter blocking dangerous kernel attack surface
//!   (`io_uring_*`, `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `kexec_load`, `mount`, `perf_event_open`).
//! - Unprivileged Namespaces (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`)
//!   with UID/GID map setup — **FAILS CLOSED** when air-gapped!
//! - Inherited FD hygiene (`SYS_close_range` / fd close loop) + `PR_SET_NO_NEW_PRIVS`
//!   + `setrlimit` (`AS`, `CPU`, `NOFILE`, `NPROC`) + optional delegated cgroup v2 (`cgroup.kill`).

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
use vessel_policy::{IsolationTier, SandboxPolicy};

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

fn blocked_syscalls() -> &'static [u32] {
    #[cfg(target_arch = "x86_64")]
    {
        &[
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
            libc::SYS_kexec_file_load as u32,
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_bpf as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_keyctl as u32,
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            438, // pidfd_getfd
        ]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[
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
            libc::SYS_kexec_file_load as u32,
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_bpf as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_keyctl as u32,
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            438, // pidfd_getfd
        ]
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        &[libc::SYS_ptrace as u32, libc::SYS_mount as u32]
    }
}

const LANDLOCK_RULE_NET_PORT: u32 = 2; // ABI v4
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

fn install_seccomp_bpf() -> std::io::Result<()> {
    let blocked = blocked_syscalls();
    let mut prog = Vec::with_capacity(blocked.len() + 6);

    // 1. Validate seccomp_data.arch (offset 4) first to defeat compat/x32 ABI bypasses!
    if let Some(arch) = expected_audit_arch() {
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
    }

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

fn add_landlock_path(
    ruleset_fd: i32,
    path: &Path,
    access: u64,
    handled_fs: u64,
) -> std::io::Result<()> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    // Landlock rejects READ_DIR / dir-only rights on non-directory files (e.g. /dev/null),
    // and rejects any bit not declared in the ruleset's handled_access_fs!
    let effective_access = if meta.is_dir() {
        access & handled_fs
    } else {
        access
            & handled_fs
            & (RO_FILE_FS | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE)
    };
    if effective_access == 0 {
        return Ok(());
    }
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
    unsafe {
        let fd = libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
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

fn apply_landlock_fail_closed(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw: &[PathBuf],
) -> std::io::Result<()> {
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
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Linux kernel Landlock LSM is unavailable (fail-closed)",
            ));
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

        // Restrict Landlock TCP connect ONLY when NOT already isolated in a private CLONE_NEWNET
        // (when `proxy_socket_path` is set, the process enters `CLONE_NEWNET` with a private `lo`
        // so it can run local HTTP test servers on 127.0.0.1:* while remaining physically isolated
        // from the internet and host localhost!).
        let restrict_tcp_to_proxy = !policy.network.allow_direct_network
            && policy.network.proxy_port.is_some()
            && policy.network.proxy_socket_path.is_none()
            && abi >= 4;
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: if restrict_tcp_to_proxy {
                LANDLOCK_ACCESS_NET_CONNECT_TCP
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
                    add_landlock_path(ruleset_fd, Path::new(p), RO_FS, handled_fs)?;
                }
                // `/dev/null` must be writable so standard shell redirections (`2>/dev/null`) work!
                add_landlock_path(ruleset_fd, Path::new("/dev/null"), rw_access, handled_fs)?;
            }
            for ro in &policy.fs.read_only_paths {
                add_landlock_path(ruleset_fd, ro, RO_FS, handled_fs)?;
            }
            add_landlock_path(ruleset_fd, workspace_root, rw_access, handled_fs)?;
            add_landlock_path(ruleset_fd, tmp_dir, rw_access, handled_fs)?;
            for rw in policy.fs.read_write_paths.iter().chain(extra_rw.iter()) {
                add_landlock_path(ruleset_fd, rw, rw_access, handled_fs)?;
            }
            if let Some(ref sock) = policy.network.proxy_socket_path {
                add_landlock_path(ruleset_fd, sock, rw_access, handled_fs)?;
            }
            if restrict_tcp_to_proxy
                && let Some(port) = policy.network.proxy_port
            {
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
        res
    }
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

fn apply_namespaces_fail_closed(policy: &SandboxPolicy) -> std::io::Result<()> {
    let airgapped = !policy.network.allow_direct_network
        && !policy.network.allow_loopback
        && policy.network.proxy_port.is_none()
        && policy.network.proxy_socket_path.is_none();
    let private_netns_via_unix_bridge =
        !policy.network.allow_direct_network && policy.network.proxy_socket_path.is_some();

    if airgapped || private_netns_via_unix_bridge {
        unsafe {
            let uid = libc::geteuid();
            let gid = libc::getegid();
            if libc::unshare(
                libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            fs::write("/proc/self/setgroups", "deny\n")?;
            fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))?;
            fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))?;
        }
        // Enable the isolated private `lo` interface (`127.0.0.1`) inside this netns so
        // sandboxed test suites (`node --test`, `pytest`, `cargo test`) can bind & fetch
        // ephemeral localhost servers with ZERO access to host localhost or the internet!
        bring_up_loopback();
    }
    Ok(())
}

fn close_extra_fds() {
    unsafe {
        // Preserve FD_CLOEXEC descriptors (such as Rust std's internal exec-error pipe!)
        for fd in 3..4096 {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                let _ = libc::close(fd);
            }
        }
    }
}

pub fn apply_resource_limits(policy: &SandboxPolicy) {
    unsafe {
        if policy.limits.background_qos {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }
        let cpu = libc::rlimit {
            rlim_cur: policy.limits.max_cpu_secs,
            rlim_max: policy.limits.max_cpu_secs.saturating_add(5),
        };
        let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);

        let nofile = libc::rlimit {
            rlim_cur: policy.limits.max_open_files,
            rlim_max: policy.limits.max_open_files,
        };
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);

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
            let data = libc::rlimit {
                rlim_cur: mem_bytes,
                rlim_max: mem_bytes,
            };
            let _ = libc::setrlimit(libc::RLIMIT_DATA, &data);
        }
    }
}

pub fn confine_current_process(
    workspace_root: &Path,
    tmp_dir: &Path,
    policy: &SandboxPolicy,
    extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    apply_resource_limits(policy);
    apply_namespaces_fail_closed(policy)
        .map_err(|e| SysError::ConfinementFailed(format!("unshare failed: {e}")))?;
    apply_landlock_fail_closed(workspace_root, tmp_dir, policy, extra_rw_paths)
        .map_err(|e| SysError::ConfinementFailed(format!("landlock failed: {e}")))?;
    install_seccomp_bpf()
        .map_err(|e| SysError::ConfinementFailed(format!("seccomp-bpf failed: {e}")))?;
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

        fs::create_dir_all(&spec.workspace_root)?;
        fs::create_dir_all(&spec.tmp_dir)?;

        let env = spec
            .policy
            .build_child_env(&spec.workspace_root, &spec.tmp_dir);
        let ws = spec.workspace_root.clone();
        let tmp = spec.tmp_dir.clone();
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
                let _ = libc::setpgid(0, 0);
                close_extra_fds();
                apply_resource_limits(&policy);
                apply_namespaces_fail_closed(&policy)?;
                apply_landlock_fail_closed(&ws, &tmp, &policy, &[])?;
                install_seccomp_bpf()?;
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        if let Some(ref input) = spec.stdin
            && let Some(mut stdin_pipe) = child.stdin.take()
        {
            let _ = stdin_pipe.write_all(input);
        }

        wait_with_limits(
            child,
            Duration::from_millis(spec.policy.limits.timeout_ms),
            spec.policy.limits.max_output_bytes,
            spec.policy.limits.strip_ansi_output,
            started,
        )
    }
}
