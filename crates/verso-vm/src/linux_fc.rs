//! Linux Firecracker (+ optional `jailer`) MicroVM host launcher.
//!
//! Zero external HTTP crates: talks directly to Firecracker's Unix domain API
//! socket (`PUT /machine-config`, `/boot-source`, `/drives/rootfs`, `/vsock`,
//! `/actions`) using `std::os::unix::net::UnixStream`.
//!
//! Firecracker guest-initiated vsock UDS convention:
//! - Configure `PUT /vsock` with `{"guest_cid": 3, "uds_path": "<vsock_uds_path>"}`.
//! - Host binds Unix listeners at `<host_vsock_base>_5000` (control/workspace) and
//!   optionally `<host_vsock_base>_5001` (egress relay) BEFORE starting the VM.
//! - Guest connects to `AF_VSOCK(CID=2, port=5000)` -> Firecracker connects straight
//!   to `<host_vsock_base>_5000` with raw stream framing!
//! - Zero `/network-interfaces` configured = hardware-enforced air-gap!
//! - When `VERSO_FIRECRACKER_JAILER` is set, stages verified assets read-only into
//!   `<chroot_base>/<exec_name>/<id>/root/` and launches Firecracker inside `jailer`
//!   with exact CLI flags (`--id`, `--exec-file`, `--uid`, `--gid`, `--chroot-base-dir`,
//!   optional `--new-pid-ns`, `-- --api-sock /run/api.sock`) and full `FcGuard` cleanup.

#[cfg(unix)]
use crate::assets::ResolvedVmAssets;
#[cfg(unix)]
use crate::egress_relay::{EgressTarget, VmEgressRelay};
#[cfg(unix)]
use crate::protocol::{
    GuestReady, VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, WorkspaceBundle, WorkspaceDelta, read_ready,
};
#[cfg(unix)]
use crate::warm_pool::{
    DEFAULT_WARM_VM_BOOT_TIMEOUT, DEFAULT_WARM_VM_VCPUS, WarmMicroVm, WarmVmResources,
    is_pid_alive, remove_dir_all_safe,
};
#[cfg(unix)]
use crate::{VmError, VmExecSpec, VmResult};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::ffi::{CString, OsString};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
#[cfg(unix)]
use std::time::{Duration, Instant};
#[cfg(unix)]
use verso_sys::ExecOutput;

/// Conservative Unix domain socket `sun_path` limit (safe for both Linux 108 and macOS 104).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_UNIX_SOCK_PATH_BYTES: usize = 103;

/// Send a single HTTP/1.1 `PUT <path>` JSON request over Firecracker's Unix API socket
/// and require a `2xx` status code.
///
/// Parses the HTTP status line and response headers directly (respecting `204 No Content`
/// and `Content-Length`) so keep-alive connections never block waiting for peer EOF.
#[cfg(unix)]
pub fn firecracker_api_put(api_sock: &Path, path: &str, json_body: &str) -> io::Result<()> {
    let mut stream = UnixStream::connect(api_sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = (&mut reader).take(4096).read_line(&mut status_line)?;
    if n == 0 || !status_line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("Firecracker PUT {path}: malformed or empty HTTP status line"),
        ));
    }
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = (&mut reader).take(4096).read_line(&mut line)?;
        if n == 0 {
            break;
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > 16 * 1024 {
            return Err(io::Error::other(format!(
                "Firecracker PUT {path}: response headers exceeded 16 KiB"
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(len) = val.trim().parse::<usize>()
        {
            content_length = Some(len);
        }
    }

    let mut body = Vec::new();
    if code != 204 && code != 304 {
        if let Some(len) = content_length {
            let cap = len.min(64 * 1024);
            let mut buf = vec![0u8; cap];
            if cap > 0 {
                reader.read_exact(&mut buf)?;
                body = buf;
            }
        } else if !(200..300).contains(&code) {
            let _ = (&mut reader).take(64 * 1024).read_to_end(&mut body);
        }
    }

    if !(200..300).contains(&code) {
        return Err(io::Error::other(format!(
            "Firecracker PUT {path} failed ({}): {}",
            status_line.trim(),
            String::from_utf8_lossy(&body)
        )));
    }
    Ok(())
}

/// Host-initiated Firecracker vsock dial helper (`CONNECT <port>\n` -> `OK <host_port>\n`),
/// returning a `BufReader<UnixStream>` so any payload bytes buffered past `\n` are preserved!
#[cfg(unix)]
pub fn firecracker_vsock_connect(
    vsock_uds: &Path,
    guest_port: u32,
    timeout: Duration,
) -> io::Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(vsock_uds)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    writeln!(stream, "CONNECT {guest_port}")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = (&mut reader).take(128).read_line(&mut line)?;
    if n == 0 || !line.ends_with('\n') || !line.starts_with("OK ") {
        return Err(io::Error::other(format!(
            "Firecracker vsock CONNECT {guest_port} rejected: '{}'",
            line.trim()
        )));
    }
    Ok(reader)
}

/// Configuration for launching Firecracker inside its official `jailer` wrapper.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JailerConfig {
    pub jailer_bin: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub chroot_base_override: Option<PathBuf>,
    pub new_pid_ns: bool,
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl JailerConfig {
    /// Resolve UID/GID (defaulting to current `geteuid()`/`getegid()`),
    /// optional `VERSO_FIRECRACKER_JAILER_CHROOT_BASE`, and
    /// optional `VERSO_FIRECRACKER_JAILER_NEW_PID_NS`.
    pub(crate) fn from_env(jailer_bin: PathBuf) -> VmResult<Self> {
        Self::from_lookup(jailer_bin, |k| std::env::var(k).ok())
    }

    /// Deterministic testable variant accepting an env lookup closure.
    pub(crate) fn from_lookup<F>(jailer_bin: PathBuf, get_env: F) -> VmResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let uid = match get_env("VERSO_FIRECRACKER_JAILER_UID") {
            Some(ref s) if !s.trim().is_empty() => s.trim().parse::<u32>().map_err(|_| {
                VmError::Unavailable(format!(
                    "invalid VERSO_FIRECRACKER_JAILER_UID '{}': expected unsigned 32-bit integer",
                    s.trim()
                ))
            })?,
            _ => unsafe { libc::geteuid() },
        };

        let gid = match get_env("VERSO_FIRECRACKER_JAILER_GID") {
            Some(ref s) if !s.trim().is_empty() => s.trim().parse::<u32>().map_err(|_| {
                VmError::Unavailable(format!(
                    "invalid VERSO_FIRECRACKER_JAILER_GID '{}': expected unsigned 32-bit integer",
                    s.trim()
                ))
            })?,
            _ => unsafe { libc::getegid() },
        };

        let chroot_base_override = match get_env("VERSO_FIRECRACKER_JAILER_CHROOT_BASE") {
            Some(ref s) if !s.trim().is_empty() => {
                let p = PathBuf::from(s.trim());
                if !p.is_absolute() {
                    return Err(VmError::Unavailable(format!(
                        "VERSO_FIRECRACKER_JAILER_CHROOT_BASE '{}' must be an absolute path",
                        p.display()
                    )));
                }
                Some(p)
            }
            _ => None,
        };

        let new_pid_ns = match get_env("VERSO_FIRECRACKER_JAILER_NEW_PID_NS") {
            Some(ref s) if !s.trim().is_empty() => {
                let v = s.trim();
                if v.eq_ignore_ascii_case("1")
                    || v.eq_ignore_ascii_case("true")
                    || v.eq_ignore_ascii_case("yes")
                {
                    true
                } else if v.eq_ignore_ascii_case("0")
                    || v.eq_ignore_ascii_case("false")
                    || v.eq_ignore_ascii_case("no")
                {
                    false
                } else {
                    return Err(VmError::Unavailable(format!(
                        "invalid VERSO_FIRECRACKER_JAILER_NEW_PID_NS '{v}': expected 1/true/yes or 0/false/no"
                    )));
                }
            }
            _ => false,
        };

        Ok(Self {
            jailer_bin,
            uid,
            gid,
            chroot_base_override,
            new_pid_ns,
        })
    }
}

/// Resolve Firecracker `jailer` configuration fail-closed from `assets` and environment.
///
/// If `VERSO_FIRECRACKER_JAILER` is set & non-empty in the environment, NEVER silently
/// falls back to unjailed Firecracker.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn resolve_jailer_config(assets: &ResolvedVmAssets) -> VmResult<Option<JailerConfig>> {
    if let Some(ref jailer_bin) = assets.firecracker_jailer {
        if !jailer_bin.is_file() {
            return Err(VmError::Unavailable(format!(
                "VERSO_FIRECRACKER_JAILER '{}' does not exist or is not a regular file",
                jailer_bin.display()
            )));
        }
        return JailerConfig::from_env(jailer_bin.clone()).map(Some);
    }
    if let Ok(raw) = std::env::var("VERSO_FIRECRACKER_JAILER")
        && !raw.trim().is_empty()
    {
        return Err(VmError::Unavailable(format!(
            "VERSO_FIRECRACKER_JAILER '{}' does not exist or is not a regular file (refusing unjailed Firecracker fallback)",
            raw.trim()
        )));
    }
    Ok(None)
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageMethod {
    HardLink,
    ReadOnlyCopy,
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct FcApiPaths {
    pub kernel_image_path: String,
    pub initrd_path: Option<String>,
    pub rootfs_path: Option<String>,
    pub vsock_uds_path: String,
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct FcLaunchLayout {
    pub program: PathBuf,
    pub argv: Vec<OsString>,
    pub host_api_sock: PathBuf,
    pub host_vsock_base: PathBuf,
    pub api_paths: FcApiPaths,
    pub socket_owner: Option<(u32, u32)>,
    pub pid_file: Option<PathBuf>,
}

/// Setup-phase RAII guard that removes `cleanup_dir` if an error occurs before `FcGuard`
/// takes ownership.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct StagingDirGuard(Option<PathBuf>);

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl StagingDirGuard {
    fn take(&mut self) -> PathBuf {
        self.0
            .take()
            .expect("staging dir guard already transferred")
    }
}

#[cfg(unix)]
impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = remove_dir_all_safe(&dir);
        }
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn random_hex(num_bytes: usize) -> io::Result<String> {
    let mut rnd = vec![0u8; num_bytes];
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < rnd.len() {
            let n = unsafe {
                libc::getrandom(
                    rnd[filled..].as_mut_ptr() as *mut libc::c_void,
                    rnd.len() - filled,
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::other("getrandom returned 0 bytes"));
            }
            filled += n as usize;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let rc = unsafe { libc::getentropy(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Generate a Firecracker-valid CSPRNG VM ID (`verso-<16hex>`, strictly matching `^[a-zA-Z0-9-]{1,64}$`).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn generate_vm_id() -> io::Result<String> {
    Ok(format!("verso-{}", random_hex(8)?))
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn create_private_dir(prefix: &str, rand_bytes: usize) -> io::Result<PathBuf> {
    for _ in 0..16 {
        let hex = random_hex(rand_bytes)?;
        let dir = PathBuf::from(format!("{prefix}{hex}"));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("failed to create unique private directory with prefix '{prefix}'"),
    ))
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lchown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains NUL byte: {}", path.display()),
        )
    })?;
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "failed to chown '{}' to {uid}:{gid} (EPERM: distinct VERSO_FIRECRACKER_JAILER_UID/GID requires CAP_CHOWN or root): {err}",
                    path.display()
                ),
            ));
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_unix_sock_len(path: &Path) -> VmResult<()> {
    let len = path.as_os_str().as_bytes().len();
    if len > MAX_UNIX_SOCK_PATH_BYTES {
        return Err(VmError::Launch(format!(
            "Unix socket path '{}' ({len} bytes) exceeds {MAX_UNIX_SOCK_PATH_BYTES}-byte SUN_LEN limit (use a shorter VERSO_FIRECRACKER_JAILER_CHROOT_BASE)",
            path.display()
        )));
    }
    Ok(())
}

/// Build exact Firecracker 1.x `jailer` CLI args:
/// `--id <id> --exec-file <fc_bin> --uid <uid> --gid <gid> --chroot-base-dir <base> [--new-pid-ns] -- --api-sock /run/api.sock`
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn build_jailer_argv(
    vm_id: &str,
    fc_bin: &Path,
    uid: u32,
    gid: u32,
    chroot_base: &Path,
    new_pid_ns: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("--id"),
        OsString::from(vm_id),
        OsString::from("--exec-file"),
        fc_bin.as_os_str().to_os_string(),
        OsString::from("--uid"),
        OsString::from(uid.to_string()),
        OsString::from("--gid"),
        OsString::from(gid.to_string()),
        OsString::from("--chroot-base-dir"),
        chroot_base.as_os_str().to_os_string(),
    ];
    if new_pid_ns {
        args.push(OsString::from("--new-pid-ns"));
    }
    args.push(OsString::from("--"));
    args.push(OsString::from("--api-sock"));
    args.push(OsString::from("/run/api.sock"));
    args
}

/// Verify `src` is a non-empty regular file (and optionally SHA-256), then stage into `dst`
/// via `fs::hard_link` (only when safe & readable for `(target_uid, target_gid)`) with a
/// `0o400` read-only copy fallback.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn stage_asset_into_chroot(
    src: &Path,
    dst: &Path,
    target_uid: u32,
    target_gid: u32,
    expected_sha256: Option<&str>,
) -> io::Result<StageMethod> {
    let host_euid = unsafe { libc::geteuid() };
    let host_egid = unsafe { libc::getegid() };
    let dropping_privs = target_uid != host_euid || target_gid != host_egid;
    stage_asset_into_chroot_impl(
        src,
        dst,
        target_uid,
        target_gid,
        expected_sha256,
        true,
        dropping_privs,
    )
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn stage_asset_into_chroot_impl(
    src: &Path,
    dst: &Path,
    target_uid: u32,
    target_gid: u32,
    expected_sha256: Option<&str>,
    allow_hardlink: bool,
    dropping_privs: bool,
) -> io::Result<StageMethod> {
    let canon_src = fs::canonicalize(src)?;
    let mut src_file = fs::File::open(&canon_src)?;
    let meta = src_file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("asset '{}' is not a regular file", src.display()),
        ));
    }
    if meta.len() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("asset '{}' is empty", src.display()),
        ));
    }

    if let Some(expected) = expected_sha256 {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut actual = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut actual, "{b:02x}");
        }
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "asset '{}' SHA-256 mismatch before chroot staging: expected {}, got {actual}",
                    src.display(),
                    expected.trim()
                ),
            ));
        }
        src_file.seek(SeekFrom::Start(0))?;
    }

    let mode = meta.mode();
    let src_uid = meta.uid();
    let src_gid = meta.gid();

    let readable_by_target = if target_uid == 0 {
        true
    } else if src_uid == target_uid {
        (mode & 0o400) != 0
    } else if src_gid == target_gid {
        (mode & 0o040) != 0
    } else {
        (mode & 0o004) != 0
    };

    // Treat any source inode owned by `target_uid` (or root) as writable because a POSIX
    // inode owner can always `chmod` the inode writable and mutate a hardlinked cache file.
    let writable_by_target = if target_uid == 0 || src_uid == target_uid {
        true
    } else if src_gid == target_gid {
        (mode & 0o020) != 0
    } else {
        (mode & 0o002) != 0
    };

    // Never hardlink if dropping privileges to a UID/GID that could write to the host cache inode!
    // Also never `chmod` or `chown` a hardlinked file.
    let can_hardlink =
        allow_hardlink && readable_by_target && (!dropping_privs || !writable_by_target);
    if can_hardlink {
        match fs::hard_link(&canon_src, dst) {
            Ok(()) => return Ok(StageMethod::HardLink),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EXDEV) | Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::EMLINK)
                ) => {}
            Err(e) => return Err(e),
        }
    }

    // Read-only copy fallback: create exclusively (never follows symlinks at `dst`),
    // stream from already-verified `src_file`, chown if needed, and lock to `0o400`.
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    let copy_res = io::copy(&mut src_file, &mut dst_file);
    drop(dst_file);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    if dropping_privs && let Err(e) = lchown_path(dst, target_uid, target_gid) {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    if let Err(e) = fs::set_permissions(dst, fs::Permissions::from_mode(0o400)) {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(StageMethod::ReadOnlyCopy)
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn prepare_launch_layout(
    assets: &ResolvedVmAssets,
    fc_bin: &Path,
    jailer: Option<&JailerConfig>,
) -> VmResult<(FcLaunchLayout, StagingDirGuard)> {
    match jailer {
        None => {
            let run_dir = create_private_dir("/tmp/vfc-", 8)?;
            let guard = StagingDirGuard(Some(run_dir.clone()));
            let host_api_sock = run_dir.join("api.sock");
            let host_vsock_base = run_dir.join("v.sock");
            let ctrl_sock = PathBuf::from(format!(
                "{}_{}",
                host_vsock_base.display(),
                VSOCK_CONTROL_PORT
            ));
            let egress_sock = PathBuf::from(format!(
                "{}_{}",
                host_vsock_base.display(),
                VSOCK_EGRESS_PORT
            ));
            validate_unix_sock_len(&host_api_sock)?;
            validate_unix_sock_len(&ctrl_sock)?;
            validate_unix_sock_len(&egress_sock)?;

            let layout = FcLaunchLayout {
                program: fc_bin.to_path_buf(),
                argv: vec![
                    OsString::from("--api-sock"),
                    host_api_sock.as_os_str().to_os_string(),
                ],
                host_api_sock,
                host_vsock_base: host_vsock_base.clone(),
                api_paths: FcApiPaths {
                    kernel_image_path: assets.kernel.display().to_string(),
                    initrd_path: assets.initrd.as_ref().map(|p| p.display().to_string()),
                    rootfs_path: assets.rootfs.as_ref().map(|p| p.display().to_string()),
                    vsock_uds_path: host_vsock_base.display().to_string(),
                },
                socket_owner: None,
                pid_file: None,
            };
            Ok((layout, guard))
        }
        Some(cfg) => {
            let canon_fc_bin = fs::canonicalize(fc_bin).map_err(|e| {
                VmError::Launch(format!(
                    "failed to canonicalize Firecracker binary '{}': {e}",
                    fc_bin.display()
                ))
            })?;
            let exec_name = canon_fc_bin
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && !s.contains('/') && *s != "." && *s != "..")
                .ok_or_else(|| {
                    VmError::Launch(format!(
                        "invalid Firecracker executable basename in '{}'",
                        canon_fc_bin.display()
                    ))
                })?;

            let vm_id = generate_vm_id()?;
            let (chroot_base, vm_instance_dir, cleanup_dir) =
                if let Some(ref shared_base) = cfg.chroot_base_override {
                    let instance_dir = shared_base.join(exec_name).join(&vm_id);
                    (shared_base.clone(), instance_dir.clone(), instance_dir)
                } else {
                    let private_base = create_private_dir("/tmp/vfc-j-", 4)?;
                    let instance_dir = private_base.join(exec_name).join(&vm_id);
                    (private_base.clone(), instance_dir, private_base)
                };

            let guard = StagingDirGuard(Some(cleanup_dir.clone()));

            let chroot_root = vm_instance_dir.join("root");
            let run_dir = chroot_root.join("run");
            fs::create_dir_all(&run_dir)?;

            let host_euid = unsafe { libc::geteuid() };
            let host_egid = unsafe { libc::getegid() };
            let socket_owner = if cfg.uid != host_euid || cfg.gid != host_egid {
                Some((cfg.uid, cfg.gid))
            } else {
                None
            };

            if socket_owner.is_some() {
                fs::set_permissions(&chroot_root, fs::Permissions::from_mode(0o755))?;
                fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
                lchown_path(&run_dir, cfg.uid, cfg.gid)?;
            } else {
                fs::set_permissions(&chroot_root, fs::Permissions::from_mode(0o700))?;
                fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;
            }

            let host_api_sock = run_dir.join("api.sock");
            let host_vsock_base = run_dir.join("v.sock");
            let ctrl_sock = PathBuf::from(format!(
                "{}_{}",
                host_vsock_base.display(),
                VSOCK_CONTROL_PORT
            ));
            let egress_sock = PathBuf::from(format!(
                "{}_{}",
                host_vsock_base.display(),
                VSOCK_EGRESS_PORT
            ));
            validate_unix_sock_len(&host_api_sock)?;
            validate_unix_sock_len(&ctrl_sock)?;
            validate_unix_sock_len(&egress_sock)?;

            stage_asset_into_chroot(
                &assets.kernel,
                &chroot_root.join("kernel"),
                cfg.uid,
                cfg.gid,
                None,
            )?;
            if let Some(ref initrd) = assets.initrd {
                stage_asset_into_chroot(
                    initrd,
                    &chroot_root.join("initrd"),
                    cfg.uid,
                    cfg.gid,
                    None,
                )?;
            }
            if let Some(ref rootfs) = assets.rootfs {
                stage_asset_into_chroot(
                    rootfs,
                    &chroot_root.join("rootfs.ext4"),
                    cfg.uid,
                    cfg.gid,
                    None,
                )?;
            }

            let argv = build_jailer_argv(
                &vm_id,
                &canon_fc_bin,
                cfg.uid,
                cfg.gid,
                &chroot_base,
                cfg.new_pid_ns,
            );
            let pid_file = cfg
                .new_pid_ns
                .then(|| chroot_root.join(format!("{exec_name}.pid")));

            let layout = FcLaunchLayout {
                program: cfg.jailer_bin.clone(),
                argv,
                host_api_sock,
                host_vsock_base,
                api_paths: FcApiPaths {
                    kernel_image_path: "/kernel".to_string(),
                    initrd_path: assets.initrd.as_ref().map(|_| "/initrd".to_string()),
                    rootfs_path: assets.rootfs.as_ref().map(|_| "/rootfs.ext4".to_string()),
                    vsock_uds_path: "/run/v.sock".to_string(),
                },
                socket_owner,
                pid_file,
            };
            Ok((layout, guard))
        }
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
type WatchdogHandle = (Arc<(Mutex<bool>, Condvar)>, JoinHandle<()>);

/// Owns VMM child lifecycle, boot watchdog join, egress relay shutdown, and full chroot
/// cleanup on `Drop` until ownership is transferred into [`WarmVmResources`].
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct FcGuard {
    child: Option<Child>,
    pgid: libc::pid_t,
    pid_ns_pid: Option<libc::pid_t>,
    watchdog: Option<WatchdogHandle>,
    egress_relay: Option<VmEgressRelay>,
    cleanup_dir: Option<PathBuf>,
    stderr_thread: Option<JoinHandle<String>>,
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl FcGuard {
    fn cancel_and_join_watchdog(&mut self) {
        if let Some((wd_state, handle)) = self.watchdog.take() {
            {
                let (lock, cvar) = &*wd_state;
                *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cvar.notify_all();
            }
            let _ = handle.join();
        }
    }

    fn teardown_and_collect_stderr(&mut self) -> String {
        // 1. Cancel & join watchdog FIRST (eliminates PID-reuse kill race).
        self.cancel_and_join_watchdog();

        // 2. Kill VMM process group, --new-pid-ns child, and direct child.
        let pgid = std::mem::replace(&mut self.pgid, 0);
        if pgid > 0 {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        if let Some(pid) = self.pid_ns_pid
            && pid > 0
        {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
        }
        if let Some(ref mut child) = self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
        if let Some(pid) = self.pid_ns_pid.take()
            && pid > 0
        {
            let deadline = Instant::now() + Duration::from_millis(500);
            while is_pid_alive(pid) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
        }

        // 3. Drop egress relay BEFORE removing chroot/run directory.
        self.egress_relay = None;

        // 4. Symlink-safe full chroot/run directory removal.
        if let Some(dir) = self.cleanup_dir.take() {
            let _ = remove_dir_all_safe(&dir);
        }

        // 5. Collect bounded stderr.
        self.stderr_thread
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default()
    }

    /// Transfer all live VMM resources into [`WarmVmResources`] after boot succeeds.
    /// Cancels & joins the boot watchdog first and disarms `FcGuard::drop`.
    fn into_warm_resources(mut self) -> WarmVmResources {
        self.cancel_and_join_watchdog();
        let pgid = (self.pgid > 0).then_some(self.pgid);
        self.pgid = 0;
        WarmVmResources {
            child: self.child.take(),
            pgid,
            pid_ns_pid: self.pid_ns_pid.take(),
            liveness_pipe: None,
            egress_relay: self.egress_relay.take(),
            cleanup_dir: self.cleanup_dir.take(),
            stderr_thread: self.stderr_thread.take(),
            reaped: false,
        }
    }
}

#[cfg(unix)]
impl Drop for FcGuard {
    fn drop(&mut self) {
        let _ = self.teardown_and_collect_stderr();
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy)]
struct PidFileWatch<'a> {
    path: &'a Path,
    expected_uid: Option<u32>,
    dropping_privs: bool,
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn try_read_pid_file(
    pid_file: &Path,
    expected_uid: Option<u32>,
    dropping_privs: bool,
) -> Option<libc::pid_t> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let c_path = CString::new(pid_file.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    if !(0..=32).contains(&st.st_size) {
        return None;
    }
    if dropping_privs && st.st_uid != unsafe { libc::geteuid() } {
        return None;
    }

    let mut buf = Vec::with_capacity(33);
    if file.take(33).read_to_end(&mut buf).is_err() || buf.len() > 32 {
        return None;
    }
    let text = std::str::from_utf8(&buf).ok()?;
    let pid = text.trim().parse::<libc::pid_t>().ok()?;
    if pid <= 1 || pid == std::process::id() as libc::pid_t {
        return None;
    }

    #[cfg(target_os = "linux")]
    if let Some(uid) = expected_uid
        && let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status"))
    {
        let uid_matches = status.lines().find_map(|line| {
            let rest = line.strip_prefix("Uid:")?;
            let mut fields = rest.split_whitespace();
            let real_uid = fields.next()?.parse::<u32>().ok()?;
            let eff_uid = fields.next()?.parse::<u32>().ok()?;
            Some(real_uid == uid && eff_uid == uid)
        });
        if uid_matches != Some(true) {
            return None;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_uid;

    Some(pid)
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn wait_for_socket(
    path: &Path,
    child: &mut Child,
    pid_watch: Option<PidFileWatch<'_>>,
    pid_ns_pid: &mut Option<libc::pid_t>,
    pid_ns_shared: &AtomicI32,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Firecracker boot cancelled",
            ));
        }
        if let Some(pw) = pid_watch
            && pid_ns_pid.is_none()
            && let Some(pid) = try_read_pid_file(pw.path, pw.expected_uid, pw.dropping_privs)
        {
            *pid_ns_pid = Some(pid);
            pid_ns_shared.store(pid, Ordering::Release);
        }
        if path.exists() && UnixStream::connect(path).is_ok() {
            if let Some(pw) = pid_watch
                && pid_ns_pid.is_none()
                && let Some(pid) = try_read_pid_file(pw.path, pw.expected_uid, pw.dropping_privs)
            {
                *pid_ns_pid = Some(pid);
                pid_ns_shared.store(pid, Ordering::Release);
            }
            return Ok(());
        }
        if let Ok(Some(st)) = child.try_wait() {
            if pid_watch.is_some() && st.success() {
                // With `--new-pid-ns`, `jailer` forks Firecracker into a new PID namespace,
                // writes `<exec_name>.pid`, and exits `0` in the parent!
                if let Some(pid) = *pid_ns_pid
                    && !is_pid_alive(pid)
                {
                    return Err(io::Error::other(format!(
                        "jailed firecracker pid {pid} exited prematurely before API socket appeared"
                    )));
                }
            } else {
                return Err(io::Error::other(format!(
                    "firecracker exited prematurely with status {st}"
                )));
            }
        } else if let Some(pid) = *pid_ns_pid
            && !is_pid_alive(pid)
        {
            return Err(io::Error::other(format!(
                "jailed firecracker pid {pid} exited prematurely"
            )));
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("Firecracker API socket '{}' did not appear", path.display()),
    ))
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut Child,
    pid_watch: Option<PidFileWatch<'_>>,
    pid_ns_pid: &mut Option<libc::pid_t>,
    pid_ns_shared: &AtomicI32,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Firecracker boot cancelled",
            ));
        }
        if let Some(pw) = pid_watch
            && pid_ns_pid.is_none()
            && let Some(pid) = try_read_pid_file(pw.path, pw.expected_uid, pw.dropping_privs)
        {
            *pid_ns_pid = Some(pid);
            pid_ns_shared.store(pid, Ordering::Release);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(Some(st)) = child.try_wait() {
                    if pid_watch.is_some() && st.success() {
                        if let Some(pid) = *pid_ns_pid
                            && !is_pid_alive(pid)
                        {
                            return Err(io::Error::other(format!(
                                "jailed firecracker pid {pid} exited prematurely before guest vsock connected"
                            )));
                        }
                    } else {
                        return Err(io::Error::other(format!(
                            "firecracker exited prematurely with status {st}"
                        )));
                    }
                } else if let Some(pid) = *pid_ns_pid
                    && !is_pid_alive(pid)
                {
                    return Err(io::Error::other(format!(
                        "jailed firecracker pid {pid} exited prematurely"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for Firecracker guest vsock connection",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FcBootParams<'a> {
    pub assets: &'a ResolvedVmAssets,
    pub mem_mib: u64,
    pub vcpus: u32,
    pub egress_target: Option<&'a EgressTarget>,
    pub boot_timeout: Duration,
    pub cancel: Option<&'a AtomicBool>,
    pub jailer_cfg: Option<JailerConfig>,
    pub check_kvm: bool,
}

/// Internal Firecracker (+ optional `jailer`) boot routine up to `TAG_READY`.
///
/// `check_kvm = false` enables full cross-platform mock-jailer integration testing without `/dev/kvm`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn boot_firecracker_internal(params: FcBootParams<'_>) -> VmResult<WarmMicroVm> {
    if params.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(VmError::Launch("Firecracker boot cancelled".into()));
    }

    let fc_bin = params.assets.firecracker_bin.as_ref().ok_or_else(|| {
        VmError::Unavailable(
            "`firecracker` binary not found in PATH or VERSO_FIRECRACKER_BIN".into(),
        )
    })?;

    if params.check_kvm
        && OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_err()
    {
        return Err(VmError::Unavailable(
            "/dev/kvm is unavailable or lacks read/write permission".into(),
        ));
    }

    let mem_mib = params.mem_mib.clamp(128, 4096);
    let vcpus = params.vcpus.clamp(1, 8);
    let boot_timeout = if params.boot_timeout.is_zero() {
        DEFAULT_WARM_VM_BOOT_TIMEOUT
    } else {
        params.boot_timeout
    };

    let (layout, mut staging_guard) =
        prepare_launch_layout(params.assets, fc_bin, params.jailer_cfg.as_ref())?;

    // Bind host vsock listeners BEFORE spawning Firecracker / jailer!
    let ctrl_sock = PathBuf::from(format!(
        "{}_{}",
        layout.host_vsock_base.display(),
        VSOCK_CONTROL_PORT
    ));
    let ctrl_listener = UnixListener::bind(&ctrl_sock)?;
    fs::set_permissions(&ctrl_sock, fs::Permissions::from_mode(0o600))?;
    if let Some((uid, gid)) = layout.socket_owner {
        lchown_path(&ctrl_sock, uid, gid)?;
    }

    let egress_relay = if let Some(target) = params.egress_target {
        let esock = PathBuf::from(format!(
            "{}_{}",
            layout.host_vsock_base.display(),
            VSOCK_EGRESS_PORT
        ));
        let relay = VmEgressRelay::start(esock.clone(), target.clone())?;
        if let Some((uid, gid)) = layout.socket_owner {
            lchown_path(&esock, uid, gid)?;
        }
        Some(relay)
    } else {
        None
    };

    let mut cmd = Command::new(&layout.program);
    // Modern Firecracker (>= 1.x) enables full seccomp filtering by default without `--seccomp-level`.
    cmd.args(&layout.argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setpgid(0, 0);
            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        VmError::Launch(format!("failed to spawn {}: {e}", layout.program.display()))
    })?;
    let pgid = child.id() as libc::pid_t;
    let stderr_pipe = child.stderr.take();
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(32 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    // Boot-only watchdog covering API bringup + guest vsock accept + TAG_READY.
    // Cancelled & joined BEFORE parking or reaping!
    let boot_started = Instant::now();
    let wd_state = Arc::new((Mutex::new(false), Condvar::new()));
    let pid_ns_shared = Arc::new(AtomicI32::new(0));
    let wd_bg = Arc::clone(&wd_state);
    let pid_ns_bg = Arc::clone(&pid_ns_shared);
    let wd_timeout = boot_timeout.saturating_add(Duration::from_secs(2));
    let watchdog = thread::spawn(move || {
        let (lock, cvar) = &*wd_bg;
        let deadline = Instant::now() + wd_timeout;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                if pgid > 0 {
                    unsafe {
                        let _ = libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let pns = pid_ns_bg.load(Ordering::Acquire);
                if pns > 0 {
                    unsafe {
                        let _ = libc::kill(pns, libc::SIGKILL);
                    }
                }
                break;
            }
            let (g, _) = cvar
                .wait_timeout(done, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            done = g;
        }
    });

    let mut guard = FcGuard {
        child: Some(child),
        pgid,
        pid_ns_pid: None,
        watchdog: Some((wd_state, watchdog)),
        egress_relay,
        cleanup_dir: Some(staging_guard.take()),
        stderr_thread: Some(stderr_thread),
    };

    let pid_watch = layout.pid_file.as_deref().map(|path| PidFileWatch {
        path,
        expected_uid: params.jailer_cfg.as_ref().map(|c| c.uid),
        dropping_privs: layout.socket_owner.is_some(),
    });

    let boot_res = (|| -> VmResult<(UnixStream, GuestReady)> {
        let api_wait_timeout = boot_timeout.min(Duration::from_secs(5));
        {
            let child_ref = guard.child.as_mut().expect("firecracker child present");
            wait_for_socket(
                &layout.host_api_sock,
                child_ref,
                pid_watch,
                &mut guard.pid_ns_pid,
                &pid_ns_shared,
                api_wait_timeout,
                params.cancel,
            )?;
        }

        let machine_cfg = serde_json::json!({
            "vcpu_count": vcpus,
            "mem_size_mib": mem_mib,
            "smt": false
        });
        firecracker_api_put(
            &layout.host_api_sock,
            "/machine-config",
            &machine_cfg.to_string(),
        )?;

        let boot_args = if layout.api_paths.initrd_path.is_some() {
            "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init quiet"
        } else {
            "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/init quiet"
        };
        let mut boot_src = serde_json::json!({
            "kernel_image_path": layout.api_paths.kernel_image_path,
            "boot_args": boot_args
        });
        if let Some(ref initrd_path) = layout.api_paths.initrd_path {
            boot_src["initrd_path"] = serde_json::json!(initrd_path);
        }
        firecracker_api_put(&layout.host_api_sock, "/boot-source", &boot_src.to_string())?;

        if let Some(ref rootfs_path) = layout.api_paths.rootfs_path {
            let drive = serde_json::json!({
                "drive_id": "rootfs",
                "path_on_host": rootfs_path,
                "is_root_device": true,
                "is_read_only": true
            });
            firecracker_api_put(&layout.host_api_sock, "/drives/rootfs", &drive.to_string())?;
        }

        let vsock = serde_json::json!({
            "guest_cid": 3,
            "uds_path": layout.api_paths.vsock_uds_path
        });
        firecracker_api_put(&layout.host_api_sock, "/vsock", &vsock.to_string())?;

        // Hardware-enforced air-gap: NEVER configure `/network-interfaces`!
        firecracker_api_put(
            &layout.host_api_sock,
            "/actions",
            r#"{"action_type":"InstanceStart"}"#,
        )?;

        let accept_timeout = boot_timeout
            .saturating_sub(boot_started.elapsed())
            .max(Duration::from_millis(500));
        let mut stream = {
            let child_ref = guard.child.as_mut().expect("firecracker child present");
            accept_with_timeout(
                &ctrl_listener,
                child_ref,
                pid_watch,
                &mut guard.pid_ns_pid,
                &pid_ns_shared,
                accept_timeout,
                params.cancel,
            )?
        };
        // Drop listening socket immediately so parked VMs don't hold unnecessary FDs.
        drop(ctrl_listener);

        let ready_timeout = boot_timeout
            .saturating_sub(boot_started.elapsed())
            .max(Duration::from_millis(250));
        let _ = stream.set_read_timeout(Some(ready_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let ready = read_ready(&mut stream)?;
        if params.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(VmError::Launch("Firecracker boot cancelled".into()));
        }
        Ok((stream, ready))
    })();

    match boot_res {
        Ok((stream, ready)) => {
            let resources = guard.into_warm_resources();
            Ok(WarmMicroVm::new(
                mem_mib,
                vcpus,
                ready,
                stream,
                resources,
                "firecracker",
            ))
        }
        Err(e) => {
            let fc_stderr = guard.teardown_and_collect_stderr();
            if fc_stderr.trim().is_empty() {
                Err(e)
            } else {
                Err(VmError::Launch(format!(
                    "{e}\n--- firecracker stderr ---\n{}",
                    fc_stderr.trim()
                )))
            }
        }
    }
}

/// Internal testable runner (`check_kvm = false` used by mock-jailer tests without `/dev/kvm`).
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn run_firecracker_internal(
    assets: &ResolvedVmAssets,
    bundle: &WorkspaceBundle,
    spec: &VmExecSpec,
    jailer_cfg: Option<JailerConfig>,
    check_kvm: bool,
) -> VmResult<(ExecOutput, WorkspaceDelta)> {
    let mem_mib = spec.policy.limits.max_memory_mib.clamp(128, 4096);
    let vm = boot_firecracker_internal(FcBootParams {
        assets,
        mem_mib,
        vcpus: DEFAULT_WARM_VM_VCPUS,
        egress_target: spec.egress_target.as_ref(),
        boot_timeout: DEFAULT_WARM_VM_BOOT_TIMEOUT,
        cancel: None,
        jailer_cfg,
        check_kvm,
    })?;
    vm.exec_once(bundle, spec)
}

/// Boot one pristine Linux Firecracker microVM up to `TAG_READY` for [`crate::MicroVmWarmPool`].
#[cfg(target_os = "linux")]
pub(crate) fn boot_firecracker_microvm(
    assets: &ResolvedVmAssets,
    mem_mib: u64,
    vcpus: u32,
    egress_target: Option<&EgressTarget>,
    boot_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> VmResult<WarmMicroVm> {
    let jailer_cfg = resolve_jailer_config(assets)?;
    boot_firecracker_internal(FcBootParams {
        assets,
        mem_mib,
        vcpus,
        egress_target,
        boot_timeout,
        cancel,
        jailer_cfg,
        check_kvm: true,
    })
}

/// Execute one single-use disposable Linux microVM via Firecracker (`/dev/kvm`, optional `jailer`).
#[cfg(target_os = "linux")]
pub fn run_firecracker_microvm(
    assets: &ResolvedVmAssets,
    scratch_root: &Path,
    bundle: &WorkspaceBundle,
    spec: &VmExecSpec,
) -> VmResult<(ExecOutput, WorkspaceDelta)> {
    let _ = scratch_root;
    let jailer_cfg = resolve_jailer_config(assets)?;
    run_firecracker_internal(assets, bundle, spec, jailer_cfg, true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::assets::sha256_file;
    use crate::protocol::{
        SyncFileEntry, read_exec_request, read_workspace_bundle, write_exec_response, write_ready,
        write_workspace_delta,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use verso_policy::SandboxPolicy;

    #[test]
    fn firecracker_api_put_and_vsock_connect_preserve_buffered_bytes() {
        let dir = std::env::temp_dir().join(format!("verso-fc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Test Firecracker HTTP/1.1 PUT client against mock Unix API socket
        let api_sock = dir.join("api.sock");
        let listener = UnixListener::bind(&api_sock).unwrap();
        let t1 = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let n = s.read(&mut req).unwrap();
            let text = String::from_utf8_lossy(&req[..n]);
            assert!(text.starts_with("PUT /machine-config HTTP/1.1\r\n"));
            assert!(text.contains("\"vcpu_count\":2"));
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        });
        firecracker_api_put(&api_sock, "/machine-config", r#"{"vcpu_count":2}"#).unwrap();
        t1.join().unwrap();

        // 2. Test Firecracker vsock CONNECT preserves trailing payload bytes past `\n`!
        let vsock = dir.join("v.sock");
        let vlistener = UnixListener::bind(&vsock).unwrap();
        let t2 = thread::spawn(move || {
            let (mut s, _) = vlistener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert_eq!(line, "CONNECT 5000\n");
            s.write_all(b"OK 1073741824\nPAYLOAD_AFTER_NL").unwrap();
        });
        let mut reader = firecracker_vsock_connect(&vsock, 5000, Duration::from_secs(2)).unwrap();
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "PAYLOAD_AFTER_NL");
        t2.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn firecracker_api_put_does_not_hang_on_keep_alive_204() {
        let dir = std::env::temp_dir().join(format!("verso-fc-ka-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let api_sock = dir.join("api.sock");
        let listener = UnixListener::bind(&api_sock).unwrap();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let rel_bg = Arc::clone(&release);
        let t = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).unwrap();
            // Send 204 No Content and DELIBERATELY keep the connection open until test signals!
            s.write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n")
                .unwrap();
            s.flush().unwrap();
            let (lock, cv) = &*rel_bg;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = cv.wait(done).unwrap();
            }
        });

        // Must return immediately without waiting for peer EOF!
        firecracker_api_put(&api_sock, "/actions", r#"{"action_type":"InstanceStart"}"#).unwrap();

        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jailer_config_defaults_to_current_euid_egid_and_validates_inputs() {
        let bin = PathBuf::from("/usr/bin/jailer");
        let empty = HashMap::<&str, &str>::new();
        let cfg =
            JailerConfig::from_lookup(bin.clone(), |k| empty.get(k).map(|v| (*v).to_string()))
                .unwrap();
        assert_eq!(cfg.uid, unsafe { libc::geteuid() });
        assert_eq!(cfg.gid, unsafe { libc::getegid() });
        assert_eq!(cfg.chroot_base_override, None);
        assert!(!cfg.new_pid_ns);

        // Valid overrides + bool variants
        for truthy in ["1", "true", "TRUE", "yes", "Yes"] {
            let mut env = HashMap::new();
            env.insert("VERSO_FIRECRACKER_JAILER_UID", "1000");
            env.insert("VERSO_FIRECRACKER_JAILER_GID", "1001");
            env.insert("VERSO_FIRECRACKER_JAILER_CHROOT_BASE", "/srv/jailer");
            env.insert("VERSO_FIRECRACKER_JAILER_NEW_PID_NS", truthy);
            let c =
                JailerConfig::from_lookup(bin.clone(), |k| env.get(k).map(|v| (*v).to_string()))
                    .unwrap();
            assert_eq!(c.uid, 1000);
            assert_eq!(c.gid, 1001);
            assert_eq!(c.chroot_base_override, Some(PathBuf::from("/srv/jailer")));
            assert!(c.new_pid_ns);
        }

        for falsy in ["0", "false", "no"] {
            let mut env = HashMap::new();
            env.insert("VERSO_FIRECRACKER_JAILER_NEW_PID_NS", falsy);
            let c =
                JailerConfig::from_lookup(bin.clone(), |k| env.get(k).map(|v| (*v).to_string()))
                    .unwrap();
            assert!(!c.new_pid_ns);
        }

        // Invalid UID, GID, relative chroot base, and invalid bool must fail closed
        let mut bad_uid = HashMap::new();
        bad_uid.insert("VERSO_FIRECRACKER_JAILER_UID", "not-a-uid");
        assert!(
            JailerConfig::from_lookup(bin.clone(), |k| bad_uid.get(k).map(|v| (*v).to_string()))
                .is_err()
        );

        let mut bad_gid = HashMap::new();
        bad_gid.insert("VERSO_FIRECRACKER_JAILER_GID", "-5");
        assert!(
            JailerConfig::from_lookup(bin.clone(), |k| bad_gid.get(k).map(|v| (*v).to_string()))
                .is_err()
        );

        let mut rel_base = HashMap::new();
        rel_base.insert("VERSO_FIRECRACKER_JAILER_CHROOT_BASE", "relative/jailer");
        assert!(
            JailerConfig::from_lookup(bin.clone(), |k| rel_base.get(k).map(|v| (*v).to_string()))
                .is_err()
        );

        let mut bad_bool = HashMap::new();
        bad_bool.insert("VERSO_FIRECRACKER_JAILER_NEW_PID_NS", "maybe");
        assert!(
            JailerConfig::from_lookup(bin, |k| bad_bool.get(k).map(|v| (*v).to_string())).is_err()
        );
    }

    #[test]
    fn build_jailer_argv_matches_exact_firecracker_cli() {
        let vm_id = generate_vm_id().unwrap();
        assert!(vm_id.starts_with("verso-"));
        assert!(vm_id.len() <= 64);
        assert!(vm_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

        let fc = Path::new("/usr/local/bin/firecracker");
        let base = Path::new("/srv/jailer");

        let argv_no_ns = build_jailer_argv(&vm_id, fc, 1000, 1001, base, false);
        let strs_no_ns: Vec<String> = argv_no_ns
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs_no_ns,
            vec![
                "--id",
                &vm_id,
                "--exec-file",
                "/usr/local/bin/firecracker",
                "--uid",
                "1000",
                "--gid",
                "1001",
                "--chroot-base-dir",
                "/srv/jailer",
                "--",
                "--api-sock",
                "/run/api.sock",
            ]
        );

        let argv_ns = build_jailer_argv(&vm_id, fc, 1000, 1001, base, true);
        let strs_ns: Vec<String> = argv_ns
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs_ns,
            vec![
                "--id",
                &vm_id,
                "--exec-file",
                "/usr/local/bin/firecracker",
                "--uid",
                "1000",
                "--gid",
                "1001",
                "--chroot-base-dir",
                "/srv/jailer",
                "--new-pid-ns",
                "--",
                "--api-sock",
                "/run/api.sock",
            ]
        );
    }

    #[test]
    fn stage_asset_hardlink_and_readonly_copy_fallback() {
        let dir = create_private_dir("/tmp/verso-stage-test-", 4).unwrap();
        let _guard = StagingDirGuard(Some(dir.clone()));

        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };

        // 1. Directory & empty file rejected before staging
        let subdir = dir.join("subdir");
        fs::create_dir(&subdir).unwrap();
        assert!(stage_asset_into_chroot(&subdir, &dir.join("out1"), euid, egid, None).is_err());

        let empty = dir.join("empty");
        fs::write(&empty, b"").unwrap();
        assert!(stage_asset_into_chroot(&empty, &dir.join("out2"), euid, egid, None).is_err());

        // 2. Hardlink preserves inode on same filesystem without mutating source mode
        let src = dir.join("vmlinux");
        fs::write(&src, b"fake-linux-kernel-image-bytes").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
        let expected_sha = sha256_file(&src).unwrap();
        let dst_hl = dir.join("kernel-hl");
        let method =
            stage_asset_into_chroot(&src, &dst_hl, euid, egid, Some(&expected_sha)).unwrap();
        assert_eq!(method, StageMethod::HardLink);
        assert_eq!(
            fs::metadata(&src).unwrap().ino(),
            fs::metadata(&dst_hl).unwrap().ino()
        );
        assert_eq!(fs::metadata(&src).unwrap().mode() & 0o777, 0o644);

        // 3. Existing destination fails with AlreadyExists (never follows symlinks!)
        let err = stage_asset_into_chroot(&src, &dst_hl, euid, egid, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        // 4. SHA-256 mismatch rejected
        let bad_sha = "0".repeat(64);
        assert!(
            stage_asset_into_chroot(&src, &dir.join("kernel-bad"), euid, egid, Some(&bad_sha))
                .is_err()
        );
        assert!(!dir.join("kernel-bad").exists());

        // 5. Read-only copy fallback creates 0o400 file with identical SHA-256 and distinct inode
        let dst_cp = dir.join("kernel-copy");
        let cp_method = stage_asset_into_chroot_impl(
            &src,
            &dst_cp,
            euid,
            egid,
            Some(&expected_sha),
            false,
            false,
        )
        .unwrap();
        assert_eq!(cp_method, StageMethod::ReadOnlyCopy);
        assert_ne!(
            fs::metadata(&src).unwrap().ino(),
            fs::metadata(&dst_cp).unwrap().ino()
        );
        assert_eq!(fs::metadata(&dst_cp).unwrap().mode() & 0o777, 0o400);
        assert_eq!(sha256_file(&dst_cp).unwrap(), expected_sha);

        // 6. Symlink destination is NEVER followed on AlreadyExists (both hardlink & copy paths)
        let symlink_dst = dir.join("kernel-sym");
        std::os::unix::fs::symlink(dir.join("victim"), &symlink_dst).unwrap();
        let sym_err = stage_asset_into_chroot(&src, &symlink_dst, euid, egid, None).unwrap_err();
        assert_eq!(sym_err.kind(), io::ErrorKind::AlreadyExists);
        let sym_cp_err =
            stage_asset_into_chroot_impl(&src, &symlink_dst, euid, egid, None, false, false)
                .unwrap_err();
        assert_eq!(sym_cp_err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!dir.join("victim").exists());

        // 7. When dropping privileges, a 0o444 source inode owned by target_uid MUST force
        //    ReadOnlyCopy instead of HardLink (inode owner can always `chmod` it writable).
        let src_ro = dir.join("vmlinux-ro");
        fs::write(&src_ro, b"fake-readonly-kernel-image-bytes").unwrap();
        fs::set_permissions(&src_ro, fs::Permissions::from_mode(0o444)).unwrap();
        let ro_sha = sha256_file(&src_ro).unwrap();
        let (ro_uid, ro_gid) = if euid == 0 {
            lchown_path(&src_ro, 1000, 1000).unwrap();
            (1000, 1000)
        } else {
            (euid, egid)
        };
        let dst_ro = dir.join("kernel-ro-owner");
        let ro_method = stage_asset_into_chroot_impl(
            &src_ro,
            &dst_ro,
            ro_uid,
            ro_gid,
            Some(&ro_sha),
            true,
            true,
        )
        .unwrap();
        assert_eq!(ro_method, StageMethod::ReadOnlyCopy);
        assert_ne!(
            fs::metadata(&src_ro).unwrap().ino(),
            fs::metadata(&dst_ro).unwrap().ino()
        );
        assert_eq!(fs::metadata(&dst_ro).unwrap().mode() & 0o777, 0o400);
        assert_eq!(sha256_file(&dst_ro).unwrap(), ro_sha);
    }

    #[test]
    fn try_read_pid_file_rejects_symlinks_fifos_oversized_and_invalid_pids() {
        struct ChildReaper(Child);
        impl Drop for ChildReaper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let dir = create_private_dir("/tmp/verso-pidfile-test-", 4).unwrap();
        let _guard = StagingDirGuard(Some(dir.clone()));

        let sleeper = ChildReaper(
            Command::new("/bin/sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let child_pid = sleeper.0.id() as libc::pid_t;
        let euid = unsafe { libc::geteuid() };

        // 1. Valid regular PID file owned by current euid succeeds
        let valid_pid = dir.join("firecracker.pid");
        fs::write(&valid_pid, format!("{child_pid}\n")).unwrap();
        assert_eq!(
            try_read_pid_file(&valid_pid, Some(euid), true),
            Some(child_pid)
        );

        // On Linux, mismatched /proc/<pid>/status UID is rejected
        #[cfg(target_os = "linux")]
        assert_eq!(
            try_read_pid_file(&valid_pid, Some(euid.wrapping_add(1)), false),
            None
        );

        // 2. Symlink to valid PID file MUST be rejected (O_NOFOLLOW)
        let sym_pid = dir.join("symlink.pid");
        std::os::unix::fs::symlink(&valid_pid, &sym_pid).unwrap();
        assert_eq!(try_read_pid_file(&sym_pid, Some(euid), false), None);

        // 3. Oversized PID file (> 32 bytes) MUST be rejected even if trimmed text parses
        let big_pid = dir.join("oversized.pid");
        fs::write(&big_pid, format!("{}{child_pid}\n", " ".repeat(40))).unwrap();
        assert_eq!(try_read_pid_file(&big_pid, Some(euid), false), None);

        // 4. FIFO MUST be rejected immediately without hanging (O_NONBLOCK + S_IFREG)
        let fifo_pid = dir.join("fifo.pid");
        let c_fifo = CString::new(fifo_pid.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(try_read_pid_file(&fifo_pid, Some(euid), false), None);

        // 5. Directory, self PID, PID 1, and negative PIDs MUST be rejected
        let dir_pid = dir.join("dir.pid");
        fs::create_dir(&dir_pid).unwrap();
        assert_eq!(try_read_pid_file(&dir_pid, Some(euid), false), None);

        let self_pid = dir.join("self.pid");
        fs::write(&self_pid, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(try_read_pid_file(&self_pid, Some(euid), false), None);

        let pid1 = dir.join("pid1.pid");
        fs::write(&pid1, "1\n").unwrap();
        assert_eq!(try_read_pid_file(&pid1, Some(euid), false), None);

        let neg_pid = dir.join("neg.pid");
        fs::write(&neg_pid, "-42\n").unwrap();
        assert_eq!(try_read_pid_file(&neg_pid, Some(euid), false), None);
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct MockJailerWorkerCfg {
        argv_file: PathBuf,
        api_log_file: PathBuf,
        expect_egress_sock: bool,
        fail_actions_500: bool,
        new_pid_ns: bool,
        worker_pid_file: Option<PathBuf>,
    }

    fn sh_single_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\\''"))
    }

    fn write_mock_jailer_trampoline(
        script_path: &Path,
        argv_file: &Path,
        cfg_file: &Path,
        new_pid_ns: bool,
    ) {
        let test_bin = std::env::current_exe().unwrap();
        let body = if new_pid_ns {
            format!(
                "#!/bin/sh\nprintf '%s\\0' \"$@\" > {}\nVERSO_MOCK_JAILER_CFG={} {} --exact linux_fc::tests::mock_jailer_worker --ignored --nocapture </dev/null >/dev/null 2>&1 &\nexit 0\n",
                sh_single_quote(&argv_file.display().to_string()),
                sh_single_quote(&cfg_file.display().to_string()),
                sh_single_quote(&test_bin.display().to_string()),
            )
        } else {
            format!(
                "#!/bin/sh\nprintf '%s\\0' \"$@\" > {}\nVERSO_MOCK_JAILER_CFG={} exec {} --exact linux_fc::tests::mock_jailer_worker --ignored --nocapture\n",
                sh_single_quote(&argv_file.display().to_string()),
                sh_single_quote(&cfg_file.display().to_string()),
                sh_single_quote(&test_bin.display().to_string()),
            )
        };
        fs::write(script_path, body).unwrap();
        fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn parse_nul_argv(path: &Path) -> Vec<String> {
        let raw = fs::read(path).unwrap();
        raw.split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    }

    fn read_http_put_request(stream: &mut UnixStream) -> io::Result<Option<(String, String)>> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line)?;
        if n == 0 {
            // Probe connection from `wait_for_socket` closed immediately.
            return Ok(None);
        }
        let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let m = reader.read_line(&mut line)?;
            if m == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body)?;
        }
        Ok(Some((path, String::from_utf8_lossy(&body).into_owned())))
    }

    #[test]
    #[ignore]
    fn mock_jailer_worker() {
        let Ok(cfg_path) = std::env::var("VERSO_MOCK_JAILER_CFG") else {
            return;
        };
        let cfg: MockJailerWorkerCfg =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();

        if cfg.new_pid_ns {
            // Detach into our own session/PGID so ONLY `pid_ns_pid` tracking can reap us!
            unsafe {
                let _ = libc::setsid();
            }
        }

        let argv = parse_nul_argv(&cfg.argv_file);
        let flag_val = |name: &str| -> String {
            argv.windows(2)
                .find(|w| w[0] == name)
                .map(|w| w[1].clone())
                .unwrap_or_else(|| panic!("missing flag {name} in argv {argv:?}"))
        };

        let vm_id = flag_val("--id");
        let exec_file = PathBuf::from(flag_val("--exec-file"));
        let chroot_base = PathBuf::from(flag_val("--chroot-base-dir"));
        let exec_name = exec_file.file_name().unwrap().to_str().unwrap();
        let chroot_root = chroot_base.join(exec_name).join(&vm_id).join("root");

        // Verify staged assets exist inside chroot_root
        assert_eq!(
            fs::read(chroot_root.join("kernel")).unwrap(),
            b"MOCK-KERNEL"
        );
        assert_eq!(
            fs::read(chroot_root.join("initrd")).unwrap(),
            b"MOCK-INITRD"
        );
        assert_eq!(
            fs::read(chroot_root.join("rootfs.ext4")).unwrap(),
            b"MOCK-ROOTFS"
        );

        // Verify pre-bound host vsock sockets ALREADY exist before VM starts!
        let ctrl_sock = chroot_root.join("run/v.sock_5000");
        assert!(
            ctrl_sock.exists(),
            "v.sock_5000 must be pre-bound before jailer starts"
        );
        let egress_sock = chroot_root.join("run/v.sock_5001");
        if cfg.expect_egress_sock {
            assert!(
                egress_sock.exists(),
                "v.sock_5001 must be pre-bound when egress_target is Some"
            );
        } else {
            assert!(
                !egress_sock.exists(),
                "v.sock_5001 must NOT exist for air-gapped VM"
            );
        }

        if cfg.new_pid_ns {
            let pid_str = std::process::id().to_string();
            fs::write(chroot_root.join(format!("{exec_name}.pid")), &pid_str).unwrap();
            if let Some(ref record) = cfg.worker_pid_file {
                fs::write(record, &pid_str).unwrap();
            }
        }

        // Bind `<chroot_root>/run/api.sock` matching `--api-sock /run/api.sock`
        let api_sock = chroot_root.join("run/api.sock");
        let api_listener = UnixListener::bind(&api_sock).unwrap();

        let mut api_calls: Vec<(String, serde_json::Value)> = Vec::new();
        loop {
            let (mut conn, _) = api_listener.accept().unwrap();
            let Some((path, body)) = read_http_put_request(&mut conn).unwrap() else {
                continue;
            };
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            api_calls.push((path.clone(), json));

            if path == "/actions" {
                fs::write(
                    &cfg.api_log_file,
                    serde_json::to_string(&api_calls).unwrap(),
                )
                .unwrap();
                if cfg.fail_actions_500 {
                    conn.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 10\r\n\r\nmock-error")
                        .unwrap();
                    return;
                }
                conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
                break;
            }
            conn.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        }

        // InstanceStart received -> connect to `<chroot_root>/run/v.sock_5000` and run full protocol!
        let mut vsock = UnixStream::connect(&ctrl_sock).unwrap();
        write_ready(
            &mut vsock,
            &GuestReady {
                protocol_version: 1,
                arch: std::env::consts::ARCH.to_string(),
                kernel_release: "mock-jailer-6.6".to_string(),
            },
        )
        .unwrap();

        let bundle = read_workspace_bundle(&mut vsock).unwrap();
        let req = read_exec_request(&mut vsock).unwrap();

        let out = ExecOutput {
            exit_code: 0,
            timed_out: false,
            stdout: format!(
                "jailed-ok:{} files={} egress={}",
                req.meta.program,
                bundle.files.len(),
                req.meta.enable_egress_relay
            )
            .into_bytes(),
            stderr: Vec::new(),
            duration_us: 42,
            truncated: false,
            limit_exceeded: None,
        };
        let delta = WorkspaceDelta {
            deleted: Vec::new(),
            dirs: Vec::new(),
            files: vec![SyncFileEntry {
                path: "jailed_out.txt".into(),
                mode: 0o644,
                bytes: b"hello-from-jailed-vm\n".to_vec(),
            }],
        };
        write_exec_response(&mut vsock, &out, None).unwrap();
        write_workspace_delta(&mut vsock, &delta).unwrap();

        if cfg.new_pid_ns {
            // Stay alive briefly until `FcGuard::drop()` / `WarmVmResources` SIGKILLs our PID!
            thread::sleep(Duration::from_secs(30));
        }
    }

    fn make_mock_assets(root: &Path, jailer_bin: PathBuf) -> ResolvedVmAssets {
        let fc_bin = root.join("firecracker");
        let kernel = root.join("vmlinux");
        let initrd = root.join("initramfs.cpio.gz");
        let rootfs = root.join("rootfs.ext4");
        fs::write(&fc_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fc_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&kernel, b"MOCK-KERNEL").unwrap();
        fs::write(&initrd, b"MOCK-INITRD").unwrap();
        fs::write(&rootfs, b"MOCK-ROOTFS").unwrap();
        ResolvedVmAssets {
            arch: std::env::consts::ARCH.to_string(),
            kernel,
            initrd: Some(initrd),
            rootfs: Some(rootfs),
            macos_helper: None,
            firecracker_bin: Some(fc_bin),
            firecracker_jailer: Some(jailer_bin),
        }
    }

    #[test]
    fn mock_jailer_end_to_end_verifies_argv_staging_sockets_and_teardown() {
        let fixture_dir = create_private_dir("/tmp/verso-mj-e2e-", 4).unwrap();
        let _fixture_guard = StagingDirGuard(Some(fixture_dir.clone()));

        let argv_file = fixture_dir.join("argv.nul");
        let api_log_file = fixture_dir.join("api.json");
        let cfg_file = fixture_dir.join("cfg.json");
        let jailer_script = fixture_dir.join("mock-jailer.sh");

        let worker_cfg = MockJailerWorkerCfg {
            argv_file: argv_file.clone(),
            api_log_file: api_log_file.clone(),
            expect_egress_sock: true,
            fail_actions_500: false,
            new_pid_ns: false,
            worker_pid_file: None,
        };
        fs::write(&cfg_file, serde_json::to_string(&worker_cfg).unwrap()).unwrap();
        write_mock_jailer_trampoline(&jailer_script, &argv_file, &cfg_file, false);

        let assets = make_mock_assets(&fixture_dir, jailer_script.clone());
        let jailer_cfg = JailerConfig {
            jailer_bin: jailer_script,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base_override: None,
            new_pid_ns: false,
        };

        let bundle = WorkspaceBundle {
            dirs: Vec::new(),
            files: vec![SyncFileEntry {
                path: "input.txt".into(),
                mode: 0o644,
                bytes: b"payload".to_vec(),
            }],
        };
        let spec = VmExecSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo ok".into()],
            stdin: None,
            policy: SandboxPolicy::strict(),
            egress_target: Some(EgressTarget::Tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                18080,
            ))),
        };

        let (out, delta) =
            run_firecracker_internal(&assets, &bundle, &spec, Some(jailer_cfg), false).unwrap();

        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "jailed-ok:/bin/sh files=1 egress=true"
        );
        assert_eq!(delta.files.len(), 1);
        assert_eq!(delta.files[0].path, "jailed_out.txt");

        // Verify exact jailer CLI argv
        let argv = parse_nul_argv(&argv_file);
        assert_eq!(argv[0], "--id");
        assert!(argv[1].starts_with("verso-"));
        assert_eq!(argv[2], "--exec-file");
        assert_eq!(
            PathBuf::from(&argv[3]),
            fs::canonicalize(assets.firecracker_bin.as_ref().unwrap()).unwrap()
        );
        assert_eq!(argv[4], "--uid");
        assert_eq!(argv[6], "--gid");
        assert_eq!(argv[8], "--chroot-base-dir");
        let chroot_base = PathBuf::from(&argv[9]);
        assert_eq!(&argv[10..], &["--", "--api-sock", "/run/api.sock"]);

        // Verify all 5 Firecracker API PUT calls used in-chroot paths & zero /network-interfaces!
        let api_calls: Vec<(String, serde_json::Value)> =
            serde_json::from_str(&fs::read_to_string(&api_log_file).unwrap()).unwrap();
        let paths: Vec<&str> = api_calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/machine-config",
                "/boot-source",
                "/drives/rootfs",
                "/vsock",
                "/actions"
            ]
        );
        assert_eq!(api_calls[1].1["kernel_image_path"], "/kernel");
        assert_eq!(api_calls[1].1["initrd_path"], "/initrd");
        assert_eq!(api_calls[2].1["path_on_host"], "/rootfs.ext4");
        assert_eq!(api_calls[2].1["is_read_only"], true);
        assert_eq!(api_calls[3].1["uds_path"], "/run/v.sock");
        assert!(!paths.contains(&"/network-interfaces"));

        // Private chroot base directory MUST be completely removed by FcGuard/WarmVmResources!
        assert!(
            !chroot_base.exists(),
            "private chroot base '{}' leaked after execution",
            chroot_base.display()
        );
    }

    #[test]
    fn mock_jailer_shared_chroot_base_preserves_siblings_and_cleans_on_error() {
        let fixture_dir = create_private_dir("/tmp/verso-mj-sh-", 4).unwrap();
        let _fixture_guard = StagingDirGuard(Some(fixture_dir.clone()));

        let shared_base = fixture_dir.join("jb");
        let sibling_marker = shared_base.join("firecracker/sibling-vm/keep");
        fs::create_dir_all(sibling_marker.parent().unwrap()).unwrap();
        fs::write(&sibling_marker, b"do-not-delete").unwrap();

        let argv_file = fixture_dir.join("argv.nul");
        let api_log_file = fixture_dir.join("api.json");
        let cfg_file = fixture_dir.join("cfg.json");
        let jailer_script = fixture_dir.join("mock-jailer.sh");

        // 1. Succeeding execution in shared chroot base
        fs::write(
            &cfg_file,
            serde_json::to_string(&MockJailerWorkerCfg {
                argv_file: argv_file.clone(),
                api_log_file: api_log_file.clone(),
                expect_egress_sock: false,
                fail_actions_500: false,
                new_pid_ns: false,
                worker_pid_file: None,
            })
            .unwrap(),
        )
        .unwrap();
        write_mock_jailer_trampoline(&jailer_script, &argv_file, &cfg_file, false);

        let assets = make_mock_assets(&fixture_dir, jailer_script.clone());
        let jailer_cfg = JailerConfig {
            jailer_bin: jailer_script.clone(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base_override: Some(shared_base.clone()),
            new_pid_ns: false,
        };
        let spec = VmExecSpec {
            program: "/bin/echo".into(),
            args: vec!["hi".into()],
            stdin: None,
            policy: SandboxPolicy::strict(),
            egress_target: None,
        };

        run_firecracker_internal(
            &assets,
            &WorkspaceBundle::default(),
            &spec,
            Some(jailer_cfg.clone()),
            false,
        )
        .unwrap();

        let argv1 = parse_nul_argv(&argv_file);
        let vm_dir_1 = shared_base.join("firecracker").join(&argv1[1]);
        assert!(!vm_dir_1.exists(), "succeeded VM instance dir leaked");
        assert!(sibling_marker.exists(), "sibling VM marker was deleted!");

        // 2. Failing execution (HTTP 500 on /actions) must ALSO clean its own instance dir
        //    while leaving the sibling marker untouched!
        fs::write(
            &cfg_file,
            serde_json::to_string(&MockJailerWorkerCfg {
                argv_file: argv_file.clone(),
                api_log_file,
                expect_egress_sock: false,
                fail_actions_500: true,
                new_pid_ns: false,
                worker_pid_file: None,
            })
            .unwrap(),
        )
        .unwrap();

        let err = run_firecracker_internal(
            &assets,
            &WorkspaceBundle::default(),
            &spec,
            Some(jailer_cfg),
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("500") || err.to_string().contains("mock-error"),
            "unexpected error: {err}"
        );

        let argv2 = parse_nul_argv(&argv_file);
        let vm_dir_2 = shared_base.join("firecracker").join(&argv2[1]);
        assert!(!vm_dir_2.exists(), "failed VM instance dir leaked");
        assert!(
            sibling_marker.exists(),
            "sibling VM marker was deleted on error!"
        );
    }

    #[test]
    fn mock_jailer_new_pid_ns_tracks_pidfile_and_cleans_up() {
        let fixture_dir = create_private_dir("/tmp/verso-mj-ns-", 4).unwrap();
        let _fixture_guard = StagingDirGuard(Some(fixture_dir.clone()));

        let argv_file = fixture_dir.join("argv.nul");
        let api_log_file = fixture_dir.join("api.json");
        let worker_pid_file = fixture_dir.join("worker.pid");
        let cfg_file = fixture_dir.join("cfg.json");
        let jailer_script = fixture_dir.join("mock-jailer-ns.sh");

        fs::write(
            &cfg_file,
            serde_json::to_string(&MockJailerWorkerCfg {
                argv_file: argv_file.clone(),
                api_log_file,
                expect_egress_sock: false,
                fail_actions_500: false,
                new_pid_ns: true,
                worker_pid_file: Some(worker_pid_file.clone()),
            })
            .unwrap(),
        )
        .unwrap();
        write_mock_jailer_trampoline(&jailer_script, &argv_file, &cfg_file, true);

        let assets = make_mock_assets(&fixture_dir, jailer_script.clone());
        let jailer_cfg = JailerConfig {
            jailer_bin: jailer_script,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            chroot_base_override: None,
            new_pid_ns: true,
        };
        let spec = VmExecSpec {
            program: "/bin/true".into(),
            args: Vec::new(),
            stdin: None,
            policy: SandboxPolicy::strict(),
            egress_target: None,
        };

        let (out, _) = run_firecracker_internal(
            &assets,
            &WorkspaceBundle::default(),
            &spec,
            Some(jailer_cfg),
            false,
        )
        .unwrap();
        assert_eq!(out.exit_code, 0);

        let argv = parse_nul_argv(&argv_file);
        assert!(
            argv.contains(&"--new-pid-ns".to_string()),
            "--new-pid-ns missing from argv: {argv:?}"
        );
        let chroot_base = PathBuf::from(&argv[9]);
        assert!(
            !chroot_base.exists(),
            "private chroot base leaked after --new-pid-ns run"
        );

        let worker_pid: libc::pid_t = fs::read_to_string(&worker_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !is_pid_alive(worker_pid),
            "detached --new-pid-ns worker pid {worker_pid} was not killed on teardown!"
        );
    }
}
