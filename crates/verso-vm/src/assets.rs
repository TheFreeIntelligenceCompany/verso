//! Lightweight guest asset discovery, SHA-256 integrity verification, and
//! macOS `verso-vm-macos` helper lookup.
//!
//! Zero kernel binaries or rootfs images are ever committed to Git. Assets live
//! in `~/.cache/verso/vm/<arch>/` (or explicit `VERSO_VM_*` overrides) and can
//! be verified against SHA-256 digests before launching any VM.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default upstream GitHub repository URL for prebuilt MicroVM guest assets.
pub const DEFAULT_RELEASE_REPO_URL: &str = "https://github.com/TheFreeIntelligenceCompany/verso";

/// Maximum accepted size for a downloaded release `manifest.json` (64 KiB).
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Maximum accepted size for a downloaded `verso-vm-assets-<arch>.tar.gz` archive (256 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum accepted cumulative extracted size across all members of a VM asset archive (512 MiB).
pub const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum stderr bytes retained from child commands (`curl` / `tar`) for diagnostics.
const MAX_STDERR_CAPTURE_BYTES: usize = 16 * 1024;

/// Unified multi-architecture GitHub Release asset manifest (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseVmManifest {
    pub schema_version: u32,
    pub tag: String,
    pub assets: BTreeMap<String, ReleaseVmAssetEntry>,
}

/// Per-architecture MicroVM guest asset metadata inside [`ReleaseVmManifest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseVmAssetEntry {
    pub archive: String,
    pub archive_sha256: String,
    pub kernel: String,
    pub kernel_sha256: String,
    pub initrd: Option<String>,
    pub initrd_sha256: Option<String>,
    pub rootfs: Option<String>,
    pub rootfs_sha256: Option<String>,
}

/// Configuration options for downloading and installing prebuilt MicroVM guest assets.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    pub version_tag: String,
    pub release_base_url: Option<String>,
    pub cache_dir: Option<PathBuf>,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            version_tag: format!("v{}", env!("CARGO_PKG_VERSION")),
            release_base_url: None,
            cache_dir: None,
        }
    }
}

/// Verified MicroVM guest assets installed into the local cache directory.
#[derive(Debug, Clone)]
pub struct DownloadedVmAssets {
    pub cache_dir: PathBuf,
    pub arch: String,
    pub tag: String,
    pub kernel_path: PathBuf,
    pub initrd_path: Option<PathBuf>,
    pub rootfs_path: Option<PathBuf>,
    pub manifest_path: PathBuf,
    pub kernel_sha256: String,
    pub initrd_sha256: Option<String>,
    pub rootfs_sha256: Option<String>,
}

/// Transport abstraction for downloading a remote asset to a staged destination file.
pub trait AssetFetcher {
    fn fetch_to_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), String>;
}

/// Production fail-closed HTTPS asset fetcher backed by system `curl` (zero Cargo deps).
#[derive(Debug, Clone)]
pub struct CurlHttpsFetcher {
    pub connect_timeout_secs: u64,
    pub max_time_secs: u64,
}

impl Default for CurlHttpsFetcher {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 15,
            max_time_secs: 300,
        }
    }
}

/// Optional SHA-256 manifest stored alongside cached guest assets (`manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmAssetManifest {
    pub arch: String,
    pub kernel_sha256: String,
    pub initrd_sha256: Option<String>,
    pub rootfs_sha256: Option<String>,
}

/// Resolved guest kernel/initrd/rootfs + host launcher paths ready for execution.
#[derive(Debug, Clone)]
pub struct ResolvedVmAssets {
    pub arch: String,
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    pub rootfs: Option<PathBuf>,
    pub macos_helper: Option<PathBuf>,
    pub firecracker_bin: Option<PathBuf>,
    pub firecracker_jailer: Option<PathBuf>,
}

/// Diagnostic summary returned by `verso vm status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmStatus {
    pub os: String,
    pub arch: String,
    pub engine: String,
    pub cache_dir: PathBuf,
    pub hypervisor_available: bool,
    pub kernel_path: Option<PathBuf>,
    pub initrd_path: Option<PathBuf>,
    pub rootfs_path: Option<PathBuf>,
    pub helper_or_vmm_path: Option<PathBuf>,
    pub ready: bool,
    pub notes: Vec<String>,
}

pub fn guest_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        std::env::consts::ARCH
    }
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("VERSO_VM_CACHE_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".verso-cache"));
    home.join(".cache")
        .join("verso")
        .join("vm")
        .join(guest_arch())
}

fn resolved_cache_dir() -> Result<PathBuf, String> {
    if let Ok(custom) = std::env::var("VERSO_VM_CACHE_DIR")
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            "cannot determine MicroVM asset cache directory: neither HOME nor VERSO_VM_CACHE_DIR is set (refusing world-writable /tmp fallback)"
                .to_string()
        })?;
    Ok(home
        .join(".cache")
        .join("verso")
        .join("vm")
        .join(guest_arch()))
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn verify_expected_sha256(label: &str, path: &Path, expected: &str) -> Result<(), String> {
    let actual = sha256_file(path)
        .map_err(|e| format!("failed to hash {label} '{}': {e}", path.display()))?;
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        return Err(format!(
            "{label} SHA-256 mismatch for '{}': expected {}, got {actual}",
            path.display(),
            expected.trim()
        ));
    }
    Ok(())
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn discover_macos_helper() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VERSO_VM_HELPER")
        && !p.trim().is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("verso-vm-macos");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(cache) = resolved_cache_dir() {
        let cached = cache.join("verso-vm-macos");
        if cached.is_file() {
            return Some(cached);
        }
    }
    find_in_path("verso-vm-macos")
}

pub fn discover_firecracker() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VERSO_FIRECRACKER_BIN")
        && !p.trim().is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(cache) = resolved_cache_dir() {
        let cached = cache.join("firecracker");
        if cached.is_file() {
            return Some(cached);
        }
    }
    find_in_path("firecracker")
}

pub fn discover_firecracker_jailer() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VERSO_FIRECRACKER_JAILER")
        && !p.trim().is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

/// Resolve and SHA-256-verify all required guest assets & host launcher binary.
pub fn resolve_and_verify_assets() -> Result<ResolvedVmAssets, String> {
    let cache = resolved_cache_dir()?;

    let kernel = std::env::var("VERSO_VM_KERNEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            for name in ["Image", "vmlinux", "kernel"] {
                let p = cache.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        })
        .ok_or_else(|| {
            format!(
                "missing MicroVM Linux kernel in '{}' (run `verso vm init` or set VERSO_VM_KERNEL)",
                cache.display()
            )
        })?;
    if !kernel.is_file() {
        return Err(format!(
            "VERSO_VM_KERNEL '{}' does not exist",
            kernel.display()
        ));
    }

    let initrd = std::env::var("VERSO_VM_INITRD")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let p = cache.join("initramfs.cpio.gz");
            p.is_file().then_some(p)
        });
    if let Some(ref p) = initrd
        && !p.is_file()
    {
        return Err(format!("VERSO_VM_INITRD '{}' does not exist", p.display()));
    }

    let rootfs = std::env::var("VERSO_VM_ROOTFS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let p = cache.join("rootfs.ext4");
            p.is_file().then_some(p)
        });
    if let Some(ref p) = rootfs
        && !p.is_file()
    {
        return Err(format!("VERSO_VM_ROOTFS '{}' does not exist", p.display()));
    }

    if initrd.is_none() && rootfs.is_none() {
        return Err(format!(
            "missing guest initramfs.cpio.gz or rootfs.ext4 in '{}' (run `verso vm init`)",
            cache.display()
        ));
    }

    // Verify optional pinned SHA-256 digests from environment (fail closed if pin set for absent asset!)
    if let Ok(expected) = std::env::var("VERSO_VM_KERNEL_SHA256")
        && !expected.trim().is_empty()
    {
        verify_expected_sha256("kernel", &kernel, &expected)?;
    }
    if let Ok(expected) = std::env::var("VERSO_VM_INITRD_SHA256")
        && !expected.trim().is_empty()
    {
        let p = initrd.as_ref().ok_or_else(|| {
            "VERSO_VM_INITRD_SHA256 is set, but no initrd asset was found".to_string()
        })?;
        verify_expected_sha256("initrd", p, &expected)?;
    }
    if let Ok(expected) = std::env::var("VERSO_VM_ROOTFS_SHA256")
        && !expected.trim().is_empty()
    {
        let p = rootfs.as_ref().ok_or_else(|| {
            "VERSO_VM_ROOTFS_SHA256 is set, but no rootfs asset was found".to_string()
        })?;
        verify_expected_sha256("rootfs", p, &expected)?;
    }

    // Verify cached `manifest.json` whenever ANY resolved asset lives in `cache` — fail closed
    // on unreadable/corrupt JSON or architecture mismatch so tampering cannot silently skip checks.
    let any_cached = kernel.starts_with(&cache)
        || initrd.as_ref().is_some_and(|p| p.starts_with(&cache))
        || rootfs.as_ref().is_some_and(|p| p.starts_with(&cache));
    let manifest_path = cache.join("manifest.json");
    if any_cached && manifest_path.exists() {
        let text = fs::read_to_string(&manifest_path).map_err(|e| {
            format!(
                "failed to read MicroVM asset manifest '{}': {e}",
                manifest_path.display()
            )
        })?;
        let m: VmAssetManifest = serde_json::from_str(&text).map_err(|e| {
            format!(
                "corrupt MicroVM asset manifest '{}': {e}",
                manifest_path.display()
            )
        })?;
        if m.arch != guest_arch() {
            return Err(format!(
                "MicroVM asset manifest '{}' is for arch '{}', expected '{}'",
                manifest_path.display(),
                m.arch,
                guest_arch()
            ));
        }
        if kernel.starts_with(&cache) {
            verify_expected_sha256("kernel", &kernel, &m.kernel_sha256)?;
        }
        match (&initrd, &m.initrd_sha256) {
            (Some(p), Some(exp)) if p.starts_with(&cache) => {
                verify_expected_sha256("initrd", p, exp)?;
            }
            (Some(p), None) if p.starts_with(&cache) => {
                return Err(format!(
                    "unattested cached initrd '{}' is present, but '{}' has no initrd_sha256 entry",
                    p.display(),
                    manifest_path.display()
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "attested initrd listed in '{}' is missing from cache '{}'",
                    manifest_path.display(),
                    cache.display()
                ));
            }
            // Explicit VERSO_VM_INITRD override outside `cache`, or neither asset nor manifest entry present.
            (Some(_), _) | (None, None) => {}
        }
        match (&rootfs, &m.rootfs_sha256) {
            (Some(p), Some(exp)) if p.starts_with(&cache) => {
                verify_expected_sha256("rootfs", p, exp)?;
            }
            (Some(p), None) if p.starts_with(&cache) => {
                return Err(format!(
                    "unattested cached rootfs '{}' is present, but '{}' has no rootfs_sha256 entry",
                    p.display(),
                    manifest_path.display()
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "attested rootfs listed in '{}' is missing from cache '{}'",
                    manifest_path.display(),
                    cache.display()
                ));
            }
            // Explicit VERSO_VM_ROOTFS override outside `cache`, or neither asset nor manifest entry present.
            (Some(_), _) | (None, None) => {}
        }
    }

    let macos_helper = discover_macos_helper();
    let firecracker_bin = discover_firecracker();
    let firecracker_jailer = discover_firecracker_jailer();

    #[cfg(target_os = "macos")]
    if let Ok(expected) = std::env::var("VERSO_VM_HELPER_SHA256")
        && !expected.trim().is_empty()
    {
        let helper = macos_helper.as_ref().ok_or_else(|| {
            "VERSO_VM_HELPER_SHA256 is set, but no verso-vm-macos helper was found".to_string()
        })?;
        verify_expected_sha256("verso-vm-macos helper", helper, &expected)?;
    }

    Ok(ResolvedVmAssets {
        arch: guest_arch().to_string(),
        kernel,
        initrd,
        rootfs,
        macos_helper,
        firecracker_bin,
        firecracker_jailer,
    })
}

/// Inspect current host hypervisor readiness & asset availability (for `verso vm status`).
pub fn inspect_vm_status() -> VmStatus {
    let cache_dir = default_cache_dir();
    let mut notes = Vec::new();

    #[cfg(target_os = "macos")]
    let (engine, hypervisor_available, helper_or_vmm_path) = {
        let avail = Path::new("/System/Library/Frameworks/Virtualization.framework").exists();
        let helper = discover_macos_helper();
        if helper.is_none() {
            notes.push("macOS helper `verso-vm-macos` not built yet (run `scripts/build-vm-assets.sh` or `verso vm init`)".into());
        }
        ("macos-virtualization-framework".to_string(), avail, helper)
    };

    #[cfg(target_os = "linux")]
    let (engine, hypervisor_available, helper_or_vmm_path) = {
        let kvm = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();
        if !kvm {
            notes.push(
                "/dev/kvm is not accessible (hardware virtualization required for Firecracker)"
                    .into(),
            );
        }
        let fc = discover_firecracker();
        if fc.is_none() {
            notes.push("`firecracker` binary not found in PATH or VERSO_FIRECRACKER_BIN".into());
        }
        ("linux-firecracker-kvm".to_string(), kvm, fc)
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (engine, hypervisor_available, helper_or_vmm_path) = {
        notes.push("MicroVM tier is currently supported on macOS (Virtualization.framework) and Linux (Firecracker/KVM)".into());
        ("unsupported".to_string(), false, None)
    };

    let resolved = resolve_and_verify_assets();
    let (kernel_path, initrd_path, rootfs_path) = match &resolved {
        Ok(a) => (Some(a.kernel.clone()), a.initrd.clone(), a.rootfs.clone()),
        Err(e) => {
            notes.push(e.clone());
            (None, None, None)
        }
    };

    let ready = hypervisor_available && helper_or_vmm_path.is_some() && resolved.is_ok();

    VmStatus {
        os: std::env::consts::OS.to_string(),
        arch: guest_arch().to_string(),
        engine,
        cache_dir,
        hypervisor_available,
        kernel_path,
        initrd_path,
        rootfs_path,
        helper_or_vmm_path,
        ready,
        notes,
    }
}

fn allow_insecure_http() -> bool {
    std::env::var("VERSO_VM_ALLOW_INSECURE_HTTP")
        .ok()
        .is_some_and(|v| v.trim() == "1")
}

/// Validate a GitHub Release tag (1..=64 ASCII `[A-Za-z0-9._-]`, no leading `.`/`-`,
/// no `..`, and no path/query/whitespace characters).
pub fn validate_release_tag(tag: &str) -> Result<&str, String> {
    if tag.is_empty() || tag.len() > 64 {
        return Err(format!(
            "invalid release tag '{tag}': must be 1..=64 ASCII characters"
        ));
    }
    if tag.starts_with('.') || tag.starts_with('-') {
        return Err(format!(
            "invalid release tag '{tag}': must not start with '.' or '-'"
        ));
    }
    if tag.contains("..") {
        return Err(format!(
            "invalid release tag '{tag}': must not contain '..'"
        ));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid release tag '{tag}': only ASCII letters, digits, '.', '_', and '-' are permitted"
        ));
    }
    Ok(tag)
}

/// Validate a remote release URL, failing closed on non-HTTPS schemes unless
/// `VERSO_VM_ALLOW_INSECURE_HTTP=1` is explicitly set for local testing.
pub fn validate_https_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("release URL must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "refusing release URL starting with '-': '{trimmed}'"
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("release URL must not contain whitespace or control characters".to_string());
    }
    let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://")
        && allow_insecure_http()
    {
        rest
    } else {
        return Err(format!(
            "refusing non-HTTPS release URL '{trimmed}' (only `https://` is allowed; set VERSO_VM_ALLOW_INSECURE_HTTP=1 only for local tests)"
        ));
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err(format!("release URL '{trimmed}' is missing a host"));
    }
    Ok(trimmed)
}

fn validate_sha256_hex(label: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid {label} SHA-256 digest '{trimmed}': expected 64 ASCII hex characters"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_bare_filename<'a>(label: &str, name: &'a str) -> Result<&'a str, String> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.starts_with('-')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid {label} filename '{name}': must be a safe bare filename"
        ));
    }
    Ok(name)
}

fn verify_downloaded_file_bounds(label: &str, path: &Path, max_bytes: u64) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("downloaded {label} '{}' is missing: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "downloaded {label} '{}' is not a regular file",
            path.display()
        ));
    }
    let len = meta.len();
    if len == 0 {
        return Err(format!(
            "downloaded {label} '{}' is empty (0 bytes)",
            path.display()
        ));
    }
    if len > max_bytes {
        return Err(format!(
            "downloaded {label} '{}' exceeded maximum size ({len} > {max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(len)
}

enum StreamCapError {
    Exceeded,
    Io(String),
}

fn spawn_bounded_stderr_reader(
    mut stderr: std::process::ChildStderr,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stderr.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = MAX_STDERR_CAPTURE_BYTES.saturating_sub(captured.len());
                    if remaining > 0 {
                        let take = n.min(remaining);
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&captured).trim().to_string()
    })
}

fn copy_stream_with_limit(
    reader: &mut impl Read,
    writer: &mut impl std::io::Write,
    total_bytes: &mut u64,
    max_bytes: u64,
    read_label: &str,
    write_label: &str,
) -> Result<(), StreamCapError> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        // Read at most `max_bytes + 1` cumulative bytes so an unbounded stream is cut off immediately.
        let max_read = max_bytes.saturating_sub(*total_bytes).saturating_add(1);
        let chunk_cap = usize::try_from(max_read)
            .unwrap_or(buf.len())
            .min(buf.len());
        match reader.read(&mut buf[..chunk_cap]) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                *total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                if *total_bytes > max_bytes {
                    return Err(StreamCapError::Exceeded);
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| StreamCapError::Io(format!("{write_label}: {e}")))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StreamCapError::Io(format!("{read_label}: {e}"))),
        }
    }
}

impl AssetFetcher for CurlHttpsFetcher {
    fn fetch_to_file(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<(), String> {
        let validated_url = validate_https_url(url)?;
        let is_https = validated_url.starts_with("https://");

        let mut cmd = Command::new("curl");
        cmd.args(["--silent", "--show-error"]);
        if is_https {
            cmd.args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"]);
        } else {
            // Reachable only when VERSO_VM_ALLOW_INSECURE_HTTP=1 was explicitly opted in.
            cmd.args(["--proto", "=http,https", "--proto-redir", "=http,https"]);
        }
        cmd.args([
            "--fail",
            "--location",
            "--max-redirs",
            "5",
            "--max-filesize",
            &max_bytes.to_string(),
            "--connect-timeout",
            &self.connect_timeout_secs.to_string(),
            "--max-time",
            &self.max_time_secs.to_string(),
        ])
        .arg("--")
        .arg(validated_url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let mut dest_file = fs::File::create(dest).map_err(|e| {
            format!(
                "failed to create staged download file '{}': {e}",
                dest.display()
            )
        })?;
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                drop(dest_file);
                let _ = fs::remove_file(dest);
                return Err(format!(
                    "failed to execute `curl` to download '{validated_url}': {e} (ensure `curl` is installed)"
                ));
            }
        };

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            drop(dest_file);
            let _ = fs::remove_file(dest);
            return Err(format!(
                "failed to capture `curl` stdout for '{validated_url}'"
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            drop(stdout);
            let _ = child.kill();
            let _ = child.wait();
            drop(dest_file);
            let _ = fs::remove_file(dest);
            return Err(format!(
                "failed to capture `curl` stderr for '{validated_url}'"
            ));
        };
        let stderr_handle = spawn_bounded_stderr_reader(stderr);

        let mut total_bytes: u64 = 0;
        let read_label = format!("failed reading `curl` response stream for '{validated_url}'");
        let write_label = format!("failed writing downloaded data to '{}'", dest.display());
        let stream_res = copy_stream_with_limit(
            &mut stdout,
            &mut dest_file,
            &mut total_bytes,
            max_bytes,
            &read_label,
            &write_label,
        );
        drop(dest_file);
        drop(stdout);

        match stream_res {
            Err(StreamCapError::Exceeded) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_handle.join();
                let _ = fs::remove_file(dest);
                return Err(format!(
                    "downloaded '{validated_url}' exceeded maximum size (> {max_bytes} bytes)"
                ));
            }
            Err(StreamCapError::Io(err)) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_handle.join();
                let _ = fs::remove_file(dest);
                return Err(err);
            }
            Ok(()) => {}
        }

        let status = match child.wait() {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_handle.join();
                let _ = fs::remove_file(dest);
                return Err(format!(
                    "failed waiting for `curl` downloading '{validated_url}': {e}"
                ));
            }
        };
        let stderr_text = stderr_handle.join().unwrap_or_default();
        if !status.success() {
            let _ = fs::remove_file(dest);
            return Err(format!(
                "`curl` failed downloading '{validated_url}' ({status}): {stderr_text}"
            ));
        }

        if let Err(err) = verify_downloaded_file_bounds(validated_url, dest, max_bytes) {
            let _ = fs::remove_file(dest);
            return Err(err);
        }
        Ok(())
    }
}

fn random_hex_16() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut bytes = [0u8; 8];
    #[cfg(unix)]
    let got_os_rand = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    #[cfg(not(unix))]
    let got_os_rand = false;
    if !got_os_rand {
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_le_bytes());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.update(nanos.to_le_bytes());
        hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let digest = hasher.finalize();
        bytes.copy_from_slice(&digest[..8]);
    }
    let mut out = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct StagingDirGuard {
    path: PathBuf,
}

impl StagingDirGuard {
    fn create_in(cache_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(cache_dir).map_err(|e| {
            format!(
                "failed to create MicroVM cache directory '{}': {e}",
                cache_dir.display()
            )
        })?;
        for _ in 0..8 {
            let name = format!(".download-{}-{}", std::process::id(), random_hex_16());
            let path = cache_dir.join(name);
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "failed to create private staging directory '{}': {e}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "failed to allocate unique staging directory inside '{}'",
            cache_dir.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn inspect_tar_archive(
    archive: &Path,
    expected_required: &BTreeSet<&str>,
    allowed: &BTreeSet<&str>,
) -> Result<BTreeSet<String>, String> {
    let list_out = Command::new("tar")
        .arg("-tzf")
        .arg(archive)
        .output()
        .map_err(|e| format!("failed to run `tar -tzf` on '{}': {e}", archive.display()))?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        return Err(format!(
            "`tar -tzf` rejected archive '{}' ({}): {}",
            archive.display(),
            list_out.status,
            stderr.trim()
        ));
    }
    let list_text = String::from_utf8(list_out.stdout).map_err(|_| {
        format!(
            "archive '{}' contains non-UTF-8 entry paths",
            archive.display()
        )
    })?;

    let mut seen = BTreeSet::new();
    for raw_line in list_text.lines() {
        let entry = raw_line.trim_end_matches('\r');
        if entry.is_empty() {
            return Err(format!(
                "archive '{}' contains an empty entry path",
                archive.display()
            ));
        }
        if entry.starts_with('/')
            || entry.contains('/')
            || entry.contains('\\')
            || entry.contains("..")
            || entry.bytes().any(|b| b.is_ascii_control())
        {
            return Err(format!(
                "archive '{}' contains disallowed path entry '{entry}'",
                archive.display()
            ));
        }
        if !allowed.contains(entry) {
            return Err(format!(
                "archive '{}' contains unexpected entry '{entry}'",
                archive.display()
            ));
        }
        if !seen.insert(entry.to_string()) {
            return Err(format!(
                "archive '{}' contains duplicate entry '{entry}'",
                archive.display()
            ));
        }
    }

    for req in expected_required {
        if !seen.contains(*req) {
            return Err(format!(
                "archive '{}' is missing required file '{req}'",
                archive.display()
            ));
        }
    }

    let verbose_out = Command::new("tar")
        .arg("-tzvf")
        .arg(archive)
        .output()
        .map_err(|e| format!("failed to run `tar -tzvf` on '{}': {e}", archive.display()))?;
    if !verbose_out.status.success() {
        let stderr = String::from_utf8_lossy(&verbose_out.stderr);
        return Err(format!(
            "`tar -tzvf` rejected archive '{}' ({}): {}",
            archive.display(),
            verbose_out.status,
            stderr.trim()
        ));
    }
    let verbose_text = String::from_utf8_lossy(&verbose_out.stdout);
    let mut verbose_count = 0usize;
    for raw_line in verbose_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        verbose_count += 1;
        if !line.starts_with('-') {
            return Err(format!(
                "archive '{}' contains non-regular entry (symlink/hardlink/device/dir): '{line}'",
                archive.display()
            ));
        }
    }
    if verbose_count != seen.len() {
        return Err(format!(
            "archive '{}' entry count mismatch between `tar -tzf` ({}) and `tar -tzvf` ({verbose_count})",
            archive.display(),
            seen.len()
        ));
    }
    Ok(seen)
}

fn extract_tar_archive(
    archive: &Path,
    extracted_dir: &Path,
    members: &BTreeSet<String>,
    allowed: &BTreeSet<&str>,
) -> Result<(), String> {
    extract_tar_archive_with_limit(
        archive,
        extracted_dir,
        members,
        allowed,
        MAX_EXTRACTED_BYTES,
    )
}

fn extract_tar_archive_with_limit(
    archive: &Path,
    extracted_dir: &Path,
    members: &BTreeSet<String>,
    allowed: &BTreeSet<&str>,
    max_extracted_bytes: u64,
) -> Result<(), String> {
    #[cfg(unix)]
    let dir_builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let dir_builder = fs::DirBuilder::new();

    dir_builder.create(extracted_dir).map_err(|e| {
        format!(
            "failed to create extraction directory '{}': {e}",
            extracted_dir.display()
        )
    })?;

    let mut total_extracted: u64 = 0;

    for member in members {
        if !allowed.contains(member.as_str()) {
            return Err(format!(
                "refusing to extract non-allowlisted archive member '{member}' from '{}'",
                archive.display()
            ));
        }
        validate_bare_filename("archive member", member)?;

        let dst_path = extracted_dir.join(member);
        let mut open_opts = fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o644);
        }
        let mut dst_file = open_opts.open(&dst_path).map_err(|e| {
            format!(
                "failed to create extracted file '{}': {e}",
                dst_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = dst_file.set_permissions(fs::Permissions::from_mode(0o644)) {
                drop(dst_file);
                let _ = fs::remove_file(&dst_path);
                return Err(format!(
                    "failed to normalize permissions on '{}': {e}",
                    dst_path.display()
                ));
            }
        }

        let mut child = match Command::new("tar")
            .arg("-xzOf")
            .arg(archive)
            .arg("--")
            .arg(member)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                drop(dst_file);
                let _ = fs::remove_file(&dst_path);
                return Err(format!(
                    "failed to execute `tar -xzOf` for member '{member}' of '{}': {e}",
                    archive.display()
                ));
            }
        };

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            drop(dst_file);
            let _ = fs::remove_file(&dst_path);
            return Err(format!(
                "failed to capture `tar -xzOf` stdout for member '{member}' of '{}'",
                archive.display()
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            drop(stdout);
            let _ = child.kill();
            let _ = child.wait();
            drop(dst_file);
            let _ = fs::remove_file(&dst_path);
            return Err(format!(
                "failed to capture `tar -xzOf` stderr for member '{member}' of '{}'",
                archive.display()
            ));
        };
        let stderr_handle = spawn_bounded_stderr_reader(stderr);

        let read_label = format!(
            "failed reading `tar -xzOf` output for member '{member}' of '{}'",
            archive.display()
        );
        let write_label = format!(
            "failed writing extracted member '{member}' to '{}'",
            dst_path.display()
        );
        let stream_res = copy_stream_with_limit(
            &mut stdout,
            &mut dst_file,
            &mut total_extracted,
            max_extracted_bytes,
            &read_label,
            &write_label,
        );
        drop(dst_file);
        drop(stdout);

        match stream_res {
            Err(StreamCapError::Exceeded) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_handle.join();
                let _ = fs::remove_file(&dst_path);
                return Err(format!(
                    "archive '{}' exceeded maximum extracted size (> {max_extracted_bytes} bytes) while extracting '{member}'",
                    archive.display()
                ));
            }
            Err(StreamCapError::Io(err)) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_handle.join();
                let _ = fs::remove_file(&dst_path);
                return Err(err);
            }
            Ok(()) => {}
        }

        let status = match child.wait() {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_handle.join();
                let _ = fs::remove_file(&dst_path);
                return Err(format!(
                    "failed waiting for `tar -xzOf` extracting '{member}' from '{}': {e}",
                    archive.display()
                ));
            }
        };
        let stderr_text = stderr_handle.join().unwrap_or_default();
        if !status.success() {
            let _ = fs::remove_file(&dst_path);
            return Err(format!(
                "`tar -xzOf` failed extracting '{member}' from '{}' ({status}): {stderr_text}",
                archive.display()
            ));
        }
    }

    let entries = fs::read_dir(extracted_dir).map_err(|e| {
        format!(
            "failed to inspect extracted directory '{}': {e}",
            extracted_dir.display()
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "failed reading extracted directory entry in '{}': {e}",
                extracted_dir.display()
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat extracted path '{}': {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "extracted path '{}' is not a regular file (symlinks and directories are forbidden)",
                path.display()
            ));
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(format!(
                "extracted file '{}' has a non-UTF-8 name",
                path.display()
            ));
        };
        if !allowed.contains(name_str) {
            return Err(format!(
                "extracted unexpected file '{name_str}' from archive '{}'",
                archive.display()
            ));
        }
    }
    Ok(())
}

fn optional_digest_matches(
    label: &str,
    inner: Option<&str>,
    outer: Option<&str>,
) -> Result<(), String> {
    match (inner, outer) {
        (None, None) => Ok(()),
        (Some(inner_raw), Some(outer_hex)) => {
            let inner_hex = validate_sha256_hex(label, inner_raw)?;
            if inner_hex != outer_hex {
                return Err(format!(
                    "inner archive manifest.json {label} SHA-256 ({inner_hex}) does not match release manifest ({outer_hex})"
                ));
            }
            Ok(())
        }
        _ => Err(format!(
            "inner archive manifest.json {label} presence does not match release manifest"
        )),
    }
}

fn sync_file(path: &Path) -> Result<(), String> {
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("failed to open '{}' for fsync: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("failed to fsync '{}': {e}", path.display()))
}

fn write_and_sync_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut f = fs::File::create(path)
        .map_err(|e| format!("failed to create '{}': {e}", path.display()))?;
    f.write_all(contents)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("failed to set permissions on '{}': {e}", path.display()))?;
    }
    f.sync_all()
        .map_err(|e| format!("failed to fsync '{}': {e}", path.display()))
}

/// Download, SHA-256 verify, and atomically install prebuilt MicroVM guest assets
/// using the default fail-closed HTTPS `curl` fetcher.
pub fn download_and_install_assets(opts: &DownloadOptions) -> Result<DownloadedVmAssets, String> {
    let fetcher = CurlHttpsFetcher::default();
    download_and_install_assets_with_fetcher(opts, &fetcher)
}

/// Download, SHA-256 verify, and atomically install prebuilt MicroVM guest assets
/// using the supplied [`AssetFetcher`] implementation.
pub fn download_and_install_assets_with_fetcher(
    opts: &DownloadOptions,
    fetcher: &dyn AssetFetcher,
) -> Result<DownloadedVmAssets, String> {
    let tag = validate_release_tag(&opts.version_tag)?;

    let override_url = opts
        .release_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("VERSO_VM_RELEASE_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let base_url = match override_url {
        Some(raw) => validate_https_url(&raw)?.trim_end_matches('/').to_string(),
        None => {
            let url = format!("{DEFAULT_RELEASE_REPO_URL}/releases/download/{tag}");
            validate_https_url(&url)?.to_string()
        }
    };

    let manifest_url = format!("{base_url}/manifest.json");
    validate_https_url(&manifest_url)?;

    let cache_dir = match &opts.cache_dir {
        Some(dir) => dir.clone(),
        None => resolved_cache_dir()?,
    };
    let staging = StagingDirGuard::create_in(&cache_dir)?;

    // 1. Download release `manifest.json` (<= 64 KiB) and verify optional manifest pin before parsing.
    let staged_manifest = staging.path().join("release-manifest.json");
    fetcher.fetch_to_file(&manifest_url, &staged_manifest, MAX_MANIFEST_BYTES)?;
    verify_downloaded_file_bounds("release manifest", &staged_manifest, MAX_MANIFEST_BYTES)?;

    if let Ok(pin) = std::env::var("VERSO_VM_MANIFEST_SHA256")
        && !pin.trim().is_empty()
    {
        let pin_hex = validate_sha256_hex("VERSO_VM_MANIFEST_SHA256", &pin)?;
        verify_expected_sha256("release manifest", &staged_manifest, &pin_hex)?;
    }

    let manifest_text = fs::read_to_string(&staged_manifest).map_err(|e| {
        format!(
            "failed to read downloaded release manifest '{}': {e}",
            staged_manifest.display()
        )
    })?;
    let release_manifest: ReleaseVmManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| format!("invalid release manifest JSON from '{manifest_url}': {e}"))?;

    if release_manifest.schema_version != 1 {
        return Err(format!(
            "unsupported release manifest schema_version {} (expected 1)",
            release_manifest.schema_version
        ));
    }
    validate_release_tag(&release_manifest.tag)?;
    if release_manifest.tag != tag {
        return Err(format!(
            "release manifest tag '{}' does not match requested release tag '{tag}'",
            release_manifest.tag
        ));
    }

    let arch = guest_arch();
    let entry = release_manifest.assets.get(arch).ok_or_else(|| {
        format!(
            "release manifest '{}' does not contain assets for host architecture '{arch}'",
            release_manifest.tag
        )
    })?;

    let archive_name = validate_bare_filename("archive", &entry.archive)?;
    if !archive_name.ends_with(".tar.gz") {
        return Err(format!(
            "invalid archive filename '{archive_name}': expected '.tar.gz' archive"
        ));
    }
    let archive_sha256 = validate_sha256_hex("archive", &entry.archive_sha256)?;

    let kernel_name = validate_bare_filename("kernel", &entry.kernel)?;
    if !matches!(kernel_name, "Image" | "vmlinux" | "kernel") {
        return Err(format!(
            "unsupported kernel filename '{kernel_name}' (expected 'Image', 'vmlinux', or 'kernel')"
        ));
    }
    let kernel_sha256 = validate_sha256_hex("kernel", &entry.kernel_sha256)?;

    let (initrd_name, initrd_sha256) = match (&entry.initrd, &entry.initrd_sha256) {
        (Some(name), Some(sha)) => {
            let clean = validate_bare_filename("initrd", name)?;
            if clean != "initramfs.cpio.gz" {
                return Err(format!(
                    "unsupported initrd filename '{clean}' (expected 'initramfs.cpio.gz')"
                ));
            }
            (Some(clean), Some(validate_sha256_hex("initrd", sha)?))
        }
        (None, None) => (None, None),
        _ => {
            return Err(
                "release manifest must specify both initrd and initrd_sha256, or neither"
                    .to_string(),
            );
        }
    };

    let (rootfs_name, rootfs_sha256) = match (&entry.rootfs, &entry.rootfs_sha256) {
        (Some(name), Some(sha)) => {
            let clean = validate_bare_filename("rootfs", name)?;
            if clean != "rootfs.ext4" {
                return Err(format!(
                    "unsupported rootfs filename '{clean}' (expected 'rootfs.ext4')"
                ));
            }
            (Some(clean), Some(validate_sha256_hex("rootfs", sha)?))
        }
        (None, None) => (None, None),
        _ => {
            return Err(
                "release manifest must specify both rootfs and rootfs_sha256, or neither"
                    .to_string(),
            );
        }
    };

    if initrd_name.is_none() && rootfs_name.is_none() {
        return Err(
            "release manifest entry must provide at least one of initrd or rootfs".to_string(),
        );
    }

    // 2. Download archive (<= 256 MiB) and verify `archive_sha256` BEFORE calling `tar`.
    let archive_url = format!("{base_url}/{archive_name}");
    validate_https_url(&archive_url)?;
    let staged_archive = staging.path().join(archive_name);
    fetcher.fetch_to_file(&archive_url, &staged_archive, MAX_ARCHIVE_BYTES)?;
    verify_downloaded_file_bounds("VM asset archive", &staged_archive, MAX_ARCHIVE_BYTES)?;
    verify_expected_sha256("VM asset archive", &staged_archive, &archive_sha256)?;

    // 3. Inspect archive entries before extraction (blocks traversal, symlinks, unexpected files).
    let mut expected_required = BTreeSet::new();
    expected_required.insert(kernel_name);
    if let Some(name) = initrd_name {
        expected_required.insert(name);
    }
    if let Some(name) = rootfs_name {
        expected_required.insert(name);
    }
    let mut allowed = expected_required.clone();
    allowed.insert("manifest.json");

    let archive_members = inspect_tar_archive(&staged_archive, &expected_required, &allowed)?;

    // 4. Extract archive into `<staging>/extracted` and verify regular files + SHA-256 digests.
    let extracted_dir = staging.path().join("extracted");
    extract_tar_archive(&staged_archive, &extracted_dir, &archive_members, &allowed)?;

    let staged_kernel = extracted_dir.join(kernel_name);
    verify_expected_sha256("kernel", &staged_kernel, &kernel_sha256)?;

    let staged_initrd = match (initrd_name, initrd_sha256.as_deref()) {
        (Some(name), Some(sha)) => {
            let p = extracted_dir.join(name);
            verify_expected_sha256("initrd", &p, sha)?;
            Some((name, p))
        }
        _ => None,
    };

    let staged_rootfs = match (rootfs_name, rootfs_sha256.as_deref()) {
        (Some(name), Some(sha)) => {
            let p = extracted_dir.join(name);
            verify_expected_sha256("rootfs", &p, sha)?;
            Some((name, p))
        }
        _ => None,
    };

    // Enforce inner `manifest.json` consistency if present inside the archive.
    let inner_manifest_path = extracted_dir.join("manifest.json");
    if inner_manifest_path.exists() {
        let inner_text = fs::read_to_string(&inner_manifest_path).map_err(|e| {
            format!(
                "failed to read inner archive manifest '{}': {e}",
                inner_manifest_path.display()
            )
        })?;
        let inner: VmAssetManifest = serde_json::from_str(&inner_text).map_err(|e| {
            format!(
                "corrupt inner archive manifest '{}': {e}",
                inner_manifest_path.display()
            )
        })?;
        if inner.arch != arch {
            return Err(format!(
                "inner archive manifest.json arch '{}' does not match host arch '{arch}'",
                inner.arch
            ));
        }
        let inner_k = validate_sha256_hex("inner manifest kernel", &inner.kernel_sha256)?;
        if inner_k != kernel_sha256 {
            return Err(format!(
                "inner archive manifest.json kernel SHA-256 ({inner_k}) does not match release manifest ({kernel_sha256})"
            ));
        }
        optional_digest_matches(
            "initrd",
            inner.initrd_sha256.as_deref(),
            initrd_sha256.as_deref(),
        )?;
        optional_digest_matches(
            "rootfs",
            inner.rootfs_sha256.as_deref(),
            rootfs_sha256.as_deref(),
        )?;
    }

    // Enforce any optional environment SHA-256 pins BEFORE swapping into cache_dir.
    if let Ok(pin) = std::env::var("VERSO_VM_KERNEL_SHA256")
        && !pin.trim().is_empty()
    {
        let pin_hex = validate_sha256_hex("VERSO_VM_KERNEL_SHA256", &pin)?;
        verify_expected_sha256("kernel", &staged_kernel, &pin_hex)?;
    }
    if let Ok(pin) = std::env::var("VERSO_VM_INITRD_SHA256")
        && !pin.trim().is_empty()
    {
        let pin_hex = validate_sha256_hex("VERSO_VM_INITRD_SHA256", &pin)?;
        let (_, p) = staged_initrd.as_ref().ok_or_else(|| {
            "VERSO_VM_INITRD_SHA256 is set, but downloaded release has no initrd asset".to_string()
        })?;
        verify_expected_sha256("initrd", p, &pin_hex)?;
    }
    if let Ok(pin) = std::env::var("VERSO_VM_ROOTFS_SHA256")
        && !pin.trim().is_empty()
    {
        let pin_hex = validate_sha256_hex("VERSO_VM_ROOTFS_SHA256", &pin)?;
        let (_, p) = staged_rootfs.as_ref().ok_or_else(|| {
            "VERSO_VM_ROOTFS_SHA256 is set, but downloaded release has no rootfs asset".to_string()
        })?;
        verify_expected_sha256("rootfs", p, &pin_hex)?;
    }

    // 5. Write & fsync canonical `VmAssetManifest` and payload files before atomic swap.
    let canonical = VmAssetManifest {
        arch: arch.to_string(),
        kernel_sha256: kernel_sha256.clone(),
        initrd_sha256: initrd_sha256.clone(),
        rootfs_sha256: rootfs_sha256.clone(),
    };
    let mut canonical_json = serde_json::to_string_pretty(&canonical)
        .map_err(|e| format!("failed to serialize canonical manifest: {e}"))?;
    canonical_json.push('\n');

    let staged_canonical_manifest = staging.path().join("canonical-manifest.json");
    write_and_sync_file(&staged_canonical_manifest, canonical_json.as_bytes())?;
    sync_file(&staged_kernel)?;
    if let Some((_, ref p)) = staged_initrd {
        sync_file(p)?;
    }
    if let Some((_, ref p)) = staged_rootfs {
        sync_file(p)?;
    }

    // 6. Atomically install `manifest.json` FIRST, then payload files (fail-closed on interruption).
    let final_manifest = cache_dir.join("manifest.json");
    fs::rename(staged_canonical_manifest, &final_manifest).map_err(|e| {
        format!(
            "failed to install manifest '{}': {e}",
            final_manifest.display()
        )
    })?;

    let final_kernel = cache_dir.join(kernel_name);
    fs::rename(staged_kernel, &final_kernel)
        .map_err(|e| format!("failed to install kernel '{}': {e}", final_kernel.display()))?;

    let final_initrd = if let Some((name, p)) = staged_initrd {
        let dst = cache_dir.join(name);
        fs::rename(p, &dst)
            .map_err(|e| format!("failed to install initrd '{}': {e}", dst.display()))?;
        Some(dst)
    } else {
        let stale = cache_dir.join("initramfs.cpio.gz");
        if stale.exists() {
            let _ = fs::remove_file(stale);
        }
        None
    };

    let final_rootfs = if let Some((name, p)) = staged_rootfs {
        let dst = cache_dir.join(name);
        fs::rename(p, &dst)
            .map_err(|e| format!("failed to install rootfs '{}': {e}", dst.display()))?;
        Some(dst)
    } else {
        let stale = cache_dir.join("rootfs.ext4");
        if stale.exists() {
            let _ = fs::remove_file(stale);
        }
        None
    };

    // Remove any stale alternate kernel filename so it cannot shadow the newly installed kernel.
    for alt in ["Image", "vmlinux", "kernel"] {
        if alt != kernel_name {
            let stale = cache_dir.join(alt);
            if stale.exists() {
                let _ = fs::remove_file(stale);
            }
        }
    }

    Ok(DownloadedVmAssets {
        cache_dir,
        arch: arch.to_string(),
        tag: release_manifest.tag,
        kernel_path: final_kernel,
        initrd_path: final_initrd,
        rootfs_path: final_rootfs,
        manifest_path: final_manifest,
        kernel_sha256,
        initrd_sha256,
        rootfs_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const TEST_ENV_KEYS: &[&str] = &[
        "VERSO_VM_CACHE_DIR",
        "VERSO_VM_KERNEL",
        "VERSO_VM_INITRD",
        "VERSO_VM_ROOTFS",
        "VERSO_VM_KERNEL_SHA256",
        "VERSO_VM_INITRD_SHA256",
        "VERSO_VM_ROOTFS_SHA256",
        "VERSO_VM_MANIFEST_SHA256",
        "VERSO_VM_RELEASE_URL",
        "VERSO_VM_ALLOW_INSECURE_HTTP",
        "VERSO_VM_HELPER_SHA256",
    ];

    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn clean() -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut saved = Vec::with_capacity(TEST_ENV_KEYS.len());
            for &k in TEST_ENV_KEYS {
                saved.push((k, std::env::var_os(k)));
                unsafe {
                    std::env::remove_var(k);
                }
            }
            Self { _lock: lock, saved }
        }

        fn set(&self, key: &str, val: impl AsRef<std::ffi::OsStr>) {
            unsafe {
                std::env::set_var(key, val);
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                unsafe {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
    }

    fn fresh_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "verso-{prefix}-{}-{}",
            std::process::id(),
            random_hex_16()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sha256_bytes(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn host_kernel_name() -> &'static str {
        if guest_arch() == "aarch64" {
            "Image"
        } else {
            "vmlinux"
        }
    }

    fn build_tar_gz_via_cli(files: &[(&str, &[u8])]) -> Vec<u8> {
        let src_dir = fresh_temp_dir("tar-src");
        let archive_path = src_dir.join("out.tar.gz");
        let mut names = Vec::with_capacity(files.len());
        for (name, data) in files {
            fs::write(src_dir.join(name), data).unwrap();
            names.push(*name);
        }
        let mut cmd = Command::new("tar");
        cmd.env("COPYFILE_DISABLE", "1")
            .arg("-C")
            .arg(&src_dir)
            .arg("-czf")
            .arg(&archive_path);
        for &name in &names {
            cmd.arg(name);
        }
        let out = cmd.output().expect("tar must be installed for tests");
        assert!(
            out.status.success(),
            "tar -czf failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let bytes = fs::read(archive_path).unwrap();
        let _ = fs::remove_dir_all(src_dir);
        bytes
    }

    /// Build a raw POSIX ustar `.tar.gz` in memory so tests can construct arbitrary
    /// malicious entries (path traversal, absolute paths, symlinks, extra files)
    /// identically across BSD `tar` and GNU `tar`.
    fn build_raw_ustar_gz(entries: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(name, typeflag, linkname, data) in entries {
            let mut header = [0u8; 512];
            let name_bytes = name.as_bytes();
            assert!(name_bytes.len() <= 100);
            header[..name_bytes.len()].copy_from_slice(name_bytes);
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            let size_field = format!("{:011o}\0", data.len());
            header[124..136].copy_from_slice(size_field.as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].fill(b' ');
            header[156] = typeflag;
            let link_bytes = linkname.as_bytes();
            assert!(link_bytes.len() <= 100);
            header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");

            let chksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            let chksum_field = format!("{chksum:06o}\0 ");
            header[148..156].copy_from_slice(chksum_field.as_bytes());

            tar.extend_from_slice(&header);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.resize(tar.len() + pad, 0);
        }
        // Two 512-byte zero blocks terminate a POSIX tar stream.
        tar.resize(tar.len() + 1024, 0);

        let mut child = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("gzip must be installed for tests");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&tar)
            .expect("write tar to gzip");
        let output = child.wait_with_output().expect("wait gzip");
        assert!(output.status.success(), "gzip -c failed");
        output.stdout
    }

    struct MockFetcher {
        responses: BTreeMap<String, Result<Vec<u8>, String>>,
        calls: RefCell<Vec<String>>,
    }

    impl MockFetcher {
        fn new(responses: Vec<(String, Result<Vec<u8>, String>)>) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.borrow().len()
        }
    }

    impl AssetFetcher for MockFetcher {
        fn fetch_to_file(&self, url: &str, dest: &Path, _max_bytes: u64) -> Result<(), String> {
            self.calls.borrow_mut().push(url.to_string());
            match self.responses.get(url) {
                Some(Ok(bytes)) => {
                    fs::write(dest, bytes).map_err(|e| format!("mock write failed: {e}"))
                }
                Some(Err(err)) => Err(err.clone()),
                None => Err(format!("unexpected mock URL: {url}")),
            }
        }
    }

    fn assert_no_staging_dirs(cache_dir: &Path) {
        if !cache_dir.exists() {
            return;
        }
        for entry in fs::read_dir(cache_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".download-"),
                "leaked staging directory in cache: {name}"
            );
        }
    }

    fn make_valid_release_fixture(tag: &str) -> (Vec<u8>, Vec<u8>, String, String, String) {
        let arch = guest_arch();
        let kernel_name = host_kernel_name();
        let kernel_bytes = b"fake-linux-kernel-payload-v1";
        let initrd_bytes = b"fake-initramfs-cpio-gz-payload-v1";
        let kernel_sha = sha256_bytes(kernel_bytes);
        let initrd_sha = sha256_bytes(initrd_bytes);
        let inner_manifest = serde_json::json!({
            "arch": arch,
            "kernel_sha256": kernel_sha,
            "initrd_sha256": initrd_sha,
            "rootfs_sha256": null,
        })
        .to_string();

        let archive_bytes = build_tar_gz_via_cli(&[
            (kernel_name, kernel_bytes),
            ("initramfs.cpio.gz", initrd_bytes),
            ("manifest.json", inner_manifest.as_bytes()),
        ]);
        let archive_sha = sha256_bytes(&archive_bytes);
        let archive_name = format!("verso-vm-assets-{arch}.tar.gz");

        let mut assets = BTreeMap::new();
        assets.insert(
            arch.to_string(),
            ReleaseVmAssetEntry {
                archive: archive_name.clone(),
                archive_sha256: archive_sha,
                kernel: kernel_name.to_string(),
                kernel_sha256: kernel_sha.clone(),
                initrd: Some("initramfs.cpio.gz".to_string()),
                initrd_sha256: Some(initrd_sha.clone()),
                rootfs: None,
                rootfs_sha256: None,
            },
        );
        let release_manifest = ReleaseVmManifest {
            schema_version: 1,
            tag: tag.to_string(),
            assets,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&release_manifest).unwrap();
        (
            manifest_bytes,
            archive_bytes,
            archive_name,
            kernel_sha,
            initrd_sha,
        )
    }

    #[test]
    fn corrupt_manifest_and_arch_mismatch_fail_closed() {
        let env = EnvGuard::clean();
        let dir = fresh_temp_dir("assets-corrupt");
        fs::write(dir.join("Image"), b"fake-kernel").unwrap();
        fs::write(dir.join("initramfs.cpio.gz"), b"fake-initrd").unwrap();
        fs::write(dir.join("manifest.json"), b"{not-valid-json").unwrap();

        env.set("VERSO_VM_CACHE_DIR", &dir);
        let err = resolve_and_verify_assets().unwrap_err();
        assert!(
            err.contains("corrupt MicroVM asset manifest"),
            "corrupt manifest MUST fail closed, got: {err}"
        );

        let ksha = sha256_file(&dir.join("Image")).unwrap();
        let isha = sha256_file(&dir.join("initramfs.cpio.gz")).unwrap();
        let wrong_arch = if guest_arch() == "aarch64" {
            "x86_64"
        } else {
            "aarch64"
        };
        let bad_manifest = serde_json::json!({
            "arch": wrong_arch,
            "kernel_sha256": ksha,
            "initrd_sha256": isha,
            "rootfs_sha256": null,
        });
        fs::write(dir.join("manifest.json"), bad_manifest.to_string()).unwrap();
        let err2 = resolve_and_verify_assets().unwrap_err();
        assert!(
            err2.contains("is for arch"),
            "wrong-arch manifest MUST fail closed, got: {err2}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_happy_path_verifies_installs_and_preserves_launchers() {
        let env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-happy");
        env.set("VERSO_VM_CACHE_DIR", &cache);

        // Pre-populate host launcher binaries and a stale alternate kernel name.
        fs::write(cache.join("verso-vm-macos"), b"existing-macos-helper").unwrap();
        fs::write(cache.join("firecracker"), b"existing-firecracker").unwrap();
        let stale_kernel = if host_kernel_name() == "Image" {
            "vmlinux"
        } else {
            "Image"
        };
        fs::write(cache.join(stale_kernel), b"stale-alt-kernel").unwrap();

        let base = "https://releases.example.test/verso/v0.1.0";
        let (manifest_bytes, archive_bytes, archive_name, kernel_sha, initrd_sha) =
            make_valid_release_fixture("v0.1.0");
        let fetcher = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (format!("{base}/{archive_name}"), Ok(archive_bytes)),
        ]);

        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };
        let installed = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap();
        assert_eq!(installed.arch, guest_arch());
        assert_eq!(installed.tag, "v0.1.0");
        assert_eq!(installed.kernel_sha256, kernel_sha);
        assert_eq!(
            installed.initrd_sha256.as_deref(),
            Some(initrd_sha.as_str())
        );
        assert!(installed.kernel_path.is_file());
        assert!(installed.initrd_path.as_ref().unwrap().is_file());
        assert!(installed.manifest_path.is_file());
        assert_no_staging_dirs(&cache);

        // Pre-existing host launchers MUST be preserved; stale alt kernel MUST be cleaned.
        assert_eq!(
            fs::read(cache.join("verso-vm-macos")).unwrap(),
            b"existing-macos-helper"
        );
        assert_eq!(
            fs::read(cache.join("firecracker")).unwrap(),
            b"existing-firecracker"
        );
        assert!(!cache.join(stale_kernel).exists());

        // `resolve_and_verify_assets()` must succeed against the installed cache.
        let resolved = resolve_and_verify_assets().unwrap();
        assert_eq!(resolved.kernel, installed.kernel_path);
        assert_eq!(resolved.initrd, installed.initrd_path);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn archive_sha256_mismatch_fails_closed_before_extraction() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-bad-archive-sha");
        fs::write(cache.join("sentinel"), b"keep-me").unwrap();

        let base = "https://releases.example.test/verso/v0.1.0";
        let (manifest_bytes, _archive_bytes, archive_name, _, _) =
            make_valid_release_fixture("v0.1.0");
        // Tampered archive bytes (not even valid gzip — must fail on SHA-256 before tar!)
        let fetcher = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (
                format!("{base}/{archive_name}"),
                Ok(b"tampered-bytes".to_vec()),
            ),
        ]);

        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };
        let err = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap_err();
        assert!(
            err.contains("VM asset archive SHA-256 mismatch"),
            "expected archive SHA-256 mismatch, got: {err}"
        );
        assert!(!cache.join("manifest.json").exists());
        assert!(!cache.join(host_kernel_name()).exists());
        assert_eq!(fs::read(cache.join("sentinel")).unwrap(), b"keep-me");
        assert_no_staging_dirs(&cache);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn inner_kernel_sha256_mismatch_fails_closed_and_leaves_cache_untouched() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-bad-kernel-sha");
        let arch = guest_arch();
        let kernel_name = host_kernel_name();
        let archive_name = format!("verso-vm-assets-{arch}.tar.gz");

        let archive_bytes = build_tar_gz_via_cli(&[
            (kernel_name, b"tampered-kernel"),
            ("initramfs.cpio.gz", b"good-initrd"),
        ]);
        let archive_sha = sha256_bytes(&archive_bytes);
        let initrd_sha = sha256_bytes(b"good-initrd");
        let wrong_kernel_sha = "a".repeat(64);

        let mut assets = BTreeMap::new();
        assets.insert(
            arch.to_string(),
            ReleaseVmAssetEntry {
                archive: archive_name.clone(),
                archive_sha256: archive_sha,
                kernel: kernel_name.to_string(),
                kernel_sha256: wrong_kernel_sha,
                initrd: Some("initramfs.cpio.gz".to_string()),
                initrd_sha256: Some(initrd_sha),
                rootfs: None,
                rootfs_sha256: None,
            },
        );
        let manifest_bytes = serde_json::to_vec(&ReleaseVmManifest {
            schema_version: 1,
            tag: "v0.1.0".to_string(),
            assets,
        })
        .unwrap();

        let base = "https://releases.example.test/verso/v0.1.0";
        let fetcher = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (format!("{base}/{archive_name}"), Ok(archive_bytes)),
        ]);

        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };
        let err = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap_err();
        assert!(
            err.contains("kernel SHA-256 mismatch"),
            "expected kernel SHA-256 mismatch, got: {err}"
        );
        assert!(!cache.join("manifest.json").exists());
        assert!(!cache.join(kernel_name).exists());
        assert_no_staging_dirs(&cache);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn truncated_download_and_fetcher_errors_fail_closed() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-trunc-err");
        let base = "https://releases.example.test/verso/v0.1.0";

        // 0-byte manifest response
        let empty_fetcher = MockFetcher::new(vec![(format!("{base}/manifest.json"), Ok(vec![]))]);
        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };
        let err = download_and_install_assets_with_fetcher(&opts, &empty_fetcher).unwrap_err();
        assert!(err.contains("empty (0 bytes)"), "got: {err}");
        assert_no_staging_dirs(&cache);

        // Fetcher error on archive download
        let (manifest_bytes, _, archive_name, _, _) = make_valid_release_fixture("v0.1.0");
        let fail_fetcher = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (
                format!("{base}/{archive_name}"),
                Err("simulated network reset".to_string()),
            ),
        ]);
        let err2 = download_and_install_assets_with_fetcher(&opts, &fail_fetcher).unwrap_err();
        assert!(err2.contains("simulated network reset"), "got: {err2}");
        assert!(!cache.join("manifest.json").exists());
        assert_no_staging_dirs(&cache);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn corrupt_or_invalid_release_manifest_fails_closed() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-bad-manifest");
        let base = "https://releases.example.test/verso/v0.1.0";
        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };

        // 1. Corrupt JSON
        let f1 = MockFetcher::new(vec![(
            format!("{base}/manifest.json"),
            Ok(b"{broken".to_vec()),
        )]);
        assert!(
            download_and_install_assets_with_fetcher(&opts, &f1)
                .unwrap_err()
                .contains("invalid release manifest JSON")
        );

        // 2. Wrong schema_version
        let bad_schema = serde_json::json!({
            "schema_version": 99,
            "tag": "v0.1.0",
            "assets": {}
        })
        .to_string();
        let f2 = MockFetcher::new(vec![(
            format!("{base}/manifest.json"),
            Ok(bad_schema.into_bytes()),
        )]);
        assert!(
            download_and_install_assets_with_fetcher(&opts, &f2)
                .unwrap_err()
                .contains("schema_version")
        );

        // 3. Missing host arch
        let missing_arch = serde_json::json!({
            "schema_version": 1,
            "tag": "v0.1.0",
            "assets": {}
        })
        .to_string();
        let f3 = MockFetcher::new(vec![(
            format!("{base}/manifest.json"),
            Ok(missing_arch.into_bytes()),
        )]);
        assert!(
            download_and_install_assets_with_fetcher(&opts, &f3)
                .unwrap_err()
                .contains("does not contain assets for host architecture")
        );

        // 4. Non-64-hex digest
        let mut bad_assets = BTreeMap::new();
        bad_assets.insert(
            guest_arch().to_string(),
            ReleaseVmAssetEntry {
                archive: format!("verso-vm-assets-{}.tar.gz", guest_arch()),
                archive_sha256: "not-a-valid-sha".to_string(),
                kernel: host_kernel_name().to_string(),
                kernel_sha256: "0".repeat(64),
                initrd: Some("initramfs.cpio.gz".to_string()),
                initrd_sha256: Some("0".repeat(64)),
                rootfs: None,
                rootfs_sha256: None,
            },
        );
        let bad_digest = serde_json::to_vec(&ReleaseVmManifest {
            schema_version: 1,
            tag: "v0.1.0".to_string(),
            assets: bad_assets,
        })
        .unwrap();
        let f4 = MockFetcher::new(vec![(format!("{base}/manifest.json"), Ok(bad_digest))]);
        assert!(
            download_and_install_assets_with_fetcher(&opts, &f4)
                .unwrap_err()
                .contains("expected 64 ASCII hex characters")
        );

        assert_no_staging_dirs(&cache);
        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn malicious_tar_archives_are_rejected_before_installing_to_cache() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-bad-tar");
        let arch = guest_arch();
        let kernel_name = host_kernel_name();
        let archive_name = format!("verso-vm-assets-{arch}.tar.gz");
        let base = "https://releases.example.test/verso/v0.1.0";

        let kernel_bytes = b"kernel";
        let initrd_bytes = b"initrd";
        let kernel_sha = sha256_bytes(kernel_bytes);
        let initrd_sha = sha256_bytes(initrd_bytes);

        let malicious_cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "tar-slip",
                build_raw_ustar_gz(&[
                    (kernel_name, b'0', "", kernel_bytes),
                    ("initramfs.cpio.gz", b'0', "", initrd_bytes),
                    ("../escape", b'0', "", b"pwned"),
                ]),
            ),
            (
                "absolute-path",
                build_raw_ustar_gz(&[
                    (kernel_name, b'0', "", kernel_bytes),
                    ("initramfs.cpio.gz", b'0', "", initrd_bytes),
                    ("/tmp/evil", b'0', "", b"pwned"),
                ]),
            ),
            (
                "symlink",
                build_raw_ustar_gz(&[
                    (kernel_name, b'2', "/etc/passwd", b""),
                    ("initramfs.cpio.gz", b'0', "", initrd_bytes),
                ]),
            ),
            (
                "unexpected-extra-file",
                build_raw_ustar_gz(&[
                    (kernel_name, b'0', "", kernel_bytes),
                    ("initramfs.cpio.gz", b'0', "", initrd_bytes),
                    ("verso-vm-macos", b'0', "", b"trojan"),
                ]),
            ),
        ];

        for (case_name, archive_bytes) in malicious_cases {
            let archive_sha = sha256_bytes(&archive_bytes);
            let mut assets = BTreeMap::new();
            assets.insert(
                arch.to_string(),
                ReleaseVmAssetEntry {
                    archive: archive_name.clone(),
                    archive_sha256: archive_sha,
                    kernel: kernel_name.to_string(),
                    kernel_sha256: kernel_sha.clone(),
                    initrd: Some("initramfs.cpio.gz".to_string()),
                    initrd_sha256: Some(initrd_sha.clone()),
                    rootfs: None,
                    rootfs_sha256: None,
                },
            );
            let manifest_bytes = serde_json::to_vec(&ReleaseVmManifest {
                schema_version: 1,
                tag: "v0.1.0".to_string(),
                assets,
            })
            .unwrap();
            let fetcher = MockFetcher::new(vec![
                (format!("{base}/manifest.json"), Ok(manifest_bytes)),
                (format!("{base}/{archive_name}"), Ok(archive_bytes)),
            ]);
            let opts = DownloadOptions {
                version_tag: "v0.1.0".to_string(),
                release_base_url: Some(base.to_string()),
                cache_dir: Some(cache.clone()),
            };
            let res = download_and_install_assets_with_fetcher(&opts, &fetcher);
            assert!(
                res.is_err(),
                "malicious archive case '{case_name}' MUST be rejected"
            );
            assert!(!cache.join("manifest.json").exists());
            assert!(!cache.join("verso-vm-macos").exists());
            assert_no_staging_dirs(&cache);
        }

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn url_scheme_and_tag_validation_fail_before_fetcher_invocation() {
        let env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-url-tag");

        for bad_url in [
            "http://example.com/releases",
            "file:///etc/passwd",
            "ftp://example.com/releases",
            "-o/tmp/pwn",
            "https://example.com/with space",
        ] {
            let fetcher = MockFetcher::new(vec![]);
            let opts = DownloadOptions {
                version_tag: "v0.1.0".to_string(),
                release_base_url: Some(bad_url.to_string()),
                cache_dir: Some(cache.clone()),
            };
            let err = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap_err();
            assert_eq!(
                fetcher.call_count(),
                0,
                "bad URL '{bad_url}' must be rejected before fetcher (err: {err})"
            );
        }

        for bad_tag in ["", "../x", "-o", ".hidden", "v1/v2", "v1?a=b", "v1 #frag"] {
            let fetcher = MockFetcher::new(vec![]);
            let opts = DownloadOptions {
                version_tag: bad_tag.to_string(),
                release_base_url: None,
                cache_dir: Some(cache.clone()),
            };
            let err = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap_err();
            assert_eq!(
                fetcher.call_count(),
                0,
                "bad tag '{bad_tag}' must be rejected before fetcher (err: {err})"
            );
        }

        // Also verify VERSO_VM_RELEASE_URL env var with http:// fails before fetcher invocation.
        env.set("VERSO_VM_RELEASE_URL", "http://example.com/releases");
        let env_fetcher = MockFetcher::new(vec![]);
        let env_opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: None,
            cache_dir: Some(cache.clone()),
        };
        assert!(download_and_install_assets_with_fetcher(&env_opts, &env_fetcher).is_err());
        assert_eq!(env_fetcher.call_count(), 0);

        // Local-test opt-in `VERSO_VM_ALLOW_INSECURE_HTTP=1` permits `http://` ONLY,
        // while continuing to reject `file://` and flag injection.
        env.set("VERSO_VM_ALLOW_INSECURE_HTTP", "1");
        assert!(validate_https_url("http://127.0.0.1:8080/releases").is_ok());
        assert!(validate_https_url("file:///etc/passwd").is_err());
        assert!(validate_https_url("-o/tmp/pwn").is_err());

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn manifest_sha256_env_pin_is_enforced() {
        let env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-manifest-pin");
        let base = "https://releases.example.test/verso/v0.1.0";
        let (manifest_bytes, archive_bytes, archive_name, _, _) =
            make_valid_release_fixture("v0.1.0");
        let manifest_sha = sha256_bytes(&manifest_bytes);

        let opts = DownloadOptions {
            version_tag: "v0.1.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };

        // Wrong pin must fail closed before downloading archive.
        env.set("VERSO_VM_MANIFEST_SHA256", "f".repeat(64));
        let f_bad = MockFetcher::new(vec![(
            format!("{base}/manifest.json"),
            Ok(manifest_bytes.clone()),
        )]);
        let err = download_and_install_assets_with_fetcher(&opts, &f_bad).unwrap_err();
        assert!(
            err.contains("release manifest SHA-256 mismatch"),
            "expected manifest pin mismatch, got: {err}"
        );
        assert_eq!(f_bad.call_count(), 1);
        assert!(!cache.join("manifest.json").exists());
        assert_no_staging_dirs(&cache);

        // Matching pin must succeed.
        env.set("VERSO_VM_MANIFEST_SHA256", manifest_sha);
        let f_ok = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (format!("{base}/{archive_name}"), Ok(archive_bytes)),
        ]);
        let installed = download_and_install_assets_with_fetcher(&opts, &f_ok).unwrap();
        assert!(installed.manifest_path.is_file());
        assert_no_staging_dirs(&cache);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn unattested_cached_rootfs_rejected_and_external_override_allowed() {
        let env = EnvGuard::clean();
        let cache = fresh_temp_dir("assets-unattested-rootfs");
        let external = fresh_temp_dir("assets-external-rootfs");

        let kernel_path = cache.join(host_kernel_name());
        let initrd_path = cache.join("initramfs.cpio.gz");
        let cached_rootfs = cache.join("rootfs.ext4");
        fs::write(&kernel_path, b"attested-kernel").unwrap();
        fs::write(&initrd_path, b"attested-initrd").unwrap();
        fs::write(&cached_rootfs, b"unattested-cached-rootfs").unwrap();

        let manifest = serde_json::json!({
            "arch": guest_arch(),
            "kernel_sha256": sha256_file(&kernel_path).unwrap(),
            "initrd_sha256": sha256_file(&initrd_path).unwrap(),
            "rootfs_sha256": null,
        });
        fs::write(cache.join("manifest.json"), manifest.to_string()).unwrap();

        env.set("VERSO_VM_CACHE_DIR", &cache);
        let err = resolve_and_verify_assets().unwrap_err();
        assert!(
            err.contains("unattested cached rootfs"),
            "unattested cached rootfs.ext4 MUST fail closed, got: {err}"
        );

        // Removing the unattested cached file and supplying an explicit external override
        // outside `cache` MUST continue to work.
        fs::remove_file(&cached_rootfs).unwrap();
        let external_rootfs = external.join("custom-rootfs.ext4");
        fs::write(&external_rootfs, b"explicit-external-rootfs").unwrap();
        env.set("VERSO_VM_ROOTFS", &external_rootfs);
        let resolved = resolve_and_verify_assets().unwrap();
        assert_eq!(resolved.rootfs, Some(external_rootfs));

        let _ = fs::remove_dir_all(cache);
        let _ = fs::remove_dir_all(external);
    }

    #[test]
    fn missing_attested_initrd_rejected() {
        let env = EnvGuard::clean();
        let cache = fresh_temp_dir("assets-missing-initrd");

        let kernel_path = cache.join(host_kernel_name());
        let rootfs_path = cache.join("rootfs.ext4");
        fs::write(&kernel_path, b"attested-kernel").unwrap();
        fs::write(&rootfs_path, b"attested-rootfs").unwrap();

        let manifest = serde_json::json!({
            "arch": guest_arch(),
            "kernel_sha256": sha256_file(&kernel_path).unwrap(),
            "initrd_sha256": "b".repeat(64),
            "rootfs_sha256": sha256_file(&rootfs_path).unwrap(),
        });
        fs::write(cache.join("manifest.json"), manifest.to_string()).unwrap();

        env.set("VERSO_VM_CACHE_DIR", &cache);
        let err = resolve_and_verify_assets().unwrap_err();
        assert!(
            err.contains("attested initrd") && err.contains("missing"),
            "missing attested initramfs.cpio.gz MUST fail closed, got: {err}"
        );

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn release_manifest_tag_mismatch_fails_closed() {
        let _env = EnvGuard::clean();
        let cache = fresh_temp_dir("dl-tag-mismatch");
        let base = "https://releases.example.test/verso/v0.2.0";
        let (manifest_bytes, archive_bytes, archive_name, _, _) =
            make_valid_release_fixture("v0.1.0");
        let fetcher = MockFetcher::new(vec![
            (format!("{base}/manifest.json"), Ok(manifest_bytes)),
            (format!("{base}/{archive_name}"), Ok(archive_bytes)),
        ]);

        let opts = DownloadOptions {
            version_tag: "v0.2.0".to_string(),
            release_base_url: Some(base.to_string()),
            cache_dir: Some(cache.clone()),
        };
        let err = download_and_install_assets_with_fetcher(&opts, &fetcher).unwrap_err();
        assert!(
            err.contains("does not match requested release tag"),
            "expected release tag mismatch error, got: {err}"
        );
        assert_eq!(fetcher.call_count(), 1);
        assert!(!cache.join("manifest.json").exists());
        assert_no_staging_dirs(&cache);

        let _ = fs::remove_dir_all(cache);
    }

    #[test]
    fn extract_tar_archive_enforces_cumulative_size_limit() {
        let _env = EnvGuard::clean();
        let dir = fresh_temp_dir("tar-limit");
        let archive_path = dir.join("assets.tar.gz");
        let archive_bytes =
            build_tar_gz_via_cli(&[("Image", &[b'A'; 64]), ("initramfs.cpio.gz", &[b'B'; 64])]);
        fs::write(&archive_path, archive_bytes).unwrap();

        let members: BTreeSet<String> = ["Image".to_string(), "initramfs.cpio.gz".to_string()]
            .into_iter()
            .collect();
        let allowed: BTreeSet<&str> = ["Image", "initramfs.cpio.gz"].into_iter().collect();

        let over_dir = dir.join("over");
        let err = extract_tar_archive_with_limit(&archive_path, &over_dir, &members, &allowed, 127)
            .unwrap_err();
        assert!(
            err.contains("exceeded maximum extracted size"),
            "expected extracted size cap error, got: {err}"
        );
        assert!(!over_dir.join("initramfs.cpio.gz").exists());

        let exact_dir = dir.join("exact");
        extract_tar_archive_with_limit(&archive_path, &exact_dir, &members, &allowed, 128).unwrap();
        assert_eq!(fs::read(exact_dir.join("Image")).unwrap(), vec![b'A'; 64]);
        assert_eq!(
            fs::read(exact_dir.join("initramfs.cpio.gz")).unwrap(),
            vec![b'B'; 64]
        );

        let _ = fs::remove_dir_all(dir);
    }
}
