//! Lightweight guest asset discovery, SHA-256 integrity verification, and
//! macOS `verso-vm-macos` helper lookup.
//!
//! Zero kernel binaries or rootfs images are ever committed to Git. Assets live
//! in `~/.cache/verso/vm/<arch>/` (or explicit `VERSO_VM_*` overrides) and can
//! be verified against SHA-256 digests before launching any VM.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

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
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".cache").join("verso").join("vm").join(guest_arch())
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
    let cached = default_cache_dir().join("verso-vm-macos");
    if cached.is_file() {
        return Some(cached);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("verso-vm-macos");
        if sibling.is_file() {
            return Some(sibling);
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
    let cached = default_cache_dir().join("firecracker");
    if cached.is_file() {
        return Some(cached);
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
    let cache = default_cache_dir();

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
        return Err(format!("VERSO_VM_KERNEL '{}' does not exist", kernel.display()));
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

    // Verify optional pinned SHA-256 digests from environment (independent of cache dir!)
    if let Ok(expected) = std::env::var("VERSO_VM_KERNEL_SHA256")
        && !expected.trim().is_empty()
    {
        verify_expected_sha256("kernel", &kernel, &expected)?;
    }
    if let (Ok(expected), Some(p)) = (std::env::var("VERSO_VM_INITRD_SHA256"), &initrd)
        && !expected.trim().is_empty()
    {
        verify_expected_sha256("initrd", p, &expected)?;
    }
    if let (Ok(expected), Some(p)) = (std::env::var("VERSO_VM_ROOTFS_SHA256"), &rootfs)
        && !expected.trim().is_empty()
    {
        verify_expected_sha256("rootfs", p, &expected)?;
    }

    // Also verify cached `manifest.json` when using cached files (catches disk corruption!)
    let manifest_path = cache.join("manifest.json");
    if manifest_path.is_file()
        && kernel.starts_with(&cache)
        && let Ok(text) = fs::read_to_string(&manifest_path)
        && let Ok(m) = serde_json::from_str::<VmAssetManifest>(&text)
    {
        verify_expected_sha256("kernel", &kernel, &m.kernel_sha256)?;
        if let (Some(p), Some(exp)) = (&initrd, &m.initrd_sha256)
            && p.starts_with(&cache)
        {
            verify_expected_sha256("initrd", p, exp)?;
        }
        if let (Some(p), Some(exp)) = (&rootfs, &m.rootfs_sha256)
            && p.starts_with(&cache)
        {
            verify_expected_sha256("rootfs", p, exp)?;
        }
    }

    let macos_helper = discover_macos_helper();
    let firecracker_bin = discover_firecracker();
    let firecracker_jailer = discover_firecracker_jailer();

    #[cfg(target_os = "macos")]
    if let (Some(helper), Ok(expected)) = (&macos_helper, std::env::var("VERSO_VM_HELPER_SHA256"))
        && !expected.trim().is_empty()
    {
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
        let kvm = fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok();
        if !kvm {
            notes.push("/dev/kvm is not accessible (hardware virtualization required for Firecracker)".into());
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
