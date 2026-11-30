//! Confused-Deputy-Proof Selective Native Copy-on-Write (CoW) Workspace Materializer.
//!
//! Bridges `VirtualFs` to a real POSIX/Win32 directory so native toolchains
//! (`bash`, `cargo`, `git`, `python`, `typo`) run at 100% native NVMe speed:
//! - Uses descriptor-relative `safe_fs` (`openat` + `O_NOFOLLOW`) for overlay writes
//!   AND reverse sync-back so a sandbox-planted symlink can NEVER trick the host into
//!   reading `~/.ssh` or overwriting host files!
//! - macOS: Direct APFS `clonefile()` syscall per non-skipped entry.
//! - Linux: Reflink (`FICLONE` ioctl) with fast fallback.
//! - Windows: ReFS / fallback CoW.

use crate::safe_fs;
use crate::vfs::{OverlayEntry, VfsError, VfsResult, VirtualFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskStamp {
    size: u64,
    mtime_nanos: u128,
    mode: u32,
    is_dir: bool,
    is_symlink: bool,
}

#[derive(Debug)]
pub struct MaterializedWorkspace {
    root: PathBuf,
    baseline: BTreeMap<String, DiskStamp>,
    skip_dirs: BTreeSet<String>,
    cleanup_on_drop: bool,
}

impl MaterializedWorkspace {
    pub fn materialize(
        vfs: &VirtualFs,
        workspace_root: impl Into<PathBuf>,
        cleanup_on_drop: bool,
    ) -> VfsResult<Self> {
        let root = workspace_root.into();
        // Reject symlinked workspace roots up front (confused-deputy defense!)
        if let Ok(meta) = fs::symlink_metadata(&root)
            && meta.file_type().is_symlink()
        {
            return Err(VfsError::SymlinkEscape(root.display().to_string()));
        }
        // Preserve `root`'s directory inode when it already exists (critical for Linux
        // Landlock pre-confined warm workers whose `PATH_BENEATH` rule binds to the inode!).
        if root.is_dir() {
            safe_fs::safe_clear_dir_contents(&root)?;
        } else {
            if fs::symlink_metadata(&root).is_ok() {
                fs::remove_file(&root)?;
            }
            fs::create_dir_all(&root)?;
        }

        if let Some(base) = vfs.base_host_dir() {
            cow_clone_selective_filtered(base, &root, vfs.skip_dirs(), vfs.deny_paths())?;
        }

        apply_overlay(vfs, &root)?;

        let mut baseline = BTreeMap::new();
        let mut unreadable = BTreeSet::new();
        scan_stamps(
            &root,
            &root,
            vfs.skip_dirs(),
            &mut baseline,
            &mut unreadable,
        )?;

        Ok(Self {
            root,
            baseline,
            skip_dirs: vfs.skip_dirs().clone(),
            cleanup_on_drop,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn sync_from_vfs(&mut self, vfs: &VirtualFs) -> VfsResult<()> {
        apply_overlay(vfs, &self.root)?;
        self.baseline.clear();
        let mut unreadable = BTreeSet::new();
        scan_stamps(
            &self.root,
            &self.root,
            &self.skip_dirs,
            &mut self.baseline,
            &mut unreadable,
        )?;
        Ok(())
    }

    /// Fully reset this materialized workspace to match `vfs` (used after `snapshot`/`restore`).
    pub fn reset_from_vfs(&mut self, vfs: &VirtualFs) -> VfsResult<()> {
        if let Ok(meta) = fs::symlink_metadata(&self.root)
            && meta.file_type().is_symlink()
        {
            return Err(VfsError::SymlinkEscape(self.root.display().to_string()));
        }
        if self.root.is_dir() {
            safe_fs::safe_clear_dir_contents(&self.root)?;
        } else {
            fs::create_dir_all(&self.root)?;
        }
        if let Some(base) = vfs.base_host_dir() {
            cow_clone_selective_filtered(base, &self.root, vfs.skip_dirs(), vfs.deny_paths())?;
        }
        apply_overlay(vfs, &self.root)?;
        self.baseline.clear();
        let mut unreadable = BTreeSet::new();
        scan_stamps(
            &self.root,
            &self.root,
            &self.skip_dirs,
            &mut self.baseline,
            &mut unreadable,
        )?;
        Ok(())
    }

    /// Capture files created, modified, or deleted by an OS process back into `vfs`.
    ///
    /// **Confused-deputy defense:** Rejects symlinked `root`, reads strictly via
    /// `safe_fs::safe_read_file` (`openat` + `O_NOFOLLOW`), preserves entries inside
    /// unreadable (`chmod 000`) directories, and never lets a sandbox-planted symlink
    /// silently delete a host directory or exfiltrate host files!
    pub fn sync_back_to_vfs(&mut self, vfs: &mut VirtualFs) -> VfsResult<usize> {
        let mut current = BTreeMap::new();
        let mut unreadable_dirs = BTreeSet::new();
        scan_stamps(
            &self.root,
            &self.root,
            &self.skip_dirs,
            &mut current,
            &mut unreadable_dirs,
        )?;

        let is_under_unreadable = |rel: &str| -> bool {
            unreadable_dirs
                .iter()
                .any(|u| rel == u || rel.starts_with(&format!("{u}/")))
        };

        let mut synced = 0usize;

        // 1. Apply deletions first (skipping anything under an unreadable `chmod 000` dir!).
        for rel in self.baseline.keys() {
            if !current.contains_key(rel) && !is_under_unreadable(rel) {
                let _ = vfs.remove(rel);
                synced += 1;
            }
        }

        // 2. Handle type replacements (file <-> dir) by removing the old entry first.
        //    For symlink replacements, ONLY replace if recording the symlink itself succeeds
        //    so a rejected symlink can NEVER silently delete a host file/dir on `--commit`!
        for (rel, stamp) in &current {
            if let Some(prev) = self.baseline.get(rel)
                && (prev.is_dir != stamp.is_dir || prev.is_symlink != stamp.is_symlink)
            {
                if stamp.is_symlink {
                    continue;
                }
                let _ = vfs.remove(rel);
            }
        }

        // 3. Apply creations, modifications, symlinks, and mode-only changes (`chmod +x` / `-x`).
        let mut next_baseline = current.clone();
        // Preserve baseline stamps for unreadable subtrees so they aren't lost on next sync
        for (rel, prev) in &self.baseline {
            if !next_baseline.contains_key(rel) && is_under_unreadable(rel) {
                next_baseline.insert(rel.clone(), prev.clone());
            }
        }

        for (rel, stamp) in &current {
            if self.baseline.get(rel) == Some(stamp) {
                continue;
            }
            if stamp.is_symlink {
                // Record relative symlinks in VFS via descriptor-anchored `safe_readlink`
                // so `commit_to_host` fails closed consistently across `cow` and `hybrid` modes!
                if let Ok(target_s) = safe_fs::safe_readlink(&self.root, rel)
                    && !target_s.starts_with('/')
                    && !target_s.split('/').any(|s| s == "..")
                {
                    let _ = vfs.remove(rel);
                    let _ = vfs.symlink(rel, target_s);
                    synced += 1;
                }
                continue;
            }
            if stamp.is_dir {
                if vfs.mkdir_p(rel).is_err() {
                    if let Some(prev) = self.baseline.get(rel) {
                        next_baseline.insert(rel.clone(), prev.clone());
                    } else {
                        next_baseline.remove(rel);
                    }
                    continue;
                }
                if let Some(prev) = self.baseline.get(rel)
                    && prev.is_dir
                    && prev.mode != stamp.mode
                {
                    let _ = vfs.chmod(rel, stamp.mode);
                }
            } else {
                // Descriptor-relative no-follow read guarantees zero TOCTOU symlink escape!
                let bytes = match safe_fs::safe_read_file(&self.root, rel) {
                    Ok(b) => b,
                    Err(_) => {
                        if let Some(prev) = self.baseline.get(rel) {
                            next_baseline.insert(rel.clone(), prev.clone());
                        } else {
                            next_baseline.remove(rel);
                        }
                        continue;
                    }
                };
                if vfs.write_bytes_with_mode(rel, bytes, stamp.mode).is_err() {
                    if let Some(prev) = self.baseline.get(rel) {
                        next_baseline.insert(rel.clone(), prev.clone());
                    } else {
                        next_baseline.remove(rel);
                    }
                    continue;
                }
            }
            synced += 1;
        }

        self.baseline = next_baseline;
        Ok(synced)
    }
}

impl Drop for MaterializedWorkspace {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = safe_fs::safe_remove_tree_nofollow(&self.root);
        }
    }
}

fn apply_overlay(vfs: &VirtualFs, root: &Path) -> VfsResult<()> {
    let mut entries = vfs.overlay_entries();
    entries.sort_by(|a, b| a.0.cmp(b.0));

    // 3-phase ordering (matching `commit_to_host`): Whiteouts -> Dirs -> Files/Symlinks.
    // Prevents case-only renames on case-insensitive APFS (e.g. `readme.md` -> `README.md`)
    // from writing `README.md` first and then deleting it via `readme.md` whiteout!
    for (rel, entry) in &entries {
        if matches!(entry, OverlayEntry::Whiteout) {
            let _ = safe_fs::safe_remove_entry(root, rel);
        }
    }
    for (rel, entry) in &entries {
        if let OverlayEntry::Dir { opaque, .. } = entry {
            if *opaque {
                let _ = safe_fs::safe_remove_entry(root, rel);
            }
            safe_fs::safe_mkdir_all(root, rel)?;
        }
    }
    for (rel, entry) in &entries {
        match entry {
            OverlayEntry::File { hash, mode, .. } => {
                if let Some(bytes) = vfs.store().get(hash) {
                    safe_fs::safe_write_file(root, rel, &bytes, *mode)?;
                }
            }
            OverlayEntry::Symlink { target, .. } => {
                // Only materialize strictly relative non-escaping symlinks via `safe_fs`
                if !target.starts_with('/') && !target.split('/').any(|s| s == "..") {
                    let _ = safe_fs::safe_symlink(root, rel, target);
                }
            }
            OverlayEntry::Whiteout | OverlayEntry::Dir { .. } => {}
        }
    }
    Ok(())
}

pub fn cow_clone_selective(
    src_dir: &Path,
    dst_dir: &Path,
    skip_dirs: &BTreeSet<String>,
) -> VfsResult<()> {
    cow_clone_selective_filtered(src_dir, dst_dir, skip_dirs, &[])
}

pub fn cow_clone_selective_filtered(
    src_dir: &Path,
    dst_dir: &Path,
    skip_dirs: &BTreeSet<String>,
    deny_paths: &[PathBuf],
) -> VfsResult<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if skip_dirs.contains(name_str.as_ref()) {
            continue;
        }
        let src_path = entry.path();
        if deny_paths.iter().any(|d| src_path.starts_with(d)) {
            continue;
        }
        let dst_path = dst_dir.join(&name);
        let ft = entry.file_type()?;

        if ft.is_dir() {
            if dir_contains_skip_or_deny(&src_path, skip_dirs, deny_paths, 0) {
                cow_clone_selective_filtered(&src_path, &dst_path, skip_dirs, deny_paths)?;
            } else {
                cow_clone_entry(&src_path, &dst_path)?;
            }
        } else {
            cow_clone_entry(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn dir_contains_skip_or_deny(
    dir: &Path,
    skip_dirs: &BTreeSet<String>,
    deny_paths: &[PathBuf],
    depth: u8,
) -> bool {
    if skip_dirs.is_empty() && deny_paths.is_empty() {
        return false;
    }
    // Check if any deny_path lives beneath `dir`
    if deny_paths.iter().any(|d| d.starts_with(dir)) {
        return true;
    }
    if skip_dirs.iter().any(|skip| dir.join(skip).exists()) {
        return true;
    }
    if depth >= 6 {
        return false;
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
                && !ft.is_symlink()
                && dir_contains_skip_or_deny(&entry.path(), skip_dirs, deny_paths, depth + 1)
            {
                return true;
            }
        }
    }
    false
}

pub fn cow_clone_entry(src: &Path, dst: &Path) -> VfsResult<()> {
    #[cfg(target_os = "macos")]
    {
        if apfs_clonefile(src, dst).is_ok() {
            return Ok(());
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(meta) = fs::symlink_metadata(src)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && linux_reflink(src, dst).is_ok()
        {
            return Ok(());
        }
    }

    copy_recursive_fallback(src, dst)
}

#[cfg(target_os = "macos")]
fn apfs_clonefile(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
        -> libc::c_int;
    }

    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul in path"))?;

    // CLONE_NOFOLLOW = 0x0001
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0x0001) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn linux_reflink(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let src_f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)?;
    let dst_f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dst)?;
    let rc = unsafe { libc::ioctl(dst_f.as_raw_fd(), FICLONE, src_f.as_raw_fd()) };
    if rc == 0 {
        let perms = src_f.metadata()?.permissions();
        let _ = dst_f.set_permissions(perms);
        Ok(())
    } else {
        let _ = fs::remove_file(dst);
        Err(std::io::Error::last_os_error())
    }
}

fn copy_recursive_fallback(src: &Path, dst: &Path) -> VfsResult<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, dst)?;
        #[cfg(not(unix))]
        let _ = target;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive_fallback(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else if meta.is_file() {
        fs::copy(src, dst)?;
    }
    // Skip special nodes (FIFOs, Unix sockets, device nodes) so copy never deadlocks or fails.
    Ok(())
}

fn scan_stamps(
    root: &Path,
    dir: &Path,
    skip_dirs: &BTreeSet<String>,
    out: &mut BTreeMap<String, DiskStamp>,
    unreadable_dirs: &mut BTreeSet<String>,
) -> VfsResult<()> {
    // Reject symlinked root or dir (never follow a workspace root replaced with a symlink!)
    let dmeta = fs::symlink_metadata(dir)?;
    if dmeta.file_type().is_symlink() {
        return Err(VfsError::SymlinkEscape(dir.display().to_string()));
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            if let Ok(rel_os) = dir.strip_prefix(root) {
                let rel = rel_os.to_string_lossy().replace('\\', "/");
                if !rel.is_empty() {
                    unreadable_dirs.insert(rel);
                }
            }
            return Ok(());
        }
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if skip_dirs.contains(name_str.as_ref()) {
            continue;
        }
        let path = entry.path();
        let Ok(rel_os) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel_os.to_string_lossy().replace('\\', "/");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let is_symlink = meta.file_type().is_symlink();
        let is_dir = !is_symlink && meta.is_dir();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let mode = if is_dir { 0o755 } else { 0o644 };
        out.insert(
            rel,
            DiskStamp {
                size: meta.len(),
                mtime_nanos,
                mode,
                is_dir,
                is_symlink,
            },
        );
        if is_dir {
            scan_stamps(root, &path, skip_dirs, out, unreadable_dirs)?;
        }
    }
    Ok(())
}
