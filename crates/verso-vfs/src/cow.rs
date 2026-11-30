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
        // Reject symlinked / junction workspace roots up front (confused-deputy defense!)
        if let Ok(meta) = fs::symlink_metadata(&root)
            && safe_fs::is_symlink_or_reparse(&meta)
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
            && safe_fs::is_symlink_or_reparse(&meta)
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
                    if vfs
                        .metadata(rel)
                        .is_ok_and(|m| m.file_type == crate::vfs::FileType::Directory)
                        && vfs.remove(rel).is_err()
                    {
                        continue;
                    }
                    let _ = vfs.remove(rel);
                    if vfs.symlink(rel, target_s).is_ok() {
                        synced += 1;
                    }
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
        if deny_paths
            .iter()
            .any(|d| VirtualFs::path_starts_with_policy(&src_path, d))
        {
            continue;
        }
        let dst_path = dst_dir.join(&name);
        let ft = entry.file_type()?;

        #[cfg(windows)]
        let is_real_dir = ft.is_dir()
            && !ft.is_symlink()
            && fs::symlink_metadata(&src_path)
                .map(|m| !safe_fs::is_symlink_or_reparse(&m))
                .unwrap_or(false);
        #[cfg(not(windows))]
        let is_real_dir = ft.is_dir();

        if is_real_dir {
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
    if deny_paths
        .iter()
        .any(|d| VirtualFs::path_starts_with_policy(d, dir))
    {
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
    if safe_fs::is_symlink_or_reparse(&meta) {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(src)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, dst)?;
            #[cfg(not(unix))]
            let _ = target;
        }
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
    // Reject symlinked / junction root or dir (never follow a workspace root replaced with a symlink/junction!)
    let dmeta = fs::symlink_metadata(dir)?;
    if safe_fs::is_symlink_or_reparse(&dmeta) {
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
        let is_symlink = safe_fs::is_symlink_or_reparse(&meta);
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

// ============================================================================
// Pillar 3.2: Linux Zero-Repo-Walk Userns OverlayFS Workspace & Reverse-Sync
// ============================================================================

/// Prepared `upperdir` / `workdir` / `merged` layout for a Linux unprivileged
/// userns OverlayFS execution over `VirtualFs::base_host_dir()`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct PreparedOverlayUpper {
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_dir: PathBuf,
    pre_populated: BTreeMap<String, DiskStamp>,
}

#[cfg(target_os = "linux")]
fn is_safe_overlay_path(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = p.as_os_str().as_bytes();
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|&b| matches!(b, b',' | b':' | b'\\' | b'\n' | b'\r' | 0))
}

#[cfg(target_os = "linux")]
fn canonicalize_with_missing_tail(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let mut tail = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            return canon;
        }
        cur = parent;
    }
    p.to_path_buf()
}

#[cfg(target_os = "linux")]
fn prepare_clean_dir(dir: &Path) -> VfsResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(VfsError::SymlinkEscape(dir.display().to_string()));
            }
            if meta.is_dir() {
                safe_fs::safe_clear_dir_contents(dir)?;
            } else {
                fs::remove_file(dir)?;
                fs::create_dir_all(dir)?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(VfsError::Io(e)),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn dir_has_opaque_xattr(dir_fd: std::os::unix::io::RawFd) -> bool {
    let mut buf = [0u8; 4];
    let n = unsafe {
        libc::fgetxattr(
            dir_fd,
            c"user.overlay.opaque".as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    n == 1 && buf[0] == b'y'
}

#[cfg(target_os = "linux")]
fn reg_has_whiteout_xattr(parent_fd: std::os::unix::io::RawFd, cname: &std::ffi::CString) -> bool {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    let fd = unsafe {
        libc::openat(
            parent_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return false;
    }
    unsafe {
        libc::fgetxattr(
            owned.as_raw_fd(),
            c"user.overlay.whiteout".as_ptr(),
            std::ptr::null_mut(),
            0,
        ) >= 0
    }
}

#[cfg(target_os = "linux")]
fn stamp_from_stat(st: &libc::stat, is_dir: bool, is_symlink: bool) -> DiskStamp {
    let mtime_nanos = if st.st_mtime >= 0 && st.st_mtime_nsec >= 0 {
        (st.st_mtime as u128) * 1_000_000_000 + (st.st_mtime_nsec as u128)
    } else {
        0
    };
    #[allow(clippy::unnecessary_cast)]
    let mode = (st.st_mode as u32) & 0o7777;
    DiskStamp {
        size: st.st_size.max(0) as u64,
        mtime_nanos,
        mode,
        is_dir,
        is_symlink,
    }
}

#[cfg(target_os = "linux")]
struct UpperSyncCtx<'a> {
    upper_root: &'a Path,
    pre_populated: &'a BTreeMap<String, DiskStamp>,
    vfs: &'a mut VirtualFs,
    seen_entries: BTreeSet<String>,
    unreadable_dirs: BTreeSet<String>,
    synced: usize,
}

#[cfg(target_os = "linux")]
fn walk_upper_dir(
    ctx: &mut UpperSyncCtx<'_>,
    dir_fd: std::os::unix::io::RawFd,
    rel_prefix: &str,
    force_resync: bool,
    depth: u32,
) -> VfsResult<()> {
    use crate::vfs::FileType;
    use std::ffi::{CStr, CString};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    if depth > 256 {
        return Ok(());
    }
    let dup = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(VfsError::Io(std::io::Error::last_os_error()));
    }
    let dirp = unsafe { libc::fdopendir(dup) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(VfsError::Io(err));
    }

    let mut entries: Vec<(String, CString)> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let cstr = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cstr.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(name) = std::str::from_utf8(bytes)
            && let Ok(cname) = CString::new(bytes)
        {
            entries.push((name.to_string(), cname));
        }
    }
    unsafe { libc::closedir(dirp) };
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, cname) in entries {
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            continue;
        }
        ctx.seen_entries.insert(rel.clone());

        let ftype = st.st_mode & libc::S_IFMT;

        // 1. OverlayFS whiteout: 0/0 char device OR Linux >= 6.7 zero-byte `user.overlay.whiteout`.
        let is_whiteout = (ftype == libc::S_IFCHR && st.st_rdev == 0)
            || (ftype == libc::S_IFREG
                && st.st_size == 0
                && reg_has_whiteout_xattr(dir_fd, &cname));
        if is_whiteout {
            if !ctx.vfs.allows_deferred_exec_paths() && verso_policy::is_deferred_exec_path(&rel) {
                continue;
            }
            if ctx.vfs.remove(&rel).is_ok() {
                ctx.synced += 1;
            }
            continue;
        }

        // 2. Directory (opaque or non-opaque).
        if ftype == libc::S_IFDIR {
            let child_fd = unsafe {
                libc::openat(
                    dir_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                if matches!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EACCES) | Some(libc::EPERM)
                ) {
                    ctx.unreadable_dirs.insert(rel);
                }
                continue;
            }
            let child_owned = unsafe { OwnedFd::from_raw_fd(child_fd) };
            let is_opaque = dir_has_opaque_xattr(child_owned.as_raw_fd());
            #[allow(clippy::unnecessary_cast)]
            let dir_mode = (st.st_mode as u32) & 0o7777;
            let blocked_deferred =
                !ctx.vfs.allows_deferred_exec_paths() && verso_policy::is_deferred_exec_path(&rel);
            let mut child_force_resync = force_resync;

            if !blocked_deferred {
                if is_opaque {
                    let removed_or_absent =
                        matches!(ctx.vfs.remove(&rel), Ok(()) | Err(VfsError::NotFound(_)));
                    if removed_or_absent && ctx.vfs.mkdir_p(&rel).is_ok() {
                        if dir_mode != 0o755 {
                            let _ = ctx.vfs.chmod(&rel, dir_mode);
                        }
                        ctx.synced += 1;
                        child_force_resync = true;
                    }
                } else {
                    match ctx.vfs.metadata(&rel) {
                        Ok(existing) if existing.file_type == FileType::Directory => {
                            // Unchanged lowerdir ancestor dir copied up by overlayfs: leave
                            // overlay clean so `vfs.diff()` never emits spurious entries!
                            if existing.mode != dir_mode && ctx.vfs.chmod(&rel, dir_mode).is_ok() {
                                ctx.synced += 1;
                            }
                        }
                        Ok(_) => {
                            if ctx.vfs.remove(&rel).is_ok() && ctx.vfs.mkdir_p(&rel).is_ok() {
                                if dir_mode != 0o755 {
                                    let _ = ctx.vfs.chmod(&rel, dir_mode);
                                }
                                ctx.synced += 1;
                            }
                        }
                        Err(VfsError::NotFound(_)) => {
                            if ctx.vfs.mkdir_p(&rel).is_ok() {
                                if dir_mode != 0o755 {
                                    let _ = ctx.vfs.chmod(&rel, dir_mode);
                                }
                                ctx.synced += 1;
                            }
                        }
                        Err(_) => {}
                    }
                }
            }

            walk_upper_dir(
                ctx,
                child_owned.as_raw_fd(),
                &rel,
                child_force_resync,
                depth + 1,
            )?;
            continue;
        }

        // 3. Symlink: strictly relative non-escaping targets only; rejected symlinks NEVER
        //    delete any pre-existing VFS entry!
        if ftype == libc::S_IFLNK {
            if !ctx.vfs.allows_deferred_exec_paths() && verso_policy::is_deferred_exec_path(&rel) {
                continue;
            }
            let stamp = stamp_from_stat(&st, false, true);
            if !force_resync && ctx.pre_populated.get(&rel) == Some(&stamp) {
                continue;
            }
            if let Ok(target) = safe_fs::safe_readlink(ctx.upper_root, &rel)
                && !target.is_empty()
                && !target.starts_with('/')
                && !target.split('/').any(|s| s == "..")
                && !target.contains("..")
            {
                if ctx
                    .vfs
                    .metadata(&rel)
                    .is_ok_and(|m| m.file_type == FileType::Directory)
                    && ctx.vfs.remove(&rel).is_err()
                {
                    continue;
                }
                if ctx.vfs.symlink(&rel, target).is_ok() {
                    ctx.synced += 1;
                }
            }
            continue;
        }

        // 4. Regular file: deferred-exec filtered, unchanged pre-populated skipped,
        //    read strictly via `safe_fs::safe_read_file` (`O_NOFOLLOW | O_NONBLOCK`, bounded).
        if ftype == libc::S_IFREG {
            if !ctx.vfs.allows_deferred_exec_paths() && verso_policy::is_deferred_exec_path(&rel) {
                continue;
            }
            let stamp = stamp_from_stat(&st, false, false);
            if !force_resync && ctx.pre_populated.get(&rel) == Some(&stamp) {
                continue;
            }
            let Ok(bytes) = safe_fs::safe_read_file(ctx.upper_root, &rel) else {
                continue;
            };
            if ctx
                .vfs
                .metadata(&rel)
                .is_ok_and(|m| m.file_type == FileType::Directory)
            {
                let _ = ctx.vfs.remove(&rel);
            }
            if ctx
                .vfs
                .write_bytes_with_mode(&rel, bytes, stamp.mode)
                .is_ok()
            {
                ctx.synced += 1;
            }
        }
        // 5. FIFOs, Unix sockets, and non-zero device nodes are safely ignored.
    }

    Ok(())
}

#[cfg(target_os = "linux")]
impl PreparedOverlayUpper {
    /// Prepare `upper`, `work`, and `merged` directories under `run_dir` for a Linux
    /// unprivileged userns OverlayFS mount.
    ///
    /// Returns `Ok(None)` if `vfs` is ineligible (no `base_host_dir`, pre-existing whiteouts,
    /// `deny_paths` overlap, unsafe mount-option characters, or `fsetxattr` unsupported).
    pub fn prepare(
        vfs: &VirtualFs,
        policy_deny_paths: &[PathBuf],
        run_dir: &Path,
    ) -> VfsResult<Option<(Self, PathBuf)>> {
        let Some(base_dir) = vfs.base_host_dir() else {
            return Ok(None);
        };
        let Ok(canon_base) = fs::canonicalize(base_dir) else {
            return Ok(None);
        };
        if !canon_base.is_dir() {
            return Ok(None);
        }

        // Unprivileged users cannot create host 0/0 char-dev whiteouts (`EPERM`), so any
        // pre-existing whiteout in `VirtualFs` falls back cleanly to `MaterializedWorkspace`.
        if vfs.has_whiteouts() {
            return Ok(None);
        }

        // Fail closed on any bidirectional overlap between `base_host_dir` and any deny_path.
        for deny in policy_deny_paths.iter().chain(vfs.deny_paths().iter()) {
            let canon_deny = canonicalize_with_missing_tail(deny);
            if canon_deny.starts_with(&canon_base)
                || canon_base.starts_with(&canon_deny)
                || deny.starts_with(&canon_base)
                || canon_base.starts_with(deny)
            {
                return Ok(None);
            }
        }

        let upper_dir = run_dir.join("upper");
        let work_dir = run_dir.join("work");
        let merged_dir = run_dir.join("merged");

        if !is_safe_overlay_path(&canon_base)
            || !is_safe_overlay_path(&upper_dir)
            || !is_safe_overlay_path(&work_dir)
            || !is_safe_overlay_path(&merged_dir)
        {
            return Ok(None);
        }

        if let Ok(meta) = fs::symlink_metadata(run_dir)
            && meta.file_type().is_symlink()
        {
            return Err(VfsError::SymlinkEscape(run_dir.display().to_string()));
        }
        fs::create_dir_all(run_dir)?;
        prepare_clean_dir(&upper_dir)?;
        prepare_clean_dir(&work_dir)?;
        prepare_clean_dir(&merged_dir)?;

        // Pre-populate `upper_dir` from `vfs` overlay entries (Dirs with `user.overlay.opaque`
        // first, then Files and strictly relative Symlinks).
        let mut entries = vfs.overlay_entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));

        for (rel, entry) in &entries {
            if let OverlayEntry::Dir { opaque, .. } = entry {
                safe_fs::safe_mkdir_all(&upper_dir, rel)?;
                if *opaque {
                    match safe_fs::safe_set_dir_xattr(&upper_dir, rel, "user.overlay.opaque", b"y")
                    {
                        Ok(()) => {}
                        Err(VfsError::SymlinkEscape(s)) => return Err(VfsError::SymlinkEscape(s)),
                        Err(_) => return Ok(None),
                    }
                }
            }
        }

        for (rel, entry) in &entries {
            match entry {
                OverlayEntry::File { hash, mode, .. } => {
                    if let Some(bytes) = vfs.store().get(hash) {
                        safe_fs::safe_write_file(&upper_dir, rel, &bytes, *mode)?;
                    }
                }
                OverlayEntry::Symlink { target, .. } => {
                    if !target.is_empty()
                        && !target.starts_with('/')
                        && !target.split('/').any(|s| s == "..")
                        && !target.contains("..")
                    {
                        let _ = safe_fs::safe_symlink(&upper_dir, rel, target);
                    }
                }
                OverlayEntry::Dir { .. } | OverlayEntry::Whiteout => {}
            }
        }

        // Stamp pre-populated entries so deletion of overlay-only files during exec is detected.
        let mut pre_populated = BTreeMap::new();
        let mut unreadable = BTreeSet::new();
        let empty_skip = BTreeSet::new();
        scan_stamps(
            &upper_dir,
            &upper_dir,
            &empty_skip,
            &mut pre_populated,
            &mut unreadable,
        )?;

        Ok(Some((
            Self {
                upper_dir,
                work_dir,
                merged_dir,
                pre_populated,
            },
            canon_base,
        )))
    }

    /// Confused-deputy-proof O(dirty) reverse-sync of `upper_dir` changes back into `vfs`.
    pub fn sync_back_to_vfs(&self, vfs: &mut VirtualFs) -> VfsResult<usize> {
        use std::os::unix::io::AsRawFd;

        let root_fd = safe_fs::open_root_dir_existing(&self.upper_dir)?;
        let mut ctx = UpperSyncCtx {
            upper_root: &self.upper_dir,
            pre_populated: &self.pre_populated,
            vfs,
            seen_entries: BTreeSet::new(),
            unreadable_dirs: BTreeSet::new(),
            synced: 0,
        };

        walk_upper_dir(&mut ctx, root_fd.as_raw_fd(), "", false, 0)?;

        // Detect deleted pre-populated overlay-only entries (skipping anything under an
        // unreadable `chmod 000` directory!).
        let UpperSyncCtx {
            vfs,
            seen_entries,
            unreadable_dirs,
            mut synced,
            ..
        } = ctx;
        let is_under_unreadable = |rel: &str| -> bool {
            unreadable_dirs
                .iter()
                .any(|u| rel == u || rel.starts_with(&format!("{u}/")))
        };
        for rel in self.pre_populated.keys() {
            if !seen_entries.contains(rel) && !is_under_unreadable(rel) && vfs.remove(rel).is_ok() {
                synced += 1;
            }
        }

        Ok(synced)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_overlay_tests {
    use super::*;
    use crate::store::BlobStore;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    #[test]
    fn prepared_overlay_upper_eligibility_and_opaque_xattr() {
        let base = std::env::temp_dir().join(format!("verso-ovl-prep-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let run_dir = base.join("run");
        fs::create_dir_all(repo.join("secret")).unwrap();
        fs::write(repo.join("a.txt"), b"hello").unwrap();

        let store = Arc::new(BlobStore::new());

        // 1. Empty VFS (no base_host_dir) -> Ok(None)
        let empty_vfs = VirtualFs::empty(Arc::clone(&store));
        assert!(
            PreparedOverlayUpper::prepare(&empty_vfs, &[], &run_dir)
                .unwrap()
                .is_none()
        );

        // 2. Deny path inside base_host_dir -> Ok(None)
        let vfs = VirtualFs::layered_over(&repo, Arc::clone(&store), Vec::<String>::new()).unwrap();
        assert!(
            PreparedOverlayUpper::prepare(&vfs, &[repo.join("secret")], &run_dir)
                .unwrap()
                .is_none()
        );

        // 3. base_host_dir inside deny path -> Ok(None)
        assert!(
            PreparedOverlayUpper::prepare(&vfs, std::slice::from_ref(&base), &run_dir)
                .unwrap()
                .is_none()
        );

        // 4. Unsafe mount-option characters `,` or `:` -> Ok(None)
        assert!(
            PreparedOverlayUpper::prepare(&vfs, &[], &base.join("run,bad"))
                .unwrap()
                .is_none()
        );
        assert!(
            PreparedOverlayUpper::prepare(&vfs, &[], &base.join("run:bad"))
                .unwrap()
                .is_none()
        );

        // 5. Pre-existing Whiteout -> Ok(None)
        let mut vfs_whiteout = vfs.fork();
        vfs_whiteout.remove("a.txt").unwrap();
        assert!(vfs_whiteout.has_whiteouts());
        assert!(
            PreparedOverlayUpper::prepare(&vfs_whiteout, &[], &run_dir)
                .unwrap()
                .is_none()
        );

        // 6. Opaque dir sets `user.overlay.opaque="y"` (or cleanly falls back if FS lacks xattr)
        let mut vfs_opaque = vfs.fork();
        vfs_opaque.remove("secret").unwrap();
        vfs_opaque.mkdir_p("secret").unwrap();
        assert!(!vfs_opaque.has_whiteouts());
        if let Some((prep, _lower)) =
            PreparedOverlayUpper::prepare(&vfs_opaque, &[], &run_dir).unwrap()
        {
            let dir_fd = safe_fs::open_root_dir_existing(&prep.upper_dir.join("secret")).unwrap();
            assert!(
                dir_has_opaque_xattr(dir_fd.as_raw_fd()),
                "opaque dir in upperdir must carry user.overlay.opaque=\"y\""
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sync_overlay_upper_to_vfs_enforces_security_and_clean_diff() {
        let base = std::env::temp_dir().join(format!("verso-ovl-sync-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let run_dir = base.join("run");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("opaque_dir")).unwrap();
        fs::write(repo.join("src/existing.rs"), b"fn old() {}\n").unwrap();
        fs::write(repo.join("opaque_dir/old.txt"), b"old").unwrap();
        fs::write(repo.join("keep.txt"), b"original-keep").unwrap();

        let src_mode = fs::metadata(repo.join("src")).unwrap().permissions().mode() & 0o7777;

        let store = Arc::new(BlobStore::new());
        let mut vfs =
            VirtualFs::layered_over(&repo, Arc::clone(&store), Vec::<String>::new()).unwrap();
        vfs.write_bytes("overlay_only.txt", b"temp-in-vfs").unwrap();

        let (prep, _lower) = PreparedOverlayUpper::prepare(&vfs, &[], &run_dir)
            .unwrap()
            .expect("eligible vfs must prepare overlay upper");

        // (a) Simulate copy-up ancestor dir `src` (same mode) + new executable file `src/new.sh`
        fs::create_dir_all(prep.upper_dir.join("src")).unwrap();
        fs::set_permissions(
            prep.upper_dir.join("src"),
            fs::Permissions::from_mode(src_mode),
        )
        .unwrap();
        let new_file = prep.upper_dir.join("src/new.sh");
        fs::write(&new_file, b"#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&new_file, fs::Permissions::from_mode(0o755)).unwrap();

        // (b) Opaque directory masking `opaque_dir/old.txt` (if FS supports user.* xattr)
        fs::create_dir_all(prep.upper_dir.join("opaque_dir")).unwrap();
        let opaque_xattr_ok =
            safe_fs::safe_set_dir_xattr(&prep.upper_dir, "opaque_dir", "user.overlay.opaque", b"y")
                .is_ok();
        fs::write(prep.upper_dir.join("opaque_dir/fresh.txt"), b"fresh").unwrap();

        // (c) Delete pre-populated overlay-only file from upperdir
        fs::remove_file(prep.upper_dir.join("overlay_only.txt")).unwrap();

        // (d) Deferred-exec trap writes in upperdir must never enter VirtualFs
        fs::create_dir_all(prep.upper_dir.join(".git/hooks")).unwrap();
        fs::write(prep.upper_dir.join(".git/hooks/pre-commit"), b"evil").unwrap();
        fs::write(prep.upper_dir.join(".git/config"), b"[core]\n").unwrap();
        fs::write(prep.upper_dir.join(".bashrc"), b"evil").unwrap();

        // (e) Hostile symlinks must be rejected WITHOUT deleting pre-existing VFS files;
        //     safe relative symlink is recorded cleanly.
        std::os::unix::fs::symlink("/etc/passwd", prep.upper_dir.join("keep.txt")).unwrap();
        std::os::unix::fs::symlink("../../etc/passwd", prep.upper_dir.join("escape")).unwrap();
        std::os::unix::fs::symlink("src/new.sh", prep.upper_dir.join("rel_link")).unwrap();

        // (f) FIFO in upperdir must be ignored without blocking!
        let fifo_path = prep.upper_dir.join("pipe.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed in temp upperdir");

        let synced = prep.sync_back_to_vfs(&mut vfs).unwrap();
        assert!(synced >= 3);

        // Verify regular file + mode synced
        assert_eq!(
            vfs.read_to_string("src/new.sh").unwrap(),
            "#!/bin/sh\necho ok\n"
        );
        assert_eq!(vfs.metadata("src/new.sh").unwrap().mode, 0o755);

        // Verify deleted pre-populated overlay-only file was removed
        assert!(!vfs.exists("overlay_only.txt"));

        // Verify deferred-exec paths were blocked
        assert!(!vfs.exists(".git/hooks/pre-commit"));
        assert!(!vfs.exists(".git/config"));
        assert!(!vfs.exists(".bashrc"));

        // Verify hostile symlinks rejected & keep.txt preserved!
        assert_eq!(vfs.read_to_string("keep.txt").unwrap(), "original-keep");
        assert!(!vfs.exists("escape"));
        assert_eq!(vfs.readlink("rel_link").unwrap(), "src/new.sh");

        // Verify FIFO ignored
        assert!(!vfs.exists("pipe.fifo"));

        // Verify unchanged copy-up ancestor dir `src` did NOT pollute `vfs.diff()`!
        let diff = vfs.diff();
        assert!(
            !diff.iter().any(|c| c.path == "src"),
            "unchanged copy-up ancestor dir must not appear in vfs.diff(): {diff:?}"
        );

        // Verify opaque directory masked base `opaque_dir/old.txt`
        if opaque_xattr_ok {
            assert!(!vfs.exists("opaque_dir/old.txt"));
            assert_eq!(vfs.read_to_string("opaque_dir/fresh.txt").unwrap(), "fresh");
        }

        let _ = fs::remove_dir_all(&base);
    }
}
