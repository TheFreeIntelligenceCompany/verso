//! Confused-Deputy-Proof, Descriptor-Relative Host Filesystem Broker.
//!
//! Eliminates symlink and TOCTOU race escapes when the privileged host process
//! reads, writes, removes, or commits files inside a tenant-controlled workspace:
//! - Anchors all traversal to an `OwnedFd` of the trusted root directory.
//! - Walks path components one-by-one with `openat(..., O_NOFOLLOW | O_CLOEXEC)`
//!   on Unix, rejects symlinks and non-regular files (`O_NONBLOCK` + `is_file()`),
//!   and publishes writes atomically via temp-file + `renameat` (defeating hardlinks).
//! - Rejects any symlink, `..`, or absolute path along the path.

use crate::vfs::{VfsError, VfsResult, normalize_vpath};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};

/// Open a trusted root directory as an `OwnedFd`, REFUSING to follow symlinks (`O_NOFOLLOW`).
#[cfg(unix)]
pub fn open_root_dir(root: &Path) -> VfsResult<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(VfsError::SymlinkEscape(root.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(VfsError::NotADirectory(root.display().to_string()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
        }
        Err(e) => return Err(VfsError::Io(e)),
    }
    let cpath = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| VfsError::InvalidPath(root.display().to_string()))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::EMLINK)) {
            return Err(VfsError::SymlinkEscape(root.display().to_string()));
        }
        return Err(VfsError::Io(err));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Safely remove a host scratch/tmp directory tree WITHOUT ever following a symlink
/// at `path` itself OR at any descendant. If a sandbox replaced `path` with a symlink
/// to a host directory, ONLY the symlink itself is unlinked; the host directory is untouched.
pub fn safe_remove_tree_nofollow(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !meta.is_dir() {
            // Regular file, symlink, FIFO, etc. — unlink without following!
            return fs::remove_file(path);
        }

        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "nul byte in path")
        })?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR) | Some(libc::EMLINK)
            ) {
                // Replaced with a symlink or non-dir between lstat and open — unlink it safely!
                return fs::remove_file(path);
            }
            return Err(err);
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        safe_remove_dir_contents(dir_fd.as_raw_fd(), 0).map_err(|e| match e {
            VfsError::Io(ioe) => ioe,
            other => std::io::Error::other(other.to_string()),
        })?;
        drop(dir_fd);
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => fs::remove_file(path),
            Ok(m) if m.is_dir() => fs::remove_dir_all(path),
            Ok(_) => fs::remove_file(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Traverse step-by-step from `root_fd` to the parent directory of `norm_rel`,
/// creating intermediate directories if `create_dirs` is true, and REFUSING to
/// follow any symlink at any intermediate component (`O_NOFOLLOW`).
#[cfg(unix)]
fn open_parent_dir_nofollow(
    root_fd: RawFd,
    norm_rel: &str,
    create_dirs: bool,
) -> VfsResult<(OwnedFd, String)> {
    let parts: Vec<&str> = norm_rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(VfsError::InvalidPath(norm_rel.to_string()));
    }
    let file_name = parts[parts.len() - 1].to_string();

    let dup = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(VfsError::Io(std::io::Error::last_os_error()));
    }
    let mut cur = unsafe { OwnedFd::from_raw_fd(dup) };

    for seg in &parts[..parts.len() - 1] {
        let cseg =
            CString::new(*seg).map_err(|_| VfsError::InvalidPath(norm_rel.to_string()))?;
        let mut next = unsafe {
            libc::openat(
                std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                cseg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 && create_dirs {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let rc = unsafe {
                    libc::mkdirat(
                        std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                        cseg.as_ptr(),
                        0o755,
                    )
                };
                if rc != 0 {
                    let merr = std::io::Error::last_os_error();
                    if merr.raw_os_error() != Some(libc::EEXIST) {
                        return Err(VfsError::Io(merr));
                    }
                }
                next = unsafe {
                    libc::openat(
                        std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                        cseg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
            }
        }
        if next < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(VfsError::SymlinkEscape(norm_rel.to_string()));
            }
            if err.raw_os_error() == Some(libc::ENOTDIR) {
                // Distinguish a symlink (SymlinkEscape) from a regular file (NotADirectory or replace if create_dirs).
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let st_rc = unsafe {
                    libc::fstatat(
                        std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                        cseg.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if st_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                    return Err(VfsError::SymlinkEscape(norm_rel.to_string()));
                }
                if create_dirs && st_rc == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    unsafe {
                        if libc::unlinkat(
                            std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                            cseg.as_ptr(),
                            0,
                        ) != 0
                        {
                            return Err(VfsError::Io(std::io::Error::last_os_error()));
                        }
                        if libc::mkdirat(
                            std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                            cseg.as_ptr(),
                            0o755,
                        ) != 0
                        {
                            return Err(VfsError::Io(std::io::Error::last_os_error()));
                        }
                        next = libc::openat(
                            std::os::unix::io::AsRawFd::as_raw_fd(&cur),
                            cseg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        );
                    }
                    if next < 0 {
                        return Err(VfsError::Io(std::io::Error::last_os_error()));
                    }
                } else {
                    return Err(VfsError::NotADirectory(norm_rel.to_string()));
                }
            } else {
                return Err(VfsError::Io(err));
            }
        }
        cur = unsafe { OwnedFd::from_raw_fd(next) };
    }

    Ok((cur, file_name))
}

/// Recursively remove all entries inside an already-opened directory fd without
/// EVER following symlinks (`openat(..., O_NOFOLLOW | O_DIRECTORY)` + `unlinkat`).
#[cfg(unix)]
fn safe_remove_dir_contents(dir_fd: RawFd, depth: u32) -> VfsResult<()> {
    if depth > 128 {
        return Err(VfsError::InvalidPath("directory nesting exceeds 128 levels".into()));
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

    let mut names: Vec<CString> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let cstr = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let b = cstr.to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        if let Ok(owned) = CString::new(b) {
            names.push(owned);
        }
    }
    unsafe { libc::closedir(dirp) };

    for cname in names {
        let rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) };
        if rc == 0 {
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            continue;
        }
        if matches!(err.raw_os_error(), Some(libc::EISDIR) | Some(libc::EPERM)) {
            let rm_rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
            if rm_rc == 0 {
                continue;
            }
            let child_fd = unsafe {
                libc::openat(
                    dir_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                return Err(VfsError::Io(std::io::Error::last_os_error()));
            }
            let child_owned = unsafe { OwnedFd::from_raw_fd(child_fd) };
            safe_remove_dir_contents(
                std::os::unix::io::AsRawFd::as_raw_fd(&child_owned),
                depth + 1,
            )?;
            drop(child_owned);
            let rm2 = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
            if rm2 != 0 {
                let err2 = std::io::Error::last_os_error();
                if err2.raw_os_error() != Some(libc::ENOENT) {
                    return Err(VfsError::Io(err2));
                }
            }
        } else {
            return Err(VfsError::Io(err));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn safe_remove_child_dir(parent_fd: RawFd, cname: &CString) -> VfsResult<()> {
    let rc = unsafe { libc::unlinkat(parent_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(());
    }
    let child_fd = unsafe {
        libc::openat(
            parent_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if child_fd < 0 {
        return Err(VfsError::Io(std::io::Error::last_os_error()));
    }
    let child_owned = unsafe { OwnedFd::from_raw_fd(child_fd) };
    safe_remove_dir_contents(std::os::unix::io::AsRawFd::as_raw_fd(&child_owned), 0)?;
    drop(child_owned);
    let rc2 = unsafe { libc::unlinkat(parent_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
    if rc2 != 0 {
        let err2 = std::io::Error::last_os_error();
        if err2.raw_os_error() != Some(libc::ENOENT) {
            return Err(VfsError::Io(err2));
        }
    }
    Ok(())
}

/// Safely read a regular file strictly beneath `root_dir` without following ANY symlinks,
/// refusing FIFOs/device nodes (`O_NONBLOCK` + `is_file()`) and bounding host RAM allocation!
pub fn safe_read_file(root_dir: &Path, rel_path: &str) -> VfsResult<Vec<u8>> {
    use crate::vfs::MAX_VFS_FILE_BYTES;
    let norm = normalize_vpath(rel_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir(root_dir)?;
        let (parent_fd, name) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, false)?;
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(VfsError::SymlinkEscape(norm));
            }
            return Err(VfsError::Io(err));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(VfsError::IsADirectory(norm));
        }
        if meta.len() > MAX_VFS_FILE_BYTES {
            return Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("file '{norm}' exceeds MAX_VFS_FILE_BYTES"),
            )));
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_VFS_FILE_BYTES) as usize);
        file.take(MAX_VFS_FILE_BYTES + 1).read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_VFS_FILE_BYTES {
            return Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("file '{norm}' exceeded MAX_VFS_FILE_BYTES during read"),
            )));
        }
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let p = root_dir.join(&norm);
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(VfsError::SymlinkEscape(norm));
        }
        Ok(fs::read(&p)?)
    }
}

/// Safely write/create a regular file strictly beneath `root_dir` without following ANY symlinks.
pub fn safe_write_file(root_dir: &Path, rel_path: &str, bytes: &[u8], mode: u32) -> VfsResult<()> {
    let norm = normalize_vpath(rel_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir(root_dir)?;
        let (parent_fd, name) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, true)?;
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;

        // Refuse if target already exists as a symlink!
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(VfsError::SymlinkEscape(norm));
            }
            if ftype == libc::S_IFDIR {
                // Sandbox replaced a host directory with a regular file -> remove dir cleanly first!
                safe_remove_child_dir(parent_fd.as_raw_fd(), &cname)?;
            }
        }

        // Atomic temp-file + renameat() inside the pinned parent_fd!
        // Guarantees we NEVER overwrite a pre-existing hardlinked inode in place.
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let tmp_name = format!(
            ".vessel-tmp-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let c_tmp = CString::new(tmp_name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;

        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                (mode & 0o777) as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(VfsError::Io(std::io::Error::last_os_error()));
        }
        let write_res = (|| -> std::io::Result<()> {
            let mut file = unsafe { File::from_raw_fd(fd) };
            file.write_all(bytes)?;
            let _ = unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o777) as libc::mode_t) };
            Ok(())
        })();
        if let Err(e) = write_res {
            unsafe {
                let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(VfsError::Io(e));
        }
        let rename_rc = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                parent_fd.as_raw_fd(),
                cname.as_ptr(),
            )
        };
        if rename_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(VfsError::Io(err));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let p = root_dir.join(&norm);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_symlink()
        {
            return Err(VfsError::SymlinkEscape(norm));
        }
        fs::write(&p, bytes)?;
        Ok(())
    }
}

/// Safely create directories strictly beneath `root_dir` without following symlinks.
pub fn safe_mkdir_all(root_dir: &Path, rel_path: &str) -> VfsResult<()> {
    let norm = normalize_vpath(rel_path)?;
    if norm.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir(root_dir)?;
        let (parent_fd, name) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, true)?;
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o755) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(VfsError::Io(err));
            }
            // Verify existing entry is a real directory, not a symlink
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let st_rc = unsafe {
                libc::fstatat(
                    parent_fd.as_raw_fd(),
                    cname.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if st_rc == 0 {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(VfsError::SymlinkEscape(norm));
                }
                if ftype != libc::S_IFDIR {
                    // Existing regular file replaced by directory -> unlink file & retry mkdirat!
                    let u_rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), 0) };
                    if u_rc != 0 {
                        return Err(VfsError::Io(std::io::Error::last_os_error()));
                    }
                    let m_rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o755) };
                    if m_rc != 0 {
                        let merr = std::io::Error::last_os_error();
                        if merr.raw_os_error() != Some(libc::EEXIST) {
                            return Err(VfsError::Io(merr));
                        }
                    }
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let p = root_dir.join(norm);
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
        fs::create_dir_all(&p)?;
        Ok(())
    }
}

/// Safely unlink a file or recursively remove a directory strictly beneath `root_dir` without following symlinks.
pub fn safe_remove_entry(root_dir: &Path, rel_path: &str) -> VfsResult<()> {
    let norm = normalize_vpath(rel_path)?;
    if norm.is_empty() {
        return Err(VfsError::InvalidPath("cannot remove root".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir(root_dir)?;
        let (parent_fd, name) = match open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, false) {
            Ok(v) => v,
            Err(VfsError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(VfsError::NotADirectory(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cname.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            if matches!(err.raw_os_error(), Some(libc::EISDIR) | Some(libc::EPERM)) {
                safe_remove_child_dir(parent_fd.as_raw_fd(), &cname)?;
            } else {
                return Err(VfsError::Io(err));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let p = root_dir.join(norm);
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
        Ok(())
    }
}
