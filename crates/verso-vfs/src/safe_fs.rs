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
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};

/// Returns `true` if `meta` (from `fs::symlink_metadata`) is a symlink or, on Windows,
/// any NTFS reparse point (junction, mount point, or directory symlink).
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Validate `root_dir` and every existing intermediate component of `norm` (and the leaf
/// component when `check_leaf` is `true` and it exists), rejecting any symlink or NTFS
/// reparse point before performing host filesystem operations on non-Unix platforms.
#[cfg(not(unix))]
fn validate_no_symlink_or_reparse_components(
    root_dir: &Path,
    norm: &str,
    check_leaf: bool,
) -> VfsResult<PathBuf> {
    match fs::symlink_metadata(root_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(VfsError::SymlinkEscape(root_dir.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(VfsError::NotADirectory(root_dir.display().to_string()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(VfsError::Io(e)),
    }

    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = root_dir.to_path_buf();
    let mut still_exists = true;
    for (idx, seg) in parts.iter().enumerate() {
        cur.push(seg);
        let is_leaf = idx + 1 == parts.len();
        if !still_exists || (is_leaf && !check_leaf) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(VfsError::SymlinkEscape(norm.to_string()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                still_exists = false;
            }
            Err(e) => return Err(VfsError::Io(e)),
        }
    }
    Ok(cur)
}

/// Open a trusted root directory as an `OwnedFd`, REFUSING to follow symlinks (`O_NOFOLLOW`).
#[cfg(unix)]
pub fn open_root_dir(root: &Path) -> VfsResult<OwnedFd> {
    open_root_dir_inner(root, true)
}

/// Open an already-existing trusted root directory without creating missing directories.
#[cfg(unix)]
pub fn open_root_dir_existing(root: &Path) -> VfsResult<OwnedFd> {
    open_root_dir_inner(root, false)
}

#[cfg(unix)]
fn open_root_dir_inner(root: &Path, create_if_missing: bool) -> VfsResult<OwnedFd> {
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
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

/// Clear all entries inside a directory without deleting the directory itself (preserving
/// its inode for pre-confined Linux Landlock rules) and WITHOUT following symlinks.
pub fn safe_clear_dir_contents(root: &Path) -> VfsResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir_existing(root)?;
        safe_remove_dir_contents(root_fd.as_raw_fd(), 0)
    }
    #[cfg(not(unix))]
    {
        let root = validate_no_symlink_or_reparse_components(root, "", true)?;
        for entry in fs::read_dir(&root)? {
            safe_remove_tree_nofollow(&entry?.path())?;
        }
        Ok(())
    }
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
        safe_remove_tree_nofollow_depth(path, 0)
    }
}

#[cfg(not(unix))]
fn safe_remove_tree_nofollow_depth(path: &Path, depth: u32) -> std::io::Result<()> {
    if depth > 256 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "directory nesting exceeds 256 levels",
        ));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_symlink_or_reparse(&meta) {
        #[cfg(windows)]
        let is_dir_link = {
            use std::os::windows::fs::MetadataExt;
            meta.file_type().is_dir() || (meta.file_attributes() & 0x0010) != 0
        };
        #[cfg(not(windows))]
        let is_dir_link = meta.file_type().is_dir();
        return if is_dir_link {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            safe_remove_tree_nofollow_depth(&entry?.path(), depth + 1)?;
        }
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        fs::remove_file(path)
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
        let cseg = CString::new(*seg).map_err(|_| VfsError::InvalidPath(norm_rel.to_string()))?;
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
/// Automatically restores owner permissions (`0o700`) on `chmod 000`/`500` subdirs
/// so a sandboxed process cannot DoS workspace or `$TMPDIR` teardown.
#[cfg(unix)]
fn safe_remove_dir_contents(dir_fd: RawFd, depth: u32) -> VfsResult<()> {
    if depth > 256 {
        return Err(VfsError::InvalidPath(
            "directory nesting exceeds 256 levels".into(),
        ));
    }
    // Ensure owner can read/traverse/unlink inside this already-opened dir_fd
    unsafe {
        let _ = libc::fchmod(dir_fd, 0o700);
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
        if matches!(
            err.raw_os_error(),
            Some(libc::EISDIR) | Some(libc::EPERM) | Some(libc::EACCES)
        ) {
            let rm_rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
            if rm_rc == 0 {
                continue;
            }
            let mut child_fd = unsafe {
                libc::openat(
                    dir_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES)
            {
                // Directory was chmod 000/500 by sandbox: verify it is a real dir (not symlink!)
                // via fstatat(AT_SYMLINK_NOFOLLOW), then fchmodat(0o700) to allow teardown.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let st_rc = unsafe {
                    libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                };
                if st_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    unsafe {
                        let chmod_rc = libc::fchmodat(
                            dir_fd,
                            cname.as_ptr(),
                            0o700,
                            libc::AT_SYMLINK_NOFOLLOW,
                        );
                        #[cfg(target_os = "linux")]
                        if chmod_rc != 0
                            && matches!(
                                std::io::Error::last_os_error().raw_os_error(),
                                Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
                            )
                        {
                            // Linux `fchmodat` rejects `AT_SYMLINK_NOFOLLOW` with EOPNOTSUPP,
                            // and kernel overlayfs creates `workdir/work` with mode 0o000.
                            // We verified `S_IFDIR` with `fstatat(AT_SYMLINK_NOFOLLOW)` above.
                            let _ = libc::fchmodat(dir_fd, cname.as_ptr(), 0o700, 0);
                        }
                        #[cfg(not(target_os = "linux"))]
                        let _ = chmod_rc;
                        child_fd = libc::openat(
                            dir_fd,
                            cname.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        );
                    }
                }
            }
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
        let root_fd = open_root_dir_existing(root_dir)?;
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
        let p = validate_no_symlink_or_reparse_components(root_dir, &norm, true)?;
        let meta = fs::symlink_metadata(&p)?;
        if is_symlink_or_reparse(&meta) {
            return Err(VfsError::SymlinkEscape(norm));
        }
        if !meta.is_file() {
            return Err(VfsError::InvalidPath(format!(
                "refusing to read non-regular file: {norm}"
            )));
        }
        if meta.len() > MAX_VFS_FILE_BYTES {
            return Err(VfsError::InvalidPath(format!(
                "file '{norm}' ({} bytes) exceeds maximum VFS file size ({MAX_VFS_FILE_BYTES} bytes)",
                meta.len()
            )));
        }
        let file = File::open(&p)?;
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

        // Atomic temp-file + renameat() inside the pinned parent_fd with unpredictable suffix!
        // Guarantees we NEVER overwrite a pre-existing hardlinked inode in place and defeats
        // pre-created `.verso-tmp-*` DoS files.
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let mut opened_fd: Option<(i32, CString)> = None;
        for attempt in 0..16u64 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut rnd = [0u8; 8];
            let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rnd));
            let salt =
                u64::from_le_bytes(rnd) ^ (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)) ^ attempt;
            let tmp_name = format!(".verso-tmp-{}-{salt:016x}", std::process::id());
            let c_tmp = CString::new(tmp_name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    (mode & 0o777) as libc::c_uint,
                )
            };
            if fd >= 0 {
                opened_fd = Some((fd, c_tmp));
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(VfsError::Io(err));
            }
        }
        let (fd, c_tmp) = opened_fd.ok_or_else(|| {
            VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to create unique temp file",
            ))
        })?;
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
        let p = validate_no_symlink_or_reparse_components(root_dir, &norm, true)?;
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if is_symlink_or_reparse(&meta) {
                return Err(VfsError::SymlinkEscape(norm));
            }
            if meta.is_dir() {
                safe_remove_tree_nofollow(&p)?;
            }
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
                    let m_rc =
                        unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o755) };
                    if m_rc != 0 {
                        let merr = std::io::Error::last_os_error();
                        if merr.raw_os_error() != Some(libc::EEXIST) {
                            return Err(VfsError::Io(merr));
                        }
                        // Re-verify existing entry after EEXIST race is a real directory, not symlink
                        let mut st2: libc::stat = unsafe { std::mem::zeroed() };
                        let st2_rc = unsafe {
                            libc::fstatat(
                                parent_fd.as_raw_fd(),
                                cname.as_ptr(),
                                &mut st2,
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        };
                        if st2_rc != 0 || (st2.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                            return Err(VfsError::SymlinkEscape(norm));
                        }
                    }
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let p = validate_no_symlink_or_reparse_components(root_dir, &norm, true)?;
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if is_symlink_or_reparse(&meta) {
                return Err(VfsError::SymlinkEscape(norm));
            }
            if meta.is_file() {
                fs::remove_file(&p)?;
            }
        }
        fs::create_dir_all(&p)?;
        Ok(())
    }
}

/// Safely read a symlink target strictly beneath `root_dir` without following intermediate symlinks.
pub fn safe_readlink(root_dir: &Path, rel_path: &str) -> VfsResult<String> {
    let norm = normalize_vpath(rel_path)?;
    if norm.is_empty() {
        return Err(VfsError::InvalidPath("cannot readlink root".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir_existing(root_dir)?;
        let (parent_fd, name) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, false)?;
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                parent_fd.as_raw_fd(),
                cname.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if n < 0 {
            return Err(VfsError::Io(std::io::Error::last_os_error()));
        }
        if n as usize >= buf.len() {
            return Err(VfsError::InvalidPath(format!(
                "symlink target too long at '{norm}'"
            )));
        }
        buf.truncate(n as usize);
        // Exact bytes only: a lossy conversion would name a different path than the kernel uses.
        String::from_utf8(buf)
            .map_err(|_| VfsError::InvalidPath(format!("non-UTF-8 symlink target at '{norm}'")))
    }
    #[cfg(not(unix))]
    {
        let p = validate_no_symlink_or_reparse_components(root_dir, &norm, false)?;
        let target = fs::read_link(p)?;
        target
            .to_str()
            .map(str::to_string)
            .ok_or_else(|| VfsError::InvalidPath(format!("non-UTF-8 symlink target at '{norm}'")))
    }
}

/// Returns `true` if the relative symlink `target`, stored at root-relative `link_rel`,
/// resolves inside the root.
///
/// Rule: `..` may appear only as a leading prefix, and there may be no more leading `..`
/// than the link's parent directory is deep. Leading `..` climbs real directories (link
/// parents are opened with `O_NOFOLLOW`), and the remaining components only descend.
/// A `..` after a normal component is refused because that component may itself be a
/// symlink, and real `..` resolution then differs from the lexical one (`d/y -> x/..`
/// where `d/x -> ..` would climb above the root). Since every link inside the root obeys
/// this rule, chains of links stay inside too.
pub fn relative_symlink_stays_inside(link_rel: &str, target: &str) -> bool {
    // Backslashes are refused so a Windows-style `..\..` can never pass as one component,
    // and a drive prefix (`C:/x`, `c:x`) in the first component is never relative.
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\0')
        || target.contains('\\')
        || target.split('/').next().is_some_and(|s| {
            s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':'
        })
    {
        return false;
    }
    let Ok(norm) = normalize_vpath(link_rel) else {
        return false;
    };
    if norm.is_empty() {
        return false;
    }
    let parent_depth = norm.split('/').count() - 1;
    let mut ups = 0usize;
    let mut descended = false;
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." if descended => return false,
            ".." => ups += 1,
            _ => descended = true,
        }
    }
    ups <= parent_depth
}

/// Safely create a relative symlink beneath `root_dir`: the parent is opened with
/// `openat(..., O_NOFOLLOW)` and the link created with `symlinkat`. Refuses intermediate
/// symlinks, absolute targets, and targets that would resolve outside `root_dir`
/// ([`relative_symlink_stays_inside`]).
pub fn safe_symlink(root_dir: &Path, rel_path: &str, target: &str) -> VfsResult<()> {
    let norm = normalize_vpath(rel_path)?;
    if norm.is_empty() {
        return Err(VfsError::InvalidPath("cannot symlink root".into()));
    }
    if !relative_symlink_stays_inside(&norm, target) {
        return Err(VfsError::SymlinkEscape(format!("{norm} -> {target}")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let root_fd = open_root_dir(root_dir)?;
        let (parent_fd, name) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, true)?;
        let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let ctarget = CString::new(target).map_err(|_| VfsError::InvalidPath(target.into()))?;
        // Create under a unique temp name in the pinned parent, then `renameat` over the
        // destination, so a failure never removes what was there before. `renameat` replaces
        // a file or link atomically and fails on a directory.
        use std::sync::atomic::{AtomicU64, Ordering};
        static LINK_SEQ: AtomicU64 = AtomicU64::new(1);
        let pfd = parent_fd.as_raw_fd();
        let mut created: Option<CString> = None;
        for _ in 0..16 {
            let seq = LINK_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut rnd = [0u8; 8];
            let _ = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rnd));
            let tmp = format!(
                ".verso-lnk-{}-{:016x}",
                std::process::id(),
                u64::from_le_bytes(rnd) ^ seq
            );
            let ctmp = CString::new(tmp).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
            if unsafe { libc::symlinkat(ctarget.as_ptr(), pfd, ctmp.as_ptr()) } == 0 {
                created = Some(ctmp);
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(VfsError::Io(err));
            }
        }
        let ctmp = created.ok_or_else(|| {
            VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to create unique temp symlink",
            ))
        })?;
        if unsafe { libc::renameat(pfd, ctmp.as_ptr(), pfd, cname.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = libc::unlinkat(pfd, ctmp.as_ptr(), 0);
            }
            return Err(VfsError::Io(err));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (root_dir, target);
        Err(VfsError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlink creation requires unix",
        )))
    }
}

/// A path checked on the host for a symlink target, with the `(st_dev, st_ino)` of the
/// entry if it exists.
pub type VisitedPath = (String, Option<(u64, u64)>);

/// Longest symlink target (in bytes) `commit` will publish.
pub const MAX_LINK_TARGET_BYTES: usize = 1024;
/// Most `/`-separated components a symlink target `commit` will publish may have.
pub const MAX_LINK_TARGET_COMPONENTS: usize = 64;

/// Host-side rule for publishing the relative symlink `link_rel -> target` under `root_dir`.
///
/// Deliberately simple: the target must be within the size limits and pass
/// [`relative_symlink_stays_inside`]; then, on the real tree, every component before the
/// last must be an existing real directory (checked with `fstatat(AT_SYMLINK_NOFOLLOW)` and
/// opened with `O_NOFOLLOW`), and the last component must be missing or anything but a
/// symlink. No symlink anywhere on the path is followed or allowed, so a link written by this
/// check resolves exactly where the lexical rule says. Any inspection error is an error.
/// Returns each checked root-relative path so callers can apply name and identity policy.
#[cfg(unix)]
pub fn check_link_target_on_host(
    root_dir: &Path,
    link_rel: &str,
    target: &str,
) -> VfsResult<Vec<VisitedPath>> {
    use std::os::unix::io::AsRawFd;
    if target.len() > MAX_LINK_TARGET_BYTES
        || target.split('/').count() > MAX_LINK_TARGET_COMPONENTS
    {
        return Err(VfsError::InvalidPath(format!(
            "symlink target exceeds the size limit ({MAX_LINK_TARGET_BYTES} bytes, {MAX_LINK_TARGET_COMPONENTS} components)"
        )));
    }
    let norm = normalize_vpath(link_rel)?;
    if !relative_symlink_stays_inside(&norm, target) {
        return Err(VfsError::SymlinkEscape(format!("{norm} -> {target}")));
    }
    let parent = norm.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let resolved = normalize_vpath(&format!("{parent}/{target}"))
        .map_err(|_| VfsError::SymlinkEscape(format!("{norm} -> {target}")))?;
    if resolved.is_empty() {
        return Ok(vec![(String::new(), None)]);
    }
    let comps: Vec<&str> = resolved.split('/').collect();
    let mut cur = open_root_dir_existing(root_dir)?;
    let mut visited = Vec::with_capacity(comps.len());
    for (i, comp) in comps.iter().enumerate() {
        let prefix = comps[..=i].join("/");
        let last = i + 1 == comps.len();
        let cname =
            CString::new(comp.as_bytes()).map_err(|_| VfsError::InvalidPath(prefix.clone()))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                cur.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if last && err.raw_os_error() == Some(libc::ENOENT) {
                visited.push((prefix, None));
                return Ok(visited);
            }
            return Err(VfsError::SymlinkEscape(format!(
                "cannot inspect '{prefix}' on the host: {err}"
            )));
        }
        let kind = st.st_mode & libc::S_IFMT;
        visited.push((prefix.clone(), Some((st.st_dev as u64, st.st_ino as u64))));
        if kind == libc::S_IFLNK {
            return Err(VfsError::SymlinkEscape(format!("'{prefix}' is a symlink")));
        }
        if last {
            break;
        }
        if kind != libc::S_IFDIR {
            return Err(VfsError::SymlinkEscape(format!(
                "'{prefix}' is not an existing directory"
            )));
        }
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(VfsError::SymlinkEscape(format!(
                "cannot open '{prefix}' on the host: {}",
                std::io::Error::last_os_error()
            )));
        }
        cur = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    Ok(visited)
}

/// `(st_dev, st_ino)` of `root_dir` and of every existing component of `rel_path` beneath
/// it, walked without following links (`fstatat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW)`),
/// plus whether the walk reached the final component. Stops at the first missing component
/// or non-directory; any other inspection error is returned. Used to compare destinations
/// with denied host paths by file identity, which also catches spellings the filesystem
/// treats as equal (APFS Unicode normalization, case).
#[cfg(unix)]
pub fn existing_component_ids(
    root_dir: &Path,
    rel_path: &str,
) -> VfsResult<(Vec<(u64, u64)>, bool)> {
    use std::os::unix::io::AsRawFd;
    let norm = normalize_vpath(rel_path)?;
    let root_fd = match open_root_dir_existing(root_dir) {
        Ok(fd) => fd,
        Err(VfsError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Vec::new(), false));
        }
        Err(e) => return Err(e),
    };
    let mut ids = Vec::new();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(root_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(VfsError::Io(std::io::Error::last_os_error()));
    }
    ids.push((st.st_dev as u64, st.st_ino as u64));
    let mut cur = root_fd;
    let comps: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for (i, seg) in comps.iter().enumerate() {
        let cname = CString::new(*seg).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let rc = unsafe {
            libc::fstatat(
                cur.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok((ids, false));
            }
            return Err(VfsError::Io(err));
        }
        ids.push((st.st_dev as u64, st.st_ino as u64));
        if i + 1 == comps.len() {
            return Ok((ids, true));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok((ids, false));
        }
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(VfsError::Io(std::io::Error::last_os_error()));
        }
        cur = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    Ok((ids, comps.is_empty()))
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
        let root_fd = match open_root_dir_existing(root_dir) {
            Ok(fd) => fd,
            Err(VfsError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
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
        let p = validate_no_symlink_or_reparse_components(root_dir, &norm, false)?;
        safe_remove_tree_nofollow(&p)?;
        Ok(())
    }
}

/// Safely set an extended attribute (e.g. `user.overlay.opaque = "y"`) on a real directory
/// strictly beneath `root_dir` using `openat(..., O_NOFOLLOW | O_DIRECTORY)` + `fsetxattr`.
#[cfg(target_os = "linux")]
pub fn safe_set_dir_xattr(
    root_dir: &Path,
    rel_path: &str,
    name: &str,
    val: &[u8],
) -> VfsResult<()> {
    use std::os::unix::io::AsRawFd;
    let norm = normalize_vpath(rel_path)?;
    let root_fd = open_root_dir_existing(root_dir)?;
    let target_fd = if norm.is_empty() {
        root_fd
    } else {
        let (parent_fd, seg) = open_parent_dir_nofollow(root_fd.as_raw_fd(), &norm, false)?;
        let cseg = CString::new(seg).map_err(|_| VfsError::InvalidPath(norm.clone()))?;
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                cseg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::EMLINK)) {
                return Err(VfsError::SymlinkEscape(norm));
            }
            return Err(VfsError::Io(err));
        }
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    let cname = CString::new(name).map_err(|_| VfsError::InvalidPath(name.to_string()))?;
    let rc = unsafe {
        libc::fsetxattr(
            target_fd.as_raw_fd(),
            cname.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(VfsError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Create `dir` (if missing) and enforce owner-only `0o700` permissions on Unix,
/// failing closed if `dir` is a symlink/reparse point or non-directory.
pub fn ensure_private_dir_0700(dir: &Path) -> VfsResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(VfsError::SymlinkEscape(dir.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(VfsError::NotADirectory(dir.display().to_string()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(VfsError::Io(e)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically write `data` to `dir/filename` using an unpredictable `O_CREAT | O_EXCL | O_NOFOLLOW`
/// (`0o600` on Unix) temporary file, `sync_all()`, and `fs::rename()`, refusing symlinks.
pub fn write_atomic_private_file(dir: &Path, filename: &str, data: &[u8]) -> VfsResult<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let final_path = dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && is_symlink_or_reparse(&meta)
    {
        return Err(VfsError::SymlinkEscape(final_path.display().to_string()));
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp-{filename}-{}-{seq}-{nanos:016x}", std::process::id());
    let tmp_path = dir.join(&tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VfsError::Io(e));
    }
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VfsError::Io(e));
    }
    Ok(())
}

/// Fail-closed read of a regular file capped at `max_bytes`: opens with `O_NOFOLLOW | O_NONBLOCK`
/// on Unix and rejects symlinks, reparse points, FIFOs, devices, directories, and oversized files.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> VfsResult<Vec<u8>> {
    use std::io::Read;

    let sym_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&sym_meta) {
        return Err(VfsError::SymlinkEscape(path.display().to_string()));
    }
    if !sym_meta.is_file() {
        return Err(VfsError::InvalidPath(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(VfsError::InvalidPath(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(VfsError::InvalidPath(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let mut out = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(VfsError::InvalidPath(format!(
            "file '{}' exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    Ok(out)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn safe_remove_tree_nofollow_deletes_chmod_000_workdir_without_following_symlink() {
        let base =
            std::env::temp_dir().join(format!("verso-safefs-chmod000-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let run_dir = base.join("run");
        let work_sub = run_dir.join("work/work");
        let nested_file = work_sub.join("placeholder");
        let outside = base.join("outside");
        fs::create_dir_all(&work_sub).unwrap();
        fs::write(&nested_file, b"x").unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"safe").unwrap();
        std::os::unix::fs::symlink(&outside, run_dir.join("escape_link")).unwrap();

        // Model kernel overlayfs `workdir/work` with mode 0o000 containing an entry.
        fs::set_permissions(&work_sub, fs::Permissions::from_mode(0o000)).unwrap();

        safe_remove_tree_nofollow(&run_dir).unwrap();
        assert!(
            !run_dir.exists(),
            "run_dir including chmod 000 workdir/work must be removed"
        );
        assert_eq!(
            fs::read_to_string(outside.join("keep.txt")).unwrap(),
            "safe",
            "sibling symlink target must never be modified or deleted"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
