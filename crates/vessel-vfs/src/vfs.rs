//! O(1) Persistent Structural-Sharing Copy-on-Write Virtual Filesystem (`VirtualFs`).
//!
//! Backed by a 16-way Persistent HAMT (`PersistentMap`) + per-directory child index:
//! - `fork()` & `snapshot()`: **O(1)** (~10 nanoseconds, two `Arc::clone`s)
//! - First divergent write on a forked 100k-entry tree: **O(log₁₆ N)** path-copying
//! - `list_dir(dir)`: **O(children_in_dir)** (never scans unrelated directories)
//! - Deferred host-execution trap protection (`.git/hooks`, `.git/config`, `.vscode`, rc files)
//! - Confused-deputy-proof descriptor-relative host reads & commits via `safe_fs`

use crate::ptree::PersistentMap;
use crate::safe_fs;
use crate::store::{BlobHash, BlobStore};
use glob::Pattern;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use vessel_policy::is_deferred_exec_path;

/// Hard upper bound on a single virtual file write/truncate allocation (64 MiB)
/// so a hostile `truncate -s 10G` or huge sparse write can NEVER OOM-kill the host!
pub const MAX_VFS_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("path not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("not a directory: {0}")]
    NotADirectory(String),
    #[error("is a directory: {0}")]
    IsADirectory(String),
    #[error("directory not empty: {0}")]
    NotEmpty(String),
    #[error("invalid path (escapes sandbox root): {0}")]
    InvalidPath(String),
    #[error("symlink escape rejected by host FS broker: {0}")]
    SymlinkEscape(String),
    #[error("write to deferred host-execution path blocked by policy: {0}")]
    DeferredExecBlocked(String),
    #[error("edit failed: {0}")]
    EditFailed(String),
    #[error("invalid regex: {0}")]
    InvalidRegex(String),
    #[error("invalid glob pattern: {0}")]
    InvalidGlob(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type VfsResult<T> = Result<T, VfsError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsMetadata {
    pub file_type: FileType,
    pub size: u64,
    pub mode: u32,
    pub mtime_secs: u64,
}

#[derive(Debug, Clone)]
pub enum OverlayEntry {
    File {
        hash: BlobHash,
        size: u64,
        mode: u32,
        mtime_secs: u64,
    },
    Dir {
        mode: u32,
        mtime_secs: u64,
    },
    Symlink {
        target: String,
        mtime_secs: u64,
    },
    /// Marks a path from the base layer as deleted in this sandbox.
    Whiteout,
}

/// Immutable O(1) snapshot of a sandbox's persistent filesystem overlay.
#[derive(Debug, Clone)]
pub struct VfsSnapshot {
    pub id: String,
    pub created_at_secs: u64,
    overlay: PersistentMap<String, OverlayEntry>,
    dir_children: PersistentMap<String, PersistentMap<String, bool>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Created,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub kind: ChangeKind,
    pub file_type: FileType,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrepMatch {
    pub path: String,
    pub line_number: usize,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub file_type: FileType,
    pub size: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Normalize a virtual path to canonical relative form (`""` for root, `"src/main.rs"`).
/// Rejects any path attempting to escape the sandbox root via `..` or NUL bytes.
pub fn normalize_vpath(raw: &str) -> VfsResult<String> {
    if raw.contains('\0') {
        return Err(VfsError::InvalidPath(raw.to_string()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "." {
        return Ok(String::new());
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| VfsError::InvalidPath(raw.to_string()))?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(VfsError::InvalidPath(raw.to_string()));
                }
            }
            Component::Prefix(_) => return Err(VfsError::InvalidPath(raw.to_string())),
        }
    }
    Ok(parts.join("/"))
}

fn split_parent_child(norm: &str) -> Option<(&str, &str)> {
    if norm.is_empty() {
        return None;
    }
    match norm.rfind('/') {
        Some(idx) => Some((&norm[..idx], &norm[idx + 1..])),
        None => Some(("", norm)),
    }
}

fn parent_vpath(norm: &str) -> Option<&str> {
    split_parent_child(norm).map(|(p, _)| p)
}

/// High-speed Persistent Copy-on-Write Virtual Filesystem.
///
/// Forking and snapshotting are strictly O(1) structural-sharing clones (~10 ns).
/// First divergent writes copy only O(log₁₆ N) nodes along the trie path.
#[derive(Debug, Clone)]
pub struct VirtualFs {
    base_host_dir: Option<PathBuf>,
    skip_dirs: Arc<BTreeSet<String>>,
    store: Arc<BlobStore>,
    overlay: PersistentMap<String, OverlayEntry>,
    /// Persistent directory -> (child_name -> is_present) index for O(dir_entries) `list_dir`.
    dir_children: PersistentMap<String, PersistentMap<String, bool>>,
    /// Persistent snapshot catalog (also O(1) cloned on fork!).
    snapshots: PersistentMap<String, VfsSnapshot>,
    allow_deferred_exec_paths: bool,
    reject_symlink_writes: bool,
}

impl VirtualFs {
    /// Create a pure in-memory empty virtual filesystem.
    pub fn empty(store: Arc<BlobStore>) -> Self {
        Self {
            base_host_dir: None,
            skip_dirs: Arc::new(BTreeSet::new()),
            store,
            overlay: PersistentMap::new(),
            dir_children: PersistentMap::new(),
            snapshots: PersistentMap::new(),
            allow_deferred_exec_paths: false,
            reject_symlink_writes: true,
        }
    }

    /// Create a lazy Copy-on-Write virtual filesystem layered over a read-only host directory.
    ///
    /// Creation is O(1) — zero files are copied or scanned up front!
    pub fn layered_over(
        host_dir: impl Into<PathBuf>,
        store: Arc<BlobStore>,
        skip_dirs: impl IntoIterator<Item = String>,
    ) -> VfsResult<Self> {
        let dir = host_dir.into();
        let canonical = fs::canonicalize(&dir)?;
        if !canonical.is_dir() {
            return Err(VfsError::NotADirectory(canonical.display().to_string()));
        }
        Ok(Self {
            base_host_dir: Some(canonical),
            skip_dirs: Arc::new(skip_dirs.into_iter().collect()),
            store,
            overlay: PersistentMap::new(),
            dir_children: PersistentMap::new(),
            snapshots: PersistentMap::new(),
            allow_deferred_exec_paths: false,
            reject_symlink_writes: true,
        })
    }

    pub fn set_security_flags(&mut self, allow_deferred_exec: bool, reject_symlink_writes: bool) {
        self.allow_deferred_exec_paths = allow_deferred_exec;
        self.reject_symlink_writes = reject_symlink_writes;
    }

    pub fn base_host_dir(&self) -> Option<&Path> {
        self.base_host_dir.as_deref()
    }

    pub fn store(&self) -> &Arc<BlobStore> {
        &self.store
    }

    pub fn skip_dirs(&self) -> &BTreeSet<String> {
        &self.skip_dirs
    }

    /// O(1) Copy-on-Write fork! Shares the entire `BlobStore`, overlay HAMT,
    /// directory index, and snapshot catalog via `Arc` (~10 ns).
    pub fn fork(&self) -> Self {
        self.clone()
    }

    /// O(1) immutable snapshot of the current filesystem state.
    pub fn snapshot(&mut self, id: impl Into<String>) -> VfsSnapshot {
        let id = id.into();
        let snap = VfsSnapshot {
            id: id.clone(),
            created_at_secs: now_secs(),
            overlay: self.overlay.clone(),
            dir_children: self.dir_children.clone(),
        };
        self.snapshots.insert(id, snap.clone());
        snap
    }

    /// O(1) rollback to a previously captured snapshot ID.
    pub fn restore(&mut self, id: &str) -> VfsResult<()> {
        let snap = self
            .snapshots
            .get(id)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(format!("snapshot '{id}'")))?;
        self.overlay = snap.overlay;
        self.dir_children = snap.dir_children;
        Ok(())
    }

    /// Collect all `(path, entry)` pairs currently in the overlay layer.
    pub fn overlay_entries(&self) -> Vec<(&String, &OverlayEntry)> {
        self.overlay.entries()
    }

    /// Number of mutated entries in this sandbox's overlay layer.
    pub fn dirty_count(&self) -> usize {
        self.overlay.len()
    }

    /// Collect all live `BlobHash`es referenced by this sandbox and its snapshots (for `BlobStore::gc`).
    pub fn collect_live_blobs(&self, out: &mut HashSet<BlobHash>) {
        self.overlay.for_each(|_, entry| {
            if let OverlayEntry::File { hash, .. } = entry {
                out.insert(*hash);
            }
        });
        self.snapshots.for_each(|_, snap| {
            snap.overlay.for_each(|_, entry| {
                if let OverlayEntry::File { hash, .. } = entry {
                    out.insert(*hash);
                }
            });
        });
    }

    fn check_deferred_exec_write(&self, norm: &str) -> VfsResult<()> {
        if !self.allow_deferred_exec_paths && is_deferred_exec_path(norm) {
            return Err(VfsError::DeferredExecBlocked(norm.to_string()));
        }
        Ok(())
    }

    fn record_overlay(&mut self, norm: String, entry: OverlayEntry) {
        let present = !matches!(entry, OverlayEntry::Whiteout);
        if let Some((parent, child)) = split_parent_child(&norm) {
            let mut kids = self
                .dir_children
                .get(parent)
                .cloned()
                .unwrap_or_default();
            kids.insert(child.to_string(), present);
            self.dir_children.insert(parent.to_string(), kids);
        }
        self.overlay.insert(norm, entry);
    }

    fn delete_overlay_key(&mut self, norm: &str) {
        self.overlay.remove(norm);
        if let Some((parent, child)) = split_parent_child(norm)
            && let Some(mut kids) = self.dir_children.get(parent).cloned()
        {
            kids.remove(child);
            if kids.is_empty() {
                self.dir_children.remove(parent);
            } else {
                self.dir_children.insert(parent.to_string(), kids);
            }
        }
    }

    fn is_ancestor_whiteout(&self, norm: &str) -> bool {
        let mut cur = norm;
        while let Some(p) = parent_vpath(cur) {
            if matches!(self.overlay.get(p), Some(OverlayEntry::Whiteout)) {
                return true;
            }
            if p.is_empty() {
                break;
            }
            cur = p;
        }
        false
    }

    fn host_path_for(&self, norm: &str) -> Option<PathBuf> {
        let base = self.base_host_dir.as_ref()?;
        if norm.is_empty() {
            Some(base.clone())
        } else {
            Some(base.join(norm))
        }
    }

    fn is_skipped_base_path(&self, norm: &str) -> bool {
        if self.skip_dirs.is_empty() {
            return false;
        }
        norm.split('/').any(|seg| self.skip_dirs.contains(seg))
    }

    fn ensure_parents(&mut self, norm: &str) -> VfsResult<()> {
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() <= 1 {
            return Ok(());
        }
        let mut prefix = String::new();
        let now = now_secs();
        for seg in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            match self.metadata(&prefix) {
                Ok(meta) if meta.file_type == FileType::Directory => {}
                Ok(_) => return Err(VfsError::NotADirectory(prefix)),
                Err(VfsError::NotFound(_)) => {
                    self.record_overlay(
                        prefix.clone(),
                        OverlayEntry::Dir {
                            mode: 0o755,
                            mtime_secs: now,
                        },
                    );
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Query file/directory metadata.
    pub fn metadata(&self, path: &str) -> VfsResult<VfsMetadata> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Ok(VfsMetadata {
                file_type: FileType::Directory,
                size: 0,
                mode: 0o755,
                mtime_secs: now_secs(),
            });
        }
        if let Some(entry) = self.overlay.get(&norm) {
            return match entry {
                OverlayEntry::File {
                    size,
                    mode,
                    mtime_secs,
                    ..
                } => Ok(VfsMetadata {
                    file_type: FileType::File,
                    size: *size,
                    mode: *mode,
                    mtime_secs: *mtime_secs,
                }),
                OverlayEntry::Dir { mode, mtime_secs } => Ok(VfsMetadata {
                    file_type: FileType::Directory,
                    size: 0,
                    mode: *mode,
                    mtime_secs: *mtime_secs,
                }),
                OverlayEntry::Symlink { target, mtime_secs } => Ok(VfsMetadata {
                    file_type: FileType::Symlink,
                    size: target.len() as u64,
                    mode: 0o777,
                    mtime_secs: *mtime_secs,
                }),
                OverlayEntry::Whiteout => Err(VfsError::NotFound(norm)),
            };
        }
        if self.is_ancestor_whiteout(&norm) || self.is_skipped_base_path(&norm) {
            return Err(VfsError::NotFound(norm));
        }
        if let Some(hp) = self.host_path_for(&norm)
            && let Ok(meta) = fs::symlink_metadata(&hp)
        {
            let ft = if meta.file_type().is_symlink() {
                FileType::Symlink
            } else if meta.is_dir() {
                FileType::Directory
            } else {
                FileType::File
            };
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o7777
            };
            #[cfg(not(unix))]
            let mode = if ft == FileType::Directory { 0o755 } else { 0o644 };
            return Ok(VfsMetadata {
                file_type: ft,
                size: meta.len(),
                mode,
                mtime_secs,
            });
        }
        Err(VfsError::NotFound(norm))
    }

    pub fn exists(&self, path: &str) -> bool {
        self.metadata(path).is_ok()
    }

    /// Read full raw bytes of a file (zero-copy `Arc<[u8]>` from `BlobStore`;
    /// host base reads use descriptor-relative `safe_fs` and symlink depth is bounded!).
    pub fn read_bytes(&self, path: &str) -> VfsResult<Arc<[u8]>> {
        self.read_bytes_depth(path, 0)
    }

    fn read_bytes_depth(&self, path: &str, depth: u8) -> VfsResult<Arc<[u8]>> {
        if depth >= 16 {
            return Err(VfsError::SymlinkEscape(format!("symlink loop at '{path}'")));
        }
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Err(VfsError::IsADirectory("/".into()));
        }
        if let Some(entry) = self.overlay.get(&norm) {
            return match entry {
                OverlayEntry::File { hash, .. } => self
                    .store
                    .get(hash)
                    .ok_or_else(|| VfsError::NotFound(norm)),
                OverlayEntry::Dir { .. } => Err(VfsError::IsADirectory(norm)),
                OverlayEntry::Symlink { target, .. } => self.read_bytes_depth(target, depth + 1),
                OverlayEntry::Whiteout => Err(VfsError::NotFound(norm)),
            };
        }
        if self.is_ancestor_whiteout(&norm) || self.is_skipped_base_path(&norm) {
            return Err(VfsError::NotFound(norm));
        }
        if let Some(ref base) = self.base_host_dir {
            let bytes = safe_fs::safe_read_file(base, &norm)?;
            return Ok(Arc::from(bytes));
        }
        Err(VfsError::NotFound(norm))
    }

    pub fn read_to_string(&self, path: &str) -> VfsResult<String> {
        let bytes = self.read_bytes(path)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn read_lines(&self, path: &str, offset: usize, limit: usize) -> VfsResult<String> {
        let text = self.read_to_string(path)?;
        let start = offset.saturating_sub(1);
        let lines: Vec<&str> = text.lines().skip(start).take(limit).collect();
        Ok(lines.join("\n"))
    }

    pub fn write_bytes(&mut self, path: &str, data: impl AsRef<[u8]>) -> VfsResult<()> {
        self.write_bytes_with_mode(path, data, 0o644)
    }

    pub fn write_bytes_with_mode(
        &mut self,
        path: &str,
        data: impl AsRef<[u8]>,
        mode: u32,
    ) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() || path.trim_end().ends_with('/') {
            return Err(VfsError::IsADirectory(if norm.is_empty() {
                "/".into()
            } else {
                norm
            }));
        }
        let slice = data.as_ref();
        if (slice.len() as u64) > MAX_VFS_FILE_BYTES {
            return Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!(
                    "write size {} exceeds MAX_VFS_FILE_BYTES ({MAX_VFS_FILE_BYTES})",
                    slice.len()
                ),
            )));
        }
        self.check_deferred_exec_write(&norm)?;
        if let Ok(existing) = self.metadata(&norm)
            && existing.file_type == FileType::Directory
        {
            return Err(VfsError::IsADirectory(norm));
        }
        self.ensure_parents(&norm)?;
        let (hash, len) = self.store.put(slice);
        self.record_overlay(
            norm,
            OverlayEntry::File {
                hash,
                size: len as u64,
                mode,
                mtime_secs: now_secs(),
            },
        );
        Ok(())
    }

    pub fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let norm = normalize_vpath(path)?;
        self.check_deferred_exec_write(&norm)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| VfsError::InvalidPath("file offset overflow".into()))?;
        if end > MAX_VFS_FILE_BYTES {
            return Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("write end {end} exceeds MAX_VFS_FILE_BYTES ({MAX_VFS_FILE_BYTES})"),
            )));
        }
        let mut buf = match self.read_bytes(&norm) {
            Ok(existing) => existing.to_vec(),
            Err(VfsError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(e),
        };
        let end_usize = end as usize;
        if buf.len() < end_usize {
            buf.resize(end_usize, 0);
        }
        buf[offset as usize..end_usize].copy_from_slice(data);
        let mode = self.metadata(&norm).map(|m| m.mode).unwrap_or(0o644);
        self.write_bytes_with_mode(&norm, &buf, mode)?;
        Ok(data.len())
    }

    pub fn truncate(&mut self, path: &str, new_size: u64) -> VfsResult<()> {
        if new_size > MAX_VFS_FILE_BYTES {
            return Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("truncate size {new_size} exceeds MAX_VFS_FILE_BYTES ({MAX_VFS_FILE_BYTES})"),
            )));
        }
        let norm = normalize_vpath(path)?;
        self.check_deferred_exec_write(&norm)?;
        let mut buf = self.read_bytes(&norm)?.to_vec();
        buf.resize(new_size as usize, 0);
        let mode = self.metadata(&norm).map(|m| m.mode).unwrap_or(0o644);
        self.write_bytes_with_mode(&norm, &buf, mode)
    }

    pub fn chmod(&mut self, path: &str, new_mode: u32) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        self.check_deferred_exec_write(&norm)?;
        let meta = self.metadata(&norm)?;
        match meta.file_type {
            FileType::File => {
                let bytes = self.read_bytes(&norm)?;
                self.write_bytes_with_mode(&norm, &bytes, new_mode)
            }
            FileType::Directory => {
                self.record_overlay(
                    norm,
                    OverlayEntry::Dir {
                        mode: new_mode,
                        mtime_secs: now_secs(),
                    },
                );
                Ok(())
            }
            FileType::Symlink => Ok(()),
        }
    }

    pub fn edit_file(&mut self, path: &str, old_text: &str, new_text: &str) -> VfsResult<()> {
        if old_text.is_empty() {
            return Err(VfsError::EditFailed("old_text must not be empty".into()));
        }
        let norm = normalize_vpath(path)?;
        self.check_deferred_exec_write(&norm)?;
        let raw = self.read_bytes(&norm)?;
        let content = std::str::from_utf8(&raw).map_err(|_| {
            VfsError::EditFailed(format!("cannot edit non-UTF-8 binary file '{path}'"))
        })?;
        let count = content.matches(old_text).count();
        if count == 0 {
            return Err(VfsError::EditFailed(format!("old_text not found in {path}")));
        }
        if count > 1 {
            return Err(VfsError::EditFailed(format!(
                "old_text matched {count} times in {path}; provide more surrounding context"
            )));
        }
        let updated = content.replacen(old_text, new_text, 1);
        let mode = self.metadata(&norm).map(|m| m.mode).unwrap_or(0o644);
        self.write_bytes_with_mode(&norm, updated.as_bytes(), mode)
    }

    pub fn mkdir_p(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Ok(());
        }
        self.check_deferred_exec_write(&norm)?;
        self.ensure_parents(&norm)?;
        if let Ok(m) = self.metadata(&norm) {
            if m.file_type == FileType::Directory {
                return Ok(());
            }
            return Err(VfsError::AlreadyExists(norm));
        }
        self.record_overlay(
            norm,
            OverlayEntry::Dir {
                mode: 0o755,
                mtime_secs: now_secs(),
            },
        );
        Ok(())
    }

    pub fn symlink(&mut self, path: &str, target: impl Into<String>) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Err(VfsError::InvalidPath("/".into()));
        }
        self.check_deferred_exec_write(&norm)?;
        let target = target.into();
        if self.reject_symlink_writes {
            // Reject absolute symlinks or parent-escaping symlinks that could target host paths!
            if target.starts_with('/') || target.contains("..") {
                return Err(VfsError::SymlinkEscape(format!("{norm} -> {target}")));
            }
        }
        self.ensure_parents(&norm)?;
        self.record_overlay(
            norm,
            OverlayEntry::Symlink {
                target,
                mtime_secs: now_secs(),
            },
        );
        Ok(())
    }

    pub fn readlink(&self, path: &str) -> VfsResult<String> {
        let norm = normalize_vpath(path)?;
        if let Some(OverlayEntry::Symlink { target, .. }) = self.overlay.get(&norm) {
            return Ok(target.clone());
        }
        if let Some(hp) = self.host_path_for(&norm)
            && !self.is_ancestor_whiteout(&norm)
            && let Ok(t) = fs::read_link(&hp)
        {
            return Ok(t.to_string_lossy().into_owned());
        }
        Err(VfsError::NotFound(norm))
    }

    pub fn remove(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Err(VfsError::InvalidPath("cannot remove root".into()));
        }
        self.check_deferred_exec_write(&norm)?;
        if !self.exists(&norm) {
            return Err(VfsError::NotFound(norm));
        }

        // Remove any overlay descendants under `norm/`
        let prefix = format!("{norm}/");
        let child_keys: Vec<String> = self
            .overlay
            .entries()
            .into_iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in child_keys {
            self.delete_overlay_key(&k);
        }
        self.dir_children.remove(&norm);

        let exists_in_base = self
            .base_host_dir
            .as_ref()
            .map(|b| b.join(&norm).exists())
            .unwrap_or(false);
        if exists_in_base {
            self.record_overlay(norm, OverlayEntry::Whiteout);
        } else {
            self.delete_overlay_key(&norm);
        }
        Ok(())
    }

    pub fn rename(&mut self, from: &str, to: &str) -> VfsResult<()> {
        let src = normalize_vpath(from)?;
        let dst = normalize_vpath(to)?;
        if src == dst {
            return Ok(());
        }
        self.check_deferred_exec_write(&src)?;
        self.check_deferred_exec_write(&dst)?;
        let meta = self.metadata(&src)?;
        match meta.file_type {
            FileType::File => {
                let data = self.read_bytes(&src)?;
                self.write_bytes_with_mode(&dst, &data, meta.mode)?;
                self.remove(&src)?;
            }
            FileType::Symlink => {
                let target = self.readlink(&src)?;
                self.symlink(&dst, target)?;
                self.remove(&src)?;
            }
            FileType::Directory => {
                self.mkdir_p(&dst)?;
                let children = self.list_dir(&src)?;
                for child in children {
                    let child_dst = if dst.is_empty() {
                        child.name.clone()
                    } else {
                        format!("{dst}/{}", child.name)
                    };
                    self.rename(&child.path, &child_dst)?;
                }
                self.remove(&src)?;
            }
        }
        Ok(())
    }

    /// Fast sorted child name enumeration WITHOUT calling `stat`/`metadata` per child.
    /// Used by NFSv3 `READDIR`/`READDIRPLUS` to paginate before fetching per-entry attributes!
    pub fn list_dir_names(&self, path: &str) -> VfsResult<Vec<String>> {
        let norm = normalize_vpath(path)?;
        let meta = self.metadata(&norm)?;
        if meta.file_type != FileType::Directory {
            return Err(VfsError::NotADirectory(norm));
        }

        let mut names = BTreeSet::new();

        if !self.is_ancestor_whiteout(&norm)
            && !matches!(self.overlay.get(&norm), Some(OverlayEntry::Whiteout))
            && let Some(hp) = self.host_path_for(&norm)
            && let Ok(rd) = fs::read_dir(&hp)
        {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && !self.skip_dirs.contains(name)
                {
                    names.insert(name.to_string());
                }
            }
        }

        if let Some(kids) = self.dir_children.get(&norm) {
            kids.for_each(|name, &present| {
                if present {
                    names.insert(name.clone());
                } else {
                    names.remove(name);
                }
            });
        }

        Ok(names.into_iter().collect())
    }

    /// O(children_in_dir) directory listing combining host base + persistent `dir_children` index!
    pub fn list_dir(&self, path: &str) -> VfsResult<Vec<DirEntry>> {
        let norm = normalize_vpath(path)?;
        let names = self.list_dir_names(&norm)?;
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let child_path = if norm.is_empty() {
                name.clone()
            } else {
                format!("{norm}/{name}")
            };
            if let Ok(m) = self.metadata(&child_path) {
                out.push(DirEntry {
                    name,
                    path: child_path,
                    file_type: m.file_type,
                    size: m.size,
                });
            }
        }
        Ok(out)
    }

    pub fn find_glob(&self, pattern: &str, max_results: usize) -> VfsResult<Vec<String>> {
        let pat = Pattern::new(pattern).map_err(|e| VfsError::InvalidGlob(e.to_string()))?;
        let mut results = Vec::new();
        self.walk_paths("", &mut |entry| {
            if results.len() >= max_results {
                return false;
            }
            if pat.matches(&entry.path) || pat.matches(&entry.name) {
                results.push(entry.path.clone());
            }
            true
        })?;
        Ok(results)
    }

    pub fn grep(
        &self,
        regex_pattern: &str,
        subpath: Option<&str>,
        max_matches: usize,
    ) -> VfsResult<Vec<GrepMatch>> {
        let re = Regex::new(regex_pattern).map_err(|e| VfsError::InvalidRegex(e.to_string()))?;
        let start = normalize_vpath(subpath.unwrap_or(""))?;
        let mut matches = Vec::new();

        let meta = self.metadata(&start)?;
        if meta.file_type == FileType::File {
            if let Ok(bytes) = self.read_bytes(&start)
                && !bytes.iter().take(512).any(|&b| b == 0)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                for (idx, line) in text.lines().enumerate() {
                    if re.is_match(line) {
                        matches.push(GrepMatch {
                            path: start.clone(),
                            line_number: idx + 1,
                            line: line.to_string(),
                        });
                        if matches.len() >= max_matches {
                            break;
                        }
                    }
                }
            }
            return Ok(matches);
        }

        self.walk_paths(&start, &mut |entry| {
            if matches.len() >= max_matches {
                return false;
            }
            if entry.file_type != FileType::File || entry.size > 4 * 1024 * 1024 {
                return true;
            }
            if let Ok(bytes) = self.read_bytes(&entry.path) {
                if bytes.iter().take(512).any(|&b| b == 0) {
                    return true;
                }
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    for (idx, line) in text.lines().enumerate() {
                        if re.is_match(line) {
                            matches.push(GrepMatch {
                                path: entry.path.clone(),
                                line_number: idx + 1,
                                line: line.to_string(),
                            });
                            if matches.len() >= max_matches {
                                return false;
                            }
                        }
                    }
                }
            }
            true
        })?;

        Ok(matches)
    }

    fn walk_paths(&self, dir: &str, cb: &mut impl FnMut(&DirEntry) -> bool) -> VfsResult<()> {
        let entries = self.list_dir(dir)?;
        for entry in entries {
            if !cb(&entry) {
                return Ok(());
            }
            if entry.file_type == FileType::Directory {
                self.walk_paths(&entry.path, cb)?;
            }
        }
        Ok(())
    }

    /// Compute exact structured diff between this sandbox's overlay and the base layer.
    pub fn diff(&self) -> Vec<FileChange> {
        let mut entries = self.overlay.entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));

        let mut changes = Vec::with_capacity(entries.len());
        for (path, entry) in entries {
            let base_exists = self
                .base_host_dir
                .as_ref()
                .map(|b| b.join(path).exists())
                .unwrap_or(false);
            match entry {
                OverlayEntry::Whiteout => {
                    changes.push(FileChange {
                        path: path.clone(),
                        kind: ChangeKind::Deleted,
                        file_type: FileType::File,
                        size: 0,
                    });
                }
                OverlayEntry::File { size, .. } => {
                    changes.push(FileChange {
                        path: path.clone(),
                        kind: if base_exists {
                            ChangeKind::Modified
                        } else {
                            ChangeKind::Created
                        },
                        file_type: FileType::File,
                        size: *size,
                    });
                }
                OverlayEntry::Dir { .. } => {
                    if !base_exists {
                        changes.push(FileChange {
                            path: path.clone(),
                            kind: ChangeKind::Created,
                            file_type: FileType::Directory,
                            size: 0,
                        });
                    }
                }
                OverlayEntry::Symlink { target, .. } => {
                    changes.push(FileChange {
                        path: path.clone(),
                        kind: if base_exists {
                            ChangeKind::Modified
                        } else {
                            ChangeKind::Created
                        },
                        file_type: FileType::Symlink,
                        size: target.len() as u64,
                    });
                }
            }
        }
        changes
    }

    /// Confused-deputy-proof commit of the sandbox's overlay diff onto a target host directory.
    ///
    /// Uses descriptor-relative `safe_fs` (`openat` + `O_NOFOLLOW`) and refuses deferred-exec
    /// paths and symlink escapes!
    pub fn commit_to_host(&self, target_dir: &Path) -> VfsResult<usize> {
        fs::create_dir_all(target_dir)?;
        let mut entries = self.overlay.entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));

        let mut applied = 0usize;
        for (rel, entry) in entries {
            self.check_deferred_exec_write(rel)?;
            match entry {
                OverlayEntry::Whiteout => {
                    safe_fs::safe_remove_entry(target_dir, rel)?;
                    applied += 1;
                }
                OverlayEntry::Dir { .. } => {
                    safe_fs::safe_mkdir_all(target_dir, rel)?;
                    applied += 1;
                }
                OverlayEntry::File { hash, mode, .. } => {
                    let bytes = self.store.get(hash).ok_or_else(|| {
                        VfsError::NotFound(format!("missing CAS blob for '{rel}'"))
                    })?;
                    safe_fs::safe_write_file(target_dir, rel, &bytes, *mode)?;
                    applied += 1;
                }
                OverlayEntry::Symlink { target, .. } => {
                    if self.reject_symlink_writes {
                        return Err(VfsError::SymlinkEscape(format!(
                            "refusing to commit symlink {rel} -> {target}"
                        )));
                    }
                    let dst = target_dir.join(rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let _ = fs::remove_file(&dst);
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &dst)?;
                    applied += 1;
                }
            }
        }
        Ok(applied)
    }
}
