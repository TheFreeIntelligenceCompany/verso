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
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use verso_policy::is_deferred_exec_path;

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
        /// When `true`, masks all base-layer descendants beneath this directory
        /// (e.g., after `rm -rf d && mkdir d` or replacing a base file with a dir).
        opaque: bool,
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

/// Checks a commit-relative path with a policy predicate against every suffix of the
/// commit destination (see `commit_to_host_report`).
/// `(st_dev, st_ino)` of a host file.
type FileId = (u64, u64);

type UnderTails<'a> = dyn Fn(&str, fn(&str) -> bool) -> bool + 'a;

/// Result of [`VirtualFs::commit_to_host_report`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommitReport {
    /// Overlay entries written to the host (whiteouts, directories, files, symlinks).
    pub applied: usize,
    /// Symlinks left out of the commit, with the reason.
    pub skipped: Vec<SkippedCommitEntry>,
}

/// A symlink that `commit_to_host_report` did not write to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCommitEntry {
    pub path: String,
    pub target: String,
    pub reason: String,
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
/// Preserves significant leading/trailing spaces in POSIX filenames while rejecting
/// any path attempting to escape the sandbox root via `..` or NUL bytes.
pub fn normalize_vpath(raw: &str) -> VfsResult<String> {
    if raw.contains('\0') {
        return Err(VfsError::InvalidPath(raw.to_string()));
    }
    if raw.is_empty() || raw == "/" || raw == "." {
        return Ok(String::new());
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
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

fn canonicalize_with_missing_tail(p: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(p) {
        return Some(c);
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
            return Some(canon);
        }
        cur = parent;
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn normalize_policy_path_components(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = if let Some(after_q) = raw.strip_prefix("//?/") {
        if after_q
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("unc/"))
        {
            format!("//{}", &after_q[4..])
        } else {
            after_q.to_string()
        }
    } else if let Some(rest) = raw.strip_prefix("//./") {
        rest.to_string()
    } else {
        raw
    };

    let mut comps: Vec<String> = Vec::new();
    let (has_root, rest) = if let Some(unc) = stripped.strip_prefix("//") {
        comps.push("//".to_string());
        (true, unc)
    } else if let Some(tail) = stripped.strip_prefix('/') {
        comps.push("/".to_string());
        (true, tail)
    } else {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            comps.push(format!("{}:", (bytes[0] as char).to_ascii_lowercase()));
            (true, stripped[2..].trim_start_matches('/'))
        } else {
            (false, stripped.as_str())
        }
    };
    let min_len = usize::from(has_root);

    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if comps.len() > min_len {
                comps.pop();
            }
            continue;
        }
        let folded = seg.to_lowercase().replace('\u{017f}', "s");
        #[cfg(target_os = "windows")]
        let folded = {
            let without_ads = folded.split(':').next().unwrap_or(&folded);
            without_ads.trim_end_matches(['.', ' ']).to_string()
        };
        if !folded.is_empty() {
            comps.push(folded);
        }
    }
    comps
}

/// High-speed Persistent Copy-on-Write Virtual Filesystem.
///
/// Forking and snapshotting are strictly O(1) structural-sharing clones (~10 ns).
/// First divergent writes copy only O(log₁₆ N) nodes along the trie path.
#[derive(Debug, Clone)]
pub struct VirtualFs {
    base_host_dir: Option<PathBuf>,
    skip_dirs: Arc<BTreeSet<String>>,
    deny_paths: Arc<Vec<PathBuf>>,
    store: Arc<BlobStore>,
    overlay: PersistentMap<String, OverlayEntry>,
    /// Persistent directory -> (child_name -> is_present) index for O(dir_entries) `list_dir`.
    dir_children: PersistentMap<String, PersistentMap<String, bool>>,
    /// Persistent snapshot catalog (also O(1) cloned on fork!).
    snapshots: PersistentMap<String, VfsSnapshot>,
    allow_deferred_exec_paths: bool,
    reject_symlink_writes: bool,
    /// Host paths an absolute symlink target may point into (read-only grants).
    absolute_symlink_roots: Arc<Vec<PathBuf>>,
    /// Symlinks dropped while loading a checkpoint because they no longer pass the check.
    quarantined_symlinks: Arc<Vec<SkippedCommitEntry>>,
}

impl VirtualFs {
    /// Create a pure in-memory empty virtual filesystem.
    pub fn empty(store: Arc<BlobStore>) -> Self {
        Self {
            base_host_dir: None,
            skip_dirs: Arc::new(BTreeSet::new()),
            deny_paths: Arc::new(Vec::new()),
            store,
            overlay: PersistentMap::new(),
            dir_children: PersistentMap::new(),
            snapshots: PersistentMap::new(),
            allow_deferred_exec_paths: false,
            reject_symlink_writes: true,
            absolute_symlink_roots: Arc::new(Vec::new()),
            quarantined_symlinks: Arc::new(Vec::new()),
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
            deny_paths: Arc::new(Vec::new()),
            store,
            overlay: PersistentMap::new(),
            dir_children: PersistentMap::new(),
            snapshots: PersistentMap::new(),
            allow_deferred_exec_paths: false,
            reject_symlink_writes: true,
            absolute_symlink_roots: Arc::new(Vec::new()),
            quarantined_symlinks: Arc::new(Vec::new()),
        })
    }

    pub fn set_security_flags(&mut self, allow_deferred_exec: bool, reject_symlink_writes: bool) {
        self.allow_deferred_exec_paths = allow_deferred_exec;
        self.reject_symlink_writes = reject_symlink_writes;
    }

    /// Symlinks that `load_checkpoint_from_dir` dropped (replaced by a whiteout) because
    /// they no longer pass [`VirtualFs::check_symlink_target`], e.g. an absolute link whose
    /// read-only grant was stripped on resume. Snapshot entries name the snapshot in `reason`.
    pub fn quarantined_symlinks(&self) -> &[SkippedCommitEntry] {
        &self.quarantined_symlinks
    }

    /// Set the read-only host paths an in-sandbox absolute symlink may point into
    /// (e.g. `/opt/homebrew` so a venv can link to its interpreter). Empty by default.
    /// Absolute links are never written to the host by `commit_to_host`.
    pub fn set_absolute_symlink_roots(&mut self, roots: Vec<PathBuf>) {
        self.absolute_symlink_roots = Arc::new(roots);
    }

    /// Check whether a symlink `norm -> target` may be recorded under the current policy:
    /// relative targets must resolve inside the root
    /// ([`safe_fs::relative_symlink_stays_inside`]); absolute targets must be free of
    /// `.`/`..` components, lie under (or equal) an absolute-symlink root, and not touch
    /// `deny_paths`. Independently of `reject_symlink_writes`, a link may never sit at a
    /// deferred-exec path or a directory that would contain one (e.g. `.vscode`), unless
    /// `allow_deferred_exec_paths` is set.
    pub fn check_symlink_target(&self, norm: &str, target: &str) -> VfsResult<()> {
        if target.contains('\0') {
            return Err(VfsError::InvalidPath(format!("{norm} -> <NUL>")));
        }
        if !self.allow_deferred_exec_paths && verso_policy::is_deferred_exec_path_or_ancestor(norm)
        {
            return Err(VfsError::DeferredExecBlocked(format!(
                "symlink at protected path or its parent: {norm}"
            )));
        }
        if !self.reject_symlink_writes {
            return Ok(());
        }
        let ok = if target.starts_with('/') {
            let t = Path::new(target);
            t.components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
                && !target.split('/').any(|s| s == "." || s == "..")
                && self
                    .absolute_symlink_roots
                    .iter()
                    .any(|root| root.is_absolute() && t.starts_with(root))
                && !self.deny_paths.iter().any(|deny| {
                    Self::path_starts_with_policy(t, deny) || Self::path_starts_with_policy(deny, t)
                })
        } else {
            safe_fs::relative_symlink_stays_inside(norm, target)
        };
        if ok {
            Ok(())
        } else {
            Err(VfsError::SymlinkEscape(format!("{norm} -> {target}")))
        }
    }

    /// Returns `true` if deferred host-execution paths (e.g. `.git/hooks`, `.bashrc`) are permitted.
    pub fn allows_deferred_exec_paths(&self) -> bool {
        self.allow_deferred_exec_paths
    }

    /// Returns `true` if this sandbox's overlay currently contains any `OverlayEntry::Whiteout`.
    pub fn has_whiteouts(&self) -> bool {
        let mut found = false;
        self.overlay.for_each(|_, entry| {
            if matches!(entry, OverlayEntry::Whiteout) {
                found = true;
            }
        });
        found
    }

    /// Enforce host-level `deny_paths` (e.g. `~/.ssh`, `~/.aws`) on the read-only VFS base layer
    /// so mounting `--dir ~` can NEVER expose or mutate denied sensitive host directories — even
    /// when a denied leaf does not exist yet or traverses a symlinked parent like `/var` -> `/private/var`!
    pub fn set_deny_paths(&mut self, paths: Vec<PathBuf>) {
        let mut expanded = Vec::with_capacity(paths.len() * 2);
        for p in paths {
            if let Some(canon) = canonicalize_with_missing_tail(&p)
                && canon != p
            {
                expanded.push(canon);
            }
            expanded.push(p);
        }
        self.deny_paths = Arc::new(expanded);
    }

    pub fn deny_paths(&self) -> &[PathBuf] {
        &self.deny_paths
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
        if !norm.is_empty() && self.is_denied_mutation_path(norm) {
            return Err(VfsError::DeferredExecBlocked(format!(
                "mutation of denied host path blocked by policy: {norm}"
            )));
        }
        Ok(())
    }

    fn record_overlay(&mut self, norm: String, entry: OverlayEntry) {
        let present = !matches!(entry, OverlayEntry::Whiteout);
        if let Some((parent, child)) = split_parent_child(&norm) {
            let mut kids = self.dir_children.get(parent).cloned().unwrap_or_default();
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

    /// Returns `true` if any strict ancestor of `norm` masks base-layer entries
    /// (whiteout, opaque recreated directory, or replaced by a non-directory file/symlink).
    fn is_masked_in_base(&self, norm: &str) -> bool {
        let mut cur = norm;
        while let Some(p) = parent_vpath(cur) {
            if p.is_empty() {
                break;
            }
            if matches!(
                self.overlay.get(p),
                Some(
                    OverlayEntry::Whiteout
                        | OverlayEntry::Dir { opaque: true, .. }
                        | OverlayEntry::File { .. }
                        | OverlayEntry::Symlink { .. }
                )
            ) {
                return true;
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

    pub(crate) fn path_starts_with_policy(path: &Path, prefix: &Path) -> bool {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            if path.starts_with(prefix) {
                return true;
            }
            let p_comps = normalize_policy_path_components(path);
            let pre_comps = normalize_policy_path_components(prefix);
            !pre_comps.is_empty()
                && p_comps.len() >= pre_comps.len()
                && p_comps[..pre_comps.len()] == pre_comps[..]
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            path.starts_with(prefix)
        }
    }

    /// Returns `true` if `norm` resolves inside any host `deny_paths` entry (e.g. `~/.ssh`).
    fn is_denied_base_path(&self, norm: &str) -> bool {
        if self.deny_paths.is_empty() {
            return false;
        }
        let Some(hp) = self.host_path_for(norm) else {
            return false;
        };
        self.deny_paths
            .iter()
            .any(|deny| Self::path_starts_with_policy(&hp, deny))
    }

    /// Returns `true` if mutating `norm` would write inside OR remove an ancestor of a denied host path.
    fn is_denied_mutation_path(&self, norm: &str) -> bool {
        if self.deny_paths.is_empty() {
            return false;
        }
        let Some(hp) = self.host_path_for(norm) else {
            return false;
        };
        self.deny_paths.iter().any(|deny| {
            Self::path_starts_with_policy(&hp, deny) || Self::path_starts_with_policy(deny, &hp)
        })
    }

    /// On case-insensitive host filesystems (macOS APFS), verify that `base.join(norm)`
    /// matches `norm` with **exact case** so `VirtualFs` remains strictly POSIX case-sensitive
    /// (preventing `mv mydir MYDIR` from falsely seeing `MYDIR` as an existing directory!).
    fn base_exact_case_matches(&self, norm: &str) -> bool {
        #[cfg(target_os = "macos")]
        {
            use std::ffi::{CStr, CString};
            use std::os::unix::ffi::OsStrExt;

            if norm.is_empty() {
                return true;
            }
            let Some(ref base) = self.base_host_dir else {
                return false;
            };
            let hp = base.join(norm);
            let Ok(cpath) = CString::new(hp.as_os_str().as_bytes()) else {
                return false;
            };
            // `O_EVTONLY | O_SYMLINK` never blocks on FIFOs and succeeds even on `chmod 000`
            // entries while still supporting `fcntl(F_GETPATH)` on macOS!
            let fd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_EVTONLY | libc::O_SYMLINK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return false;
            }
            let mut buf = [0u8; libc::PATH_MAX as usize];
            let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
            unsafe { libc::close(fd) };
            if rc < 0 {
                return false;
            }
            let Ok(real_cstr) = CStr::from_bytes_until_nul(&buf) else {
                return false;
            };
            let real_bytes = real_cstr.to_bytes();
            let base_bytes = base.as_os_str().as_bytes();
            let rest = match real_bytes.strip_prefix(base_bytes) {
                Some(r) => r.strip_prefix(b"/").unwrap_or(r),
                None => return false,
            };
            rest == norm.as_bytes()
        }
        #[cfg(windows)]
        {
            if norm.is_empty() {
                return true;
            }
            let Some(ref base) = self.base_host_dir else {
                return false;
            };
            let mut cur = base.clone();
            for seg in norm.split('/') {
                let Ok(rd) = fs::read_dir(&cur) else {
                    return false;
                };
                let mut found_exact = false;
                for entry in rd.flatten() {
                    if entry.file_name().to_str() == Some(seg) {
                        found_exact = true;
                        break;
                    }
                }
                if !found_exact {
                    return false;
                }
                cur.push(seg);
            }
            true
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = norm;
            true
        }
    }

    /// Returns `true` if ANY strict ancestor of `norm` in the host base directory is a symlink,
    /// preventing base `metadata`/`read_dir` from traversing outside the workspace via symlinks!
    fn base_has_intermediate_symlink(&self, norm: &str) -> bool {
        let Some(ref base) = self.base_host_dir else {
            return false;
        };
        if norm.is_empty() {
            return false;
        }
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() <= 1 {
            return false;
        }
        let mut cur = base.clone();
        for seg in &parts[..parts.len() - 1] {
            cur.push(seg);
            if let Ok(m) = fs::symlink_metadata(&cur)
                && m.file_type().is_symlink()
            {
                return true;
            }
        }
        false
    }

    fn ensure_parents(&mut self, norm: &str) -> VfsResult<()> {
        const MAX_VFS_DEPTH: usize = 128;
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() > MAX_VFS_DEPTH {
            return Err(VfsError::InvalidPath(format!(
                "path nesting exceeds {MAX_VFS_DEPTH} levels"
            )));
        }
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
                    let was_whiteout =
                        matches!(self.overlay.get(&prefix), Some(OverlayEntry::Whiteout));
                    let opaque = was_whiteout || self.is_masked_in_base(&prefix);
                    self.record_overlay(
                        prefix.clone(),
                        OverlayEntry::Dir {
                            mode: 0o755,
                            mtime_secs: now,
                            opaque,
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
                OverlayEntry::Dir {
                    mode, mtime_secs, ..
                } => Ok(VfsMetadata {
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
        if self.is_masked_in_base(&norm)
            || self.is_skipped_base_path(&norm)
            || self.is_denied_base_path(&norm)
            || self.base_has_intermediate_symlink(&norm)
        {
            return Err(VfsError::NotFound(norm));
        }
        if let Some(hp) = self.host_path_for(&norm)
            && self.base_exact_case_matches(&norm)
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
            let mode = if ft == FileType::Directory {
                0o755
            } else {
                0o644
            };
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
                OverlayEntry::File { hash, .. } => {
                    self.store.get(hash).ok_or(VfsError::NotFound(norm))
                }
                OverlayEntry::Dir { .. } => Err(VfsError::IsADirectory(norm)),
                OverlayEntry::Symlink { target, .. } => {
                    let resolved = if target.starts_with('/') {
                        target.clone()
                    } else if let Some(parent) = parent_vpath(&norm)
                        && !parent.is_empty()
                    {
                        format!("{parent}/{target}")
                    } else {
                        target.clone()
                    };
                    self.read_bytes_depth(&resolved, depth + 1)
                }
                OverlayEntry::Whiteout => Err(VfsError::NotFound(norm)),
            };
        }
        if self.is_masked_in_base(&norm)
            || self.is_skipped_base_path(&norm)
            || self.is_denied_base_path(&norm)
            || self.base_has_intermediate_symlink(&norm)
        {
            return Err(VfsError::NotFound(norm));
        }
        if let Some(ref base) = self.base_host_dir {
            if !self.base_exact_case_matches(&norm) {
                return Err(VfsError::NotFound(norm));
            }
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
        let mode = normalize_vpath(path)
            .ok()
            .and_then(|n| self.metadata(&n).ok())
            .filter(|m| m.file_type == FileType::File)
            .map(|m| m.mode)
            .unwrap_or(0o644);
        self.write_bytes_with_mode(path, data, mode)
    }

    pub fn write_bytes_with_mode(
        &mut self,
        path: &str,
        data: impl AsRef<[u8]>,
        mode: u32,
    ) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() || path.ends_with('/') {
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
                format!(
                    "truncate size {new_size} exceeds MAX_VFS_FILE_BYTES ({MAX_VFS_FILE_BYTES})"
                ),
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
                let opaque = matches!(
                    self.overlay.get(&norm),
                    Some(OverlayEntry::Dir { opaque: true, .. })
                );
                self.record_overlay(
                    norm,
                    OverlayEntry::Dir {
                        mode: new_mode,
                        mtime_secs: now_secs(),
                        opaque,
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
            return Err(VfsError::EditFailed(format!(
                "old_text not found in {path}"
            )));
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
        let was_whiteout = matches!(self.overlay.get(&norm), Some(OverlayEntry::Whiteout));
        let opaque = was_whiteout || self.is_masked_in_base(&norm);
        self.record_overlay(
            norm,
            OverlayEntry::Dir {
                mode: 0o755,
                mtime_secs: now_secs(),
                opaque,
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
        if let Ok(existing) = self.metadata(&norm)
            && existing.file_type == FileType::Directory
        {
            return Err(VfsError::IsADirectory(norm));
        }
        let target = target.into();
        self.check_symlink_target(&norm, &target)?;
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
            && !self.is_masked_in_base(&norm)
            && !self.is_denied_base_path(&norm)
            && !self.base_has_intermediate_symlink(&norm)
            && self.base_exact_case_matches(&norm)
            && let Ok(t) = fs::read_link(&hp)
        {
            return Ok(t.to_string_lossy().into_owned());
        }
        Err(VfsError::NotFound(norm))
    }

    fn check_remove_subtree_allowed(&self, dir: &str) -> VfsResult<()> {
        if self.allow_deferred_exec_paths && self.deny_paths.is_empty() {
            return Ok(());
        }
        let mut stack = vec![dir.to_string()];
        while let Some(cur) = stack.pop() {
            for child in self.list_dir(&cur)? {
                self.check_deferred_exec_write(&child.path)?;
                if child.file_type == FileType::Directory {
                    stack.push(child.path);
                }
            }
        }
        Ok(())
    }

    fn base_visible_metadata(&self, norm: &str) -> Option<fs::Metadata> {
        let b = self.base_host_dir.as_ref()?;
        if self.is_masked_in_base(norm)
            || self.is_skipped_base_path(norm)
            || self.is_denied_base_path(norm)
            || self.base_has_intermediate_symlink(norm)
            || !self.base_exact_case_matches(norm)
        {
            return None;
        }
        fs::symlink_metadata(b.join(norm)).ok()
    }

    pub fn remove(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_vpath(path)?;
        if norm.is_empty() {
            return Err(VfsError::InvalidPath("cannot remove root".into()));
        }
        self.check_deferred_exec_write(&norm)?;
        let meta = self.metadata(&norm)?;
        if meta.file_type == FileType::Directory {
            self.check_remove_subtree_allowed(&norm)?;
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

        let exists_in_base = self.base_visible_metadata(&norm).is_some();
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
        if src.is_empty() || dst.is_empty() {
            return Err(VfsError::InvalidPath("cannot rename root".into()));
        }
        if src == dst {
            return Ok(());
        }
        // Prevent infinite recursion / stack overflow (`rename("a", "a/b")`)!
        if dst.starts_with(&format!("{src}/")) {
            return Err(VfsError::InvalidPath(format!(
                "cannot rename '{src}' into its own descendant '{dst}'"
            )));
        }
        self.check_deferred_exec_write(&src)?;
        self.check_deferred_exec_write(&dst)?;
        let meta = self.metadata(&src)?;
        // O(1) persistent HAMT snapshot so any mid-way error rolls back atomically!
        let saved_overlay = self.overlay.clone();
        let saved_children = self.dir_children.clone();
        let res = match meta.file_type {
            FileType::File => {
                if let Ok(dm) = self.metadata(&dst)
                    && dm.file_type == FileType::Directory
                {
                    Err(VfsError::IsADirectory(dst))
                } else {
                    self.read_bytes(&src)
                        .and_then(|data| self.write_bytes_with_mode(&dst, &data, meta.mode))
                        .and_then(|()| self.remove(&src))
                }
            }
            FileType::Symlink => {
                if let Ok(dm) = self.metadata(&dst)
                    && dm.file_type == FileType::Directory
                {
                    Err(VfsError::IsADirectory(dst))
                } else {
                    self.readlink(&src)
                        .and_then(|target| self.symlink(&dst, target))
                        .and_then(|()| self.remove(&src))
                }
            }
            FileType::Directory => (|| -> VfsResult<()> {
                if let Ok(dm) = self.metadata(&dst) {
                    if dm.file_type != FileType::Directory {
                        return Err(VfsError::NotADirectory(dst.clone()));
                    }
                    if !self.list_dir_names(&dst)?.is_empty() {
                        return Err(VfsError::NotEmpty(dst.clone()));
                    }
                }
                // Pre-check all descendant paths iteratively BEFORE mutating `dst`.
                self.check_rename_subtree_allowed(&src, &dst)?;
                self.mkdir_p(&dst)?;
                let _ = self.chmod(&dst, meta.mode);
                // Iterative BFS/stack move (immune to deep-directory stack overflow).
                let mut stack = vec![(src.clone(), dst.clone())];
                while let Some((cur_src, cur_dst)) = stack.pop() {
                    for child in self.list_dir(&cur_src)? {
                        let child_dst = format!("{cur_dst}/{}", child.name);
                        match child.file_type {
                            FileType::Directory => {
                                let cm = self.metadata(&child.path)?;
                                self.mkdir_p(&child_dst)?;
                                let _ = self.chmod(&child_dst, cm.mode);
                                stack.push((child.path, child_dst));
                            }
                            FileType::File => {
                                let cm = self.metadata(&child.path)?;
                                let data = self.read_bytes(&child.path)?;
                                self.write_bytes_with_mode(&child_dst, &data, cm.mode)?;
                            }
                            FileType::Symlink => {
                                let target = self.readlink(&child.path)?;
                                self.symlink(&child_dst, target)?;
                            }
                        }
                    }
                }
                self.remove(&src)?;
                Ok(())
            })(),
        };
        if res.is_err() {
            self.overlay = saved_overlay;
            self.dir_children = saved_children;
        }
        res
    }

    fn check_rename_subtree_allowed(&self, src_dir: &str, dst_dir: &str) -> VfsResult<()> {
        let mut stack = vec![(src_dir.to_string(), dst_dir.to_string())];
        while let Some((sdir, ddir)) = stack.pop() {
            for child in self.list_dir(&sdir)? {
                let child_dst = if ddir.is_empty() {
                    child.name.clone()
                } else {
                    format!("{ddir}/{}", child.name)
                };
                self.check_deferred_exec_write(&child.path)?;
                self.check_deferred_exec_write(&child_dst)?;
                if child.file_type == FileType::Directory {
                    stack.push((child.path, child_dst));
                }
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

        if !self.is_masked_in_base(&norm)
            && !self.is_denied_base_path(&norm)
            && !self.base_has_intermediate_symlink(&norm)
            && !matches!(
                self.overlay.get(&norm),
                Some(OverlayEntry::Whiteout | OverlayEntry::Dir { opaque: true, .. })
            )
            && let Some(hp) = self.host_path_for(&norm)
            && self.base_exact_case_matches(&norm)
            && fs::symlink_metadata(&hp)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            && let Ok(rd) = fs::read_dir(&hp)
        {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && !self.skip_dirs.contains(name)
                {
                    let child_rel = if norm.is_empty() {
                        name.to_string()
                    } else {
                        format!("{norm}/{name}")
                    };
                    if !self.is_denied_base_path(&child_rel) {
                        names.insert(name.to_string());
                    }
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
        let re = regex::RegexBuilder::new(regex_pattern)
            .size_limit(2 * 1024 * 1024)
            .dfa_size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|e| VfsError::InvalidRegex(e.to_string()))?;
        let start = normalize_vpath(subpath.unwrap_or(""))?;
        let mut matches = Vec::new();
        if max_matches == 0 {
            return Ok(matches);
        }

        let meta = self.metadata(&start)?;
        if meta.file_type == FileType::File {
            if meta.size <= 4 * 1024 * 1024
                && let Ok(bytes) = self.read_bytes(&start)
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

    /// Iterative pre-order walk with true early-stop propagation (immune to stack overflow!).
    fn walk_paths(&self, dir: &str, cb: &mut impl FnMut(&DirEntry) -> bool) -> VfsResult<()> {
        let mut stack = vec![dir.to_string()];
        while let Some(cur) = stack.pop() {
            let entries = self.list_dir(&cur)?;
            let mut subdirs = Vec::new();
            for entry in entries {
                if !cb(&entry) {
                    return Ok(());
                }
                if entry.file_type == FileType::Directory {
                    subdirs.push(entry.path);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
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
            let base_meta = self.base_visible_metadata(path);
            let base_exists = base_meta.is_some();
            match entry {
                OverlayEntry::Whiteout => {
                    let ft = match base_meta {
                        Some(ref m) if m.is_dir() => FileType::Directory,
                        Some(ref m) if m.file_type().is_symlink() => FileType::Symlink,
                        _ => FileType::File,
                    };
                    changes.push(FileChange {
                        path: path.clone(),
                        kind: ChangeKind::Deleted,
                        file_type: ft,
                        size: 0,
                    });
                }
                OverlayEntry::File { size, .. } => {
                    let was_file = base_meta.as_ref().is_some_and(|m| m.is_file());
                    changes.push(FileChange {
                        path: path.clone(),
                        kind: if was_file {
                            ChangeKind::Modified
                        } else {
                            ChangeKind::Created
                        },
                        file_type: FileType::File,
                        size: *size,
                    });
                }
                OverlayEntry::Dir { opaque, .. } => {
                    let was_dir = base_meta.as_ref().is_some_and(|m| m.is_dir());
                    if !was_dir || *opaque {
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
    /// Returns the number of applied entries; see [`VirtualFs::commit_to_host_report`].
    pub fn commit_to_host(&self, target_dir: &Path) -> VfsResult<usize> {
        Ok(self.commit_to_host_report(target_dir)?.applied)
    }

    /// Confused-deputy-proof commit of the sandbox's overlay diff onto a target host directory.
    ///
    /// Uses descriptor-relative `safe_fs` (`openat` + `O_NOFOLLOW`) and refuses deferred-exec
    /// paths. Relative symlinks that resolve inside `target_dir` are re-checked on the host and
    /// created with `symlinkat` under an `O_NOFOLLOW` parent; every other symlink (absolute,
    /// escaping, or failing to create) is left out and listed in [`CommitReport::skipped`]
    /// instead of failing the whole commit.
    pub fn commit_to_host_report(&self, target_dir: &Path) -> VfsResult<CommitReport> {
        let mut entries = self.overlay.entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));

        // Resolve links in the parent chain of `target_dir` (so an earlier committed link such
        // as `repo/alias -> .git` cannot hide where we write) but never follow the final
        // component (`open_root_dir` refuses a symlinked root). Every later step uses `root`.
        let root: PathBuf = match (target_dir.parent(), target_dir.file_name()) {
            (Some(p), Some(name)) if !p.as_os_str().is_empty() => fs::canonicalize(p)
                .map(|c| c.join(name))
                .unwrap_or_else(|_| target_dir.to_path_buf()),
            _ => target_dir.to_path_buf(),
        };
        let supplied = target_dir;
        let target_dir = root.as_path();
        let canon_target =
            canonicalize_with_missing_tail(target_dir).unwrap_or_else(|| target_dir.to_path_buf());
        // Every suffix of the destination path, in both the supplied and the resolved
        // spelling, so a protected directory used as the commit root (e.g. `repo/.git/hooks`,
        // even when `.git` links elsewhere) is caught: `.git/hooks` + `/pre-commit`.
        let mut tails: Vec<String> = Vec::new();
        for p in [supplied, canon_target.as_path()] {
            let comps: Vec<String> = p
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            for i in 0..=comps.len() {
                let t = comps[i..].join("/");
                if !tails.contains(&t) {
                    tails.push(t);
                }
            }
        }
        let under_tails = |rel: &str, check: fn(&str) -> bool| -> bool {
            !self.allow_deferred_exec_paths
                && tails.iter().any(|t| {
                    let full = match (t.is_empty(), rel.is_empty()) {
                        (true, _) => rel.to_string(),
                        (false, true) => t.clone(),
                        (false, false) => format!("{t}/{rel}"),
                    };
                    !full.is_empty() && check(&full)
                })
        };
        let (denied_ids, denied_ancestor_ids) = self.denied_host_ids();
        #[cfg(not(unix))]
        let _ = &denied_ancestor_ids;
        if !self.deny_paths.is_empty()
            && self
                .deny_paths
                .iter()
                .any(|deny| Self::path_starts_with_policy(&canon_target, deny))
        {
            return Err(VfsError::DeferredExecBlocked(format!(
                "commit target directory overlaps denied host path: {}",
                target_dir.display()
            )));
        }

        // Pre-validate policy rules, `deny_paths` overlap against `canon_target`, and CAS blob
        // availability over ALL overlay entries BEFORE mutating `target_dir` so policy rejections
        // never leave half-committed host state!
        for (rel, entry) in &entries {
            self.check_deferred_exec_write(rel)?;
            if under_tails(rel, is_deferred_exec_path) {
                return Err(VfsError::DeferredExecBlocked(format!(
                    "commit destination is a protected path: {}/{rel}",
                    canon_target.display()
                )));
            }
            // Compare by file identity too, so a spelling the filesystem treats as equal
            // (APFS Unicode normalization) cannot reach a denied file.
            // Checks every existing ancestor and the leaf, and also refuses a leaf that is an
            // ancestor of a denied path (a whiteout or opaque dir would delete it recursively).
            #[cfg(unix)]
            if !denied_ids.is_empty() {
                let (ids, reached_leaf) = safe_fs::existing_component_ids(target_dir, rel)?;
                if ids.iter().any(|id| denied_ids.contains(id))
                    || (reached_leaf
                        && ids
                            .last()
                            .is_some_and(|id| denied_ancestor_ids.contains(id)))
                {
                    return Err(VfsError::DeferredExecBlocked(format!(
                        "commit target is or contains a denied host path: {rel}"
                    )));
                }
            }
            if !self.deny_paths.is_empty() {
                let mut target_host = canon_target.clone();
                for seg in rel.split('/').filter(|s| !s.is_empty()) {
                    target_host.push(seg);
                }
                if self.deny_paths.iter().any(|deny| {
                    Self::path_starts_with_policy(&target_host, deny)
                        || Self::path_starts_with_policy(deny, &target_host)
                }) {
                    return Err(VfsError::DeferredExecBlocked(format!(
                        "commit target overlaps denied host path: {rel}"
                    )));
                }
            }
            if let OverlayEntry::File { hash, .. } = entry
                && self.store.get(hash).is_none()
            {
                return Err(VfsError::NotFound(format!("missing CAS blob for '{rel}'")));
            }
        }

        // Validate `target_dir` is a real directory (not a symlink/reparse point!) via `safe_fs` before mutating.
        #[cfg(unix)]
        let _root_check = safe_fs::open_root_dir(target_dir)?;
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(target_dir) {
                Ok(meta) => {
                    if safe_fs::is_symlink_or_reparse(&meta) {
                        return Err(VfsError::SymlinkEscape(target_dir.display().to_string()));
                    }
                    if !meta.is_dir() {
                        return Err(VfsError::NotADirectory(target_dir.display().to_string()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(target_dir)?;
                }
                Err(e) => return Err(VfsError::Io(e)),
            }
        }

        // Apply in 3 safe phases:
        // 1) Whiteouts FIRST (fixes case-only renames like `readme.md` -> `README.md` on APFS!)
        // 2) Directories (including `opaque` replacements, shortest-first)
        // 3) Regular files & symlinks
        let mut applied = 0usize;
        let mut skipped = Vec::new();
        for (rel, entry) in &entries {
            if matches!(entry, OverlayEntry::Whiteout) {
                safe_fs::safe_remove_entry(target_dir, rel)?;
                applied += 1;
            }
        }
        for (rel, entry) in &entries {
            if let OverlayEntry::Dir { opaque, .. } = entry {
                if *opaque {
                    safe_fs::safe_remove_entry(target_dir, rel)?;
                }
                safe_fs::safe_mkdir_all(target_dir, rel)?;
                applied += 1;
            }
        }
        for (rel, entry) in &entries {
            if let OverlayEntry::File { hash, mode, .. } = entry {
                let bytes = self
                    .store
                    .get(hash)
                    .ok_or_else(|| VfsError::NotFound(format!("missing CAS blob for '{rel}'")))?;
                safe_fs::safe_write_file(target_dir, rel, &bytes, *mode)?;
                applied += 1;
            }
        }
        // Symlinks last, each checked against the final tree right before it is created.
        for (rel, entry) in entries {
            match entry {
                OverlayEntry::Whiteout | OverlayEntry::Dir { .. } | OverlayEntry::File { .. } => {}
                OverlayEntry::Symlink { target, .. } => {
                    let res = self
                        .check_link_on_host(
                            target_dir,
                            &canon_target,
                            &under_tails,
                            &denied_ids,
                            rel,
                            target,
                        )
                        .and_then(|()| safe_fs::safe_symlink(target_dir, rel, target));
                    match res {
                        Ok(()) => applied += 1,
                        Err(e) => skipped.push(SkippedCommitEntry {
                            path: rel.clone(),
                            target: target.clone(),
                            reason: match e {
                                VfsError::SymlinkEscape(detail) => format!(
                                    "symlink target must be relative and reach its destination only through real directories inside the target directory ({detail})"
                                ),
                                VfsError::DeferredExecBlocked(msg) => msg,
                                other => other.to_string(),
                            },
                        }),
                    }
                }
            }
        }
        Ok(CommitReport { applied, skipped })
    }

    /// `(st_dev, st_ino)` of every existing `deny_paths` entry (and what it links to), and of
    /// every existing ancestor directory of a denied path.
    fn denied_host_ids(&self) -> (Vec<FileId>, Vec<FileId>) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (mut ids, mut ancestors) = (Vec::new(), Vec::new());
            for d in self.deny_paths.iter() {
                for m in [fs::symlink_metadata(d), fs::metadata(d)]
                    .into_iter()
                    .flatten()
                {
                    ids.push((m.dev(), m.ino()));
                }
                for a in d.ancestors().skip(1) {
                    if let Ok(m) = fs::symlink_metadata(a) {
                        ancestors.push((m.dev(), m.ino()));
                    }
                }
            }
            (ids, ancestors)
        }
        #[cfg(not(unix))]
        {
            (Vec::new(), Vec::new())
        }
    }

    /// Host-side check before a symlink is published by `commit_to_host_report`: the link
    /// may not sit at a protected path or a parent of one, its target must pass
    /// [`safe_fs::check_link_target_on_host`] (relative, inside `root`, reached only through
    /// existing real directories, no symlink on the path), and no checked path may be
    /// protected or lie inside a denied path (by name or by file identity).
    fn check_link_on_host(
        &self,
        root: &Path,
        canon_root: &Path,
        under_tails: &UnderTails<'_>,
        denied_ids: &[(u64, u64)],
        rel: &str,
        target: &str,
    ) -> VfsResult<()> {
        if under_tails(rel, verso_policy::is_deferred_exec_path_or_ancestor) {
            return Err(VfsError::DeferredExecBlocked(
                "symlink path is a protected path or contains one".into(),
            ));
        }
        #[cfg(unix)]
        {
            for (p, id) in safe_fs::check_link_target_on_host(root, rel, target)? {
                let mut host = canon_root.to_path_buf();
                for seg in p.split('/').filter(|s| !s.is_empty()) {
                    host.push(seg);
                }
                if under_tails(&p, is_deferred_exec_path)
                    || id.is_some_and(|id| denied_ids.contains(&id))
                    || self
                        .deny_paths
                        .iter()
                        .any(|deny| Self::path_starts_with_policy(&host, deny))
                {
                    return Err(VfsError::DeferredExecBlocked(
                        "symlink target passes through or lands on a protected or denied path"
                            .into(),
                    ));
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (root, canon_root, denied_ids, target);
            Err(VfsError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "symlink creation requires unix",
            )))
        }
    }

    /// Persist this `VirtualFs` (live CoW overlay + all snapshots + content-addressed blobs)
    /// atomically to `dir` so an in-flight multi-turn sandbox survives daemon/host restarts.
    pub fn save_checkpoint_to_dir(&self, dir: &Path) -> VfsResult<VfsCheckpointManifest> {
        let mut live_entries: Vec<(String, VfsCheckpointEntry)> = Vec::new();
        let mut needed_blobs: BTreeSet<BlobHash> = BTreeSet::new();

        self.overlay.for_each(|path, entry| {
            if let OverlayEntry::File { hash, .. } = entry {
                needed_blobs.insert(*hash);
            }
            live_entries.push((path.clone(), VfsCheckpointEntry::from_overlay(entry)));
        });
        live_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut snapshots: Vec<VfsCheckpointSnapshot> = Vec::new();
        self.snapshots.for_each(|_, snap| {
            let mut snap_entries: Vec<(String, VfsCheckpointEntry)> = Vec::new();
            snap.overlay.for_each(|path, entry| {
                if let OverlayEntry::File { hash, .. } = entry {
                    needed_blobs.insert(*hash);
                }
                snap_entries.push((path.clone(), VfsCheckpointEntry::from_overlay(entry)));
            });
            snap_entries.sort_by(|a, b| a.0.cmp(&b.0));
            snapshots.push(VfsCheckpointSnapshot {
                id: snap.id.clone(),
                created_at_secs: snap.created_at_secs,
                entries: snap_entries,
            });
        });
        snapshots.sort_by(|a, b| a.id.cmp(&b.id));

        // Refuse writing through a symlink target directory.
        safe_fs::ensure_private_dir_0700(dir)?;
        let blobs_dir = dir.join("blobs");
        safe_fs::ensure_private_dir_0700(&blobs_dir)?;

        for hash in needed_blobs {
            let hex = hash.to_hex();
            let blob_path = blobs_dir.join(&hex);
            if let Ok(meta) = fs::symlink_metadata(&blob_path) {
                if safe_fs::is_symlink_or_reparse(&meta) {
                    return Err(VfsError::SymlinkEscape(blob_path.display().to_string()));
                }
                continue;
            }
            let bytes = self
                .store
                .get(&hash)
                .ok_or_else(|| VfsError::NotFound(format!("missing CAS blob {hex}")))?;
            safe_fs::write_atomic_private_file(&blobs_dir, &hex, &bytes)?;
        }

        let manifest = VfsCheckpointManifest {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            base_host_dir: self.base_host_dir.clone(),
            entries: live_entries,
            snapshots,
        };
        let encoded = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| VfsError::Io(std::io::Error::other(e.to_string())))?;
        safe_fs::write_atomic_private_file(dir, "vfs.json", &encoded)?;
        Ok(manifest)
    }

    /// Fail-closed loader restoring a `VirtualFs` from a checkpoint directory produced by
    /// [`VirtualFs::save_checkpoint_to_dir`]. Verifies schema version, path normalization,
    /// deferred-exec / symlink / FIFO guards, file size caps, and SHA-256 integrity of every blob.
    #[allow(clippy::too_many_arguments)]
    pub fn load_checkpoint_from_dir(
        dir: &Path,
        store: Arc<BlobStore>,
        skip_dirs: impl IntoIterator<Item = String>,
        deny_paths: Vec<PathBuf>,
        allow_deferred_exec_paths: bool,
        reject_symlink_writes: bool,
        override_base_dir: Option<PathBuf>,
        absolute_symlink_roots: Vec<PathBuf>,
    ) -> VfsResult<Self> {
        const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_ENTRIES: usize = 262_144;
        const MAX_SNAPSHOTS: usize = 4_096;
        const MAX_ENTRY_PATH_BYTES: usize = 4_096;
        const MAX_ENTRY_PATH_DEPTH: usize = 128;

        let dir_meta = fs::symlink_metadata(dir)?;
        if safe_fs::is_symlink_or_reparse(&dir_meta) {
            return Err(VfsError::SymlinkEscape(dir.display().to_string()));
        }
        if !dir_meta.is_dir() {
            return Err(VfsError::NotADirectory(dir.display().to_string()));
        }

        let manifest_path = dir.join("vfs.json");
        let raw = safe_fs::read_regular_file_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
        let manifest: VfsCheckpointManifest = serde_json::from_slice(&raw)
            .map_err(|e| VfsError::InvalidPath(format!("corrupt checkpoint vfs.json: {e}")))?;

        if manifest.schema_version != CHECKPOINT_SCHEMA_VERSION {
            return Err(VfsError::InvalidPath(format!(
                "unsupported checkpoint schema_version {}",
                manifest.schema_version
            )));
        }
        if manifest.entries.len() > MAX_ENTRIES {
            return Err(VfsError::InvalidPath(format!(
                "checkpoint entry count ({}) exceeds limit ({MAX_ENTRIES})",
                manifest.entries.len()
            )));
        }
        if manifest.snapshots.len() > MAX_SNAPSHOTS {
            return Err(VfsError::InvalidPath(format!(
                "checkpoint snapshot count ({}) exceeds limit ({MAX_SNAPSHOTS})",
                manifest.snapshots.len()
            )));
        }

        let blobs_dir = dir.join("blobs");
        if let Ok(b_meta) = fs::symlink_metadata(&blobs_dir)
            && safe_fs::is_symlink_or_reparse(&b_meta)
        {
            return Err(VfsError::SymlinkEscape(blobs_dir.display().to_string()));
        }

        let effective_base = override_base_dir.or(manifest.base_host_dir);
        let mut vfs = match effective_base {
            Some(base) => Self::layered_over(base, Arc::clone(&store), skip_dirs)?,
            None => {
                let mut empty = Self::empty(Arc::clone(&store));
                empty.skip_dirs = Arc::new(skip_dirs.into_iter().collect());
                empty
            }
        };
        vfs.deny_paths = Arc::new(deny_paths);
        vfs.allow_deferred_exec_paths = allow_deferred_exec_paths;
        vfs.reject_symlink_writes = reject_symlink_writes;
        vfs.absolute_symlink_roots = Arc::new(absolute_symlink_roots);

        let mut verified_hashes: HashSet<BlobHash> = HashSet::new();
        type DecodedOverlay = (
            PersistentMap<String, OverlayEntry>,
            PersistentMap<String, PersistentMap<String, bool>>,
        );
        let mut quarantined: Vec<SkippedCommitEntry> = Vec::new();
        let mut decode_entries = |raw_entries: &[(String, VfsCheckpointEntry)],
                                  label: &str|
         -> VfsResult<DecodedOverlay> {
            if raw_entries.len() > MAX_ENTRIES {
                return Err(VfsError::InvalidPath(format!(
                    "checkpoint entry count ({}) exceeds limit ({MAX_ENTRIES})",
                    raw_entries.len()
                )));
            }
            let mut overlay = PersistentMap::new();
            let mut dir_children: PersistentMap<String, PersistentMap<String, bool>> =
                PersistentMap::new();
            for (raw_path, ck) in raw_entries {
                let norm = normalize_vpath(raw_path)?;
                if norm.is_empty() {
                    return Err(VfsError::InvalidPath(
                        "checkpoint entry path cannot be root".into(),
                    ));
                }
                if norm != *raw_path {
                    return Err(VfsError::InvalidPath(format!(
                        "non-canonical checkpoint path: {raw_path:?}"
                    )));
                }
                if norm.len() > MAX_ENTRY_PATH_BYTES
                    || norm.split('/').count() > MAX_ENTRY_PATH_DEPTH
                {
                    return Err(VfsError::InvalidPath(format!(
                        "checkpoint path exceeds {MAX_ENTRY_PATH_BYTES} bytes or {MAX_ENTRY_PATH_DEPTH} levels"
                    )));
                }
                vfs.check_deferred_exec_write(&norm)?;

                let entry = match ck {
                    VfsCheckpointEntry::File {
                        sha256,
                        size,
                        mode,
                        mtime_secs,
                    } => {
                        if *size > MAX_VFS_FILE_BYTES {
                            return Err(VfsError::InvalidPath(format!(
                                "checkpoint file '{norm}' exceeds {MAX_VFS_FILE_BYTES} byte cap"
                            )));
                        }
                        let expected_hash = BlobHash::from_hex(sha256).ok_or_else(|| {
                            VfsError::InvalidPath(format!("invalid sha256 '{sha256}' for '{norm}'"))
                        })?;
                        if !verified_hashes.contains(&expected_hash) {
                            let blob_path = blobs_dir.join(expected_hash.to_hex());
                            let bytes =
                                safe_fs::read_regular_file_bounded(&blob_path, MAX_VFS_FILE_BYTES)?;
                            let actual_hash = BlobHash::of(&bytes);
                            if actual_hash != expected_hash {
                                return Err(VfsError::InvalidPath(format!(
                                    "checkpoint blob SHA-256 mismatch for '{norm}': expected {sha256}, got {}",
                                    actual_hash.to_hex()
                                )));
                            }
                            if bytes.len() as u64 != *size {
                                return Err(VfsError::InvalidPath(format!(
                                    "checkpoint file size mismatch for '{norm}': expected {size}, got {}",
                                    bytes.len()
                                )));
                            }
                            store.put(&bytes);
                            verified_hashes.insert(expected_hash);
                        } else if let Some(b) = store.get(&expected_hash)
                            && b.len() as u64 != *size
                        {
                            return Err(VfsError::InvalidPath(format!(
                                "checkpoint file size mismatch for '{norm}'"
                            )));
                        }
                        OverlayEntry::File {
                            hash: expected_hash,
                            size: *size,
                            mode: *mode & 0o777,
                            mtime_secs: *mtime_secs,
                        }
                    }
                    VfsCheckpointEntry::Dir {
                        mode,
                        mtime_secs,
                        opaque,
                    } => OverlayEntry::Dir {
                        mode: *mode & 0o777,
                        mtime_secs: *mtime_secs,
                        opaque: *opaque,
                    },
                    VfsCheckpointEntry::Symlink { target, mtime_secs } => {
                        // A link that no longer passes (e.g. its read-only grant was
                        // stripped on resume) is quarantined as a whiteout and reported,
                        // instead of making the whole checkpoint unrestorable.
                        match vfs.check_symlink_target(&norm, target) {
                            Ok(()) => OverlayEntry::Symlink {
                                target: target.clone(),
                                mtime_secs: *mtime_secs,
                            },
                            Err(VfsError::InvalidPath(m)) => {
                                return Err(VfsError::InvalidPath(m));
                            }
                            Err(e) => {
                                quarantined.push(SkippedCommitEntry {
                                    path: norm.clone(),
                                    target: target.clone(),
                                    reason: format!("{label}: {e}"),
                                });
                                // Dropped, not turned into a whiteout: a quarantined link
                                // must never authorize deleting anything on the host.
                                continue;
                            }
                        }
                    }
                    VfsCheckpointEntry::Whiteout => OverlayEntry::Whiteout,
                };

                let present = !matches!(entry, OverlayEntry::Whiteout);
                if let Some((parent, child)) = split_parent_child(&norm) {
                    let mut kids = dir_children.get(parent).cloned().unwrap_or_default();
                    kids.insert(child.to_string(), present);
                    dir_children.insert(parent.to_string(), kids);
                }
                overlay.insert(norm, entry);
            }
            // Every ancestor of an entry, stored or inherited from the base, must be a
            // directory: `symlink()` and `ensure_parents()` never build anything else, so this is
            // a crafted (or stale) manifest. Paths are bounded above; each distinct ancestor is
            // checked once.
            let mut bad: Option<String> = None;
            let mut checked: HashSet<String> = HashSet::new();
            overlay.for_each(|path: &String, _| {
                if bad.is_some() {
                    return;
                }
                let mut cur = path.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    if !checked.insert(parent.to_string()) {
                        break;
                    }
                    let parent_ok = match overlay.get(parent) {
                        Some(e) => matches!(e, OverlayEntry::Dir { .. }),
                        None => {
                            vfs.base_host_dir.as_ref().is_none_or(|b| {
                                match fs::symlink_metadata(b.join(parent)) {
                                    Ok(m) => m.is_dir() && !m.file_type().is_symlink(),
                                    Err(_) => true,
                                }
                            })
                        }
                    };
                    if !parent_ok {
                        bad = Some(path.clone());
                        return;
                    }
                    cur = parent;
                }
            });
            if let Some(path) = bad {
                return Err(VfsError::InvalidPath(format!(
                    "checkpoint entry '{path}' has a non-directory parent"
                )));
            }
            Ok((overlay, dir_children))
        };

        let (live_overlay, live_dir_children) = decode_entries(&manifest.entries, "live")?;
        let mut snaps = PersistentMap::new();
        for s in &manifest.snapshots {
            if s.id.is_empty() || s.id.len() > 256 || s.id.contains('\0') {
                return Err(VfsError::InvalidPath(format!(
                    "invalid checkpoint snapshot id {:?}",
                    s.id
                )));
            }
            let (snap_overlay, snap_dir_children) =
                decode_entries(&s.entries, &format!("snapshot {}", s.id))?;
            snaps.insert(
                s.id.clone(),
                VfsSnapshot {
                    id: s.id.clone(),
                    created_at_secs: s.created_at_secs,
                    overlay: snap_overlay,
                    dir_children: snap_dir_children,
                },
            );
        }

        vfs.overlay = live_overlay;
        vfs.dir_children = live_dir_children;
        vfs.snapshots = snaps;
        vfs.quarantined_symlinks = Arc::new(quarantined);
        Ok(vfs)
    }
}

/// Current on-disk VFS checkpoint schema version.
pub const CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// Serializable representation of a single `OverlayEntry` inside a checkpoint manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VfsCheckpointEntry {
    File {
        sha256: String,
        size: u64,
        mode: u32,
        mtime_secs: u64,
    },
    Dir {
        mode: u32,
        mtime_secs: u64,
        opaque: bool,
    },
    Symlink {
        target: String,
        mtime_secs: u64,
    },
    Whiteout,
}

impl VfsCheckpointEntry {
    fn from_overlay(entry: &OverlayEntry) -> Self {
        match entry {
            OverlayEntry::File {
                hash,
                size,
                mode,
                mtime_secs,
            } => Self::File {
                sha256: hash.to_hex(),
                size: *size,
                mode: *mode,
                mtime_secs: *mtime_secs,
            },
            OverlayEntry::Dir {
                mode,
                mtime_secs,
                opaque,
            } => Self::Dir {
                mode: *mode,
                mtime_secs: *mtime_secs,
                opaque: *opaque,
            },
            OverlayEntry::Symlink { target, mtime_secs } => Self::Symlink {
                target: target.clone(),
                mtime_secs: *mtime_secs,
            },
            OverlayEntry::Whiteout => Self::Whiteout,
        }
    }
}

/// Serializable snapshot record stored in a checkpoint manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsCheckpointSnapshot {
    pub id: String,
    pub created_at_secs: u64,
    pub entries: Vec<(String, VfsCheckpointEntry)>,
}

/// Full on-disk VFS checkpoint manifest (`vfs.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsCheckpointManifest {
    pub schema_version: u32,
    pub base_host_dir: Option<PathBuf>,
    pub entries: Vec<(String, VfsCheckpointEntry)>,
    pub snapshots: Vec<VfsCheckpointSnapshot>,
}
