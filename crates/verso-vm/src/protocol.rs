//! Compact, bounded binary framing protocol shared between host `verso-vm` launchers
//! (macOS `Virtualization.framework` and Linux Firecracker) and the in-guest
//! `verso-guest-init` PID 1 worker over `virtio-vsock` (port 5000).
//!
//! Frame wire format: `[u8 tag | u32 BE payload_len | payload bytes]`
//!
//! Security & integrity guarantees:
//! - Raw binary file payloads (zero base64 or JSON byte-array inflation).
//! - Pre-allocation bounds checked BEFORE allocating (`MAX_FRAME_BYTES`, `MAX_SYNC_ENTRIES`,
//!   `MAX_SYNC_TOTAL_BYTES`, `MAX_PATH_DEPTH`).
//! - Explicit relative-path normalization rejecting `..`, leading `/`, NUL bytes, and
//!   excessive nesting depth.
//! - Permission bits masked to `0o777` (strips setuid/setgid/sticky bits).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use thiserror::Error;
use verso_sys::ExecOutput;

/// Guest-to-host control & workspace sync vsock port.
pub const VSOCK_CONTROL_PORT: u32 = 5000;
/// Guest-to-host optional egress broker relay vsock port (bound ONLY when egress is authorized).
pub const VSOCK_EGRESS_PORT: u32 = 5001;
/// Standard virtio-vsock host CID.
pub const VSOCK_HOST_CID: u32 = 2;

/// Hard frame size ceiling (64 MiB + small header headroom).
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024 + 65_536;
/// Hard per-file ceiling matching `verso-vfs::MAX_VFS_FILE_BYTES`.
pub const MAX_VM_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Default aggregate workspace sync budget per execution (64 MiB).
pub const MAX_SYNC_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum directory + file entries per workspace sync.
pub const MAX_SYNC_ENTRIES: usize = 8_192;
/// Hard host safety ceiling for configurable `VERSO_VM_MAX_SYNC_BYTES` (512 MiB).
pub const HARD_MAX_SYNC_TOTAL_BYTES: usize = 512 * 1024 * 1024;
/// Hard host safety ceiling for configurable `VERSO_VM_MAX_SYNC_ENTRIES` (65,536 entries).
pub const HARD_MAX_SYNC_ENTRIES: usize = 65_536;

/// Configurable workspace sync limits bounded by hard host OOM ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSyncLimits {
    pub max_entries: usize,
    pub max_total_bytes: usize,
}

impl Default for VmSyncLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_SYNC_ENTRIES,
            max_total_bytes: MAX_SYNC_TOTAL_BYTES,
        }
    }
}

impl VmSyncLimits {
    /// Construct clamped sync limits (never below 1, never above `HARD_MAX_*`).
    pub fn new(max_entries: usize, max_total_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, HARD_MAX_SYNC_ENTRIES),
            max_total_bytes: max_total_bytes.clamp(1, HARD_MAX_SYNC_TOTAL_BYTES),
        }
    }

    /// Resolve sync limits from `VERSO_VM_MAX_SYNC_ENTRIES` / `VERSO_VM_MAX_SYNC_BYTES`
    /// (falling back to safe defaults `8_192` entries / `64 MiB`, clamped to hard ceilings).
    pub fn from_env() -> Self {
        let entries = std::env::var("VERSO_VM_MAX_SYNC_ENTRIES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, HARD_MAX_SYNC_ENTRIES))
            .unwrap_or(MAX_SYNC_ENTRIES);
        let bytes = std::env::var("VERSO_VM_MAX_SYNC_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, HARD_MAX_SYNC_TOTAL_BYTES))
            .unwrap_or(MAX_SYNC_TOTAL_BYTES);
        Self {
            max_entries: entries,
            max_total_bytes: bytes,
        }
    }
}
/// Maximum relative path nesting depth.
pub const MAX_PATH_DEPTH: usize = 64;
/// Maximum UTF-8 byte length of a single relative workspace path.
pub const MAX_PATH_BYTES: usize = 4_096;
/// Maximum UTF-8 byte length of a single path segment.
pub const MAX_SEGMENT_BYTES: usize = 255;
/// Maximum payload size for control/metadata/error frames (`TAG_READY`, `TAG_ERROR`).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

pub const TAG_READY: u8 = 0x01;
pub const TAG_SYNC_DIR: u8 = 0x02;
pub const TAG_SYNC_FILE: u8 = 0x03;
pub const TAG_SYNC_DELETE: u8 = 0x04;
pub const TAG_SYNC_END: u8 = 0x05;
pub const TAG_EXEC_REQ: u8 = 0x06;
pub const TAG_EXEC_RESP: u8 = 0x07;
pub const TAG_ERROR: u8 = 0x08;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame size {0} exceeds maximum {MAX_FRAME_BYTES}")]
    FrameTooLarge(usize),
    #[error("workspace sync exceeded limit: {0}")]
    SyncLimitExceeded(String),
    #[error("invalid relative workspace path: '{0}'")]
    InvalidPath(String),
    #[error("unexpected protocol frame tag 0x{0:02x}")]
    UnexpectedTag(u8),
    #[error("malformed protocol frame: {0}")]
    Malformed(String),
    #[error("guest error: {0}")]
    Guest(String),
}

pub type ProtoResult<T> = Result<T, ProtoError>;

/// Guest readiness banner emitted immediately on vsock port 5000 after PID 1 init.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestReady {
    pub protocol_version: u32,
    pub arch: String,
    pub kernel_release: String,
}

/// Directory entry inside a workspace bundle or delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDirEntry {
    pub path: String,
    pub mode: u32,
}

/// Regular file entry inside a workspace bundle or delta (raw bytes, never JSON-encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFileEntry {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

/// Complete workspace snapshot sent from host `VirtualFs` into the guest's private `/workspace`.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceBundle {
    pub dirs: Vec<SyncDirEntry>,
    pub files: Vec<SyncFileEntry>,
}

impl WorkspaceBundle {
    pub fn total_bytes(&self) -> usize {
        self.files.iter().map(|f| f.bytes.len()).sum()
    }

    pub fn entry_count(&self) -> usize {
        self.dirs.len() + self.files.len()
    }
}

/// Post-execution workspace diff returned from the guest to be applied transactionally
/// onto `VirtualFs::fork()` on the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceDelta {
    pub deleted: Vec<String>,
    pub dirs: Vec<SyncDirEntry>,
    pub files: Vec<SyncFileEntry>,
}

/// Execution request sent over vsock port 5000 after `SyncIn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestExecMeta {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub max_cpu_secs: u64,
    pub max_open_files: u64,
    pub max_output_bytes: usize,
    pub strip_ansi: bool,
    /// When `true`, guest starts a local `127.0.0.1` loopback proxy forwarding to
    /// `vsock(CID=2, port=5001)` and rewrites `HTTP_PROXY`/`HTTPS_PROXY`/
    /// `VERSO_HTTPS_GATEWAY`/`VERSO_BUS_URL` to point at that guest loopback port.
    pub enable_egress_relay: bool,
    /// Original host broker port to rewrite in `HTTP_PROXY`/`VERSO_*` env vars inside guest.
    pub host_broker_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct GuestExecRequest {
    pub meta: GuestExecMeta,
    pub stdin: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GuestExecRespMeta {
    exit_code: i32,
    timed_out: bool,
    duration_us: u64,
    truncated: bool,
    error: Option<String>,
}

/// Validate a relative workspace path strictly (rejecting absolute paths, `..`, `.`,
/// NUL bytes, backslashes, empty segments, oversized segments/paths, and excessive depth).
pub fn validate_rel_path(raw: &str) -> ProtoResult<String> {
    if raw.is_empty()
        || raw.len() > MAX_PATH_BYTES
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\0')
        || raw.contains('\\')
    {
        return Err(ProtoError::InvalidPath(raw.to_string()));
    }
    let mut depth = 0usize;
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > MAX_SEGMENT_BYTES {
            return Err(ProtoError::InvalidPath(raw.to_string()));
        }
        depth += 1;
        if depth > MAX_PATH_DEPTH {
            return Err(ProtoError::InvalidPath(raw.to_string()));
        }
    }
    Ok(raw.to_string())
}

/// Write a single `[u8 tag | u32 BE len | payload]` frame.
pub fn write_frame<W: Write>(w: &mut W, tag: u8, payload: &[u8]) -> ProtoResult<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(payload.len()));
    }
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

/// Read a single `[u8 tag | u32 BE len | payload]` frame with a per-call maximum payload
/// ceiling checked BEFORE reading or allocating any payload bytes.
pub fn read_frame_bounded<R: Read>(r: &mut R, max_len: usize) -> ProtoResult<(u8, Vec<u8>)> {
    read_frame_with_tag_cap(r, |_| max_len)
}

fn read_frame_with_tag_cap<R: Read>(
    r: &mut R,
    cap_for_tag: impl FnOnce(u8) -> usize,
) -> ProtoResult<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let effective_max = cap_for_tag(tag).min(MAX_FRAME_BYTES);
    if len > effective_max {
        return Err(ProtoError::FrameTooLarge(len));
    }
    let mut out = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        r.read_exact(&mut chunk[..take])?;
        out.extend_from_slice(&chunk[..take]);
        remaining -= take;
    }
    Ok((tag, out))
}

/// Read a single `[u8 tag | u32 BE len | payload]` frame with incremental chunked reads
/// so a malicious peer claiming 64 MiB cannot force immediate 64 MiB RAM allocation!
pub fn read_frame<R: Read>(r: &mut R) -> ProtoResult<(u8, Vec<u8>)> {
    read_frame_bounded(r, MAX_FRAME_BYTES)
}

pub fn write_ready<W: Write>(w: &mut W, ready: &GuestReady) -> ProtoResult<()> {
    let json = serde_json::to_vec(ready)?;
    write_frame(w, TAG_READY, &json)?;
    w.flush()?;
    Ok(())
}

pub fn read_ready<R: Read>(r: &mut R) -> ProtoResult<GuestReady> {
    let (tag, payload) = read_frame_bounded(r, MAX_CONTROL_FRAME_BYTES)?;
    match tag {
        TAG_READY => Ok(serde_json::from_slice(&payload)?),
        TAG_ERROR => Err(ProtoError::Guest(
            String::from_utf8_lossy(&payload).into_owned(),
        )),
        other => Err(ProtoError::UnexpectedTag(other)),
    }
}

pub fn write_error<W: Write>(w: &mut W, msg: &str) -> ProtoResult<()> {
    write_frame(w, TAG_ERROR, msg.as_bytes())?;
    w.flush()?;
    Ok(())
}

fn sync_tag_cap(tag: u8) -> usize {
    match tag {
        TAG_SYNC_END => 0,
        TAG_SYNC_DELETE => MAX_PATH_BYTES,
        TAG_SYNC_DIR => 6 + MAX_PATH_BYTES,
        TAG_SYNC_FILE => MAX_FRAME_BYTES,
        TAG_ERROR => MAX_CONTROL_FRAME_BYTES,
        _ => MAX_CONTROL_FRAME_BYTES,
    }
}

/// Stream a `WorkspaceBundle` (`SyncIn`) over the control channel using configured limits.
pub fn write_workspace_bundle<W: Write>(w: &mut W, bundle: &WorkspaceBundle) -> ProtoResult<()> {
    write_workspace_bundle_with_limits(w, bundle, VmSyncLimits::from_env())
}

/// Stream a `WorkspaceBundle` (`SyncIn`) with explicit [`VmSyncLimits`].
pub fn write_workspace_bundle_with_limits<W: Write>(
    w: &mut W,
    bundle: &WorkspaceBundle,
    limits: VmSyncLimits,
) -> ProtoResult<()> {
    if bundle.entry_count() > limits.max_entries {
        return Err(ProtoError::SyncLimitExceeded(format!(
            "entry count {} exceeds {}",
            bundle.entry_count(),
            limits.max_entries
        )));
    }
    let mut total_bytes = 0usize;
    for d in &bundle.dirs {
        let path = validate_rel_path(&d.path)?;
        total_bytes = total_bytes.saturating_add(path.len());
        if total_bytes > limits.max_total_bytes {
            return Err(ProtoError::SyncLimitExceeded(format!(
                "aggregate workspace size exceeds {} bytes",
                limits.max_total_bytes
            )));
        }
        let mut buf = Vec::with_capacity(6 + path.len());
        let plen: u16 = path
            .len()
            .try_into()
            .map_err(|_| ProtoError::InvalidPath(path.clone()))?;
        buf.extend_from_slice(&plen.to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(d.mode & 0o777).to_be_bytes());
        write_frame(w, TAG_SYNC_DIR, &buf)?;
    }
    for f in &bundle.files {
        let path = validate_rel_path(&f.path)?;
        if f.bytes.len() > MAX_VM_FILE_BYTES {
            return Err(ProtoError::SyncLimitExceeded(format!(
                "file '{}' ({} bytes) exceeds {} bytes",
                path,
                f.bytes.len(),
                MAX_VM_FILE_BYTES
            )));
        }
        total_bytes = total_bytes
            .saturating_add(path.len())
            .saturating_add(f.bytes.len());
        if total_bytes > limits.max_total_bytes {
            return Err(ProtoError::SyncLimitExceeded(format!(
                "aggregate workspace size exceeds {} bytes",
                limits.max_total_bytes
            )));
        }
        let plen: u16 = path
            .len()
            .try_into()
            .map_err(|_| ProtoError::InvalidPath(path.clone()))?;
        let mut buf = Vec::with_capacity(6 + path.len() + f.bytes.len());
        buf.extend_from_slice(&plen.to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(f.mode & 0o777).to_be_bytes());
        buf.extend_from_slice(&f.bytes);
        write_frame(w, TAG_SYNC_FILE, &buf)?;
    }
    write_frame(w, TAG_SYNC_END, &[])?;
    w.flush()?;
    Ok(())
}

/// Receive a `WorkspaceBundle` (`SyncIn`) on the guest side with strict bounds.
pub fn read_workspace_bundle<R: Read>(r: &mut R) -> ProtoResult<WorkspaceBundle> {
    read_workspace_bundle_with_limits(r, VmSyncLimits::from_env())
}

/// Receive a `WorkspaceBundle` (`SyncIn`) with explicit [`VmSyncLimits`].
pub fn read_workspace_bundle_with_limits<R: Read>(
    r: &mut R,
    limits: VmSyncLimits,
) -> ProtoResult<WorkspaceBundle> {
    let mut bundle = WorkspaceBundle::default();
    let mut total_bytes = 0usize;
    loop {
        let (tag, payload) = read_frame_with_tag_cap(r, sync_tag_cap)?;
        match tag {
            TAG_SYNC_END => break,
            TAG_SYNC_DIR => {
                if bundle.entry_count() >= limits.max_entries {
                    return Err(ProtoError::SyncLimitExceeded("too many dir entries".into()));
                }
                let (path, mode, rest) = decode_path_and_mode(&payload)?;
                if !rest.is_empty() {
                    return Err(ProtoError::Malformed("trailing bytes in SYNC_DIR".into()));
                }
                total_bytes = total_bytes.saturating_add(path.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(ProtoError::SyncLimitExceeded(
                        "aggregate workspace bytes exceeded".into(),
                    ));
                }
                bundle.dirs.push(SyncDirEntry { path, mode });
            }
            TAG_SYNC_FILE => {
                if bundle.entry_count() >= limits.max_entries {
                    return Err(ProtoError::SyncLimitExceeded(
                        "too many file entries".into(),
                    ));
                }
                let (path, mode, bytes) = decode_path_and_mode(&payload)?;
                if bytes.len() > MAX_VM_FILE_BYTES {
                    return Err(ProtoError::SyncLimitExceeded(format!(
                        "file '{}' exceeds MAX_VM_FILE_BYTES",
                        path
                    )));
                }
                total_bytes = total_bytes
                    .saturating_add(path.len())
                    .saturating_add(bytes.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(ProtoError::SyncLimitExceeded(
                        "aggregate workspace bytes exceeded".into(),
                    ));
                }
                bundle.files.push(SyncFileEntry {
                    path,
                    mode,
                    bytes: bytes.to_vec(),
                });
            }
            TAG_ERROR => {
                return Err(ProtoError::Guest(
                    String::from_utf8_lossy(&payload).into_owned(),
                ));
            }
            other => return Err(ProtoError::UnexpectedTag(other)),
        }
    }
    Ok(bundle)
}

/// Stream a `WorkspaceDelta` (`SyncOut`) from guest back to host (bounded to hard ceilings;
/// the host enforces its configured [`VmSyncLimits`] when reading the delta).
pub fn write_workspace_delta<W: Write>(w: &mut W, delta: &WorkspaceDelta) -> ProtoResult<()> {
    let total_entries = delta.deleted.len() + delta.dirs.len() + delta.files.len();
    if total_entries > HARD_MAX_SYNC_ENTRIES {
        return Err(ProtoError::SyncLimitExceeded(format!(
            "delta entry count {total_entries} exceeds {HARD_MAX_SYNC_ENTRIES}"
        )));
    }
    let mut total_bytes = 0usize;
    for del in &delta.deleted {
        let path = validate_rel_path(del)?;
        total_bytes = total_bytes.saturating_add(path.len());
        if total_bytes > HARD_MAX_SYNC_TOTAL_BYTES {
            return Err(ProtoError::SyncLimitExceeded(
                "aggregate delta bytes exceeded".into(),
            ));
        }
        write_frame(w, TAG_SYNC_DELETE, path.as_bytes())?;
    }
    for d in &delta.dirs {
        let path = validate_rel_path(&d.path)?;
        total_bytes = total_bytes.saturating_add(path.len());
        if total_bytes > HARD_MAX_SYNC_TOTAL_BYTES {
            return Err(ProtoError::SyncLimitExceeded(
                "aggregate delta bytes exceeded".into(),
            ));
        }
        let plen: u16 = path
            .len()
            .try_into()
            .map_err(|_| ProtoError::InvalidPath(path.clone()))?;
        let mut buf = Vec::with_capacity(6 + path.len());
        buf.extend_from_slice(&plen.to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(d.mode & 0o777).to_be_bytes());
        write_frame(w, TAG_SYNC_DIR, &buf)?;
    }
    for f in &delta.files {
        let path = validate_rel_path(&f.path)?;
        if f.bytes.len() > MAX_VM_FILE_BYTES {
            return Err(ProtoError::SyncLimitExceeded(format!(
                "file '{}' exceeds MAX_VM_FILE_BYTES",
                path
            )));
        }
        total_bytes = total_bytes
            .saturating_add(path.len())
            .saturating_add(f.bytes.len());
        if total_bytes > HARD_MAX_SYNC_TOTAL_BYTES {
            return Err(ProtoError::SyncLimitExceeded(
                "aggregate delta bytes exceeded".into(),
            ));
        }
        let plen: u16 = path
            .len()
            .try_into()
            .map_err(|_| ProtoError::InvalidPath(path.clone()))?;
        let mut buf = Vec::with_capacity(6 + path.len() + f.bytes.len());
        buf.extend_from_slice(&plen.to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(f.mode & 0o777).to_be_bytes());
        buf.extend_from_slice(&f.bytes);
        write_frame(w, TAG_SYNC_FILE, &buf)?;
    }
    write_frame(w, TAG_SYNC_END, &[])?;
    w.flush()?;
    Ok(())
}

/// Receive a `WorkspaceDelta` (`SyncOut`) on the host with strict pre-allocation limits.
pub fn read_workspace_delta<R: Read>(r: &mut R) -> ProtoResult<WorkspaceDelta> {
    read_workspace_delta_with_limits(r, VmSyncLimits::from_env())
}

/// Receive a `WorkspaceDelta` (`SyncOut`) with explicit [`VmSyncLimits`].
pub fn read_workspace_delta_with_limits<R: Read>(
    r: &mut R,
    limits: VmSyncLimits,
) -> ProtoResult<WorkspaceDelta> {
    let mut delta = WorkspaceDelta::default();
    let mut total_entries = 0usize;
    let mut total_bytes = 0usize;
    loop {
        let (tag, payload) = read_frame_with_tag_cap(r, sync_tag_cap)?;
        match tag {
            TAG_SYNC_END => break,
            TAG_SYNC_DELETE => {
                total_entries += 1;
                if total_entries > limits.max_entries {
                    return Err(ProtoError::SyncLimitExceeded(
                        "too many delta entries".into(),
                    ));
                }
                let raw = std::str::from_utf8(&payload)
                    .map_err(|_| ProtoError::Malformed("non-utf8 delete path".into()))?;
                let path = validate_rel_path(raw)?;
                total_bytes = total_bytes.saturating_add(path.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(ProtoError::SyncLimitExceeded(
                        "aggregate delta bytes exceeded".into(),
                    ));
                }
                delta.deleted.push(path);
            }
            TAG_SYNC_DIR => {
                total_entries += 1;
                if total_entries > limits.max_entries {
                    return Err(ProtoError::SyncLimitExceeded(
                        "too many delta entries".into(),
                    ));
                }
                let (path, mode, rest) = decode_path_and_mode(&payload)?;
                if !rest.is_empty() {
                    return Err(ProtoError::Malformed("trailing bytes in SYNC_DIR".into()));
                }
                total_bytes = total_bytes.saturating_add(path.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(ProtoError::SyncLimitExceeded(
                        "aggregate delta bytes exceeded".into(),
                    ));
                }
                delta.dirs.push(SyncDirEntry { path, mode });
            }
            TAG_SYNC_FILE => {
                total_entries += 1;
                if total_entries > limits.max_entries {
                    return Err(ProtoError::SyncLimitExceeded(
                        "too many delta entries".into(),
                    ));
                }
                let (path, mode, bytes) = decode_path_and_mode(&payload)?;
                if bytes.len() > MAX_VM_FILE_BYTES {
                    return Err(ProtoError::SyncLimitExceeded(format!(
                        "file '{}' exceeds MAX_VM_FILE_BYTES",
                        path
                    )));
                }
                total_bytes = total_bytes
                    .saturating_add(path.len())
                    .saturating_add(bytes.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(ProtoError::SyncLimitExceeded(
                        "aggregate delta bytes exceeded".into(),
                    ));
                }
                delta.files.push(SyncFileEntry {
                    path,
                    mode,
                    bytes: bytes.to_vec(),
                });
            }
            TAG_ERROR => {
                return Err(ProtoError::Guest(
                    String::from_utf8_lossy(&payload).into_owned(),
                ));
            }
            other => return Err(ProtoError::UnexpectedTag(other)),
        }
    }
    Ok(delta)
}

pub fn write_exec_request<W: Write>(w: &mut W, req: &GuestExecRequest) -> ProtoResult<()> {
    let meta_json = serde_json::to_vec(&req.meta)?;
    let meta_len = meta_json.len() as u32;
    let stdin_slice = req.stdin.as_deref().unwrap_or(&[]);
    let has_stdin = u8::from(req.stdin.is_some());
    let mut payload = Vec::with_capacity(5 + meta_json.len() + stdin_slice.len());
    payload.extend_from_slice(&meta_len.to_be_bytes());
    payload.push(has_stdin);
    payload.extend_from_slice(&meta_json);
    payload.extend_from_slice(stdin_slice);
    write_frame(w, TAG_EXEC_REQ, &payload)?;
    w.flush()?;
    Ok(())
}

pub fn read_exec_request<R: Read>(r: &mut R) -> ProtoResult<GuestExecRequest> {
    let (tag, payload) = read_frame(r)?;
    if tag == TAG_ERROR {
        return Err(ProtoError::Guest(
            String::from_utf8_lossy(&payload).into_owned(),
        ));
    }
    if tag != TAG_EXEC_REQ {
        return Err(ProtoError::UnexpectedTag(tag));
    }
    if payload.len() < 5 {
        return Err(ProtoError::Malformed("short EXEC_REQ".into()));
    }
    let meta_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
    let has_stdin = payload[4] != 0;
    let meta_end = 5usize
        .checked_add(meta_len)
        .ok_or_else(|| ProtoError::Malformed("EXEC_REQ meta overflow".into()))?;
    if meta_end > payload.len() {
        return Err(ProtoError::Malformed("truncated EXEC_REQ meta".into()));
    }
    let meta: GuestExecMeta = serde_json::from_slice(&payload[5..meta_end])?;
    let stdin = if has_stdin {
        Some(payload[meta_end..].to_vec())
    } else {
        None
    };
    Ok(GuestExecRequest { meta, stdin })
}

pub fn write_exec_response<W: Write>(
    w: &mut W,
    out: &ExecOutput,
    error: Option<String>,
) -> ProtoResult<()> {
    let meta = GuestExecRespMeta {
        exit_code: out.exit_code,
        timed_out: out.timed_out,
        duration_us: out.duration_us,
        truncated: out.truncated,
        error,
    };
    let meta_json = serde_json::to_vec(&meta)?;
    let mut payload =
        Vec::with_capacity(12 + meta_json.len() + out.stdout.len() + out.stderr.len());
    payload.extend_from_slice(&(meta_json.len() as u32).to_be_bytes());
    payload.extend_from_slice(&(out.stdout.len() as u32).to_be_bytes());
    payload.extend_from_slice(&(out.stderr.len() as u32).to_be_bytes());
    payload.extend_from_slice(&meta_json);
    payload.extend_from_slice(&out.stdout);
    payload.extend_from_slice(&out.stderr);
    write_frame(w, TAG_EXEC_RESP, &payload)?;
    w.flush()?;
    Ok(())
}

/// Receive an `EXEC_RESP` frame enforcing a tight pre-read ceiling derived from the
/// sandbox's `max_output_bytes` policy limit.
pub fn read_exec_response_bounded<R: Read>(
    r: &mut R,
    max_output_bytes: usize,
) -> ProtoResult<ExecOutput> {
    let max_frame = max_output_bytes
        .saturating_mul(2)
        .saturating_add(MAX_CONTROL_FRAME_BYTES)
        .min(MAX_FRAME_BYTES);
    let (tag, payload) = read_frame_with_tag_cap(r, |t| match t {
        TAG_EXEC_RESP => max_frame,
        _ => MAX_CONTROL_FRAME_BYTES,
    })?;
    if tag == TAG_ERROR {
        return Err(ProtoError::Guest(
            String::from_utf8_lossy(&payload).into_owned(),
        ));
    }
    if tag != TAG_EXEC_RESP {
        return Err(ProtoError::UnexpectedTag(tag));
    }
    if payload.len() < 12 {
        return Err(ProtoError::Malformed("short EXEC_RESP".into()));
    }
    let meta_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
    let stdout_len = u32::from_be_bytes(payload[4..8].try_into().unwrap()) as usize;
    let stderr_len = u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize;
    if stdout_len > max_output_bytes.saturating_add(256)
        || stderr_len > max_output_bytes.saturating_add(256)
    {
        return Err(ProtoError::FrameTooLarge(stdout_len.max(stderr_len)));
    }
    let stdout_start = 12usize
        .checked_add(meta_len)
        .ok_or_else(|| ProtoError::Malformed("EXEC_RESP meta overflow".into()))?;
    let stderr_start = stdout_start
        .checked_add(stdout_len)
        .ok_or_else(|| ProtoError::Malformed("EXEC_RESP stdout overflow".into()))?;
    let needed = stderr_start
        .checked_add(stderr_len)
        .ok_or_else(|| ProtoError::Malformed("EXEC_RESP stderr overflow".into()))?;
    if needed != payload.len() {
        return Err(ProtoError::Malformed("EXEC_RESP length mismatch".into()));
    }
    let meta: GuestExecRespMeta = serde_json::from_slice(&payload[12..stdout_start])?;
    if let Some(err) = meta.error {
        return Err(ProtoError::Guest(err));
    }
    Ok(ExecOutput {
        exit_code: meta.exit_code,
        timed_out: meta.timed_out,
        stdout: payload[stdout_start..stderr_start].to_vec(),
        stderr: payload[stderr_start..].to_vec(),
        duration_us: meta.duration_us,
        truncated: meta.truncated,
        limit_exceeded: None,
    })
}

pub fn read_exec_response<R: Read>(r: &mut R) -> ProtoResult<ExecOutput> {
    read_exec_response_bounded(r, MAX_FRAME_BYTES)
}

fn decode_path_and_mode(payload: &[u8]) -> ProtoResult<(String, u32, &[u8])> {
    if payload.len() < 6 {
        return Err(ProtoError::Malformed("short path+mode frame".into()));
    }
    let plen = u16::from_be_bytes(payload[0..2].try_into().unwrap()) as usize;
    if 2 + plen + 4 > payload.len() {
        return Err(ProtoError::Malformed("truncated path+mode frame".into()));
    }
    let raw_path = std::str::from_utf8(&payload[2..2 + plen])
        .map_err(|_| ProtoError::Malformed("non-utf8 path in sync frame".into()))?;
    let path = validate_rel_path(raw_path)?;
    let mode_raw = u32::from_be_bytes(payload[2 + plen..6 + plen].try_into().unwrap());
    let mode = mode_raw & 0o777;
    Ok((path, mode, &payload[6 + plen..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn binary_protocol_round_trips_binary_files_modes_empty_dirs_and_deletes() {
        let bundle = WorkspaceBundle {
            dirs: vec![SyncDirEntry {
                path: "empty_dir".into(),
                mode: 0o750,
            }],
            files: vec![SyncFileEntry {
                path: "bin/app".into(),
                mode: 0o4755, // setuid bit must be stripped to 0o755!
                bytes: vec![0x00, 0xff, 0x7f, b'E', b'L', b'F', 0x01, 0x02],
            }],
        };
        let mut wire = Vec::new();
        write_workspace_bundle(&mut wire, &bundle).unwrap();
        let decoded = read_workspace_bundle(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded.dirs, bundle.dirs);
        assert_eq!(decoded.files.len(), 1);
        assert_eq!(decoded.files[0].mode, 0o755);
        assert_eq!(decoded.files[0].bytes, bundle.files[0].bytes);

        let delta = WorkspaceDelta {
            deleted: vec!["old.txt".into()],
            dirs: vec![SyncDirEntry {
                path: "new_dir".into(),
                mode: 0o755,
            }],
            files: vec![SyncFileEntry {
                path: "new_dir/out.bin".into(),
                mode: 0o640,
                bytes: vec![0xde, 0xad, 0xbe, 0xef],
            }],
        };
        let mut dwire = Vec::new();
        write_workspace_delta(&mut dwire, &delta).unwrap();
        let decoded_delta = read_workspace_delta(&mut Cursor::new(&dwire)).unwrap();
        assert_eq!(decoded_delta, delta);
    }

    #[test]
    fn protocol_rejects_path_traversal_and_oversized_frames() {
        for bad in [
            "",
            "/etc/passwd",
            "../escape",
            "a/../b",
            "a/./b",
            "a\\b",
            "a/",
        ] {
            assert!(validate_rel_path(bad).is_err(), "must reject {bad:?}");
        }
        // Oversized frame header claiming 128 MiB must fail BEFORE allocating!
        let mut fake = [0u8; 5];
        fake[0] = TAG_SYNC_FILE;
        fake[1..5].copy_from_slice(&(128u32 * 1024 * 1024).to_be_bytes());
        assert!(matches!(
            read_frame(&mut Cursor::new(&fake)),
            Err(ProtoError::FrameTooLarge(_))
        ));

        // TAG_SYNC_DELETE claiming 64 MiB must fail BEFORE reading payload (tight 4 KiB tag cap)!
        let mut fake_del = [0u8; 5];
        fake_del[0] = TAG_SYNC_DELETE;
        fake_del[1..5].copy_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
        assert!(matches!(
            read_workspace_delta(&mut Cursor::new(&fake_del)),
            Err(ProtoError::FrameTooLarge(_))
        ));

        // Path length > 4096 bytes and segment > 255 bytes must fail validation
        let long_seg = "a".repeat(256);
        assert!(validate_rel_path(&long_seg).is_err());
        let long_path = (0..30)
            .map(|_| "a".repeat(150))
            .collect::<Vec<_>>()
            .join("/");
        assert!(validate_rel_path(&long_path).is_err());

        // read_exec_response_bounded must reject EXEC_RESP exceeding max_output_bytes budget
        let huge_out = ExecOutput {
            exit_code: 0,
            timed_out: false,
            stdout: vec![b'x'; 200_000],
            stderr: Vec::new(),
            duration_us: 1,
            truncated: false,
            limit_exceeded: None,
        };
        let mut wire = Vec::new();
        write_exec_response(&mut wire, &huge_out, None).unwrap();
        assert!(matches!(
            read_exec_response_bounded(&mut Cursor::new(&wire), 1024),
            Err(ProtoError::FrameTooLarge(_))
        ));

        // VmSyncLimits clamps hostile/zero values and enforces custom tighter ceilings cleanly
        let clamped_low = VmSyncLimits::new(0, 0);
        assert_eq!(clamped_low.max_entries, 1);
        assert_eq!(clamped_low.max_total_bytes, 1);
        let clamped_high = VmSyncLimits::new(usize::MAX, usize::MAX);
        assert_eq!(clamped_high.max_entries, HARD_MAX_SYNC_ENTRIES);
        assert_eq!(clamped_high.max_total_bytes, HARD_MAX_SYNC_TOTAL_BYTES);

        let tiny_limits = VmSyncLimits::new(1, 32);
        let two_files = WorkspaceBundle {
            dirs: Vec::new(),
            files: vec![
                SyncFileEntry {
                    path: "a.txt".into(),
                    mode: 0o644,
                    bytes: b"12345".to_vec(),
                },
                SyncFileEntry {
                    path: "b.txt".into(),
                    mode: 0o644,
                    bytes: b"67890".to_vec(),
                },
            ],
        };
        let mut buf = Vec::new();
        assert!(matches!(
            write_workspace_bundle_with_limits(&mut buf, &two_files, tiny_limits),
            Err(ProtoError::SyncLimitExceeded(_))
        ));
    }
}
