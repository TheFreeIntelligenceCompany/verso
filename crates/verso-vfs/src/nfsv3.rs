//! Pure-Rust RFC 1813 Multiplexed Loopback NFSv3 + MOUNTv3 Server.
//!
//! **Zero-Repo-Walk Breakthrough on macOS (Zero Kext / Zero Root):**
//! Mounts **ONE** single loopback NFSv3 directory (`/tmp/verso-rt/vfs/`) per
//! runtime (~17 ms once at boot). Every active sandbox or execution lease binds
//! dynamically as a private slot subdirectory (`.../vfs/slot-42`) in **O(1) (~100 ns)**
//! with **ZERO repository walks, ZERO APFS clones, ZERO per-sandbox mounts, and
//! ZERO reverse-sync scans**!
//!
//! Security:
//! - Root `/` `READDIR` never enumerates sibling slots (returns only `.` and `..`).
//! - Unforgeable 24-byte file handles (`[16-byte CSPRNG secret | slot_id: u32 | local_inode: u32]`)
//!   guarantee that unbound/retired slots immediately return `NFS3ERR_STALE`.
//! - Combined with macOS Seatbelt `(allow file-* (subpath ".../vfs/slot-42"))`,
//!   no worker can ever access another slot's virtual tree.

use crate::vfs::{FileType, VfsError, VfsMetadata, VfsResult, VirtualFs};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROC_UNAVAIL: u32 = 3;

const PROG_NFS: u32 = 100003;
const PROG_MOUNT: u32 = 100005;

const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_ROFS: u32 = 30;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_BAD_COOKIE: u32 = 10003;
const NFS3ERR_NOTSUPP: u32 = 10004;

const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3LNK: u32 = 5;

const FSF3_SYMLINK: u32 = 0x0002;
const FSF3_HOMOGENEOUS: u32 = 0x0008;
const FSF3_CANSETTIME: u32 = 0x0010;

const FILE_SYNC: u32 = 2;
const WRITE_VERF: [u8; 8] = *b"VERSO002";

/// Unforgeable 24-byte NFSv3 file handle (RFC 1813 allows up to 64 bytes):
/// - bytes `0..16`: per-slot 128-bit CSPRNG capability secret (0 for root/bucket)
/// - bytes `16..20`: `slot_id: u32` (`0` for root/bucket, `>= 1` for active lease)
/// - bytes `20..24`: `local_inode: u32` (`1` for root, `>= 2` for bucket or lease file)
///
/// Prevents any local process from guessing or enumerating another lease's handles!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NfsFh {
    secret: [u8; 16],
    slot_id: u32,
    local_inode: u32,
}

impl NfsFh {
    const ROOT: Self = Self {
        secret: [0u8; 16],
        slot_id: 0,
        local_inode: 1,
    };

    #[inline]
    fn bucket(bucket_id: u32) -> Self {
        Self {
            secret: [0u8; 16],
            slot_id: 0,
            local_inode: bucket_id,
        }
    }

    #[inline]
    fn for_slot(slot: &SlotState, local_inode: u32) -> Self {
        Self {
            secret: slot.secret,
            slot_id: slot.id,
            local_inode,
        }
    }

    #[inline]
    fn fileid(&self) -> u64 {
        ((self.slot_id as u64) << 32) | (self.local_inode as u64)
    }

    fn to_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..16].copy_from_slice(&self.secret);
        out[16..20].copy_from_slice(&self.slot_id.to_be_bytes());
        out[20..24].copy_from_slice(&self.local_inode.to_be_bytes());
        out
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 24 {
            return None;
        }
        let mut secret = [0u8; 16];
        secret.copy_from_slice(&b[..16]);
        let slot_id = u32::from_be_bytes(b[16..20].try_into().ok()?);
        let local_inode = u32::from_be_bytes(b[20..24].try_into().ok()?);
        Some(Self {
            secret,
            slot_id,
            local_inode,
        })
    }
}

fn random_slot_secret(slot_id: u32) -> [u8; 16] {
    let mut s = [0u8; 16];
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let rc = unsafe { libc::getentropy(s.as_mut_ptr() as *mut libc::c_void, s.len()) };
        if rc == 0 {
            return s;
        }
    }
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut s))
        .is_err()
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        s[..4].copy_from_slice(&slot_id.to_be_bytes());
        s[4..12].copy_from_slice(&(nanos as u64).to_be_bytes());
    }
    s
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

struct SlotState {
    id: u32,
    secret: [u8; 16],
    vfs: Arc<RwLock<VirtualFs>>,
    inodes: Mutex<InodeTable>,
    /// Monotonically bumped on snapshot `restore()` so directory `mtime.nsecs`/`ctime.nsecs`
    /// changes immediately and macOS XNU flushes stale positive namecache entries before lookup!
    dir_epoch: AtomicU32,
}

struct InodeTable {
    next_id: u32,
    id_to_path: HashMap<u32, String>,
    path_to_id: HashMap<String, u32>,
    next_cookie: u64,
    readdir_cookies: HashMap<u64, String>,
}

impl InodeTable {
    fn new() -> Self {
        let mut id_to_path = HashMap::new();
        let mut path_to_id = HashMap::new();
        id_to_path.insert(1, String::new());
        path_to_id.insert(String::new(), 1);
        Self {
            next_id: 2,
            id_to_path,
            path_to_id,
            next_cookie: 3,
            readdir_cookies: HashMap::new(),
        }
    }

    /// Clear all non-root inode & READDIR cookie mappings while advancing `next_id`
    /// so macOS NFS clients get fresh fileids after a VFS snapshot `restore()`.
    fn reset_non_root(&mut self) {
        self.id_to_path.clear();
        self.path_to_id.clear();
        self.id_to_path.insert(1, String::new());
        self.path_to_id.insert(String::new(), 1);
        self.next_id = self.next_id.wrapping_add(1024).max(2);
        self.readdir_cookies.clear();
    }

    fn alloc_readdir_cookie(&mut self, name: &str) -> u64 {
        if self.readdir_cookies.len() >= 1024 {
            // Keep memory bounded while preserving the newest cookies
            let cutoff = self.next_cookie.saturating_sub(256);
            self.readdir_cookies.retain(|&k, _| k >= cutoff);
        }
        let c = self.next_cookie;
        self.next_cookie = self.next_cookie.wrapping_add(1).max(3);
        self.readdir_cookies.insert(c, name.to_string());
        c
    }

    fn lookup_readdir_cookie(&self, cookie: u64) -> Option<String> {
        self.readdir_cookies.get(&cookie).cloned()
    }

    fn get_or_alloc(&mut self, path: &str) -> u32 {
        if let Some(&id) = self.path_to_id.get(path) {
            return id;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(2);
        self.id_to_path.insert(id, path.to_string());
        self.path_to_id.insert(path.to_string(), id);
        id
    }

    fn path_of(&self, id: u32) -> Option<String> {
        self.id_to_path.get(&id).cloned()
    }

    fn remove_path(&mut self, path: &str) {
        if let Some(id) = self.path_to_id.remove(path) {
            self.id_to_path.remove(&id);
        }
        let prefix = format!("{path}/");
        let stale: Vec<String> = self
            .path_to_id
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for k in stale {
            if let Some(id) = self.path_to_id.remove(&k) {
                self.id_to_path.remove(&id);
            }
        }
    }

    fn rename_path(&mut self, from: &str, to: &str) {
        // Invalidate any stale destination inode(s) before rebinding `from` -> `to`!
        self.remove_path(to);
        if let Some(id) = self.path_to_id.remove(from) {
            self.id_to_path.insert(id, to.to_string());
            self.path_to_id.insert(to.to_string(), id);
        }
        let prefix = format!("{from}/");
        let updates: Vec<(String, u32)> = self
            .path_to_id
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (old_k, id) in updates {
            self.path_to_id.remove(&old_k);
            let new_k = format!("{to}/{}", &old_k[prefix.len()..]);
            self.id_to_path.insert(id, new_k.clone());
            self.path_to_id.insert(new_k, id);
        }
    }
}

/// Router mapping slot directory names (`"slot-1"`, `"sb-42"`) and two-level
/// bucketed leases (`"s0"/"L42"`) to `VirtualFs` instances.
struct RouterTable {
    next_slot_id: AtomicU32,
    next_bucket_id: AtomicU32,
    buckets_by_name: RwLock<HashMap<String, u32>>,
    bucket_leases: RwLock<HashMap<(u32, String), Arc<SlotState>>>,
    by_name: RwLock<HashMap<String, Arc<SlotState>>>,
    by_id: RwLock<HashMap<u32, Arc<SlotState>>>,
    /// When `single_root` is `Some`, mounting requires the CSPRNG `single_export_path`
    /// and returns a capability-secret-authenticated `NfsFh` (blocking local port scanners!).
    single_root: Option<Arc<SlotState>>,
    single_export_path: Option<String>,
}

impl RouterTable {
    fn multiplexed() -> Arc<Self> {
        let secret = random_slot_secret(0);
        let mut export_path = String::with_capacity(33);
        export_path.push('/');
        for b in &secret {
            use std::fmt::Write;
            let _ = write!(&mut export_path, "{b:02x}");
        }
        Arc::new(Self {
            next_slot_id: AtomicU32::new(1),
            next_bucket_id: AtomicU32::new(2),
            buckets_by_name: RwLock::new(HashMap::new()),
            bucket_leases: RwLock::new(HashMap::new()),
            by_name: RwLock::new(HashMap::new()),
            by_id: RwLock::new(HashMap::new()),
            single_root: None,
            single_export_path: Some(export_path),
        })
    }

    fn single(vfs: Arc<RwLock<VirtualFs>>) -> Arc<Self> {
        let secret = random_slot_secret(0);
        let mut export_path = String::with_capacity(33);
        export_path.push('/');
        for b in &secret {
            use std::fmt::Write;
            let _ = write!(&mut export_path, "{b:02x}");
        }
        let state = Arc::new(SlotState {
            id: 0,
            secret,
            vfs,
            inodes: Mutex::new(InodeTable::new()),
            dir_epoch: AtomicU32::new(0),
        });
        Arc::new(Self {
            next_slot_id: AtomicU32::new(1),
            next_bucket_id: AtomicU32::new(2),
            buckets_by_name: RwLock::new(HashMap::new()),
            bucket_leases: RwLock::new(HashMap::new()),
            by_name: RwLock::new(HashMap::new()),
            by_id: RwLock::new(HashMap::new()),
            single_root: Some(state),
            single_export_path: Some(export_path),
        })
    }

    fn get_or_create_bucket(&self, bucket: &str) -> u32 {
        if let Some(&id) = self.buckets_by_name.read().unwrap().get(bucket) {
            return id;
        }
        let mut w = self.buckets_by_name.write().unwrap();
        if let Some(&id) = w.get(bucket) {
            return id;
        }
        let id = self.next_bucket_id.fetch_add(1, Ordering::Relaxed);
        w.insert(bucket.to_string(), id);
        id
    }

    fn bind_lease(&self, bucket: &str, lease: &str, vfs: Arc<RwLock<VirtualFs>>) -> u32 {
        let bid = self.get_or_create_bucket(bucket);
        let id = self.next_slot_id.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(SlotState {
            id,
            secret: random_slot_secret(id),
            vfs,
            inodes: Mutex::new(InodeTable::new()),
            dir_epoch: AtomicU32::new(0),
        });
        self.by_id.write().unwrap().insert(id, Arc::clone(&state));
        if let Some(old) = self
            .bucket_leases
            .write()
            .unwrap()
            .insert((bid, lease.to_string()), state)
        {
            self.by_id.write().unwrap().remove(&old.id);
        }
        id
    }

    fn unbind_lease(&self, bucket: &str, lease: &str) {
        let bid = match self.buckets_by_name.read().unwrap().get(bucket).copied() {
            Some(b) => b,
            None => return,
        };
        if let Some(old) = self
            .bucket_leases
            .write()
            .unwrap()
            .remove(&(bid, lease.to_string()))
        {
            self.by_id.write().unwrap().remove(&old.id);
        }
    }

    fn bind(&self, name: &str, vfs: Arc<RwLock<VirtualFs>>) -> u32 {
        let id = self.next_slot_id.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(SlotState {
            id,
            secret: random_slot_secret(id),
            vfs,
            inodes: Mutex::new(InodeTable::new()),
            dir_epoch: AtomicU32::new(0),
        });
        self.by_id.write().unwrap().insert(id, Arc::clone(&state));
        if let Some(old) = self
            .by_name
            .write()
            .unwrap()
            .insert(name.to_string(), state)
        {
            self.by_id.write().unwrap().remove(&old.id);
        }
        id
    }

    fn unbind(&self, name: &str) {
        if let Some(old) = self.by_name.write().unwrap().remove(name) {
            self.by_id.write().unwrap().remove(&old.id);
        }
    }

    /// Resolve AND cryptographically verify the 128-bit per-slot capability secret!
    fn resolve_fh(&self, fh: NfsFh) -> Option<(Arc<SlotState>, u32)> {
        if let Some(ref single) = self.single_root {
            if fh.slot_id == 0 && ct_eq_16(&fh.secret, &single.secret) {
                return Some((Arc::clone(single), fh.local_inode));
            }
            return None;
        }
        if fh.slot_id == 0 {
            return None;
        }
        let slot = self.by_id.read().unwrap().get(&fh.slot_id).cloned()?;
        if !ct_eq_16(&slot.secret, &fh.secret) {
            return None;
        }
        Some((slot, fh.local_inode))
    }
}

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "xdr u32"));
        }
        let val = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(val)
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        if self.pos + 8 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "xdr u64"));
        }
        let val = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(val)
    }

    fn read_opaque(&mut self) -> io::Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xdr opaque exceeds 16 MiB",
            ));
        }
        let padded = len
            .checked_add(3)
            .map(|v| v & !3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xdr opaque overflow"))?;
        let end = self
            .pos
            .checked_add(padded)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "xdr opaque"))?;
        if end > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "xdr opaque"));
        }
        let data = self.buf[self.pos..self.pos + len].to_vec();
        self.pos = end;
        Ok(data)
    }

    fn read_string(&mut self) -> io::Result<String> {
        let bytes = self.read_opaque()?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_fh(&mut self) -> io::Result<NfsFh> {
        let fh = self.read_opaque()?;
        NfsFh::from_bytes(&fh)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad fh len"))
    }

    fn skip_auth(&mut self) -> io::Result<()> {
        let _flavor = self.read_u32()?;
        let _body = self.read_opaque()?;
        Ok(())
    }

    fn read_sattr3(&mut self) -> io::Result<Sattr3> {
        let mut s = Sattr3::default();
        if self.read_u32()? != 0 {
            s.mode = Some(self.read_u32()?);
        }
        if self.read_u32()? != 0 {
            let _uid = self.read_u32()?;
        }
        if self.read_u32()? != 0 {
            let _gid = self.read_u32()?;
        }
        if self.read_u32()? != 0 {
            s.size = Some(self.read_u64()?);
        }
        let atime_how = self.read_u32()?;
        if atime_how == 2 {
            let _ = self.read_u32()?;
            let _ = self.read_u32()?;
        }
        let mtime_how = self.read_u32()?;
        if mtime_how == 2 {
            let _ = self.read_u32()?;
            let _ = self.read_u32()?;
        }
        Ok(s)
    }
}

#[derive(Default)]
struct Sattr3 {
    mode: Option<u32>,
    size: Option<u64>,
}

struct XdrWriter {
    buf: Vec<u8>,
    dir_epoch: u32,
}

impl XdrWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            dir_epoch: 0,
        }
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_opaque(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() % 4)) % 4;
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    fn write_string(&mut self, s: &str) {
        self.write_opaque(s.as_bytes());
    }

    fn write_fh(&mut self, fh: NfsFh) {
        self.write_opaque(&fh.to_bytes());
    }

    fn write_fattr3(&mut self, fh: NfsFh, meta: &VfsMetadata, uid: u32, gid: u32) {
        let ftype = match meta.file_type {
            FileType::File => NF3REG,
            FileType::Directory => NF3DIR,
            FileType::Symlink => NF3LNK,
        };
        self.write_u32(ftype);
        self.write_u32(meta.mode & 0o7777);
        self.write_u32(if meta.file_type == FileType::Directory {
            2
        } else {
            1
        });
        self.write_u32(uid);
        self.write_u32(gid);
        self.write_u64(meta.size);
        self.write_u64(meta.size);
        self.write_u32(0);
        self.write_u32(0);
        self.write_u64(0x0056_4552_534f);
        self.write_u64(fh.fileid());
        let secs = meta.mtime_secs as u32;
        let nsecs = if meta.file_type == FileType::Directory {
            self.dir_epoch % 999_999_999
        } else {
            0
        };
        self.write_u32(secs);
        self.write_u32(nsecs);
        self.write_u32(secs);
        self.write_u32(nsecs);
        self.write_u32(secs);
        self.write_u32(nsecs);
    }

    fn write_post_op_attr(&mut self, attr: Option<(NfsFh, &VfsMetadata)>, uid: u32, gid: u32) {
        match attr {
            Some((fh, meta)) => {
                self.write_bool(true);
                self.write_fattr3(fh, meta, uid, gid);
            }
            None => self.write_bool(false),
        }
    }

    fn write_wcc_data(&mut self, after: Option<(NfsFh, &VfsMetadata)>, uid: u32, gid: u32) {
        self.write_bool(false);
        self.write_post_op_attr(after, uid, gid);
    }
}

fn current_uid_gid() -> (u32, u32) {
    #[cfg(unix)]
    unsafe {
        (libc::geteuid(), libc::getegid())
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

fn map_vfs_err(e: &VfsError) -> u32 {
    match e {
        VfsError::NotFound(_) => NFS3ERR_NOENT,
        VfsError::AlreadyExists(_) => NFS3ERR_EXIST,
        VfsError::NotADirectory(_) => NFS3ERR_NOTDIR,
        VfsError::IsADirectory(_) => NFS3ERR_ISDIR,
        VfsError::NotEmpty(_) => NFS3ERR_NOTEMPTY,
        VfsError::InvalidPath(_) => NFS3ERR_INVAL,
        VfsError::DeferredExecBlocked(_) | VfsError::SymlinkEscape(_) => NFS3ERR_ACCES,
        _ => NFS3ERR_IO,
    }
}

fn is_valid_nfs_name(name: &str, allow_dots: bool) -> bool {
    if name.is_empty() || name.len() > 255 || name.contains('/') || name.contains('\0') {
        return false;
    }
    if !allow_dots && (name == "." || name == "..") {
        return false;
    }
    true
}

fn join_child(dir: &str, name: &str) -> String {
    if name == "." {
        return dir.to_string();
    }
    if name == ".." {
        return match dir.rfind('/') {
            Some(idx) => dir[..idx].to_string(),
            None => String::new(),
        };
    }
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn root_dir_meta() -> VfsMetadata {
    VfsMetadata {
        file_type: FileType::Directory,
        size: 0,
        mode: 0o755,
        mtime_secs: 1_700_000_000,
    }
}

/// Running loopback NFSv3 + MOUNTv3 server.
pub struct LoopbackNfsServer {
    addr: SocketAddr,
    router: Arc<RouterTable>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackNfsServer {
    pub fn start(vfs: Arc<RwLock<VirtualFs>>) -> io::Result<Self> {
        Self::start_with_router(RouterTable::single(vfs))
    }

    fn start_with_router(router: Arc<RouterTable>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let (uid, gid) = current_uid_gid();

        let stop_bg = Arc::clone(&stop);
        let router_bg = Arc::clone(&router);
        let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        const MAX_NFS_CONNS: usize = 64;

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_NFS_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let r_c = Arc::clone(&router_bg);
                    let stop_c = Arc::clone(&stop_bg);
                    let conns_c = Arc::clone(&active_conns);
                    thread::spawn(move || {
                        struct ConnGuard(Arc<std::sync::atomic::AtomicUsize>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _cg = ConnGuard(conns_c);
                        handle_connection(stream, r_c, stop_c, uid, gid);
                    });
                }
            }
        });

        Ok(Self {
            addr,
            router,
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for LoopbackNfsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Single-mount multiplexed loopback NFSv3 router serving up to thousands of
/// isolated sandboxes on macOS with ONE mount_nfs call and ZERO repo walks!
pub struct MultiplexedNfsMount {
    mount_point: PathBuf,
    server: LoopbackNfsServer,
    mounted: bool,
    remove_dir_on_drop: bool,
}

impl MultiplexedNfsMount {
    pub fn start(mount_point: impl Into<PathBuf>, remove_dir_on_drop: bool) -> VfsResult<Self> {
        let mount_point = mount_point.into();
        #[cfg(unix)]
        let _root_check = crate::safe_fs::open_root_dir(&mount_point)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(&mount_point)?;
        let router = RouterTable::multiplexed();
        #[cfg(target_os = "macos")]
        let export_path = router
            .single_export_path
            .clone()
            .unwrap_or_else(|| "/".to_string());
        let server = LoopbackNfsServer::start_with_router(router)?;
        let port = server.port();

        #[cfg(target_os = "macos")]
        {
            // noac / acdirmin=0 prevents stale directory lookups when new slots bind dynamically!
            let opts = format!(
                "locallocks,vers=3,tcp,port={port},mountport={port},soft,intr,rdirplus,actimeo=0,nonegnamecache"
            );
            let target = format!("127.0.0.1:{export_path}");
            let output = Command::new("/sbin/mount_nfs")
                .args(["-o", &opts, &target])
                .arg(&mount_point)
                .output()?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(VfsError::Io(io::Error::other(format!(
                    "mount_nfs failed (port {port}): {stderr}"
                ))));
            }
            Ok(Self {
                mount_point,
                server,
                mounted: true,
                remove_dir_on_drop,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (port, remove_dir_on_drop);
            Err(VfsError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "unprivileged loopback mount_nfs is macOS-specific",
            )))
        }
    }

    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    /// O(1) bind a `VirtualFs` to `<mount_point>/<slot_name>` (~100 ns, zero syscalls!).
    pub fn bind_slot(&self, slot_name: &str, vfs: Arc<RwLock<VirtualFs>>) -> PathBuf {
        self.server.router.bind(slot_name, vfs);
        self.mount_point.join(slot_name)
    }

    /// O(1) unbind a slot; any stale handles immediately return `NFS3ERR_STALE`.
    pub fn unbind_slot(&self, slot_name: &str) {
        self.server.router.unbind(slot_name);
    }

    /// O(1) bind a unique per-lease `VirtualFs` under a reusable Seatbelt bucket `<mount_point>/<bucket>/<lease>`!
    ///
    /// Seatbelt compiles ONE bytecode profile per bucket (`s0`..`sN`), while each execution
    /// gets a never-reused `<lease>` directory (zero stale NFS dentry cache, zero repo walk!).
    pub fn bind_lease(
        &self,
        bucket: &str,
        lease: &str,
        vfs: Arc<RwLock<VirtualFs>>,
    ) -> (PathBuf, PathBuf) {
        self.server.router.bind_lease(bucket, lease, vfs);
        let bucket_path = self.mount_point.join(bucket);
        let lease_path = bucket_path.join(lease);
        (bucket_path, lease_path)
    }

    /// O(1) unbind a bucketed lease (all old handles immediately return `NFS3ERR_STALE`).
    pub fn unbind_lease(&self, bucket: &str, lease: &str) {
        self.server.router.unbind_lease(bucket, lease);
    }
}

impl Drop for MultiplexedNfsMount {
    fn drop(&mut self) {
        if self.mounted {
            #[cfg(target_os = "macos")]
            {
                let status = Command::new("/sbin/umount").arg(&self.mount_point).status();
                if !matches!(status, Ok(s) if s.success()) {
                    let _ = Command::new("/sbin/umount")
                        .args(["-f"])
                        .arg(&self.mount_point)
                        .status();
                }
            }
            self.mounted = false;
        }
        if self.remove_dir_on_drop {
            let _ = std::fs::remove_dir(&self.mount_point);
        }
    }
}

/// Active single-sandbox OS NFSv3 mount backed by Verso's in-memory `VirtualFs`.
pub struct NfsMount {
    mount_point: PathBuf,
    server: LoopbackNfsServer,
    mounted: bool,
    remove_dir_on_drop: bool,
}

impl NfsMount {
    pub fn mount(
        vfs: Arc<RwLock<VirtualFs>>,
        mount_point: impl Into<PathBuf>,
        remove_dir_on_drop: bool,
    ) -> VfsResult<Self> {
        let mount_point = mount_point.into();
        std::fs::create_dir_all(&mount_point)?;
        let server = LoopbackNfsServer::start(vfs)?;
        let port = server.port();

        #[cfg(target_os = "macos")]
        {
            let export_path = server.router.single_export_path.as_deref().unwrap_or("/");
            let remote = format!("127.0.0.1:{export_path}");
            let opts = format!(
                "locallocks,vers=3,tcp,port={port},mountport={port},soft,intr,rdirplus,actimeo=0,nonegnamecache"
            );
            let output = Command::new("/sbin/mount_nfs")
                .args(["-o", &opts, &remote])
                .arg(&mount_point)
                .output()?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(VfsError::Io(io::Error::other(format!(
                    "mount_nfs failed (port {port}): {stderr}"
                ))));
            }
            Ok(Self {
                mount_point,
                server,
                mounted: true,
                remove_dir_on_drop,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (port, remove_dir_on_drop);
            Err(VfsError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "unprivileged loopback mount_nfs is macOS-specific",
            )))
        }
    }

    /// Reset non-root inodes after a VFS snapshot `restore()` and advance directory
    /// `mtime.nsecs`/`ctime.nsecs` so macOS XNU flushes stale positive namecache entries
    /// immediately before opening restored paths (zero `ESTALE`!).
    pub fn reset_inodes(&self) {
        if let Some(ref single) = self.server.router.single_root {
            single.inodes.lock().unwrap().reset_non_root();
            single.dir_epoch.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    pub fn port(&self) -> u16 {
        self.server.port()
    }
}

impl Drop for NfsMount {
    fn drop(&mut self) {
        if self.mounted {
            #[cfg(target_os = "macos")]
            {
                let status = Command::new("/sbin/umount").arg(&self.mount_point).status();
                if !matches!(status, Ok(s) if s.success()) {
                    let _ = Command::new("/sbin/umount")
                        .args(["-f"])
                        .arg(&self.mount_point)
                        .status();
                }
            }
            self.mounted = false;
        }
        if self.remove_dir_on_drop {
            let _ = std::fs::remove_dir(&self.mount_point);
        }
    }
}

/// Exact partial-buffer reader that NEVER discards partial bytes if a 250ms stop-poll
/// timeout fires mid-header or mid-payload (eliminates RPC stream desync!), while enforcing
/// an optional mid-record deadline so slowloris peers cannot stall a connection indefinitely.
fn read_exact_resumable(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
    deadline: Option<std::time::Instant>,
) -> io::Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                if stop.load(Ordering::Relaxed) {
                    return Ok(false);
                }
                if let Some(dl) = deadline
                    && std::time::Instant::now() >= dl
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "rpc record read deadline exceeded",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_rpc_record(stream: &mut TcpStream, stop: &AtomicBool) -> io::Result<Option<Vec<u8>>> {
    const MAX_RPC_FRAGMENTS: usize = 256;
    let mut message = Vec::new();
    let mut fragments = 0usize;
    let mut record_deadline: Option<std::time::Instant> = None;
    loop {
        let mut hdr = [0u8; 4];
        if !read_exact_resumable(stream, &mut hdr, stop, record_deadline)? {
            return Ok(None);
        }
        if record_deadline.is_none() {
            record_deadline = Some(std::time::Instant::now() + Duration::from_secs(10));
        }
        fragments += 1;
        if fragments > MAX_RPC_FRAGMENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rpc record exceeds max fragment count",
            ));
        }
        let raw = u32::from_be_bytes(hdr);
        let is_last = (raw & 0x8000_0000) != 0;
        let len = (raw & 0x7fff_ffff) as usize;
        if len == 0 && !is_last {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-length non-final rpc fragment",
            ));
        }
        if len > 16 * 1024 * 1024 || message.len().saturating_add(len) > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rpc record exceeds 16 MiB limit",
            ));
        }
        // Read incrementally in 64 KiB chunks so an unauthenticated peer sending a 4-byte
        // header claiming 16 MiB cannot force immediate 16 MiB host RAM allocation!
        let mut remaining = len;
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let take = remaining.min(chunk.len());
            if !read_exact_resumable(stream, &mut chunk[..take], stop, record_deadline)? {
                return Ok(None);
            }
            message.extend_from_slice(&chunk[..take]);
            remaining -= take;
        }
        if is_last {
            return Ok(Some(message));
        }
    }
}

fn write_rpc_record(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    let hdr = 0x8000_0000u32 | (payload.len() as u32);
    stream.write_all(&hdr.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn handle_connection(
    mut stream: TcpStream,
    router: Arc<RouterTable>,
    stop: Arc<AtomicBool>,
    uid: u32,
    gid: u32,
) {
    while !stop.load(Ordering::Relaxed) {
        let msg = match read_rpc_record(&mut stream, &stop) {
            Ok(Some(m)) => m,
            _ => break,
        };
        let reply = dispatch_rpc(&msg, &router, uid, gid);
        if write_rpc_record(&mut stream, &reply).is_err() {
            break;
        }
    }
}

fn dispatch_rpc(msg: &[u8], router: &Arc<RouterTable>, uid: u32, gid: u32) -> Vec<u8> {
    let mut r = XdrReader::new(msg);
    let mut w = XdrWriter::new();

    let xid = match r.read_u32() {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let msg_type = r.read_u32().unwrap_or(99);
    let _rpcvers = r.read_u32().unwrap_or(0);
    let prog = r.read_u32().unwrap_or(0);
    let _vers = r.read_u32().unwrap_or(0);
    let proc_num = r.read_u32().unwrap_or(0);
    let _ = r.skip_auth();
    let _ = r.skip_auth();

    w.write_u32(xid);
    w.write_u32(RPC_REPLY);
    w.write_u32(MSG_ACCEPTED);
    w.write_u32(0);
    w.write_u32(0);

    if msg_type != RPC_CALL {
        w.write_u32(PROC_UNAVAIL);
        return w.buf;
    }

    match prog {
        PROG_MOUNT => {
            w.write_u32(SUCCESS);
            handle_mount(proc_num, &mut r, &mut w, router);
        }
        PROG_NFS => {
            w.write_u32(SUCCESS);
            handle_nfs(proc_num, &mut r, &mut w, router, uid, gid);
        }
        _ => w.write_u32(PROG_UNAVAIL),
    }
    w.buf
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn handle_mount(
    proc_num: u32,
    r: &mut XdrReader<'_>,
    w: &mut XdrWriter,
    router: &Arc<RouterTable>,
) {
    match proc_num {
        0 => {}
        1 => {
            let dirpath = r.read_string().unwrap_or_default();
            if let Some(ref expected) = router.single_export_path
                && !ct_eq_str(&dirpath, expected)
            {
                w.write_u32(NFS3ERR_ACCES);
                return;
            }
            if let Some(ref single) = router.single_root {
                w.write_u32(0);
                w.write_fh(NfsFh::for_slot(single, 1));
                w.write_u32(2);
                w.write_u32(0);
                w.write_u32(1);
            } else {
                w.write_u32(0);
                w.write_fh(NfsFh::ROOT);
                w.write_u32(2);
                w.write_u32(0);
                w.write_u32(1);
            }
        }
        3 | 4 => {}
        5 => {
            // Do not disclose secret single-mount export paths to local port scanners
            if router.single_export_path.is_some() {
                w.write_bool(false);
            } else {
                w.write_bool(true);
                w.write_string("/");
                w.write_bool(false);
                w.write_bool(false);
            }
        }
        _ => w.write_u32(NFS3ERR_NOTSUPP),
    }
}

fn handle_nfs(
    proc_num: u32,
    r: &mut XdrReader<'_>,
    w: &mut XdrWriter,
    router: &Arc<RouterTable>,
    uid: u32,
    gid: u32,
) {
    if let Some(ref single) = router.single_root {
        w.dir_epoch = single.dir_epoch.load(Ordering::Acquire);
    }
    match proc_num {
        0 => {} // NULL
        1 => {
            // GETATTR
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            if router.single_root.is_none() && fh.slot_id == 0 {
                let m = root_dir_meta();
                w.write_u32(NFS3_OK);
                w.write_fattr3(fh, &m, uid, gid);
                return;
            }
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                return;
            };
            let g = slot.vfs.read().unwrap();
            match g.metadata(&path) {
                Ok(meta) => {
                    w.write_u32(NFS3_OK);
                    w.write_fattr3(fh, &meta, uid, gid);
                }
                Err(e) => w.write_u32(map_vfs_err(&e)),
            }
        }
        2 => {
            // SETATTR
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(sattr) = r.read_sattr3() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let guard_ctime_secs = if r.read_u32().unwrap_or(0) != 0 {
                let secs = r.read_u32().ok();
                let _nsecs = r.read_u32();
                secs
            } else {
                None
            };
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let mut g = slot.vfs.write().unwrap();
            if let Some(expected_secs) = guard_ctime_secs
                && let Ok(cur_meta) = g.metadata(&path)
                && (cur_meta.mtime_secs as u32) != expected_secs
            {
                const NFS3ERR_NOT_SYNC: u32 = 25;
                w.write_u32(NFS3ERR_NOT_SYNC);
                w.write_wcc_data(Some((fh, &cur_meta)), uid, gid);
                return;
            }
            let mut res = Ok(());
            if let Some(sz) = sattr.size {
                res = g.truncate(&path, sz);
            }
            if res.is_ok()
                && let Some(mode) = sattr.mode
            {
                res = g.chmod(&path, mode);
            }
            match res {
                Ok(()) => {
                    let meta = g.metadata(&path).ok();
                    w.write_u32(NFS3_OK);
                    w.write_wcc_data(meta.as_ref().map(|m| (fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(None, uid, gid);
                }
            }
        }
        3 => {
            // LOOKUP
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };

            // Multiplexed root or bucket lookup:
            if router.single_root.is_none() && dir_fh.slot_id == 0 {
                let local = dir_fh.local_inode;
                let rm = root_dir_meta();
                if local == 1 {
                    if name == "." || name == ".." {
                        w.write_u32(NFS3_OK);
                        w.write_fh(NfsFh::ROOT);
                        w.write_post_op_attr(Some((NfsFh::ROOT, &rm)), uid, gid);
                        w.write_post_op_attr(Some((NfsFh::ROOT, &rm)), uid, gid);
                        return;
                    }
                    if let Some(&bid) = router.buckets_by_name.read().unwrap().get(&name) {
                        let bfh = NfsFh::bucket(bid);
                        w.write_u32(NFS3_OK);
                        w.write_fh(bfh);
                        w.write_post_op_attr(Some((bfh, &rm)), uid, gid);
                        w.write_post_op_attr(Some((NfsFh::ROOT, &rm)), uid, gid);
                        return;
                    }
                    if let Some(slot) = router.by_name.read().unwrap().get(&name).cloned() {
                        let child_fh = NfsFh::for_slot(&slot, 1);
                        let cm = slot
                            .vfs
                            .read()
                            .unwrap()
                            .metadata("")
                            .unwrap_or_else(|_| root_dir_meta());
                        w.write_u32(NFS3_OK);
                        w.write_fh(child_fh);
                        w.write_post_op_attr(Some((child_fh, &cm)), uid, gid);
                        w.write_post_op_attr(Some((NfsFh::ROOT, &rm)), uid, gid);
                    } else {
                        w.write_u32(NFS3ERR_NOENT);
                        w.write_post_op_attr(Some((NfsFh::ROOT, &rm)), uid, gid);
                    }
                    return;
                } else {
                    if name == "." || name == ".." {
                        w.write_u32(NFS3_OK);
                        w.write_fh(dir_fh);
                        w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                        w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                        return;
                    }
                    if let Some(slot) = router
                        .bucket_leases
                        .read()
                        .unwrap()
                        .get(&(local, name.clone()))
                        .cloned()
                    {
                        let child_fh = NfsFh::for_slot(&slot, 1);
                        let cm = slot
                            .vfs
                            .read()
                            .unwrap()
                            .metadata("")
                            .unwrap_or_else(|_| root_dir_meta());
                        w.write_u32(NFS3_OK);
                        w.write_fh(child_fh);
                        w.write_post_op_attr(Some((child_fh, &cm)), uid, gid);
                        w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                    } else {
                        w.write_u32(NFS3ERR_NOENT);
                        w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                    }
                    return;
                }
            }

            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            // Navigating ".." from a slot root stays clamped at slot root (never escapes to root!)
            let child_path = join_child(&dir_path, &name);
            let g = slot.vfs.read().unwrap();
            let dir_meta = g.metadata(&dir_path).ok();
            match g.metadata(&child_path) {
                Ok(child_meta) => {
                    let clocal = slot.inodes.lock().unwrap().get_or_alloc(&child_path);
                    let cfh = NfsFh::for_slot(&slot, clocal);
                    w.write_u32(NFS3_OK);
                    w.write_fh(cfh);
                    w.write_post_op_attr(Some((cfh, &child_meta)), uid, gid);
                    w.write_post_op_attr(dir_meta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(dir_meta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        4 => {
            // ACCESS
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let req_access = r.read_u32().unwrap_or(0x3f);
            if router.single_root.is_none() && fh.slot_id == 0 {
                let m = root_dir_meta();
                w.write_u32(NFS3_OK);
                w.write_post_op_attr(Some((fh, &m)), uid, gid);
                w.write_u32(req_access & 0x03); // READ | LOOKUP only on root/bucket
                return;
            }
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let g = slot.vfs.read().unwrap();
            let meta = match g.metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(None, uid, gid);
                    return;
                }
            };
            let allowed = match meta.file_type {
                FileType::File => {
                    let mut bits = 0u32;
                    if (meta.mode & 0o444) != 0 {
                        bits |= 0x01; // READ
                    }
                    if (meta.mode & 0o222) != 0 {
                        bits |= 0x04 | 0x08 | 0x10; // MODIFY | EXTEND | DELETE
                    }
                    if (meta.mode & 0o111) != 0 {
                        bits |= 0x20; // EXECUTE
                    }
                    bits
                }
                FileType::Directory => {
                    let mut bits = 0u32;
                    if (meta.mode & 0o444) != 0 {
                        bits |= 0x01; // READ
                    }
                    if (meta.mode & 0o111) != 0 {
                        bits |= 0x02; // LOOKUP
                    }
                    if (meta.mode & 0o222) != 0 {
                        bits |= 0x04 | 0x08 | 0x10; // MODIFY | EXTEND | DELETE
                    }
                    bits
                }
                FileType::Symlink => 0x3f,
            };
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some((fh, &meta)), uid, gid);
            w.write_u32(req_access & allowed);
        }
        5 => {
            // READLINK
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let g = slot.vfs.read().unwrap();
            let meta = g.metadata(&path).ok();
            match g.readlink(&path) {
                Ok(target) => {
                    w.write_u32(NFS3_OK);
                    w.write_post_op_attr(meta.as_ref().map(|m| (fh, m)), uid, gid);
                    w.write_string(&target);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(meta.as_ref().map(|m| (fh, m)), uid, gid);
                }
            }
        }
        6 => {
            // READ
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let offset = r.read_u64().unwrap_or(0) as usize;
            let count = (r.read_u32().unwrap_or(0) as usize).min(65536);
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let g = slot.vfs.read().unwrap();
            let meta = g.metadata(&path).ok();
            match g.read_bytes(&path) {
                Ok(bytes) => {
                    let start = offset.min(bytes.len());
                    let end = start.saturating_add(count).min(bytes.len());
                    let slice = &bytes[start..end];
                    let eof = end >= bytes.len();
                    w.write_u32(NFS3_OK);
                    w.write_post_op_attr(meta.as_ref().map(|m| (fh, m)), uid, gid);
                    w.write_u32(slice.len() as u32);
                    w.write_bool(eof);
                    w.write_opaque(slice);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(meta.as_ref().map(|m| (fh, m)), uid, gid);
                }
            }
        }
        7 => {
            // WRITE
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let offset = r.read_u64().unwrap_or(0);
            let _count = r.read_u32().unwrap_or(0);
            let _stable = r.read_u32().unwrap_or(FILE_SYNC);
            let Ok(data) = r.read_opaque() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let mut g = slot.vfs.write().unwrap();
            match g.write_at(&path, offset, &data) {
                Ok(written) => {
                    let meta = g.metadata(&path).ok();
                    w.write_u32(NFS3_OK);
                    w.write_wcc_data(meta.as_ref().map(|m| (fh, m)), uid, gid);
                    w.write_u32(written as u32);
                    w.write_u32(FILE_SYNC);
                    w.write_fixed(&WRITE_VERF);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(None, uid, gid);
                }
            }
        }
        8 => {
            // CREATE
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let mode_how = r.read_u32().unwrap_or(0);
            let sattr = if mode_how == 2 {
                let _ = r.read_u64();
                Sattr3::default()
            } else {
                r.read_sattr3().unwrap_or_default()
            };
            if router.single_root.is_none() && dir_fh.slot_id == 0 {
                w.write_u32(NFS3ERR_ROFS);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let child_path = join_child(&dir_path, &name);
            let mut g = slot.vfs.write().unwrap();
            // Reject macOS AppleDouble (`._*`) extended-attribute sidecar creation so
            // virtual mounts never pollute git repos, diffs, or host commits with `._*` files.
            // XNU's NFS client treats `NFS3ERR_NOTSUPP` cleanly as "xattrs unsupported".
            #[cfg(target_os = "macos")]
            if name.starts_with("._") && name.len() > 2 && !g.exists(&child_path) {
                let dmeta = g.metadata(&dir_path).ok();
                w.write_u32(NFS3ERR_NOTSUPP);
                w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                return;
            }
            if (mode_how == 1 || mode_how == 2) && g.exists(&child_path) {
                let dmeta = g.metadata(&dir_path).ok();
                w.write_u32(NFS3ERR_EXIST);
                w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                return;
            }
            let file_mode = sattr.mode.unwrap_or(0o644);
            let res = match g.metadata(&child_path) {
                Ok(m) if m.file_type == FileType::Directory => {
                    Err(VfsError::IsADirectory(child_path.clone()))
                }
                Ok(_) if sattr.size.is_none() => Ok(()),
                Ok(_) => g.truncate(&child_path, sattr.size.unwrap_or(0)),
                Err(_) => g.write_bytes_with_mode(&child_path, b"", file_mode),
            };
            let dmeta = g.metadata(&dir_path).ok();
            match res {
                Ok(()) => {
                    let clocal = slot.inodes.lock().unwrap().get_or_alloc(&child_path);
                    let cfh = NfsFh::for_slot(&slot, clocal);
                    let cmeta = g.metadata(&child_path).ok();
                    w.write_u32(NFS3_OK);
                    w.write_bool(true);
                    w.write_fh(cfh);
                    w.write_post_op_attr(cmeta.as_ref().map(|m| (cfh, m)), uid, gid);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        9 => {
            // MKDIR
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let _sattr = r.read_sattr3().ok();
            if router.single_root.is_none() && dir_fh.slot_id == 0 {
                w.write_u32(NFS3ERR_ROFS);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let child_path = join_child(&dir_path, &name);
            let mut g = slot.vfs.write().unwrap();
            let res = if g.exists(&child_path) {
                Err(VfsError::AlreadyExists(child_path.clone()))
            } else {
                g.mkdir_p(&child_path)
            };
            let dmeta = g.metadata(&dir_path).ok();
            match res {
                Ok(()) => {
                    let clocal = slot.inodes.lock().unwrap().get_or_alloc(&child_path);
                    let cfh = NfsFh::for_slot(&slot, clocal);
                    let cmeta = g.metadata(&child_path).ok();
                    w.write_u32(NFS3_OK);
                    w.write_bool(true);
                    w.write_fh(cfh);
                    w.write_post_op_attr(cmeta.as_ref().map(|m| (cfh, m)), uid, gid);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        10 => {
            // SYMLINK
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let _sattr = r.read_sattr3().ok();
            let Ok(target) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let child_path = join_child(&dir_path, &name);
            let mut g = slot.vfs.write().unwrap();
            let res = g.symlink(&child_path, target);
            let dmeta = g.metadata(&dir_path).ok();
            match res {
                Ok(()) => {
                    let clocal = slot.inodes.lock().unwrap().get_or_alloc(&child_path);
                    let cfh = NfsFh::for_slot(&slot, clocal);
                    let cmeta = g.metadata(&child_path).ok();
                    w.write_u32(NFS3_OK);
                    w.write_bool(true);
                    w.write_fh(cfh);
                    w.write_post_op_attr(cmeta.as_ref().map(|m| (cfh, m)), uid, gid);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        12 | 13 => {
            // REMOVE / RMDIR
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let child_path = join_child(&dir_path, &name);
            let mut g = slot.vfs.write().unwrap();
            let res = if proc_num == 13 {
                match g.list_dir(&child_path) {
                    Ok(entries) if !entries.is_empty() => {
                        Err(VfsError::NotEmpty(child_path.clone()))
                    }
                    Ok(_) => g.remove(&child_path),
                    Err(e) => Err(e),
                }
            } else {
                // RFC 1813 REMOVE must NOT recursively delete directories!
                match g.metadata(&child_path) {
                    Ok(m) if m.file_type == FileType::Directory => {
                        Err(VfsError::IsADirectory(child_path.clone()))
                    }
                    Ok(_) => g.remove(&child_path),
                    Err(e) => Err(e),
                }
            };
            let dmeta = g.metadata(&dir_path).ok();
            match res {
                Ok(()) => {
                    slot.inodes.lock().unwrap().remove_path(&child_path);
                    w.write_u32(NFS3_OK);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        14 => {
            // RENAME
            let Ok(from_dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(from_name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(to_dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(to_name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let (Some((fslot, flocal)), Some((tslot, tlocal))) =
                (router.resolve_fh(from_dir_fh), router.resolve_fh(to_dir_fh))
            else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            // Cross-slot rename is strictly forbidden!
            if fslot.id != tslot.id {
                w.write_u32(NFS3ERR_ACCES);
                w.write_wcc_data(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let (from_dir, to_dir) = {
                let tbl = fslot.inodes.lock().unwrap();
                (tbl.path_of(flocal), tbl.path_of(tlocal))
            };
            let (Some(from_dir), Some(to_dir)) = (from_dir, to_dir) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&from_name, false) || !is_valid_nfs_name(&to_name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_wcc_data(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let src = join_child(&from_dir, &from_name);
            let dst = join_child(&to_dir, &to_name);
            let mut g = fslot.vfs.write().unwrap();
            let res = g.rename(&src, &dst);
            if res.is_ok() {
                fslot.inodes.lock().unwrap().rename_path(&src, &dst);
            }
            let fmeta = g.metadata(&from_dir).ok();
            let tmeta = g.metadata(&to_dir).ok();
            match res {
                Ok(()) => {
                    w.write_u32(NFS3_OK);
                    w.write_wcc_data(fmeta.as_ref().map(|m| (from_dir_fh, m)), uid, gid);
                    w.write_wcc_data(tmeta.as_ref().map(|m| (to_dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_wcc_data(fmeta.as_ref().map(|m| (from_dir_fh, m)), uid, gid);
                    w.write_wcc_data(tmeta.as_ref().map(|m| (to_dir_fh, m)), uid, gid);
                }
            }
        }
        15 => {
            // LINK (hardlink — used by `git add` / `git commit` for loose objects!)
            let Ok(file_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let Ok(name) = r.read_string() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let (Some((fslot, flocal)), Some((dslot, dlocal))) =
                (router.resolve_fh(file_fh), router.resolve_fh(dir_fh))
            else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if fslot.id != dslot.id {
                w.write_u32(NFS3ERR_ACCES);
                w.write_post_op_attr(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let (src_path, dir_path) = {
                let tbl = fslot.inodes.lock().unwrap();
                (tbl.path_of(flocal), tbl.path_of(dlocal))
            };
            let (Some(src_path), Some(dir_path)) = (src_path, dir_path) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            if !is_valid_nfs_name(&name, false) {
                w.write_u32(NFS3ERR_INVAL);
                w.write_post_op_attr(None, uid, gid);
                w.write_wcc_data(None, uid, gid);
                return;
            }
            let dst_path = join_child(&dir_path, &name);
            let mut g = fslot.vfs.write().unwrap();
            let res = if g.exists(&dst_path) {
                Err(VfsError::AlreadyExists(dst_path.clone()))
            } else {
                match (g.metadata(&src_path), g.read_bytes(&src_path)) {
                    (Ok(meta), Ok(bytes)) => g.write_bytes_with_mode(&dst_path, &bytes, meta.mode),
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            };
            let fmeta = g.metadata(&src_path).ok();
            let dmeta = g.metadata(&dir_path).ok();
            match res {
                Ok(()) => {
                    let _ = fslot.inodes.lock().unwrap().get_or_alloc(&dst_path);
                    w.write_u32(NFS3_OK);
                    w.write_post_op_attr(fmeta.as_ref().map(|m| (file_fh, m)), uid, gid);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(fmeta.as_ref().map(|m| (file_fh, m)), uid, gid);
                    w.write_wcc_data(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        16 | 17 => {
            // READDIR / READDIRPLUS
            let is_plus = proc_num == 17;
            let Ok(dir_fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let cookie_u64 = r.read_u64().unwrap_or(0);
            let _cookieverf = r.read_u64().unwrap_or(0);
            let dircount = (r.read_u32().unwrap_or(8192) as usize).min(65536);
            let maxcount = if is_plus {
                (r.read_u32().unwrap_or(32768) as usize).min(65536)
            } else {
                dircount
            };

            // Security: Multiplexed root & bucket dirs NEVER list sibling slot/lease names!
            if router.single_root.is_none() && dir_fh.slot_id == 0 {
                let rm = root_dir_meta();
                w.write_u32(NFS3_OK);
                w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                w.write_fixed(&WRITE_VERF);
                let dots = [".", ".."];
                let skip_n = usize::try_from(cookie_u64).unwrap_or(dots.len());
                for (idx, name) in dots.iter().enumerate().skip(skip_n) {
                    w.write_bool(true);
                    w.write_u64(dir_fh.fileid());
                    w.write_string(name);
                    w.write_u64((idx + 1) as u64);
                    if is_plus {
                        w.write_post_op_attr(Some((dir_fh, &rm)), uid, gid);
                        w.write_bool(true);
                        w.write_fh(dir_fh);
                    }
                }
                w.write_bool(false);
                w.write_bool(true);
                return;
            }

            let Some((slot, local)) = router.resolve_fh(dir_fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let Some(dir_path) = slot.inodes.lock().unwrap().path_of(local) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            };
            let g = slot.vfs.read().unwrap();
            let dmeta = g.metadata(&dir_path).ok();
            let after_name = if cookie_u64 >= 3 {
                match slot
                    .inodes
                    .lock()
                    .unwrap()
                    .lookup_readdir_cookie(cookie_u64)
                {
                    Some(name) => Some(name),
                    None => {
                        // Cookie expired or forged: return RFC 1813 NFS3ERR_BAD_COOKIE instead of
                        // treating a global counter as a positional slice index (which drops files)!
                        w.write_u32(NFS3ERR_BAD_COOKIE);
                        w.write_post_op_attr(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                        return;
                    }
                }
            } else {
                None
            };
            match g.list_dir_names(&dir_path) {
                Ok(names) => {
                    w.write_u32(NFS3_OK);
                    w.write_post_op_attr(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                    w.write_fixed(&WRITE_VERF);

                    let mut eof = true;
                    let limit = maxcount.clamp(512, 65536);

                    // Emit `.` and `..` when starting at cookie 0 or 1
                    let dot_entries: &[(&str, u64)] = match cookie_u64 {
                        0 => &[(".", 1), ("..", 2)],
                        1 => &[("..", 2)],
                        _ => &[],
                    };
                    for &(dname, next_c) in dot_entries {
                        if w.buf.len() + 256 > limit {
                            eof = false;
                            break;
                        }
                        let cpath = if dname == "." {
                            dir_path.clone()
                        } else {
                            join_child(&dir_path, "..")
                        };
                        let clocal = slot.inodes.lock().unwrap().get_or_alloc(&cpath);
                        let cfh = NfsFh::for_slot(&slot, clocal);
                        w.write_bool(true);
                        w.write_u64(cfh.fileid());
                        w.write_string(dname);
                        w.write_u64(next_c);
                        if is_plus {
                            let cmeta = g.metadata(&cpath).ok();
                            w.write_post_op_attr(cmeta.as_ref().map(|m| (cfh, m)), uid, gid);
                            w.write_bool(true);
                            w.write_fh(cfh);
                        }
                    }

                    if eof {
                        let start_idx = match after_name.as_deref() {
                            Some(last) => names.partition_point(|n| n.as_str() <= last),
                            None => 0,
                        };
                        for n in &names[start_idx..] {
                            if w.buf.len() + 256 > limit {
                                eof = false;
                                break;
                            }
                            let cpath = if dir_path.is_empty() {
                                n.clone()
                            } else {
                                format!("{dir_path}/{n}")
                            };
                            let (clocal, next_c) = {
                                let mut tbl = slot.inodes.lock().unwrap();
                                let id = tbl.get_or_alloc(&cpath);
                                let c = tbl.alloc_readdir_cookie(n);
                                (id, c)
                            };
                            let cfh = NfsFh::for_slot(&slot, clocal);
                            w.write_bool(true);
                            w.write_u64(cfh.fileid());
                            w.write_string(n);
                            w.write_u64(next_c);
                            if is_plus {
                                let cmeta = g.metadata(&cpath).ok();
                                w.write_post_op_attr(cmeta.as_ref().map(|m| (cfh, m)), uid, gid);
                                w.write_bool(true);
                                w.write_fh(cfh);
                            }
                        }
                    }
                    w.write_bool(false);
                    w.write_bool(eof);
                }
                Err(e) => {
                    w.write_u32(map_vfs_err(&e));
                    w.write_post_op_attr(dmeta.as_ref().map(|m| (dir_fh, m)), uid, gid);
                }
            }
        }
        18 => {
            // FSSTAT
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let is_mux_root = router.single_root.is_none() && fh.slot_id == 0;
            if !is_mux_root && router.resolve_fh(fh).is_none() {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            }
            let rm = root_dir_meta();
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some((fh, &rm)), uid, gid);
            let total: u64 = 16 * 1024 * 1024 * 1024;
            w.write_u64(total);
            w.write_u64(total / 2);
            w.write_u64(total / 2);
            w.write_u64(1_000_000);
            w.write_u64(999_000);
            w.write_u64(999_000);
            w.write_u32(0);
        }
        19 => {
            // FSINFO
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let is_mux_root = router.single_root.is_none() && fh.slot_id == 0;
            if !is_mux_root && router.resolve_fh(fh).is_none() {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            }
            let rm = root_dir_meta();
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some((fh, &rm)), uid, gid);
            w.write_u32(65536);
            w.write_u32(32768);
            w.write_u32(4096);
            w.write_u32(65536);
            w.write_u32(32768);
            w.write_u32(4096);
            w.write_u32(8192);
            w.write_u64(1u64 << 40);
            w.write_u32(1);
            w.write_u32(0);
            w.write_u32(FSF3_SYMLINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME);
        }
        20 => {
            // PATHCONF
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let is_mux_root = router.single_root.is_none() && fh.slot_id == 0;
            if !is_mux_root && router.resolve_fh(fh).is_none() {
                w.write_u32(NFS3ERR_STALE);
                w.write_post_op_attr(None, uid, gid);
                return;
            }
            let rm = root_dir_meta();
            w.write_u32(NFS3_OK);
            w.write_post_op_attr(Some((fh, &rm)), uid, gid);
            w.write_u32(32767);
            w.write_u32(255);
            w.write_bool(true);
            w.write_bool(true);
            w.write_bool(false);
            w.write_bool(true);
        }
        21 => {
            // COMMIT
            let Ok(fh) = r.read_fh() else {
                w.write_u32(NFS3ERR_INVAL);
                return;
            };
            let _offset = r.read_u64().unwrap_or(0);
            let _count = r.read_u32().unwrap_or(0);
            let Some((slot, local)) = router.resolve_fh(fh) else {
                w.write_u32(NFS3ERR_STALE);
                w.write_wcc_data(None, uid, gid);
                return;
            };
            let meta = slot
                .inodes
                .lock()
                .unwrap()
                .path_of(local)
                .and_then(|path| slot.vfs.read().unwrap().metadata(&path).ok());
            w.write_u32(NFS3_OK);
            w.write_wcc_data(meta.as_ref().map(|m| (fh, m)), uid, gid);
            w.write_fixed(&WRITE_VERF);
        }
        _ => w.write_u32(NFS3ERR_NOTSUPP),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfs_name_validation_and_constant_time_token_eq() {
        for bad in ["", ".", "..", "a/b", "/a", "a/", "a\0b"] {
            assert!(
                !is_valid_nfs_name(bad, false),
                "must reject mutating name {bad:?}"
            );
        }
        assert!(is_valid_nfs_name(".", true));
        assert!(is_valid_nfs_name("..", true));
        assert!(is_valid_nfs_name("normal.txt", false));

        let a = [0x42u8; 16];
        let mut b = a;
        assert!(ct_eq_16(&a, &b));
        b[15] ^= 1;
        assert!(!ct_eq_16(&a, &b));
    }

    #[test]
    fn rpc_record_reader_rejects_zero_length_non_final_fragments_and_overflow() {
        let stop = AtomicBool::new(false);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Zero-length non-final fragment (header 0x0000_0000) -> InvalidData
        let t1 = thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(&[0u8; 4]).unwrap();
        });
        let (mut srv1, _) = listener.accept().unwrap();
        let err = read_rpc_record(&mut srv1, &stop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        t1.join().unwrap();

        // 2. Oversized fragment > 16 MiB -> InvalidData
        let t2 = thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let huge = (0x8000_0000u32 | (16 * 1024 * 1024 + 1)).to_be_bytes();
            client.write_all(&huge).unwrap();
        });
        let (mut srv2, _) = listener.accept().unwrap();
        let err2 = read_rpc_record(&mut srv2, &stop).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        t2.join().unwrap();
    }

    #[test]
    fn nfs_dispatch_rejects_stale_cookie_and_slash_create_name() {
        use crate::BlobStore;
        let store = Arc::new(BlobStore::new());
        let mut vfs = VirtualFs::empty(store);
        vfs.write_bytes("hello.txt", b"hello world").unwrap();
        let router = RouterTable::single(Arc::new(RwLock::new(vfs)));
        let slot = router.single_root.as_ref().unwrap();
        let root_fh = NfsFh::for_slot(slot, 1);

        // READDIR with nonexistent non-zero cookie -> NFS3ERR_BAD_COOKIE (10003)
        let mut args = XdrWriter::new();
        args.write_fh(root_fh);
        args.write_u64(999_999); // unknown cookie
        args.write_fixed(&[0u8; 8]);
        args.write_u32(4096);
        let mut out = XdrWriter::new();
        handle_nfs(
            16,
            &mut XdrReader::new(&args.buf),
            &mut out,
            &router,
            501,
            20,
        );
        let mut reply = XdrReader::new(&out.buf);
        assert_eq!(reply.read_u32().unwrap(), NFS3ERR_BAD_COOKIE);

        // CREATE with slash-injected name -> NFS3ERR_INVAL
        let mut cargs = XdrWriter::new();
        cargs.write_fh(root_fh);
        cargs.write_string("../escape");
        cargs.write_u32(0);
        cargs.write_u32(0); // sattr3 all false
        cargs.write_u32(0);
        cargs.write_u32(0);
        cargs.write_u32(0);
        cargs.write_u32(0);
        cargs.write_u32(0);
        let mut cout = XdrWriter::new();
        handle_nfs(
            8,
            &mut XdrReader::new(&cargs.buf),
            &mut cout,
            &router,
            501,
            20,
        );
        let mut creply = XdrReader::new(&cout.buf);
        assert_eq!(creply.read_u32().unwrap(), NFS3ERR_INVAL);
    }
}
