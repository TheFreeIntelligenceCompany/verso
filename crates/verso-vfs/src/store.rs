//! Bounded-RAM, disk-backed Content-Addressed Store (`BlobStore`) with LRU spill
//! and reachability garbage collection.
//!
//! Identical files across 1,000+ sandboxes are stored once by SHA-256 hash.
//! When resident RAM exceeds `max_ram_bytes`, cold blobs spill automatically to
//! an on-disk CAS directory and reload transparently on demand.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// 256-bit SHA-256 content hash identifying an immutable file blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobHash(pub [u8; 32]);

impl BlobHash {
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in &self.0 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    pub fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self(out))
    }
}

#[derive(Debug)]
struct CachedBlob {
    data: Arc<[u8]>,
    last_touch: AtomicU64,
}

/// Thread-safe, 16-way sharded, bounded-RAM content-addressed blob store.
#[derive(Debug)]
pub struct BlobStore {
    shards: [RwLock<HashMap<BlobHash, CachedBlob>>; 16],
    spill_dir: Option<PathBuf>,
    max_ram_bytes: usize,
    ram_bytes: AtomicUsize,
    disk_blobs: AtomicUsize,
    clock: AtomicU64,
    evict_cursor: AtomicUsize,
    gc_lock: Mutex<()>,
}

impl Default for BlobStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobStore {
    /// Create an in-memory bounded CAS (256 MiB RAM cap, no spill dir).
    pub fn new() -> Self {
        Self::with_limits(256 * 1024 * 1024, None)
    }

    /// Create a bounded-RAM CAS backed by an optional on-disk spill directory.
    pub fn with_limits(max_ram_bytes: usize, spill_dir: Option<PathBuf>) -> Self {
        let mut existing_disk_blobs = 0usize;
        if let Some(ref d) = spill_dir {
            let _ = fs::create_dir_all(d);
            if let Ok(buckets) = fs::read_dir(d) {
                for b in buckets.flatten() {
                    let bname = b.file_name();
                    let bstr = bname.to_string_lossy();
                    if bstr.len() == 2
                        && bstr.is_ascii()
                        && b.path().is_dir()
                        && let Ok(files) = fs::read_dir(b.path())
                    {
                        for f in files.flatten() {
                            let fname = f.file_name();
                            let fstr = fname.to_string_lossy();
                            if fstr.len() == 62
                                && fstr.is_ascii()
                                && BlobHash::from_hex(&format!("{bstr}{fstr}")).is_some()
                            {
                                existing_disk_blobs += 1;
                            }
                        }
                    }
                }
            }
        }
        Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            spill_dir,
            max_ram_bytes: max_ram_bytes.max(1024 * 1024),
            ram_bytes: AtomicUsize::new(0),
            disk_blobs: AtomicUsize::new(existing_disk_blobs),
            clock: AtomicU64::new(1),
            evict_cursor: AtomicUsize::new(0),
            gc_lock: Mutex::new(()),
        }
    }

    fn dec_disk_blobs(&self) {
        let mut cur = self.disk_blobs.load(Ordering::Relaxed);
        while cur > 0 {
            match self.disk_blobs.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    #[inline]
    fn shard(&self, hash: &BlobHash) -> &RwLock<HashMap<BlobHash, CachedBlob>> {
        &self.shards[(hash.0[0] & 0x0f) as usize]
    }

    fn spill_path(&self, hash: &BlobHash) -> Option<PathBuf> {
        let root = self.spill_dir.as_ref()?;
        let hex = hash.to_hex();
        Some(root.join(&hex[..2]).join(&hex[2..]))
    }

    /// Insert bytes into the store (deduplicated by SHA-256) and return `(hash, len)`.
    pub fn put(&self, data: impl AsRef<[u8]>) -> (BlobHash, usize) {
        let slice = data.as_ref();
        let hash = BlobHash::of(slice);
        let len = slice.len();
        let shard = self.shard(&hash);

        if let Ok(guard) = shard.read()
            && let Some(entry) = guard.get(&hash)
        {
            let tick = self.clock.fetch_add(1, Ordering::Relaxed);
            entry.last_touch.store(tick, Ordering::Relaxed);
            return (hash, len);
        }

        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        let arc: Arc<[u8]> = Arc::from(slice);

        // If RAM budget would be exceeded and disk spill is configured, spill cold entries
        if self.ram_bytes.load(Ordering::Relaxed).saturating_add(len) > self.max_ram_bytes {
            self.evict_cold_blobs(len);
        }

        if let Ok(mut guard) = shard.write()
            && !guard.contains_key(&hash)
        {
            guard.insert(
                hash,
                CachedBlob {
                    data: arc,
                    last_touch: AtomicU64::new(tick),
                },
            );
            self.ram_bytes.fetch_add(len, Ordering::Relaxed);
        }
        (hash, len)
    }

    /// Fetch an immutable blob by hash (zero-copy `Arc` clone from RAM, or reload from CAS spill).
    pub fn get(&self, hash: &BlobHash) -> Option<Arc<[u8]>> {
        if let Ok(guard) = self.shard(hash).read()
            && let Some(entry) = guard.get(hash)
        {
            let tick = self.clock.fetch_add(1, Ordering::Relaxed);
            entry.last_touch.store(tick, Ordering::Relaxed);
            return Some(Arc::clone(&entry.data));
        }
        // Fallback: reload from disk spill if evicted from RAM cache, verifying SHA-256 integrity!
        if let Some(p) = self.spill_path(hash)
            && let Ok(bytes) = fs::read(&p)
        {
            if BlobHash::of(&bytes) != *hash {
                // Corrupted or tampered spill file: remove and refuse to return wrong bytes!
                if fs::remove_file(&p).is_ok() {
                    self.dec_disk_blobs();
                }
                return None;
            }
            let len = bytes.len();
            let arc: Arc<[u8]> = Arc::from(bytes);
            if self.ram_bytes.load(Ordering::Relaxed).saturating_add(len) <= self.max_ram_bytes
                && let Ok(mut guard) = self.shard(hash).write()
                && !guard.contains_key(hash)
            {
                let tick = self.clock.fetch_add(1, Ordering::Relaxed);
                guard.insert(
                    *hash,
                    CachedBlob {
                        data: Arc::clone(&arc),
                        last_touch: AtomicU64::new(tick),
                    },
                );
                self.ram_bytes.fetch_add(len, Ordering::Relaxed);
            }
            return Some(arc);
        }
        None
    }

    fn evict_cold_blobs(&self, needed: usize) {
        let Some(_) = self.spill_dir else {
            return;
        };
        // Serialize eviction vs GC (never races with GC deleting a spilled file or double-counting disk_blobs!)
        let _gc_guard = self.gc_lock.lock().unwrap_or_else(|e| e.into_inner());
        let target_free = needed.max(self.max_ram_bytes / 8);
        let mut freed = 0usize;
        let start_shard = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % self.shards.len();

        for step in 0..self.shards.len() {
            if freed >= target_free {
                break;
            }
            let shard = &self.shards[(start_shard + step) % self.shards.len()];
            // Select coldest candidates under read lock, then spill to disk WITHOUT holding shard lock!
            let candidates: Vec<(BlobHash, u64, Arc<[u8]>)> = {
                let Ok(guard) = shard.read() else {
                    continue;
                };
                if guard.is_empty() {
                    continue;
                }
                let mut order: Vec<(BlobHash, u64, usize)> = guard
                    .iter()
                    .map(|(h, b)| (*h, b.last_touch.load(Ordering::Relaxed), b.data.len()))
                    .collect();
                order.sort_by_key(|x| x.1);
                let mut picked = Vec::new();
                let mut planned = freed;
                for (h, touch, sz) in order {
                    if planned >= target_free {
                        break;
                    }
                    if let Some(b) = guard.get(&h) {
                        picked.push((h, touch, Arc::clone(&b.data)));
                        planned += sz;
                    }
                }
                picked
            };

            let mut published_hashes: Vec<(BlobHash, u64, PathBuf)> = Vec::new();
            for (h, orig_touch, blob_data) in candidates {
                let Some(p) = self.spill_path(&h) else {
                    continue;
                };
                // Atomic spill-before-evict: ALWAYS verify or atomically republish before evicting RAM!
                let existed = p.exists();
                let verified_existing =
                    existed && fs::read(&p).map(|b| BlobHash::of(&b) == h).unwrap_or(false);
                let published = if verified_existing {
                    true
                } else {
                    if let Some(parent) = p.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let tmp = p.with_extension(format!(
                        "tmp.{}",
                        self.clock.fetch_add(1, Ordering::Relaxed)
                    ));
                    match fs::write(&tmp, &blob_data).and_then(|()| fs::rename(&tmp, &p)) {
                        Ok(()) => {
                            if !existed {
                                self.disk_blobs.fetch_add(1, Ordering::Relaxed);
                            }
                            true
                        }
                        Err(_) => {
                            let _ = fs::remove_file(&tmp);
                            false
                        }
                    }
                };
                if published {
                    published_hashes.push((h, orig_touch, p));
                }
            }

            if !published_hashes.is_empty()
                && let Ok(mut guard) = shard.write()
            {
                for (h, orig_touch, p) in published_hashes {
                    // Only evict if the RAM entry was NOT re-touched AND disk file exists!
                    let same_gen = guard
                        .get(&h)
                        .is_some_and(|b| b.last_touch.load(Ordering::Relaxed) == orig_touch);
                    if same_gen
                        && p.exists()
                        && let Some(evicted) = guard.remove(&h)
                    {
                        let sz = evicted.data.len();
                        self.ram_bytes.fetch_sub(sz, Ordering::Relaxed);
                        freed += sz;
                    }
                }
            }
        }
    }

    /// Garbage-collect any blobs NOT in `live_hashes` (from both RAM and disk spill).
    /// Returns `(reclaimed_blobs, reclaimed_bytes)`.
    pub fn gc(&self, live_hashes: &HashSet<BlobHash>) -> (usize, usize) {
        let _gc_guard = self.gc_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut reclaimed_blobs = 0usize;
        let mut reclaimed_bytes = 0usize;

        for shard in &self.shards {
            let Ok(mut guard) = shard.write() else {
                continue;
            };
            let dead: Vec<BlobHash> = guard
                .keys()
                .copied()
                .filter(|h| !live_hashes.contains(h))
                .collect();
            for h in dead {
                if let Some(blob) = guard.remove(&h) {
                    let sz = blob.data.len();
                    self.ram_bytes.fetch_sub(sz, Ordering::Relaxed);
                    reclaimed_blobs += 1;
                    reclaimed_bytes += sz;
                    if let Some(p) = self.spill_path(&h)
                        && p.exists()
                        && fs::remove_file(&p).is_ok()
                    {
                        self.dec_disk_blobs();
                    }
                }
            }
        }
        // Also sweep dead blobs that were already evicted from RAM to on-disk CAS!
        if let Some(ref root) = self.spill_dir
            && let Ok(buckets) = fs::read_dir(root)
        {
            for b_entry in buckets.flatten() {
                let prefix = b_entry.file_name();
                let prefix_str = prefix.to_string_lossy();
                if prefix_str.len() != 2 || !b_entry.path().is_dir() {
                    continue;
                }
                if let Ok(files) = fs::read_dir(b_entry.path()) {
                    for f_entry in files.flatten() {
                        let fname = f_entry.file_name();
                        let fname_str = fname.to_string_lossy();
                        if fname_str.len() != 62 {
                            continue;
                        }
                        let full_hex = format!("{prefix_str}{fname_str}");
                        if let Some(h) = BlobHash::from_hex(&full_hex)
                            && !live_hashes.contains(&h)
                        {
                            let sz = f_entry.metadata().map(|m| m.len() as usize).unwrap_or(0);
                            if fs::remove_file(f_entry.path()).is_ok() {
                                let mut cur = self.disk_blobs.load(Ordering::Relaxed);
                                while cur > 0 {
                                    match self.disk_blobs.compare_exchange_weak(
                                        cur,
                                        cur - 1,
                                        Ordering::Relaxed,
                                        Ordering::Relaxed,
                                    ) {
                                        Ok(_) => break,
                                        Err(next) => cur = next,
                                    }
                                }
                                reclaimed_blobs += 1;
                                reclaimed_bytes += sz;
                            }
                        }
                    }
                }
            }
        }
        (reclaimed_blobs, reclaimed_bytes)
    }

    /// Total unique blobs resident in RAM and total deduplicated RAM bytes.
    pub fn stats(&self) -> (usize, usize) {
        let mut count = 0usize;
        for shard in &self.shards {
            if let Ok(g) = shard.read() {
                count += g.len();
            }
        }
        (count, self.ram_bytes.load(Ordering::Relaxed))
    }

    pub fn spill_dir(&self) -> Option<&Path> {
        self.spill_dir.as_deref()
    }

    pub fn spilled_blob_count(&self) -> usize {
        self.disk_blobs.load(Ordering::Relaxed)
    }
}

impl Drop for BlobStore {
    fn drop(&mut self) {
        if let Some(ref d) = self.spill_dir {
            let _ = fs::remove_dir_all(d);
        }
    }
}
