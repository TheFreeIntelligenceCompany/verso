# Virtual Filesystem, CAS, `safe_fs`, CoW & NFSv3 (`verso-vfs`)

`verso-vfs` provides the persistent copy-on-write filesystem layer, content-addressed blob storage, confused-deputy-proof host FS operations, selective native CoW projection, and pure-Rust RFC 1813 NFSv3 server.

---

## 1. 16-Way Persistent HAMT (`crates/verso-vfs/src/ptree.rs`)

`PersistentMap<K, V>` is a zero-dependency, 100% safe-Rust 16-way Hash Array Mapped Trie (`BITS = 4`, `MAX_DEPTH = 16` levels covering 64-bit hashes):

- **`clone()`**: **O(1)** — clones a single `Option<Arc<Node<K, V>>>` and copies `len`.
- **`get()` / `contains_key()`**: **O(log₁₆ N)** bitmap-indexed lookup (`(bitmap & (bit - 1)).count_ones()`).
- **`insert()` / `remove()`**: **O(log₁₆ N)** path-copying — copies only the modified nodes along the root-to-leaf path, never the full map. Handles hash collisions via `Node::Collision` and splits collision nodes back into `Node::Branch` when a key with a differing hash is inserted at the same depth, and collapses single-leaf branches back into `Node::Leaf` on removal.
- **`for_each()` / `entries()`**: Traverses the trie for GC blob collection, diffing, or overlay application.

---

## 2. Sharded Disk-Backed Content-Addressed Store (`crates/verso-vfs/src/store.rs`)

`BlobStore` deduplicates identical file contents across every sandbox and snapshot by SHA-256 (`BlobHash([u8; 32])`):

- **16-way sharding:** `[RwLock<HashMap<BlobHash, CachedBlob>>; 16]` indexed by `hash.0[0] & 0x0f`.
- **Bounded RAM + LRU disk spill:** Defaults to `256 MiB` (`max_ram_bytes`, minimum enforced `1 MiB`). When `ram_bytes + len > max_ram_bytes` and `spill_dir` is configured:
  1. Acquires `gc_lock` (serializing eviction against concurrent `gc()`).
  2. Selects coldest candidates by monotonic `last_touch` tick under shard read lock, then releases the read lock before performing disk I/O.
  3. Writes each blob to `<spill_dir>/<hex[0..2]>/<hex[2..64]>.tmp.<tick>` and atomically `fs::rename`s it to `<spill_dir>/<hex[0..2]>/<hex[2..64]>` (**atomic spill-before-evict** — never drops the RAM copy unless disk publication succeeded!).
  4. Re-acquires shard write lock and evicts the RAM entry **only if** its `last_touch` matches the snapshot tick and the disk file exists.
- **Transparent reload:** `get(&hash)` returns an `Arc<[u8]>` zero-copy clone from RAM, or reads back from `<spill_dir>` if evicted (re-caching in RAM if budget permits).
- **Reachability GC (`gc(&live_hashes)`):** Under `gc_lock`, removes unreachable blobs from all 16 RAM shards **and** scans `<spill_dir>/<2-hex>/<62-hex>` to sweep already-evicted dead disk blobs, returning `(reclaimed_blobs, reclaimed_bytes)`.
- **Cleanup:** `Drop for BlobStore` removes `spill_dir` recursively.

---

## 3. `VirtualFs` (`crates/verso-vfs/src/vfs.rs`)

`VirtualFs` layers a persistent overlay (`PersistentMap<String, OverlayEntry>`) over an optional read-only `base_host_dir`:

- **Overlay entries:** `File { hash, size, mode, mtime_secs }`, `Dir { mode, mtime_secs }`, `Symlink { target, mtime_secs }`, and `Whiteout` (marks a base-layer file or directory tree as deleted).
- **Directory index:** `dir_children: PersistentMap<String, PersistentMap<String, bool>>` makes `list_dir_names()` and `list_dir()` **O(children_in_dir)** without scanning unrelated overlay paths.
- **Snapshots:** `snapshots: PersistentMap<String, VfsSnapshot>` is itself persistent — `snapshot(id)` and `restore(id)` are O(1), and `fork()` inherits existing snapshots in O(1).
- **Skipped base directories (`skip_dirs`):** Default `["target", "node_modules", ".venv", "__pycache__"]` (from `FsPolicy::cow_skip_dirs`) are excluded from base-layer lookups, listings, and selective CoW materialization.
- **Allocation & security bounds:**
  - `MAX_VFS_FILE_BYTES = 64 MiB` enforced on `write_at`, `truncate`, and `safe_read_file` (defeats sparse-file / `truncate -s 10G` OOM DoS).
  - `normalize_vpath` rejects `\0`, Windows prefixes, and `..` escaping above root (`VfsError::InvalidPath`).
  - Symlink reads cap recursion depth at **16** (`VfsError::SymlinkEscape` on loops like `loop_a <-> loop_b`).
  - When `reject_symlink_writes = true` (default), `symlink()` (and checkpoint loading) accepts:
    - **Relative targets that resolve inside the sandbox root** (`safe_fs::relative_symlink_stays_inside`): `..` may appear only as a leading prefix, with no more leading `..` than the link's parent directory is deep. `node_modules/.bin/x -> ../pkg/bin/x` and `venv/lib64 -> lib` are allowed; `a/x -> ../../y` and `d/y -> x/..` are refused. A `..` after a normal component is refused because that component may itself be a symlink, so the real resolution could climb higher than the lexical one. Because every link obeys the rule and link parents are real directories, chains of links also stay inside the root.
    - **Absolute targets inside a read-only grant** (`FsPolicy::absolute_symlink_roots()`; macOS only: the Seatbelt system toolchain paths such as `/usr` and `/opt/homebrew`, plus `read_only_paths`), with no `.`/`..` components and not overlapping `deny_paths`. This lets `python3 -m venv` link `venv/bin/python3` to the interpreter. The link gives the sandboxed process no new access: the kernel resolves it and Seatbelt checks the resolved path. Inside the VFS (`read`, `grep`), absolute targets resolve within the sandbox namespace, never on the host.
    - Anything else returns `VfsError::SymlinkEscape` (`EACCES` through the NFS mount).
  - Independently of `reject_symlink_writes`, a link may never sit at a deferred-exec path or at a directory that would contain one (`verso_policy::is_deferred_exec_path_or_ancestor`, e.g. `.vscode` or `sub/.vscode`), unless `allow_deferred_exec_paths` is set. Otherwise `.vscode -> cfg` would make an unprotected `cfg/tasks.json` appear as `.vscode/tasks.json`.
  - `commit_to_host_report()` publishes a symlink only when all of these hold on the host:
    1. The link path is not a protected path or a parent of one (checked against every suffix of the destination path, in both the spelling the caller gave and the resolved one, so committing into `repo/.git` is covered even when `.git` is itself a link).
    2. The target is relative, at most 1024 bytes and 64 components, and passes the relative rule.
    3. On the final destination tree (`safe_fs::check_link_target_on_host`: `fstatat(AT_SYMLINK_NOFOLLOW)` and `openat(O_NOFOLLOW)` per component), every component before the last is an existing real directory and the last is missing or anything but a symlink. No symlink anywhere on the path is allowed, host or newly committed, so the link resolves exactly where the lexical rule says. Any error while inspecting skips the link.
    4. No checked path is a protected path or lies inside a denied path, compared by name and by file identity (`st_dev`/`st_ino`).
    5. Links are published last, after all whiteouts, directories and files, and each is checked right before it is created, so a later entry in the same commit cannot change what an earlier check saw. The link is created under a temporary name in the pinned parent and moved into place with `renameat`, so a failure never removes what was at the destination.
    Every other link is left out and returned in `CommitReport::skipped` (`path`, `target`, `reason`); the rest of the commit proceeds. `commit_to_host()` returns only the applied count.
  - Before writing anything, every destination and each of its existing ancestors is also compared with `deny_paths` by file identity (`safe_fs::existing_component_ids`), and a destination that is an existing ancestor of a denied path is refused, so a spelling APFS treats as equal (Unicode normalization, case) cannot replace or recursively delete a denied file. A denied path that does not exist yet has no identity, so it is matched by name only. A violation fails the whole commit.
  - `commit_to_host_report()` resolves links in the parent chain of `target_dir` before checking it (the final component must not be a link), and refuses a destination under a protected directory (`repo/.git/hooks` as `target_dir`).
  - Materialized workspaces (Linux/Windows `HybridCow`, `EagerCow`, Linux overlayfs) only materialize relative in-root links; reverse sync records only links that pass the same check. A link the sandbox created on a materialized workspace that fails the check is dropped silently at sync time (on macOS the `ln` itself fails).
  - `load_checkpoint_from_dir()` re-checks every stored link. One that no longer passes (for example an absolute link whose read-only grant `resume` stripped) is dropped from the overlay, so the base layer shows through and a later commit leaves that host path alone, and is listed in `quarantined_symlinks()` instead of failing the load. A stored entry whose parent is not a directory, stored or inherited from the base directory, fails the load, as does a path longer than 4096 bytes or 128 levels.
  - When `allow_deferred_exec_paths = false` (default), writes/edits/truncates/chmods/mkdirs/symlinks/removes/renames/commits targeting `verso_policy::is_deferred_exec_path()` return `VfsError::DeferredExecBlocked`.
  - `grep()` skips files `> 4 MiB` and binary files (NUL byte in first 512 bytes).

---

## 4. Confused-Deputy-Proof Host FS Broker (`crates/verso-vfs/src/safe_fs.rs`)

Whenever the privileged host process reads from a base/materialized workspace or commits sandbox diffs to a host directory (`commit_to_host`), `safe_fs` defeats symlink races, hardlink overwrites, and FIFO hangs:

| Function | Mechanism (Unix) |
|---|---|
| `open_root_dir` | Opens root with `O_RDONLY \| O_DIRECTORY \| O_CLOEXEC` into an `OwnedFd`. |
| `open_parent_dir_nofollow` | Walks path segments component-by-component using `openat(..., O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC)` (and `mkdirat` when creating parents). Maps `ELOOP`/`ENOTDIR` to `VfsError::SymlinkEscape`. |
| `safe_read_file` | Opens leaf with `openat(..., O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC)`, verifies `meta.is_file()` (immediately rejecting FIFOs/devices/dirs without blocking!), and caps read length at `MAX_VFS_FILE_BYTES` (`64 MiB`). |
| `safe_write_file` | Checks `fstatat(..., AT_SYMLINK_NOFOLLOW)` to reject existing symlinks, creates a unique temp file `.verso-tmp-<pid>-<seq>` with `O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC`, writes bytes, `fchmod`s mode, and publishes atomically via `renameat` inside the pinned `parent_fd` — **never overwriting a pre-existing hardlinked inode in place**. |
| `safe_mkdir_all` | Creates directory via `mkdirat`, verifying with `fstatat(AT_SYMLINK_NOFOLLOW)` that an existing entry is not a symlink. |
| `safe_remove_entry` | Unlinks leaf via `unlinkat` (falling back to `AT_REMOVEDIR` on `EISDIR`/`EPERM`). |

*(On non-Unix/Windows targets, `safe_fs` performs `symlink_metadata` checks before `fs::read`/`fs::write`.)*

---

## 5. Selective Native CoW Materializer (`crates/verso-vfs/src/cow.rs`)

`MaterializedWorkspace` projects a `VirtualFs` onto a real host directory for Linux/Windows execution or `--mode cow` (`FsBridgeMode::EagerCow`):

- **Root inode preservation:** When `workspace_root` already exists (critical for pre-confined Linux Landlock warm workers whose `PATH_BENEATH` rule binds to the root directory inode), `materialize()` clears its children in place instead of deleting and recreating `workspace_root`.
- **Selective CoW cloning (`cow_clone_selective` / `cow_clone_entry`):**
  - Skips directories matching `skip_dirs` (`target`, `node_modules`, `.venv`, `__pycache__`); recurses only into directories directly containing a skipped dir, cloning other subtrees directly.
  - **macOS:** `clonefile(src, dst, CLONE_NOFOLLOW)` (APFS copy-on-write).
  - **Linux:** `ioctl(dst_fd, FICLONE, src_fd)` (XFS/Btrfs/ext4-reflink when supported; falls back cleanly to recursive copy).
  - **Other / fallback:** `copy_recursive_fallback`.
- **Overlay application & reverse sync:** Applies `VirtualFs` overlay via `safe_fs`, records `(size, mtime_nanos, is_dir, is_symlink)` stamps, and after execution `sync_back_to_vfs()` detects deletions/modifications, **skips sandbox-planted symlinks**, and reads changed regular files strictly via `safe_fs::safe_read_file`. Deferred-exec traps are rejected by `VirtualFs::write_bytes_with_mode` and never enter the sandbox overlay or diff.

---

## 6. Pure-Rust Loopback NFSv3 + MOUNTv3 Server (`crates/verso-vfs/src/nfsv3.rs`)

On macOS, Verso mounts a single pure-Rust RFC 1813 NFSv3 + MOUNTv3 TCP server on `127.0.0.1:<port>` with **zero kernel extensions, zero FUSE, and zero root privileges** using:

```text
/sbin/mount_nfs -o locallocks,vers=3,tcp,port=<port>,mountport=<port>,soft,intr,rdirplus,actimeo=0,nonegnamecache 127.0.0.1:/ <mount_point>
```

*(On Linux and Windows, `MultiplexedNfsMount::start` and `NfsMount::mount` return `ErrorKind::Unsupported`; those platforms use `WarmWorkerPool` / `MaterializedWorkspace` instead.)*

### Security & Performance Properties
- **Unforgeable 24-byte file handles (`NfsFh`):** `[16-byte /dev/urandom slot secret | 4-byte slot_id | 4-byte local_inode]`. Verified on every RPC (`resolve_fh`); unbinding a lease immediately invalidates every handle with `NFS3ERR_STALE`.
- **Two-level bucketed routing (`MultiplexedNfsMount`):** `<mount_point>/<bucket>/<lease>` (e.g., `s0/L_<32-hex>`). Root and bucket `READDIR` / `READDIRPLUS` return **only `.` and `..`** (never enumerating sibling slots or leases), `..` from a slot root clamps at the slot root, and cross-slot `RENAME` / `LINK` returns `NFS3ERR_ACCES`.
- **Bounded RPC framing:** `read_rpc_record` uses resumable partial reads (no stream desync on 250 ms stop-poll timeouts) and enforces a **16 MiB** max RPC record size before host allocation.
- **macOS ergonomics & correctness:**
  - `locallocks`: enables `flock()` / `fcntl()` locks (required by `git`, SQLite, Cargo).
  - `ACCESS` (proc 4): masks `READ` / `LOOKUP` / `MODIFY|EXTEND|DELETE` / `EXECUTE` against the file's real POSIX `mode` bits (so `0644` files never falsely report `ACCESS3_EXECUTE`).
  - `CREATE` (proc 8): on macOS, suppresses XNU AppleDouble (`._*`) extended-attribute sidecar creation by returning `NFS3ERR_NOTSUPP`, keeping git repos and diffs spotless.
  - `LINK` (proc 15): implemented (copies blob/mode to destination path if non-existent) so `git add` / `git commit` loose-object linking works cleanly.
  - `READDIR` / `READDIRPLUS` (procs 16/17): calls `VirtualFs::list_dir_names()` and paginates by `maxcount` **before** calling `metadata()` on entries (O(page) latency even on directories with 2,000+ entries).

### Supported RPC Procedures

| Program | Procedures Implemented |
|---|---|
| **MOUNTv3 (`100005`)** | `0` (`NULL`), `1` (`MNT`), `3` (`UMNT`), `4` (`UMNTALL`), `5` (`EXPORT`) |
| **NFSv3 (`100003`)** | `0` (`NULL`), `1` (`GETATTR`), `2` (`SETATTR` size/mode), `3` (`LOOKUP`), `4` (`ACCESS`), `5` (`READLINK`), `6` (`READ`), `7` (`WRITE`), `8` (`CREATE`), `9` (`MKDIR`), `10` (`SYMLINK`), `12` (`REMOVE`), `13` (`RMDIR`), `14` (`RENAME`), `15` (`LINK`), `16` (`READDIR`), `17` (`READDIRPLUS`), `18` (`FSSTAT`), `19` (`FSINFO`), `20` (`PATHCONF`), `21` (`COMMIT`) |

*(Unimplemented procedures such as `MKNOD` (11) return `NFS3ERR_NOTSUPP`.)*
