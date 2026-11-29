# Verso Architecture

This document describes Verso's internal architecture across its six default workspace crates plus the optional seventh `verso-vm` crate (`edition = "2024"`, MSRV `1.89`).

---

## 1. Core Design Principle: Sandboxes as Immutable Values

Traditional container and microVM sandboxes allocate OS processes, mount namespaces, and memory pages **per parked sandbox**. Verso decouples **sandbox state** from **command execution**:

- **Parked sandbox state** lives in `Sandbox` (`crates/verso-runtime/src/sandbox.rs`): a lightweight handle containing an `Arc<RwLock<VirtualFs>>`, a `SandboxPolicy`, and an optional `EgressLease`.
- **`VirtualFs`** (`crates/verso-vfs/src/vfs.rs`) stores overlay mutations in a structural-sharing **16-way Persistent HAMT** (`PersistentMap<String, OverlayEntry>`) plus a persistent directory child index (`dir_children`) and snapshot catalog (`snapshots`), backed by a runtime-wide **16-way sharded content-addressed `BlobStore`**.
- **`fork()` and `snapshot()`** are **O(1)** (`Arc::clone` of persistent HAMT roots). Mutating a forked branch copies only O(log₁₆ N) nodes along the modified path.
- **In-engine coding-agent tools** (`read_file`, `read_lines`, `write_file`, `edit_file`, `delete`, `mkdir_p`, `list_dir`, `find_glob`, `grep`, `snapshot`, `restore`, `diff`) execute in-process directly on `VirtualFs` in microseconds with zero OS process spawn.
- **Native command execution** (`bash` / `exec`) projects the sandbox's `VirtualFs` into a **brand-new, never-reused kernel-confined OS process** governed by `HostGovernor` so the host pays CPU/RAM only for *simultaneously executing commands*, never for parked sandboxes.

---

## 2. Workspace Crate Dependency Graph

```mermaid
flowchart TD
    CLI["verso-cli\n(verso + verso-worker binaries)"] --> RT["verso-runtime\n(VersoRuntime, Sandbox, HostGovernor,\nWarmWorkerPool, serve_jsonl_rpc)"]
    CLI --> POL["verso-policy\n(SandboxPolicy, FsPolicy, NetworkPolicy,\nResourceLimits, SecretInjectionRule)"]
    CLI --> SYS["verso-sys\n(IsolationBackend, macos/linux/windows,\nprocess::wait_with_limits)"]
    CLI --> VFS["verso-vfs\n(VirtualFs, PersistentMap, BlobStore,\nsafe_fs, cow, nfsv3)"]
    CLI --> NET["verso-net\n(EgressBroker, EgressLease, MessageBus)"]
    CLI -. "--features microvm" .-> VM["verso-vm (optional, excluded from default-members)\n(protocol, guest_init, macos_vf, linux_fc,\negress_relay, assets)"]
    RT --> POL
    RT --> VFS
    RT --> SYS
    RT --> NET
    RT -. "--features microvm" .-> VM
    VM --> POL
    VM --> SYS
    VFS --> POL
    SYS --> POL
    NET --> POL
```

| Crate | Responsibility | Key Modules / Files |
|---|---|---|
| `verso-policy` | Default-deny policy structs, validation (including fail-closed `MicroVm` checks), deferred-exec path guard, domain wildcard matching, ANSI/OSC escape stripper, clean-room child env builder | `crates/verso-policy/src/lib.rs` |
| `verso-vfs` | 16-way persistent HAMT, bounded disk-backed CAS with GC, descriptor-relative confused-deputy-proof `safe_fs`, selective native CoW (`clonefile`/`FICLONE`), pure-Rust RFC 1813 NFSv3 + MOUNTv3 server | `ptree.rs`, `store.rs`, `vfs.rs`, `safe_fs.rs`, `cow.rs`, `nfsv3.rs` |
| `verso-net` | Multiplexed zero-trust `EgressBroker` (TCP + Linux `0600` Unix socket), anti-SSRF DNS pinning, verified TLS 1.3 secret gateway (`rustls` + `webpki-roots`), capability-scoped `MessageBus` | `crates/verso-net/src/lib.rs` |
| `verso-sys` | Pluggable `IsolationBackend` trait, macOS precompiled Seatbelt + E-core QoS, Linux Landlock v1–v6 + Seccomp-BPF + namespaces, Windows Job Objects, bounded pipe-drain `wait_with_limits` | `lib.rs`, `macos.rs`, `linux.rs`, `windows.rs`, `process.rs` |
| `verso-runtime` | `VersoRuntime`, `Sandbox`, `HostGovernor`, `BucketLeaseGuard`, pristine disposable `WarmWorkerPool`, worker IPC protocol, optional `exec_microvm`, concurrent multiplexed JSONL RPC server (`serve_jsonl_rpc`) | `sandbox.rs`, `governor.rs`, `warm_pool.rs`, `worker_protocol.rs`, `rpc.rs` |
| `verso-cli` | Standalone `verso` CLI (`info`, `profiles`, `vm`, `run`, `rpc`, `bench`) and `verso-worker` disposable confined micro-exec binary | `main.rs`, `worker.rs` |
| `verso-vm` *(optional)* | Opt-in Tier 2 hardware microVM backend (`--features microvm`, excluded from `default-members`): bounded binary `vsock` protocol, static musl `verso-guest-init` PID 1, macOS `Virtualization.framework` Swift helper (`verso-vm-macos`), pure-Rust Linux Firecracker controller, bounded `vsock:5001` egress relay ([docs/microvm.md](microvm.md)) | `lib.rs`, `protocol.rs`, `guest_init.rs`, `macos_vf.rs`, `linux_fc.rs`, `egress_relay.rs`, `assets.rs`, `helpers/verso-vm-macos.swift` |

Verso has **zero Cargo dependencies** on any coding-agent harness (Typo, Claude Code, Codex, etc.) or distributed mesh (AgentNet). External tools run purely as confined native binaries or drive Verso over `verso rpc`.

---

## 3. Runtime Lifecycle & On-Disk Layout

Calling `VersoRuntime::new(config)` (`crates/verso-runtime/src/sandbox.rs`) creates an unguessable per-runtime scratch directory with mode `0700` on Unix:

```text
<temp_dir>/verso-rt-<pid>-<seq>-<64-bit-urandom-hex>/   (mode 0700)
├── cas/                  # BlobStore disk spill directory (2-hex-char sharded buckets)
├── egress.sock           # Linux only (mode 0600): host EgressBroker Unix socket
├── mux-vfs/              # macOS only (when enable_multiplexed_vfs = true): single loopback NFSv3 mount
│   └── s0/L_<32-hex>/    # Ephemeral per-lease virtual directory (unbound on drop -> NFS3ERR_STALE)
├── tmp/s0/               # Per-bucket temp directory on macOS mux-vfs path (cleaned or quarantined)
├── warm-pool/            # Non-mux-vfs warm pool (when warm_pool_size > 0 and verso-worker found)
│   └── slot-<id>/{ws,tmp}
└── sb-<id>/{ws,mnt,tmp}  # Per-sandbox dirs for EagerCow, VirtualMount, or Path 4 cold exec
```

### Runtime Initialization Order
1. Create `scratch_root` (`0700` on Unix).
2. Construct `HostGovernor` (`max_concurrent_execs` or `(cpus - 2).clamp(2, 16)`).
3. Select platform `IsolationBackend` via `verso_sys::default_native_backend()`.
4. Initialize `BlobStore::with_limits(config.max_blob_ram_bytes, Some(scratch_root/cas))` (default `256 MiB` RAM cap).
5. Start single multiplexed `EgressBroker` on `127.0.0.1:0` (plus `scratch_root/egress.sock` with mode `0600` on Linux). Listeners bind **before** spawning accept threads so a bind failure never leaks threads.
6. On macOS with `config.enable_multiplexed_vfs = true`, mount ONE `MultiplexedNfsMount` at `scratch_root/mux-vfs`.
7. Discover `verso-worker` (`config.worker_bin`, `$VERSO_WORKER_BIN`, sibling of current executable, or parent directory of current executable).
8. If `warm_pool_size > 0` **and** `mux_nfs.is_none()` **and** `worker_bin.is_some()`, boot `WarmWorkerPool` (pre-spawning `warm_pool_size` pristine confined workers in parallel plus 2–4 async replenisher threads).

### Runtime Teardown Order (`Drop for VersoRuntime`)
1. Drop `warm_pool` (signals replenishers to stop, joins threads, `killpg(SIGKILL)` on all parked workers, deletes `warm-pool/`).
2. Call `egress_broker.shutdown()` (wakes TCP and Unix accept threads before deleting socket files, preventing drop deadlocks).
3. Drop `mux_nfs` (unmounts `/sbin/umount` with `-f` fallback on macOS).
4. Remove `scratch_root`.

> **CLI Note:** Because `std::process::exit()` skips Rust `Drop` destructors, `verso run` (`crates/verso-cli/src/main.rs`) explicitly calls `drop(sb); drop(rt);` before exiting with the child's exit code — guaranteeing zero leaked NFSv3 mounts or scratch directories.

---

## 4. Execution Routing Decision Tree (`Sandbox::exec`)

Every `Sandbox::exec()` (and `Sandbox::bash()`) acquires a `GovernorPermit` from `HostGovernor` and routes by `policy.tier` (`IsolationTier::NativeKernel` selects one of five Tier 1 kernel paths; `IsolationTier::MicroVm` routes to `exec_microvm()` when compiled with `--features microvm` or returns `SysError::UnsupportedTier` in default builds; `IsolationTier::Wasm` returns `SysError::UnsupportedTier`):

```mermaid
flowchart TD
    Start["Sandbox::exec()"] --> Tier{"policy.tier"}
    Tier -->|Wasm| Err["Err(SysError::UnsupportedTier)"]
    Tier -->|MicroVm| VMCheck{"compiled with\n--features microvm?"}
    VMCheck -->|No| Err
    VMCheck -->|Yes| VMRun["Acquire HostGovernor permit\nSandbox::exec_microvm()\nBounded binary vsock sync ->\nApple VF / Firecracker Linux guest ->\nTransactional VirtualFs::fork() apply"]
    Tier -->|NativeKernel| Permit["Acquire HostGovernor permit"]
    Permit --> P1{"Path 1:\nself.nfs_mount is Some?\n(FsBridgeMode::VirtualMount)"}
    P1 -->|Yes| Run1["Cold exec via backend\ncwd = dedicated per-sandbox NFSv3 mount"]
    P1 -->|No| P2{"Path 2:\nself.eager_ws is Some?\n(FsBridgeMode::EagerCow)"}
    P2 -->|Yes| Run2["sync_from_vfs -> exec_via_runtime -> sync_back_to_vfs"]
    P2 -->|No| P3A{"Path 3A:\nHybridCow && mux_nfs.is_some()?\n(macOS default)"}
    P3A -->|Yes| Run3A["Acquire exclusive bucket s{i}\nBind CSPRNG lease L_<32hex> (~100 ns)\nPrecompiled Seatbelt exec (0 repo walks)\nBucketLeaseGuard unbinds & cleans tmp"]
    P3A -->|No| P3B{"Path 3B:\nHybridCow && warm_eligible\n&& warm_pool.is_some()?"}
    P3B -->|Yes| Run3B["Pop pristine one-shot verso-worker\nMaterialize VFS into worker.workspace_dir\nexec_once -> sync_back_to_vfs -> kill & retire worker"]
    P3B -->|No| Run4["Path 4 (Cold/Custom):\nMaterialize transient selective CoW dir\nexec_via_runtime -> sync_back_to_vfs -> rm run_dir"]
```

*(For full Tier 2 microVM lifecycle, `virtio-vsock` ports `5000`/`5001`, macOS `/tmp/vvm-<pid>-<seq>/` short Unix socket paths under `SUN_LEN = 104`, and transactional staging details, see [docs/microvm.md](microvm.md).)*

### Details on Each Path

| Path | When Selected | VFS Projection | Process Model |
|---|---|---|---|
| **Path 1 (`VirtualMount`)** | `FsBridgeMode::VirtualMount` (macOS only) | Dedicated per-sandbox loopback `NfsMount` | Brand-new confined process via `backend.exec()` |
| **Path 2 (`EagerCow`)** | `FsBridgeMode::EagerCow` | Persistent `MaterializedWorkspace` created at sandbox creation; `sync_from_vfs` before exec, `sync_back_to_vfs` after | `exec_via_runtime()` (one-shot `verso-worker` on Linux if `proxy_socket_path` is set; otherwise `backend.exec()`) |
| **Path 3A (macOS Multiplexed NFSv3)** | `FsBridgeMode::HybridCow` + macOS `mux_nfs` active | O(1) `mux.bind_lease(bucket, L_<32hex>, vfs)` on single shared NFSv3 mount; **zero repo walks, zero APFS clones, zero reverse-sync** | Brand-new confined process via precompiled Seatbelt bytecode cached per bucket (`s0`..`sN`); `BucketLeaseGuard` unbinds lease and cleans or quarantines bucket `tmp` |
| **Path 3B (Pristine Warm Pool)** | `FsBridgeMode::HybridCow`, no `mux_nfs`, `warm_pool` active, and strict air-gapped policy (`egress_lease.is_none()`, `!allow_direct_network`, `!allow_loopback`, no custom `read_only_paths` or `read_write_paths`) | `MaterializedWorkspace::materialize` into worker's pre-confined `workspace_dir` (preserving directory inode for Linux Landlock!); `sync_back_to_vfs` after | Pre-confined **pristine** `verso-worker --one-shot` popped from ready queue, serves 1 command, immediately retired (`killpg(SIGKILL)`) while background replenishers pre-spawn replacements |
| **Path 4 (Direct / Custom)** | Everything else (e.g. Linux with `--allow-domain`, `--secret`, `--allow-ro`, `--bus-channel`, `warm_pool_size == 0`, or `VirtualOnly` fallback) | Transient `MaterializedWorkspace` in `scratch_root/<id>-exec-<seq>/ws`; `sync_back_to_vfs` after, then removed | `exec_via_runtime()`: on Linux with `proxy_socket_path` + `worker_bin`, spawns one-shot `verso-worker` with host watchdog (`timeout_ms + 3s`) + `CLONE_NEWNET` loopback bridge; otherwise `backend.exec()` |

> **Subtle behavior of `FsBridgeMode::VirtualOnly`:** Creating a sandbox with `VirtualOnly` avoids eager materialization and dedicated NFS mounts. If `exec()` is nevertheless called on a `VirtualOnly` sandbox, it falls through to Path 4 (transient CoW workspace).

---

## 5. Host Protection & Responsiveness (`HostGovernor`)

`HostGovernor` (`crates/verso-runtime/src/governor.rs`) prevents large sandbox fleets from starving the host desktop or exhausting CPU/RAM:

- **Default concurrency cap:** `(available_parallelism - 2).clamp(2, 16)` (override via `RuntimeConfig::max_concurrent_execs` or `verso rpc --max-concurrent <N>`).
- **RAII `GovernorPermit`:** Acquired via a `Condvar` semaphore before spawning any OS process and automatically released on drop (even on errors or panics).
- **Background OS QoS** (when `ResourceLimits::background_qos = true`, default):
  - **macOS:** `pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0)` (pins sandbox threads to Apple Silicon Efficiency cores), `setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE)`, and `setpriority(PRIO_PROCESS, 0, 10)`.
  - **Linux:** `setpriority(PRIO_PROCESS, 0, 10)`.
  - **Windows:** `BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW`.

---

## 6. O(1) `posix_spawn` / `vfork` Worker Spawning at High RSS

When hundreds of thousands of parked sandboxes live in `VersoRuntime`'s address space (~1.2 GiB RSS at 500,000 sandboxes), calling POSIX `fork()` via Rust's `CommandExt::pre_exec` forces the Linux kernel to duplicate the entire parent page table on every spawn.

To eliminate this O(RSS) cliff:
- `WarmWorkerPool::spawn` and `PristineWorker::run_one_shot_in_dir` (`crates/verso-runtime/src/warm_pool.rs`) intentionally **omit `pre_exec`** so Rust `std::process::Command` uses `posix_spawn` / `vfork`.
- `verso-worker` (`crates/verso-cli/src/worker.rs`) immediately calls `setpgid(0, 0)` and closes non-`FD_CLOEXEC` FDs (`3..4096`) itself at startup, reads the policy from private stdin (`--policy-stdin`), enters kernel confinement, and prints `VERSO_WORKER_READY`.
- On Linux 6.18 with 500,000 live sandboxes (1.21 GiB RSS), this reduced confined exec latency from `p50 21.18 ms / p99 76.61 ms` down to **`p50 7.67 ms / p99 16.13 ms`**.

---

## 7. Linux `CLONE_NEWNET` + Unix Egress Bridge

When a Linux sandbox enables egress (`--allow-domain`, `--secret`, or `bus_channels`) and `verso-worker` is available:
1. `VersoRuntime` sets `policy.network.proxy_socket_path = Some(scratch_root/egress.sock)` (mode `0600`).
2. `verso-worker` enters `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS` and calls `bring_up_loopback()` (`SIOCSIFFLAGS` `IFF_UP | IFF_RUNNING` on `lo`).
3. Landlock grants access to `egress.sock` and skips restricting `CONNECT_TCP` inside the private netns.
4. Inside the isolated netns, `verso-worker` binds `127.0.0.1:<proxy_port>` and bidirectionally forwards connections over `UnixStream` to the host `EgressBroker`'s `egress.sock`.
5. Result: the sandbox has a **100% private `127.0.0.1`** (so `node --test`, `pytest`, `cargo test`, and local HTTP servers bind and connect freely), **zero access to host `127.0.0.1` services**, **zero direct internet access**, and full access to `$HTTP_PROXY`, `$VERSO_HTTPS_GATEWAY`, and `$VERSO_BUS_URL`.
