# Testing Guide, Readiness Matrix & Roadmap

This guide explains how to verify Verso on macOS, Linux, and Windows, summarizes what is battle-tested vs. incomplete, and outlines high-impact work items.

---

## 1. Running the Test Suite

### Default Core Build & Tests (Zero-Warning, Zero-VM-Bloat Gate)
```sh
# Confirm zero verso-vm leakage in default build
cargo tree -p verso-cli | grep verso-vm   # must print nothing

RUSTFLAGS="-D warnings" cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
RUSTFLAGS="-D warnings" cargo build --release
```

### Optional Tier 2 MicroVM Build & Tests (`--features microvm`)
```sh
RUSTFLAGS="-D warnings" cargo test -p verso-vm
RUSTFLAGS="-D warnings" cargo test -p verso-runtime --features microvm
RUSTFLAGS="-D warnings" cargo test -p verso-cli --features microvm
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --features verso-runtime/microvm,verso-cli/microvm --no-deps
RUSTFLAGS="-D warnings" cargo build --release -p verso-cli --features microvm
```

*(To exercise live hardware microVM execution in `redteam_17`, first generate local guest assets with `./scripts/build-vm-assets.sh`; otherwise `redteam_17` skips cleanly when cached assets are absent. See [docs/microvm.md](microvm.md).)*

### Test Inventory

| Crate / Target | Tests | Platform Notes |
|---|---:|---|
| `verso-policy` | 8 | Cross-platform: strict air-gap defaults, deferred-exec Unicode/backslash/ADS fuzzing, 1,000-case ANSI/C1 escape stripper fuzzing, placeholder-only secret env, domain wildcard/malformed-pattern & `SandboxPolicy::validate` fuzzing |
| `verso-vfs` | 19 (macOS) / 18 (Linux) | 14 (macOS) / 13 (Linux) lib tests (HAMT sharing & collision-node split, truncate/sparse OOM rejection, hardlink atomic replacement, CAS spill + GC, deferred-exec & symlink escapes, `safe_fs` confused-deputy checks, opaque-dir recursive delete & file/dir replacement commits, VFS hardening, fork/snapshot/rollback, NFSv3 adversarial name/fragment/cookie checks, plus macOS-only `MultiplexedNfsMount` isolation test) + 5 `tests/adversarial_vfs.rs` tests (deny-paths mutation/ancestor checks, 100-level iterative deep tree walk/rename/remove, grep bounds, case-only rename + `chmod 000` cleanup, true LRU touch & cross-shard eviction) |
| `verso-net` | 5 | Anti-SSRF CIDRs (IPv4, IPv6, `::ffff:`, SIIT, NAT64, site-local, discard, ORCHID), scoped secret injection + matrix-param/double-encoding/segment-boundary path checks, TLS gateway auth/domain/SSRF/absolute-form, HTTP smuggling (bare CR, obs-fold, NUL, trailer flood `431`, pre-alloc bus `413`), MessageBus anonymous sender non-leakage & eviction |
| `verso-sys` | 1 | Native backend allowed write, blocked host `/tmp` write, blocked `~/.ssh` read, blocked outbound `1.1.1.1` |
| `verso-runtime` (`tests/redteam.rs`) | 17 default / 18 `--features microvm` (macOS); 15 default / 16 `--features microvm` (Linux) | `redteam_01..04`, `redteam_05` (macOS Mach lookup), `redteam_06..09`, `integration_10` (decoupled `typo` binary via `$TYPO_BIN`), `redteam_11..12`, `integration_13` (`verso rpc` E2E), `integration_14` (cross-sandbox `$VERSO_BUS_URL` + ACL), `redteam_15` (Linux Seccomp-BPF + Landlock v6 / macOS `KERN_PROCARGS2` + `/dev/tty` + `$TMPDIR` symlink), `redteam_16` (macOS authenticated `VirtualMount` + `.git` indirection/Unicode folding), `redteam_17` (`--features microvm` live hardware Linux microVM isolation, sync & air-gap), `adversarial_18` (`VirtualOnly` exec rejection + strict RPC `create` validation) |
| `verso-cli` (`tests/cli_help.rs`) | 8 | Cross-platform: global & per-subcommand `--help` / `verso help <cmd>` on `stdout`, `--version`/`-V`/`version`, short flags (`-d`, `-D`, `-t 15s`, `-j`, `-v`), `--flag=value`, bare `verso vm` defaulting to status, actionable missing-value/range/domain/URL errors, non-panicking `verso-worker` + mutually-exclusive flag rejection, adversarial RPC `id`-preservation/non-UTF8/VFS split-brain checks, and `--tier microvm` fail-closed policy validation |
| `verso-vm` *(optional)* | 5 | Cross-platform (Unix): binary `vsock` protocol round-trip, path-traversal / `>4096`-byte / per-tag cap / `read_exec_response_bounded` OOM checks, Firecracker HTTP PUT (including keep-alive `204 No Content`) + `vsock CONNECT` leftover-byte preservation, and fail-closed corrupt/wrong-arch `manifest.json` checks |

### Running the Decoupled `typo` Integration Test
`integration_10_decoupled_external_typo_binary_runs_confined_in_verso` has zero Cargo dependency on Typo and skips cleanly if `TYPO_BIN` is unset. To run it against a standalone `typo` binary:

```sh
TYPO_BIN=/path/to/typo cargo test -p verso-runtime --test redteam integration_10 -- --nocapture
```

---

## 2. Running Scale, Concurrency & Torture Benchmarks

```sh
# Standard 1,000-sandbox + 100-exec + git status + 100,000-file × 1,000-branch torture test
./target/release/verso bench --sandboxes 1000 --execs 100 --dir /path/to/git/repo --torture-100k

# Extraordinary-evidence scale proof (e.g., 500k live sandboxes + 200 confined OS execs)
./target/release/verso bench --prove-scale 500000

# Forced disk-CAS spill proof (100k sandboxes × 4 KiB = 390 MiB > 256 MiB RAM cap)
./target/release/verso bench --prove-scale 100000 --payload-bytes 4096

# Active EgressLease scale proof (100k bearer tokens)
./target/release/verso bench --prove-scale 100000 --with-egress

# Truly simultaneous overlapping confined OS processes proof
./target/release/verso bench --concurrent-procs 128
```

---

## 3. Honest Readiness Matrix (What Works Today vs. Caveats)

| Capability | macOS (`arm64`) | Linux ≥ 6.12 (`x86_64`/`aarch64`) | Linux 5.13–6.11 | Windows |
|---|---|---|---|---|
| **In-Process CoW VFS (`PersistentMap` + `BlobStore` + GC)** | Production-ready | Production-ready | Production-ready | Ready |
| **Filesystem Isolation** | Seatbelt default-deny + explicit `deny_paths` (tested) | Landlock ABI v5/v6 default-deny (tested on 6.18) | Landlock ABI v1–v4 default-deny (tested on 6.8) | **Partial:** Job Object only (no AppContainer FS ACLs yet) |
| **Network Air-Gap & Egress Broker** | Seatbelt default-deny + TCP `EgressBroker` + TLS 1.3 gateway | `CLONE_NEWNET` + `0600` `egress.sock` bridge + TLS 1.3 gateway | `CLONE_NEWNET` + `egress.sock` + ABI v4 TCP fallback | `EgressBroker` works; no kernel firewall confinement yet |
| **Private `127.0.0.1` Servers Inside Sandbox** | Shared host loopback when loopback enabled | **Fully private** per-sandbox `lo` inside `CLONE_NEWNET` | **Fully private** per-sandbox `lo` inside `CLONE_NEWNET` | Shared host loopback |
| **Cross-Sandbox Signal & IPC Isolation** | Seatbelt `(deny signal (target others))` + minimal `mach-lookup` | Landlock ABI v6 `SCOPE_SIGNAL` + `SCOPE_ABSTRACT_UNIX_SOCKET` + `CLONE_NEWIPC` | `CLONE_NEWIPC` only (no Landlock v6 signal scope) | Job Object boundary |
| **Syscall Filtering** | Seatbelt MAC | Seccomp-BPF (`AUDIT_ARCH`, x32 block, 35 blocked syscalls) | Seccomp-BPF (same) | N/A |
| **Zero-Repo-Walk Virtual Mount** | Single-mount loopback NFSv3 (0 kext/root, tested) | Not supported (`Unsupported`); uses selective CoW (`FICLONE`/copy) | Same | Not supported; uses `MaterializedWorkspace` |
| **Memory & PID Limits** | `RLIMIT_CPU`, `RLIMIT_NOFILE`, E-core QoS, `IOPOL_THROTTLE` (no memory/PID rlimit) | `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `setpriority(10)` (**no per-sandbox cgroup v2 `pids.max` yet**) | Same | `JOB_OBJECT_LIMIT_JOB_MEMORY` + `ACTIVE_PROCESS` + `KILL_ON_CLOSE` |
| **Concurrent JSONL RPC (`verso rpc`)** | Verified | Verified (500-cycle leak audit: 0 FD leak) | Verified | Compiles cleanly |
| **Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)** | Verified | Verified (including live-LLM multi-agent handoff) | Verified | Works over TCP broker |
| **Tier 2 (`MicroVm`, `--features microvm`)** | **Live-verified** (Apple `Virtualization.framework` helper + Linux 6.12 guest + `vsock:5000`/`5001` + `redteam_17`) | **Implemented** (pure-Rust Firecracker controller + unit tests; live `/dev/kvm` CI run pending) | **Implemented** (requires `/dev/kvm` + `firecracker`) | Not supported (returns `UnsupportedTier`) |
| **Tier 3 (`Wasm`)** | **Not yet implemented** (enum stub returns `UnsupportedTier`) | **Not yet implemented** | **Not yet implemented** | **Not yet implemented** |

---

## 4. Concrete Engineering Roadmap (Best Next Things to Work On)

1. **Linux Delegated cgroup v2 (`pids.max`, `memory.max`, `cgroup.kill`):**
   - Today Linux skips per-UID `RLIMIT_NPROC` to avoid starving sibling sandboxes under the same UID. Adding optional delegated cgroup v2 support gives true hard per-sandbox fork-bomb (`pids.max`) and RSS (`memory.max`) caps plus atomic `cgroup.kill`.
2. **Linux Zero-Repo-Walk Virtual Filesystem (unprivileged FUSE / `overlayfs` inside `CLONE_NEWUSER|CLONE_NEWNS`):**
   - macOS has zero-repo-walk multiplexed NFSv3; on Linux, `HybridCow` currently materializes files via `FICLONE` / recursive copy in `MaterializedWorkspace`. Adding unprivileged Linux userns OverlayFS (read-only lower repo + per-lease upperdir) would bring Linux `HybridCow` exec on 100k-file repos down to O(1) zero-walk parity with macOS.
3. **Windows AppContainer + Workspace ACLs + `CREATE_SUSPENDED` Job Assignment:**
   - Upgrade `crates/verso-sys/src/windows.rs` to create processes suspended (`CREATE_SUSPENDED`), assign the Job Object before `ResumeThread`, and confine filesystem/network via LPAC AppContainer SIDs.
4. **RPC & Ergonomics:**
   - Add optional `commit` and `delete` ops to `verso rpc` (gated behind an explicit `--allow-commit` flag on `verso rpc`).
   - Add automated macOS `x86_64` and Linux `/dev/kvm` Firecracker self-hosted CI runners alongside the GitHub Actions CI matrix (`.github/workflows/ci.yml`).
5. **Tier 2 `MicroVm` Polish & Tier 3 `Wasm`:**
   - Run live end-to-end `/dev/kvm` Firecracker CI verification on Linux (matching Apple `Virtualization.framework` live E2E coverage on macOS), add optional warm microVM snapshot pooling to cut per-exec cold boot below ~100 ms, and optionally wire `IsolationTier::Wasm` (Wasmtime) behind a separate feature flag.
6. **External Harness Integration (`typo` / Claude Code / Codex):**
   - Wire a lightweight adapter in `typo` (kept 100% outside this repo) that spawns `verso rpc` for isolated tool execution and subagent swarms over `$VERSO_BUS_URL`.
