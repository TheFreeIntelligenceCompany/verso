# Testing Guide, Readiness Matrix & Roadmap

This guide explains how to verify Vessel on macOS, Linux, and Windows, summarizes what is battle-tested vs. incomplete, and outlines high-impact work items.

---

## 1. Running the Test Suite

### Full Workspace Build & Tests (Zero-Warning Gate)
```sh
RUSTFLAGS="-D warnings" cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
RUSTFLAGS="-D warnings" cargo build --release
```

### Test Inventory

| Crate / Target | Tests | Platform Notes |
|---|---:|---|
| `vessel-policy` | 5 | Cross-platform: strict air-gap defaults, deferred-exec detection, ANSI/OSC 52 stripping, placeholder-only secret env, domain wildcard/trailing-dot matching |
| `vessel-vfs` | 9 (macOS) / 8 (Linux) | HAMT sharing & collision-node split, truncate/sparse OOM rejection, hardlink atomic replacement, CAS spill + GC, deferred-exec & symlink escapes, `safe_fs` confused-deputy checks, fork/snapshot/rollback, plus macOS-only `MultiplexedNfsMount` isolation test |
| `vessel-net` | 3 | Anti-SSRF CIDRs (IPv4, IPv6, `::ffff:`, NAT64), scoped secret injection + path enforcement, TLS gateway auth (`407`) + domain (`403`) + SSRF (`403`) + absolute-form routing |
| `vessel-sys` | 1 | Native backend allowed write, blocked host `/tmp` write, blocked `~/.ssh` read, blocked outbound `1.1.1.1` |
| `vessel-runtime` (`tests/redteam.rs`) | 14 (macOS) / 14 (Linux) | 15 total test functions: `redteam_01..04`, `redteam_05` (macOS Mach lookup), `redteam_06..09`, `integration_10` (decoupled `typo` binary via `$TYPO_BIN`), `redteam_11..12`, `integration_13` (`vessel rpc` E2E), `integration_14` (cross-sandbox `$VESSEL_BUS_URL` + ACL), `redteam_15` (Linux Seccomp-BPF + Landlock ABI v6) |
| `vessel-cli` (`tests/cli_help.rs`) | 6 | Cross-platform: global & per-subcommand `--help` / `vessel help <cmd>` on `stdout`, `--version`/`-V`/`version`, actionable missing-value/range/domain/URL errors, non-panicking `vessel-worker`, and adversarial RPC `id`-preservation/non-UTF8/VFS split-brain regression checks |

### Running the Decoupled `typo` Integration Test
`integration_10_decoupled_external_typo_binary_runs_confined_in_vessel` has zero Cargo dependency on Typo and skips cleanly if `TYPO_BIN` is unset. To run it against a standalone `typo` binary:

```sh
TYPO_BIN=/path/to/typo cargo test -p vessel-runtime --test redteam integration_10 -- --nocapture
```

---

## 2. Running Scale, Concurrency & Torture Benchmarks

```sh
# Standard 1,000-sandbox + 100-exec + git status + 100,000-file × 1,000-branch torture test
./target/release/vessel bench --sandboxes 1000 --execs 100 --dir /path/to/git/repo --torture-100k

# Extraordinary-evidence scale proof (e.g., 500k live sandboxes + 200 confined OS execs)
./target/release/vessel bench --prove-scale 500000

# Forced disk-CAS spill proof (100k sandboxes × 4 KiB = 390 MiB > 256 MiB RAM cap)
./target/release/vessel bench --prove-scale 100000 --payload-bytes 4096

# Active EgressLease scale proof (100k bearer tokens)
./target/release/vessel bench --prove-scale 100000 --with-egress

# Truly simultaneous overlapping confined OS processes proof
./target/release/vessel bench --concurrent-procs 128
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
| **Syscall Filtering** | Seatbelt MAC | Seccomp-BPF (`AUDIT_ARCH`, x32 block, 25 blocked syscalls) | Seccomp-BPF (same) | N/A |
| **Zero-Repo-Walk Virtual Mount** | Single-mount loopback NFSv3 (0 kext/root, tested) | Not supported (`Unsupported`); uses selective CoW (`FICLONE`/copy) | Same | Not supported; uses `MaterializedWorkspace` |
| **Memory & PID Limits** | `RLIMIT_CPU`, `RLIMIT_NOFILE`, E-core QoS, `IOPOL_THROTTLE` (no memory/PID rlimit) | `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `setpriority(10)` (**no per-sandbox cgroup v2 `pids.max` yet**) | Same | `JOB_OBJECT_LIMIT_JOB_MEMORY` + `ACTIVE_PROCESS` + `KILL_ON_CLOSE` |
| **Concurrent JSONL RPC (`vessel rpc`)** | Verified | Verified (500-cycle leak audit: 0 FD leak) | Verified | Compiles cleanly |
| **Inter-Sandbox Message Bus (`$VESSEL_BUS_URL`)** | Verified | Verified (including live-LLM multi-agent handoff) | Verified | Works over TCP broker |
| **Tier 2 (`MicroVm`) & Tier 3 (`Wasm`)** | **Not yet implemented** (enum stub returns `UnsupportedTier`) | **Not yet implemented** | **Not yet implemented** | **Not yet implemented** |

---

## 4. Concrete Engineering Roadmap (Best Next Things to Work On)

1. **Linux Delegated cgroup v2 (`pids.max`, `memory.max`, `cgroup.kill`):**
   - Today Linux skips per-UID `RLIMIT_NPROC` to avoid starving sibling sandboxes under the same UID. Adding optional delegated cgroup v2 support gives true hard per-sandbox fork-bomb (`pids.max`) and RSS (`memory.max`) caps plus atomic `cgroup.kill`.
2. **Linux Zero-Repo-Walk Virtual Filesystem (unprivileged FUSE / `overlayfs` inside `CLONE_NEWUSER|CLONE_NEWNS`):**
   - macOS has zero-repo-walk multiplexed NFSv3; on Linux, `HybridCow` currently materializes files via `FICLONE` / recursive copy in `MaterializedWorkspace`. Adding unprivileged Linux userns OverlayFS (read-only lower repo + per-lease upperdir) would bring Linux `HybridCow` exec on 100k-file repos down to O(1) zero-walk parity with macOS.
3. **Windows AppContainer + Workspace ACLs + `CREATE_SUSPENDED` Job Assignment:**
   - Upgrade `crates/vessel-sys/src/windows.rs` to create processes suspended (`CREATE_SUSPENDED`), assign the Job Object before `ResumeThread`, and confine filesystem/network via LPAC AppContainer SIDs.
4. **CLI Polish & Ergonomics:**
   - Add `--bus-channel <NAME>` and `--sender-id <ID>` flags to `vessel run` (currently available in `vessel rpc` and Rust API).
   - Add optional `commit` and `delete` ops to `vessel rpc` (gated behind an explicit `--allow-commit` flag on `vessel rpc`).
   - Add automated GitHub Actions CI matrix running `RUSTFLAGS="-D warnings" cargo test --workspace` on both `macos-latest` and `ubuntu-latest` (and `cargo check` on `windows-latest`).
5. **Pluggable Tier 2 `MicroVm` Backend (`IsolationBackend`):**
   - Implement a `vessel-vm` crate using `libkrun` / Firecracker (Linux) or Apple `Virtualization.framework` (macOS) for hostile multi-tenant workloads requiring kernel-0-day defense.
6. **External Harness Integration (`typo` / Claude Code / Codex):**
   - Wire a lightweight adapter in `typo` (kept 100% outside this repo) that spawns `vessel rpc` for isolated tool execution and subagent swarms over `$VESSEL_BUS_URL`.
