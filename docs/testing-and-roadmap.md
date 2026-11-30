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
| **In-Process CoW VFS (`PersistentMap` + `BlobStore` + GC)** | Production-ready | Production-ready | Production-ready | Ready (NTFS junction-safe `safe_fs`) |
| **Filesystem Isolation** | Seatbelt default-deny + explicit `deny_paths` (tested) | Landlock ABI v5/v6 default-deny (tested on 6.18) | Landlock ABI v1–v4 default-deny (tested on 6.8) | **Win32 AppContainer** per-exec SID + least-privilege Modify DACLs (no `WRITE_DAC`/`WRITE_OWNER`) |
| **Network Air-Gap & Egress Broker** | Seatbelt default-deny + TCP `EgressBroker` + TLS 1.3 gateway | `CLONE_NEWNET` + `0600` `egress.sock` bridge + TLS 1.3 gateway | `CLONE_NEWNET` + `egress.sock` + ABI v4 TCP fallback | AppContainer default air-gap + direct-net opt-in; loopback/proxy allowlist fails closed (see `SECURITY.md`) |
| **Private `127.0.0.1` Servers Inside Sandbox** | Shared host loopback when loopback enabled | **Fully private** per-sandbox `lo` inside `CLONE_NEWNET` | **Fully private** per-sandbox `lo` inside `CLONE_NEWNET` | Blocked under AppContainer |
| **Cross-Sandbox Signal & IPC Isolation** | Seatbelt `(deny signal (target others))` + minimal `mach-lookup` | Landlock ABI v6 `SCOPE_SIGNAL` + `SCOPE_ABSTRACT_UNIX_SOCKET` + `CLONE_NEWIPC` | `CLONE_NEWIPC` only (no Landlock v6 signal scope) | AppContainer + Job Object boundary |
| **Syscall Filtering** | Seatbelt MAC | Seccomp-BPF (`AUDIT_ARCH`, x32 block, 35 blocked syscalls) | Seccomp-BPF (same) | N/A |
| **Zero-Repo-Walk Virtual Filesystem** | Single-mount loopback NFSv3 (0 kext/root, tested) | **Unprivileged userns OverlayFS** (`CLONE_NEWUSER\|CLONE_NEWNS`, auto-fallback to CoW) | Same (kernel ≥ 5.11) | Selective `MaterializedWorkspace` |
| **Memory & PID Limits** | `RLIMIT_CPU`, `RLIMIT_NOFILE`, E-core QoS, `IOPOL_THROTTLE` (no memory/PID rlimit) | **Delegated cgroup v2** (`pids.max`, `memory.max`, `cgroup.kill`) when delegated, + `RLIMIT_DATA`/`CPU`/`NOFILE` | Same | Race-free `CREATE_SUSPENDED` Job (`JOB_MEMORY` + `ACTIVE_PROCESS` + `KILL_ON_CLOSE`) |
| **Concurrent JSONL RPC (`verso rpc`) & MCP (`verso mcp`)** | Verified (+ TS/Python/Go SDKs) | Verified (+ TS/Python/Go SDKs) | Verified | Compiles cleanly |
| **Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)** | Verified | Verified (including live-LLM multi-agent handoff) | Verified | Requires Job-only fallback (`VERSO_WINDOWS_ALLOW_JOB_ONLY=1`) |
| **Tier 2 (`MicroVm`, `--features microvm`)** | **Live-verified** (Apple `Virtualization.framework` + `MicroVmWarmPool` at **5.7 ms p50** + `redteam_17`) | **Implemented** (pure-Rust Firecracker + `jailer` + `MicroVmWarmPool` + mock tests; live `/dev/kvm` CI run pending) | **Implemented** (requires `/dev/kvm` + `firecracker`) | Not supported (returns `UnsupportedTier`) |
| **Tier 3 (`Wasm`)** | **Not yet implemented** (enum stub returns `UnsupportedTier`) | **Not yet implemented** | **Not yet implemented** | **Not yet implemented** |

---

## 4. Concrete Engineering Roadmap (Next Priorities)

1. **Live `/dev/kvm` Firecracker CI Runner & macOS `x86_64` Verification:**
   - Add a KVM-enabled self-hosted Linux runner to exercise live Firecracker + `jailer` + `MicroVmWarmPool` end-to-end alongside Apple Silicon `Virtualization.framework`.
2. **Windows AppContainer Loopback / WFP Egress Broker:**
   - Enable allowlisted `EgressBroker` / `$VERSO_HTTPS_GATEWAY` / `$VERSO_BUS_URL` inside Windows AppContainer without weakening air-gap guarantees.
3. **Independent Third-Party Human Security Audit & crates.io Publication:**
   - Publish `verso-*` crates to crates.io (`cargo binstall verso-cli` metadata is already wired) and schedule a formal external audit prior to `v1.0.0`.
4. **Optional Tier 3 (`IsolationTier::Wasm`):**
   - Wire Wasmtime behind a separate zero-bloat `--features wasm` crate for ultra-lightweight WASI workloads.
