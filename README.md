# Verso

**Verso** is a standalone, high-density OS sandbox engine written in Rust (`edition = "2024"`, MSRV `1.89`) for running **hundreds to hundreds of thousands of isolated copy-on-write coding-agent sandboxes on a single machine** (macOS, Linux, Windows) with zero Docker daemon, zero root privileges, and zero kernel extensions.

Verso is **100% decoupled** from any specific coding-agent harness — it works seamlessly with **Typo** (`typo --mode rpc` / `typo -p`), Claude Code, Codex, `bash`, `cargo`, `git`, `python`, `node`, `go`, or any native binary via CLI (`verso run`), Rust library (`verso-runtime`), or concurrent duplex JSONL RPC (`verso rpc`).

---

## Core Idea: Sandboxes as Immutable Values

Traditional container/VM sandboxes pay RAM, boot time, and kernel overhead **per parked sandbox**. Verso decouples **sandbox state** from **command execution**:

- **Stateful parked sandboxes are lightweight values:** Each `Sandbox` holds an `Arc<RwLock<VirtualFs>>` backed by a structural-sharing **16-way Persistent HAMT** (`PersistentMap`) and a runtime-wide **16-way sharded bounded-RAM disk-backed CAS (`BlobStore`)** with LRU spill and reachability GC. `fork()` and `snapshot()` take **~1.5–2.6 µs**; idle RAM is **~2.5–4.3 KiB/sandbox** (500,000 live sandboxes fit in `1.21 GiB` RSS with `Swap = 0` and `10` open FDs).
- **In-process coding tools run in microseconds:** `read`, `write`, `edit`, `ls`, `find`, `grep`, `snapshot`, `restore`, and `diff` operate directly on `VirtualFs` in **~1.6–2.5 µs/op** with zero OS process spawn.
- **Native execution leases brand-new, never-reused kernel-confined OS processes:**
  - **macOS (`macos-seatbelt-precompiled`):** Single-mount pure-Rust loopback NFSv3 router (`locallocks`, 24-byte CSPRNG file handles, zero repo walks) + Chromium-style precompiled Seatbelt bytecode + Apple Silicon E-core pinning (`QOS_CLASS_BACKGROUND` + `IOPOL_THROTTLE`).
  - **Linux (`linux-landlock-seccomp-ns`):** Unprivileged `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS` + dynamic Landlock LSM ABI v1–v6 + `AUDIT_ARCH`-checked Seccomp-BPF + pristine disposable `WarmWorkerPool` (`posix_spawn`/`vfork` + `--policy-stdin` + host watchdog + `0600` `egress.sock` netns bridge).
  - **Windows (`windows-job-sandbox`):** Fail-closed Win32 Job Objects (`KILL_ON_CLOSE`, `ACTIVE_PROCESS`, `JOB_MEMORY`, `BELOW_NORMAL_PRIORITY_CLASS`).
  - **Optional Tier 2 MicroVM (`--features microvm`, off by default):** Hardware-virtualized Linux microVMs via **Apple `Virtualization.framework`** (macOS, dedicated helper binary) and **Firecracker** (Linux `/dev/kvm`), sharing a static musl `verso-guest-init` PID 1 over `virtio-vsock` with zero guest NICs, binary workspace sync, transactional `VirtualFs::fork()` commit safety, and `vsock` TLS 1.3 secret injection — adding **zero** code or dependencies to default `NativeKernel` builds.
- **Zero-trust networking, TLS 1.3 secret injection & inter-sandbox bus:** Default-deny kernel air-gap; optional single multiplexed `EgressBroker` with anti-SSRF / DNS-pinning, verified **TLS 1.3 secret-injecting gateway (`$VERSO_HTTPS_GATEWAY`)** so real API keys never enter sandbox memory/env, and a capability-scoped event-driven **Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)**.

---

## Honest Four-Axis Performance & Scale Summary

Verso reports **four distinct empirical axes** so parked sandbox state is never conflated with running OS processes (see [EVIDENCE.md](EVIDENCE.md) and [BENCHMARKS.md](BENCHMARKS.md) for raw kernel outputs and reproduction commands):

| Axis | What It Measures | Verified Result |
|---|---|---|
| **A. Live Stateful Parked Sandboxes** | Independent mutable CoW VFS trees + unique payloads live in RAM/CAS; any member wakes into a confined OS process on demand | **500,000 live sandboxes** in **1.21 GiB RSS** (`2.48 KiB/sandbox`, `Swap = 0`, `10` FDs) on 4 vCPU / 8 GiB Linux 6.18; `200/200` confined OS execs across `0..499,999` at **p50 `7.67 ms`** (`min 4.17 ms`) |
| **B. Truly Simultaneous Overlapping Confined OS Processes** | Real kernel-confined OS PIDs running at the exact same wall-clock instant (`sleep 0.35 && cat id.txt`) | **128 simultaneous confined PIDs** in **540 ms** wall time (vs. `44,800 ms` serial), `42.1 MiB` RSS, `1.95 ms` p99 host wakeup jitter |
| **C. Simultaneous Real Coding Agents (`typo` + `node --test` + `git commit`)** | Real 36 MiB `typo` binaries + `verso-worker` + Landlock/Seccomp/`CLONE_NEWNET` + SQLite+HTTP CRUD tests running concurrently | **300 / 300 passed** in **47.92 s** (~1,500 OS processes on 4 vCPU / 8 GiB RAM, `~24.7 MiB/agent`); hardware breaking point at `300–350` on 8 GiB RAM |
| **D. 100,000-File Repo × 1,000-Branch Zero-Walk Torture (macOS M1 Pro)** | Pin 100k-file repo, fork 1,000 branches, write unique file each, execute confined `/bin/cat` on all 1,000 branches | **47 µs** pin · **1.98 ms** 1k forks · **1.74 – 2.66 s** total (`376–573` branches/sec) · **`19.8 MiB` RSS** · **`1.13–1.47 ms` p99** host jitter |

---

## Quick Start

```sh
# 1. Build default core `verso` + `verso-worker` release binaries (zero warnings, zero VM bloat)
RUSTFLAGS="-D warnings" cargo build --release

# 2. Run default unit + red-team security + integration tests
RUSTFLAGS="-D warnings" cargo test

# 3. Inspect host kernel backend, governor, and auto-detected toolchain profiles
./target/release/verso info
./target/release/verso profiles

# 4. Run any command confined over a repository with zero host mutations and inspect diff
./target/release/verso run --dir /path/to/repo --diff -- /bin/sh -c 'git status --short && echo hi > note.txt'

# 5. Run Rust, Node, Python, or Go tests using composable built-in profiles
./target/release/verso run --dir /path/to/rust-repo --profile rust -- cargo test --offline
./target/release/verso run --dir /path/to/node-repo --profile node --memory 1024 -- node --test
./target/release/verso run --dir /path/to/go-repo   --profile go   --memory 2048 -- go test ./...

# 6. Zero-exposure TLS 1.3 secret injection (real API key NEVER enters sandbox memory/env!)
export MORPH_API_KEY="sk-..."
./target/release/verso run --dir /path/to/repo --profile rust,typo \
  --secret MORPH_API_KEY@api.morphllm.com/v1 --diff -- \
  /bin/sh -c 'echo "sandbox only sees: $MORPH_API_KEY"'

# 7. Start the concurrent duplex JSONL RPC server (drives multi-sandbox fleets + $VERSO_BUS_URL)
./target/release/verso rpc --max-concurrent 8

# 8. Optional Tier 2 hardware microVMs (Apple Virtualization.framework / Linux Firecracker)
RUSTFLAGS="-D warnings" cargo build --release -p verso-cli --features microvm
./scripts/build-vm-assets.sh
./target/release/verso vm status
./target/release/verso run --tier microvm --dir /path/to/repo --diff -- /bin/sh -c 'uname -a && ls -la'

# 9. Reproduce benchmarks & scale proofs
./target/release/verso bench --sandboxes 1000 --execs 100 --dir /path/to/repo --torture-100k
./target/release/verso bench --prove-scale 100000 --payload-bytes 4096
./target/release/verso bench --concurrent-procs 64
```

---

## Documentation Map

### Top-Level Guides
- [SECURITY.md](SECURITY.md) — Threat model, Tier 1 OS kernel controls & optional Tier 2 microVM isolation, zero-exposure TLS 1.3 gateway, `$VERSO_BUS_URL` ACLs, `safe_fs`, 17-test red-team suite, and honest limitations
- [EVIDENCE.md](EVIDENCE.md) — Raw empirical kernel proofs (500k live sandboxes, CAS disk spill, 300 simultaneous `typo` agents, live-LLM apps & cross-sandbox swarms, overnight bug fixes)
- [BENCHMARKS.md](BENCHMARKS.md) — Apple M1 Pro (macOS 26.6), Linux 6.8 (`aarch64`), and Instabox Linux 6.18 (`x86_64`) benchmark methodology and percentile tables

### Detailed Technical Reference (`docs/`)
- [docs/architecture.md](docs/architecture.md) — Crate dependency graph, sandbox-as-value model, Tier 1 & Tier 2 execution routing paths, `HostGovernor`, O(1) `vfork` worker spawning, and Linux `CLONE_NEWNET` Unix bridge
- [docs/microvm.md](docs/microvm.md) — Optional Tier 2 hardware microVMs (`--features microvm`): zero-bloat isolation, Apple `Virtualization.framework` & Linux Firecracker backends, `virtio-vsock` binary workspace sync, `verso-guest-init`, and `scripts/build-vm-assets.sh`
- [docs/cli.md](docs/cli.md) — Exhaustive reference for `verso` (`info`, `profiles`, `vm`, `run`, `rpc`, `bench`) and `verso-worker`, every flag/default, profile auto-detection matrix, injected env vars, and exit codes
- [docs/networking-and-bus.md](docs/networking-and-bus.md) — `EgressBroker`, forward HTTP/CONNECT proxy, anti-SSRF CIDRs, zero-exposure TLS 1.3 secret gateway (`$VERSO_HTTPS_GATEWAY`), Inter-Sandbox Message Bus (`$VERSO_BUS_URL`), and private localhost servers
- [docs/rpc.md](docs/rpc.md) — Complete duplex concurrent JSONL RPC protocol specification (all 15 ops, request/response schemas, `tier` selection, `MAX_RPC_INFLIGHT_EXECS = 256`, Python client example)
- [docs/vfs.md](docs/vfs.md) — 16-way Persistent HAMT, sharded disk-backed CAS (`BlobStore`) + GC, `VirtualFs`, confused-deputy-proof `safe_fs`, selective CoW (`clonefile`/`FICLONE`), and pure-Rust RFC 1813 NFSv3 procedure table
- [docs/rust-api.md](docs/rust-api.md) — Embedding `verso-runtime`, `verso-policy`, `verso-vfs`, `verso-net`, `verso-sys`, and optional `verso-vm` as Rust libraries
- [docs/testing-and-roadmap.md](docs/testing-and-roadmap.md) — How to run default and `--features microvm` tests/benchmarks, honest platform readiness matrix, and concrete engineering roadmap

---

## Crate Layout

Core crates (built by default via workspace `default-members`):
- `crates/verso-policy` — Default-deny policies, `FsBridgeMode`, `IsolationTier`, deferred-exec path guard, ANSI/OSC escape stripper, secret injection rules, domain wildcard matching
- `crates/verso-vfs` — 16-way Persistent HAMT `VirtualFs`, 16-way sharded bounded-RAM disk-backed CAS with GC, descriptor-relative `safe_fs`, selective native CoW, pure-Rust RFC 1813 loopback NFSv3 + MOUNTv3 server
- `crates/verso-net` — Multiplexed anti-SSRF / DNS-pinning `EgressBroker` (TCP + Linux `0600` Unix socket), verified TLS 1.3 secret gateway (`rustls` + `webpki-roots`), bounded event-driven `MessageBus`
- `crates/verso-sys` — Cross-platform OS kernel backends (`macos` precompiled Seatbelt + E-core QoS, `linux` Landlock v1–v6 + Seccomp-BPF + namespaces, `windows` Job Objects) + pluggable `IsolationBackend` trait
- `crates/verso-runtime` — `VersoRuntime`, `Sandbox`, `HostGovernor`, `BucketLeaseGuard`, pristine disposable `WarmWorkerPool`, concurrent duplex JSONL RPC server, and `tests/redteam.rs`
- `crates/verso-cli` — Standalone `verso` CLI + `verso-worker` disposable confined micro-exec binary

Optional opt-in crate (excluded from default builds; enabled only with `--features microvm`):
- `crates/verso-vm` — Zero-bloat Tier 2 hardware microVM backend: bounded binary `vsock` protocol, static musl `verso-guest-init` PID 1, Apple `Virtualization.framework` Swift helper (`verso-vm-macos`), pure-Rust Linux Firecracker controller, and bounded `vsock:5001` egress relay

---

## Platform Support & Honest Status

- **macOS (`arm64` / `x86_64`):** Production-ready Tier 1 kernel confinement (precompiled Seatbelt + zero-kext multiplexed NFSv3 + E-core QoS) + live-verified optional Tier 2 hardware microVMs via Apple `Virtualization.framework` (`--features microvm`).
- **Linux ≥ 6.12 (`x86_64` / `aarch64`):** Production-ready Tier 1 kernel confinement (Landlock ABI v6 including `SCOPE_SIGNAL` & `SCOPE_ABSTRACT_UNIX_SOCKET` + Seccomp-BPF + `CLONE_NEWUSER`/`NET`/`IPC`/`UTS` + `0600` `egress.sock` private-loopback bridge) + optional Tier 2 Firecracker microVM controller (`--features microvm`, requires `/dev/kvm` + `firecracker`). Linux 5.13–6.11 is supported with Landlock ABI v1–v4 (no kernel signal scope).
- **Windows:** Win32 Job Object resource/process-tree confinement compiles and fails closed, but still needs AppContainer SID ACLs for full filesystem/network confinement.
- **Not yet implemented:** Linux delegated cgroup v2 `pids.max` (per-sandbox fork-bomb cap) and Tier 3 `IsolationTier::Wasm` (currently a pluggable enum stub returning `SysError::UnsupportedTier`).

---

## License

MIT — see [LICENSE](LICENSE).
