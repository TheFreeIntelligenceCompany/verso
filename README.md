# Verso

**A fast, lightweight, copy-on-write OS sandbox engine for AI coding agents and untrusted code — with zero Docker daemon, zero root privileges, and zero kernel extensions.**

*In bookbinding, the **verso** is the reverse side of a printed leaf — the safe, isolated page where edits happen before they ever touch your real repository.*

Verso is written in Rust (`edition = "2024"`, MSRV `1.89`) and is **100% harness-agnostic**. Use it from the CLI (`verso run`), drive hundreds of concurrent sandboxes over JSONL RPC (`verso rpc`), or embed it as a Rust library (`verso-runtime`) with **Typo**, Claude Code, Codex, `bash`, `cargo`, `git`, `node`, `python`, `go`, or any native binary.

### Why Verso?
- **Copy-on-write by default:** Layer a sandbox over any repository in microseconds without touching host files. Inspect changes with `--diff`, roll back snapshots in O(1), or apply verified changes with `--commit`.
- **Two isolation tiers — zero bloat by default:**
  - **Tier 1 (Default — `NativeKernel`):** Sub-millisecond OS kernel confinement using macOS Seatbelt + loopback NFSv3, Linux Landlock (ABI v1–v6) + Seccomp-BPF + namespaces, or Windows Job Objects.
  - **Tier 2 (Optional — `--features microvm`):** Hardware-virtualized Linux microVMs via **Apple `Virtualization.framework`** (macOS) and **Firecracker** (Linux `/dev/kvm`) over `virtio-vsock` with zero guest NICs. Excluded from default builds (`0` lines compiled unless opted in).
- **Zero-exposure secrets:** Keep real API keys on the host — sandboxes receive random placeholders and Verso's host-side TLS 1.3 gateway injects real credentials only for matching hosts and paths.
- **Massive density:** Parked sandboxes are immutable copy-on-write values (~2.5 KiB RAM each), so one laptop or small VM can hold hundreds of thousands of live branches while capping active OS execution via `HostGovernor`.

---

## Getting Started

### Prerequisites
- **Rust `1.89+`** (`rustup update stable`)
- **macOS** (`arm64` / `x86_64`), **Linux** (`x86_64` / `aarch64`, kernel `>= 5.13`, `>= 6.12` recommended for Landlock v6), or **Windows**

### 1. Clone & Build

```sh
git clone https://github.com/TheFreeIntelligenceCompany/verso.git
cd verso

# Build `verso` and `verso-worker` (Tier 1 default, zero microVM bloat)
cargo build --release

# Verify your host backend & auto-detected toolchain profiles
./target/release/verso info
./target/release/verso profiles
```

*(Optional: install `verso` and `verso-worker` onto your `PATH` with `cargo install --path crates/verso-cli`.)*

### 2. Run Your First Sandbox

Run any command layered over a host directory. The sandbox is **air-gapped by default** and **never modifies your host directory** unless you explicitly pass `--commit`:

```sh
# Edit files inside an isolated copy-on-write overlay and inspect the diff
./target/release/verso run --dir . --diff -- \
  /bin/sh -c 'echo "hello from verso" > sandbox-test.txt && ls -la sandbox-test.txt'

# Confirm your host directory was never touched
ls sandbox-test.txt  # No such file or directory
```

When you *do* want to keep verified changes (applied only if the command exits `0`, with symlink and `.git/hooks` protection):

```sh
./target/release/verso run --dir /path/to/repo --profile python --commit -- \
  /bin/sh -c 'python3 fix.py && pytest'
```

### 3. Common Workflows

#### Run Language Toolchains Offline (`--profile`)
Verso auto-detects local toolchains and mounts only the required read-only paths:

```sh
./target/release/verso run --dir /path/to/rust-repo --profile rust -- cargo test --offline
./target/release/verso run --dir /path/to/node-repo --profile node --memory 1024 -- node --test
./target/release/verso run --dir /path/to/go-repo   --profile go   --memory 2048 -- go test ./...
```

#### Pass API Keys Without Exposing Them (`--secret`)
Real credentials never enter sandbox environment variables or memory. Use `$VERSO_HTTPS_GATEWAY` so the host broker originates TLS 1.3 and injects the real key only when the host and path prefix match:

```sh
export OPENAI_API_KEY="sk-..."
./target/release/verso run --dir /path/to/repo \
  --secret OPENAI_API_KEY@api.openai.com/v1 -- \
  /bin/sh -c '
    echo "Inside sandbox, key is only a placeholder: $OPENAI_API_KEY"
    curl -sS "$VERSO_HTTPS_GATEWAY/api.openai.com/v1/models" \
      -H "Authorization: Bearer $OPENAI_API_KEY"
  '
```

#### Drive Multi-Sandbox Fleets Over JSONL RPC (`verso rpc`)
Use any language (Python, TypeScript, Go, Rust) to create, fork, read/write/grep, execute commands concurrently, and coordinate agents over the built-in capability-scoped message bus (`$VERSO_BUS_URL`):

```sh
./target/release/verso rpc --max-concurrent 8
```

See [docs/rpc.md](docs/rpc.md) for the full 15-operation protocol and a ready-to-run Python client example.

#### Embed as a Rust Library (`verso-runtime`)

```rust
use std::time::Duration;
use verso_policy::SandboxPolicy;
use verso_runtime::{RuntimeConfig, VersoRuntime};

let rt = VersoRuntime::new(RuntimeConfig::default())?;
let policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(15));
let base = rt.create_from_dir("/path/to/repo", policy)?;

let mut branch = base.fork()?; // ~2 µs O(1) copy-on-write fork
branch.write_file("hello.txt", b"isolated\n")?;
let out = branch.bash("cat hello.txt")?;
assert_eq!(out.stdout_str(), "isolated\n");
```

See [docs/rust-api.md](docs/rust-api.md) for the complete crate API.

### 4. Optional: Tier 2 Hardware MicroVMs (`--features microvm`)

Need a separate Linux kernel and hardware virtualization boundary for hostile untrusted workloads? Enable the optional `microvm` feature without bloating the default build:

```sh
# 1. Build with optional hardware microVM support (+~148 KiB binary delta)
cargo build --release -p verso-cli --features microvm

# 2. Build local guest kernel, initramfs, and (on macOS) signed Virtualization.framework helper
#    Stored in ~/.cache/verso/vm/<arch>/ (never checked into Git)
./scripts/build-vm-assets.sh
./target/release/verso vm status

# 3. Execute inside a hardware-virtualized, air-gapped Linux microVM
./target/release/verso run --tier microvm --dir . --diff -- \
  /bin/sh -c 'uname -a && ls -la'
```

See [docs/microvm.md](docs/microvm.md) for full macOS `Virtualization.framework` and Linux Firecracker details.

### 5. Run Tests & Benchmarks

```sh
# Default zero-bloat core test suite (44 tests on macOS, 42 on Linux)
RUSTFLAGS="-D warnings" cargo test

# Optional microVM tests (verso-vm + live hardware microVM red-team test)
RUSTFLAGS="-D warnings" cargo test -p verso-vm
RUSTFLAGS="-D warnings" cargo test -p verso-runtime --features microvm

# Built-in scale & concurrency benchmarks
./target/release/verso bench --sandboxes 1000 --execs 100 --dir . --torture-100k
./target/release/verso bench --concurrent-procs 64
```

---

## How It Works: Sandboxes as Immutable Values

Traditional container/VM sandboxes pay RAM, boot time, and kernel overhead **per parked sandbox**. Verso decouples **sandbox state** from **command execution**:

- **Parked sandboxes are lightweight values:** Each `Sandbox` holds an `Arc<RwLock<VirtualFs>>` backed by a structural-sharing **16-way Persistent HAMT** (`PersistentMap`) and a runtime-wide **16-way sharded bounded-RAM disk-backed CAS (`BlobStore`)** with LRU spill and reachability GC. `fork()` and `snapshot()` take **~1.5–2.6 µs**; idle RAM is **~2.5–4.3 KiB/sandbox**.
- **In-process coding tools run in microseconds:** `read`, `write`, `edit`, `ls`, `find`, `grep`, `snapshot`, `restore`, and `diff` operate directly on `VirtualFs` in **~1.6–2.5 µs/op** with zero OS process spawn.
- **Execution leases fresh, never-reused confinement:**

| Tier | Backend | Best For | Default? |
|---|---|---|---|
| **Tier 1 (`native`)** | macOS precompiled Seatbelt + loopback NFSv3 · Linux Landlock v1–v6 + Seccomp-BPF + namespaces + pristine `WarmWorkerPool` · Windows Job Objects | Coding agents, local dev toolchains (`--profile rust/node/python/go`), 100k-file repos, millisecond startup, massive sandbox density | **Yes** |
| **Tier 2 (`microvm`)** | Apple `Virtualization.framework` (macOS) · Firecracker `/dev/kvm` (Linux) · static musl `verso-guest-init` over `virtio-vsock` (zero NIC) | Hostile untrusted code needing hardware CPU/MMU + separate Linux kernel isolation | Opt-in (`--features microvm`) |

---

## Verified Performance & Scale

Verso reports **four distinct empirical axes** so parked sandbox state is never conflated with running OS processes (see [EVIDENCE.md](EVIDENCE.md) and [BENCHMARKS.md](BENCHMARKS.md) for raw kernel outputs and reproduction commands):

| Axis | What It Measures | Verified Result |
|---|---|---|
| **A. Live Stateful Parked Sandboxes** | Independent mutable CoW VFS trees + unique payloads live in RAM/CAS; any member wakes into a confined OS process on demand | **500,000 live sandboxes** in **1.21 GiB RSS** (`2.48 KiB/sandbox`, `Swap = 0`, `10` FDs) on 4 vCPU / 8 GiB Linux 6.18; `200/200` confined OS execs across `0..499,999` at **p50 `7.67 ms`** (`min 4.17 ms`) |
| **B. Truly Simultaneous Overlapping Confined OS Processes** | Real kernel-confined OS PIDs running at the exact same wall-clock instant (`sleep 0.35 && cat id.txt`) | **128 simultaneous confined PIDs** in **540 ms** wall time (vs. `44,800 ms` serial), `42.1 MiB` RSS, `1.95 ms` p99 host wakeup jitter |
| **C. Simultaneous Real Coding Agents (`typo` + `node --test` + `git commit`)** | Real 36 MiB `typo` binaries + `verso-worker` + Landlock/Seccomp/`CLONE_NEWNET` + SQLite+HTTP CRUD tests running concurrently | **300 / 300 passed** in **47.92 s** (~1,500 OS processes on 4 vCPU / 8 GiB RAM, `~24.7 MiB/agent`); hardware breaking point at `300–350` on 8 GiB RAM |
| **D. 100,000-File Repo × 1,000-Branch Zero-Walk Torture (macOS M1 Pro)** | Pin 100k-file repo, fork 1,000 branches, write unique file each, execute confined `/bin/cat` on all 1,000 branches | **47 µs** pin · **1.98 ms** 1k forks · **1.74 – 2.66 s** total (`376–573` branches/sec) · **`19.8 MiB` RSS** · **`1.13–1.47 ms` p99** host jitter |

---

## Documentation Map

### Top-Level Guides
- [examples/README.md](examples/README.md) — Runnable zero-dependency LLM agent swarm examples in **Rust** (64 sandboxes), **TypeScript / Bun** (32 sandboxes), **Go** (24 sandboxes), and **Python** (16 `$VERSO_BUS_URL` sandboxes)
- [SECURITY.md](SECURITY.md) — Threat model, Tier 1 OS kernel controls & optional Tier 2 microVM isolation, zero-exposure TLS 1.3 gateway, `$VERSO_BUS_URL` ACLs, `safe_fs`, 17-test red-team suite, and honest limitations
- [EVIDENCE.md](EVIDENCE.md) — Raw empirical kernel proofs (500k live sandboxes, CAS disk spill, 300 simultaneous `typo` agents, live-LLM apps & cross-sandbox swarms)
- [BENCHMARKS.md](BENCHMARKS.md) — Apple M1 Pro (macOS 26.6), Linux 6.8 (`aarch64`), and Linux 6.18 (`x86_64`) benchmark methodology and percentile tables

### Technical Reference (`docs/`)
- [docs/cli.md](docs/cli.md) — Exhaustive reference for `verso` (`info`, `profiles`, `vm`, `run`, `rpc`, `bench`) and `verso-worker`, every flag/default, profile matrix, injected env vars, and exit codes
- [docs/microvm.md](docs/microvm.md) — Optional Tier 2 hardware microVMs (`--features microvm`): Apple `Virtualization.framework` & Linux Firecracker, `virtio-vsock` binary sync, `verso-guest-init`, and asset building
- [docs/architecture.md](docs/architecture.md) — Crate dependency graph, sandbox-as-value model, Tier 1 & Tier 2 execution routing, `HostGovernor`, O(1) `vfork` worker spawning, and Linux `CLONE_NEWNET` bridge
- [docs/networking-and-bus.md](docs/networking-and-bus.md) — `EgressBroker`, forward HTTP/CONNECT proxy, anti-SSRF CIDRs, zero-exposure TLS 1.3 secret gateway (`$VERSO_HTTPS_GATEWAY`), and Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)
- [docs/rpc.md](docs/rpc.md) — Complete duplex concurrent JSONL RPC protocol specification (all 15 ops, `tier` selection, Python client example)
- [docs/vfs.md](docs/vfs.md) — 16-way Persistent HAMT, disk-backed CAS (`BlobStore`) + GC, `VirtualFs`, confused-deputy-proof `safe_fs`, selective CoW, and pure-Rust RFC 1813 NFSv3 server
- [docs/rust-api.md](docs/rust-api.md) — Embedding `verso-runtime`, `verso-policy`, `verso-vfs`, `verso-net`, `verso-sys`, and optional `verso-vm` in Rust
- [docs/testing-and-roadmap.md](docs/testing-and-roadmap.md) — Running default and `--features microvm` test suites, platform readiness matrix, and engineering roadmap

---

## Crate Layout

Core crates (built by default via workspace `default-members`):
- `crates/verso-policy` — Default-deny policies, `FsBridgeMode`, `IsolationTier`, deferred-exec path guard, ANSI/OSC escape stripper, secret injection rules, domain wildcard matching
- `crates/verso-vfs` — 16-way Persistent HAMT `VirtualFs`, sharded disk-backed CAS with GC, descriptor-relative `safe_fs`, selective native CoW, pure-Rust loopback NFSv3 + MOUNTv3 server
- `crates/verso-net` — Multiplexed anti-SSRF / DNS-pinning `EgressBroker`, verified TLS 1.3 secret gateway (`rustls` + `webpki-roots`), capability-scoped `MessageBus`
- `crates/verso-sys` — OS kernel confinement backends (`macos` Seatbelt, `linux` Landlock v1–v6 + Seccomp-BPF + namespaces, `windows` Job Objects) + `IsolationBackend` trait
- `crates/verso-runtime` — `VersoRuntime`, `Sandbox`, `HostGovernor`, `BucketLeaseGuard`, pristine `WarmWorkerPool`, concurrent JSONL RPC server, and `tests/redteam.rs`
- `crates/verso-cli` — Standalone `verso` CLI + `verso-worker` disposable confined micro-exec binary

Optional opt-in crate (excluded from default builds; enabled only with `--features microvm`):
- `crates/verso-vm` — Zero-bloat Tier 2 hardware microVM backend: binary `vsock` protocol, static musl `verso-guest-init` PID 1, macOS `Virtualization.framework` helper (`verso-vm-macos`), pure-Rust Linux Firecracker controller, and `vsock:5001` egress relay

---

## Platform Support & Honest Status

- **macOS (`arm64` / `x86_64`):** Production-ready Tier 1 kernel confinement (precompiled Seatbelt + zero-kext multiplexed NFSv3 + E-core QoS) + live-verified optional Tier 2 hardware microVMs via Apple `Virtualization.framework` (`--features microvm`).
- **Linux ≥ 6.12 (`x86_64` / `aarch64`):** Production-ready Tier 1 kernel confinement (Landlock ABI v6 including `SCOPE_SIGNAL` & `SCOPE_ABSTRACT_UNIX_SOCKET` + Seccomp-BPF + `CLONE_NEWUSER`/`NET`/`IPC`/`UTS` + `0600` `egress.sock` bridge) + optional Tier 2 Firecracker microVM controller (`--features microvm`, requires `/dev/kvm` + `firecracker`). Linux 5.13–6.11 is supported with Landlock ABI v1–v4 (no kernel signal scope).
- **Windows:** Win32 Job Object resource/process-tree confinement compiles and fails closed, but still needs AppContainer SID ACLs for full filesystem/network confinement.
- **Not yet implemented:** Linux delegated cgroup v2 `pids.max` (per-sandbox fork-bomb cap) and Tier 3 `IsolationTier::Wasm` (currently a pluggable enum stub returning `SysError::UnsupportedTier`).

---

## License

MIT — see [LICENSE](LICENSE).
