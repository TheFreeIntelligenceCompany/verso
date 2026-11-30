# Verso

[![CI](https://github.com/TheFreeIntelligenceCompany/verso/actions/workflows/ci.yml/badge.svg)](https://github.com/TheFreeIntelligenceCompany/verso/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)

**A fast, lightweight, copy-on-write OS sandbox engine for AI coding agents and untrusted code — with zero Docker daemon, zero root privileges, and zero kernel extensions.**

*In bookbinding, the **verso** is the reverse side of a printed leaf — the safe, isolated page where edits happen before they ever touch your real repository.*

Verso is written in Rust (`edition = "2024"`, MSRV `1.89`) and is **100% harness-agnostic**. Run one-shot commands from the CLI (`verso run`), orchestrate fleets of concurrent sandboxes over duplex JSONL RPC (`verso rpc`), or embed `verso-runtime` directly in Rust with **Typo**, Claude Code, Codex, `bash`, `cargo`, `git`, `node`, `python`, `go`, or any native binary.

> [!IMPORTANT]
> **Pre-1.0 / Unaudited Status & Platform Caveats:**
> Verso (`v0.1.0`) is pre-1.0 software and has **not** undergone an independent third-party human security audit.
> - **macOS (`arm64`)** and **Linux (`>= 5.13`, `>= 6.12` recommended for Landlock ABI v6)** enforce OS kernel confinement (Seatbelt / Landlock + Seccomp-BPF + user/net/ipc/uts namespaces). macOS `x86_64` is not verified in CI.
> - **Windows** currently enforces Win32 Job Object resource and process-tree limits only — it does **not** yet provide filesystem or network confinement (AppContainer ACLs are not implemented). Do not rely on Windows for untrusted or hostile workloads.
> - **Optional Tier 2 MicroVM (`--features microvm`):** Live-verified on Apple Silicon (`Virtualization.framework`); the Linux Firecracker controller is unit-tested against mock Unix sockets (live `/dev/kvm` CI verification is pending). See [SECURITY.md](SECURITY.md) for the full threat model and honest limitations.

### Why Verso?
- **Copy-on-write by default:** Layer a sandbox over any host directory in microseconds without mutating it. Inspect changes with `-D`/`--diff`, roll back snapshots in O(1), or apply verified changes with `-c`/`--commit` (only on exit code `0`, with symlink and `.git/hooks` protection).
- **Two isolation tiers — zero bloat by default:**
  - **Tier 1 (Default — `native`):** Sub-millisecond OS kernel confinement via macOS Seatbelt + loopback NFSv3, Linux Landlock (ABI v1–v6) + Seccomp-BPF + namespaces, or Windows Job Objects.
  - **Tier 2 (Optional — `--features microvm`):** Hardware-virtualized Linux microVMs via **Apple `Virtualization.framework`** (macOS) and **Firecracker** (Linux `/dev/kvm`) over `virtio-vsock` with zero guest NICs. Excluded from default builds (`0` lines of `verso-vm` compiled unless opted in).
- **Zero-exposure secrets (`-s`/`--secret`):** Keep real API keys on the host — sandboxes receive CSPRNG placeholders and Verso's host-side verified TLS 1.3 gateway (`$VERSO_HTTPS_GATEWAY`) injects real credentials only inside credential headers for matching hosts and canonical paths.
- **Massive density:** Parked sandboxes are immutable copy-on-write values (~2.5 KiB RAM each), so a single machine can hold hundreds of thousands of live branches while bounding active OS processes with `HostGovernor`.

---

## Quickstart (60 Seconds)

### 1. Build & Inspect Your Host
Requires **Rust `1.89+`** (`rustup update stable`).

```sh
git clone https://github.com/TheFreeIntelligenceCompany/verso.git
cd verso

# Build `verso` and `verso-worker` (Tier 1 default, zero microVM bloat)
cargo build --release

# Inspect host OS confinement backend and auto-detected toolchain profiles
./target/release/verso info
./target/release/verso profiles
```

*(Optional: install onto your `PATH` with `cargo install --path crates/verso-cli`, or pass `-j`/`--json` to `info`, `profiles`, `vm`, or `run` for machine-readable output.)*

### 2. Run Your First Air-Gapped CoW Sandbox

Sandboxes are **air-gapped by default** and **never touch your host directory** unless you explicitly pass `-c`/`--commit`:

```sh
# Edit files in a copy-on-write overlay and inspect the diff
./target/release/verso run -d . -D -- \
  /bin/sh -c 'echo "hello from verso" > sandbox-test.txt && cat sandbox-test.txt'

# Confirm the host repository was untouched
test ! -e sandbox-test.txt && echo "Host untouched!"
```

Commit verified changes back to a directory only when the command exits `0` (using `-c`/`--commit`, `-t` duration suffixes like `30s`, and `-j` JSON output if scripting):

```sh
mkdir -p /tmp/verso-quickstart
echo "v1" > /tmp/verso-quickstart/app.txt

./target/release/verso run -d /tmp/verso-quickstart -t 15s -D -c -- \
  /bin/sh -c 'echo "v2" > app.txt'

cat /tmp/verso-quickstart/app.txt   # v2
rm -rf /tmp/verso-quickstart
```

---

## Core Workflows

### Run Language Toolchains Offline (`-p`/`--profile`)
Verso auto-detects local toolchains and mounts only the required read-only paths (never `$CARGO_HOME/credentials*`):

```sh
./target/release/verso run -d . -p rust -- cargo --version
./target/release/verso run -d /path/to/node-repo -p node -m 1024 -t 60s -- node --test
./target/release/verso run -d /path/to/go-repo   -p go   -m 2048 -- go test ./...
```

### Zero-Exposure API Keys (`-s`/`--secret`)
Real API keys never enter sandbox environment variables, RAM, or `/proc/*/cmdline`. Use `$VERSO_HTTPS_GATEWAY` so the host broker originates verified TLS 1.3 and substitutes the placeholder only for matching host + canonical path prefix (use a trailing `/` like `/v1/`):

```sh
export OPENAI_API_KEY="sk-..."
./target/release/verso run -d . \
  -s OPENAI_API_KEY@api.openai.com/v1/ -- \
  /bin/sh -c '
    echo "Sandbox sees only placeholder: $OPENAI_API_KEY"
    curl -sS "$VERSO_HTTPS_GATEWAY/api.openai.com/v1/models" \
      -H "Authorization: Bearer $OPENAI_API_KEY"
  '
```

### Drive Concurrent Sandbox Fleets Over JSONL RPC (`verso rpc`)
Use any language (TypeScript/Bun, Go, Python, Rust) to create, O(1)-fork, read/write/grep, run commands concurrently, and coordinate agents over the capability-scoped message bus (`$VERSO_BUS_URL`):

```sh
printf '%s\n' \
  '{"id":1,"op":"create"}' \
  '{"id":2,"op":"write","sandbox_id":"sb-1","path":"hi.txt","content":"hello rpc\n"}' \
  '{"id":3,"op":"bash","sandbox_id":"sb-1","command":"cat hi.txt"}' \
  | ./target/release/verso rpc -c 8
```

See [docs/rpc.md](docs/rpc.md) for all 15 operations and [examples/README.md](examples/README.md) for full runnable multi-agent swarms in Rust, TypeScript (Bun), Go, and Python.

### Embed as a Rust Library (`verso-runtime`)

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

### Optional Tier 2 Hardware MicroVMs (`--features microvm`)
For hostile workloads needing a separate Linux kernel and hardware virtualization boundary (zero bloat in default builds):

```sh
# 1. Build with optional microVM support (virtual workspace requires `-p verso-cli`)
cargo build --release -p verso-cli --features microvm

# 2. Build local guest kernel, initramfs, and (on macOS) signed Virtualization.framework helper
#    Stored outside Git in ~/.cache/verso/vm/<arch>/
./scripts/build-vm-assets.sh
./target/release/verso vm          # defaults to `verso vm status`

# 3. Execute inside a hardware-virtualized, air-gapped Linux microVM
./target/release/verso run --tier microvm -d . -D -- \
  /bin/sh -c 'uname -a && ls -la'
```

See [docs/microvm.md](docs/microvm.md) for full Apple `Virtualization.framework` and Linux Firecracker details.

---

## Testing & Benchmarks

```sh
# Default zero-bloat core test suite (58 tests on macOS, 55 on Linux)
RUSTFLAGS="-D warnings" cargo test

# Optional microVM tests (verso-vm + verso-cli + live hardware microVM redteam_17)
RUSTFLAGS="-D warnings" cargo test -p verso-vm
RUSTFLAGS="-D warnings" cargo test -p verso-runtime --features microvm
RUSTFLAGS="-D warnings" cargo test -p verso-cli --features microvm

# Built-in scale & concurrency benchmarks
./target/release/verso bench --sandboxes 1000 --execs 100 -d . --torture-100k
./target/release/verso bench --concurrent-procs 64
```

---

## How It Works: Sandboxes as Immutable Values

Traditional containers and VMs pay RAM, boot latency, and kernel overhead **per parked sandbox**. Verso decouples **sandbox state** from **command execution**:

- **Parked sandboxes are lightweight values:** Each `Sandbox` holds an `Arc<RwLock<VirtualFs>>` backed by a structural-sharing **16-way Persistent HAMT** (`PersistentMap`) and a runtime-wide **16-way sharded bounded-RAM disk-backed CAS (`BlobStore`)** with true LRU eviction and reachability GC. `fork()` and `snapshot()` take **~1.5–2.6 µs**; idle RAM is **~2.5–4.3 KiB/sandbox**.
- **In-process coding tools run in microseconds:** `read`, `write`, `edit`, `ls`, `find`, `grep`, `snapshot`, `restore`, and `diff` run directly on `VirtualFs` in **~1.6–2.5 µs/op** without spawning an OS process.
- **Execution leases fresh, never-reused confinement:**

| Tier | Backend | Best For | Default? |
|---|---|---|---|
| **Tier 1 (`native`)** | macOS precompiled Seatbelt + loopback NFSv3 · Linux Landlock v1–v6 + Seccomp-BPF + namespaces + pristine `WarmWorkerPool` · Windows Job Objects *(resource limits only)* | Coding agents, local dev toolchains (`-p rust/node/python/go`), 100k-file repos, millisecond startup, massive sandbox density | **Yes** |
| **Tier 2 (`microvm`)** | Apple `Virtualization.framework` (macOS) · Firecracker `/dev/kvm` (Linux) · static musl `verso-guest-init` over `virtio-vsock` (zero NIC) | Hostile untrusted code needing hardware CPU/MMU + separate Linux kernel isolation | Opt-in (`--features microvm`) |

---

## Verified Performance & Scale

Verso reports **four distinct empirical axes** so parked sandbox state is never conflated with running OS processes (see [EVIDENCE.md](EVIDENCE.md) and [BENCHMARKS.md](BENCHMARKS.md) for raw outputs and reproduction commands):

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
- [SECURITY.md](SECURITY.md) — Threat model, Tier 1 OS kernel controls & optional Tier 2 microVM isolation, zero-exposure TLS 1.3 gateway, `$VERSO_BUS_URL` ACLs, `safe_fs`, automated red-team & fuzz suites, and honest limitations
- [EVIDENCE.md](EVIDENCE.md) — Raw empirical kernel proofs (500k live sandboxes, CAS disk spill, 300 simultaneous `typo` agents, live-LLM apps & cross-sandbox swarms)
- [BENCHMARKS.md](BENCHMARKS.md) — Apple M1 Pro (macOS 26.6), Linux 6.8 (`aarch64`), and Linux 6.18 (`x86_64`) benchmark methodology and percentile tables

### Technical Reference (`docs/`)
- [docs/cli.md](docs/cli.md) — Complete reference for `verso` (`run`, `rpc`, `info`, `profiles`, `vm`, `bench`) and `verso-worker`, every flag/short-flag/default, profile matrix, injected env vars, and exit codes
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
- `crates/verso-policy` — Default-deny policies, `FsBridgeMode`, `IsolationTier`, Unicode-folding deferred-exec path guard, ANSI/C1 escape stripper, secret injection rules, strict domain validation
- `crates/verso-vfs` — 16-way Persistent HAMT `VirtualFs`, sharded disk-backed CAS with true LRU + GC, descriptor-relative `safe_fs`, selective native CoW, pure-Rust loopback NFSv3 + MOUNTv3 server
- `crates/verso-net` — Multiplexed anti-SSRF / DNS-pinning `EgressBroker`, verified TLS 1.3 secret gateway (`rustls` + `webpki-roots`), capability-scoped `MessageBus`
- `crates/verso-sys` — OS kernel confinement backends (`macos` Seatbelt, `linux` Landlock v1–v6 + Seccomp-BPF + namespaces, `windows` Job Objects) + `IsolationBackend` trait
- `crates/verso-runtime` — `VersoRuntime`, `Sandbox`, `HostGovernor`, `BucketLeaseGuard`, pristine `WarmWorkerPool`, concurrent JSONL RPC server, and `tests/redteam.rs`
- `crates/verso-cli` — Standalone `verso` CLI + `verso-worker` disposable confined micro-exec binary

Optional opt-in crate (excluded from default builds; enabled only with `--features microvm`):
- `crates/verso-vm` — Zero-bloat Tier 2 hardware microVM backend: bounded binary `vsock` protocol, static musl `verso-guest-init` PID 1, macOS `Virtualization.framework` helper (`verso-vm-macos`), pure-Rust Linux Firecracker controller, and `vsock:5001` egress relay

---

## License

MIT — see [LICENSE](LICENSE).
