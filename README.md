<p align="center"><img src="site/img/hero-verso.png" alt="The word verso carved out of a page forked into hundreds of smaller pages" width="100%"></p>

# Verso

**Run hundreds of AI agents on one machine, safely.**

Verso gives every agent its own copy of your project. Agents can run commands freely, but by default their changes stay in the copy until you commit them, and keys you pass with `--secret` stay on your machine. You look at what each one changed and keep only what you want. No Docker, no root.

[Website](https://thefreeintelligencecompany.github.io/verso/) · [Releases](https://github.com/TheFreeIntelligenceCompany/verso/releases) · [Docs](docs/) · [Security](SECURITY.md)

[![CI](https://github.com/TheFreeIntelligenceCompany/verso/actions/workflows/ci.yml/badge.svg)](https://github.com/TheFreeIntelligenceCompany/verso/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust MSRV 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)

### What it lets you do

- **Let an agent work freely on a copy.** Each agent works on a copy-on-write layer over your project. It can install, build, test, and delete inside that layer. With `verso run`, nothing reaches your folder unless you pass `--commit`, and then only if the command exited `0`.
- **Run many agents at once.** An idle sandbox uses about 2.5 KB of memory, and forking one doesn't walk your project (1,000 forks of a 100,000-file repo took about 2 ms on an M1 Pro). A running agent uses real memory: about 25 MB each in our 300-agent test. Start 50 agents on the same task, compare their diffs, and keep the best one.
- **Use your sandbox provider better.** Instead of renting one cloud sandbox per agent, rent one and run Verso inside it. We ran 300 agents at the same time on a single 4 vCPU, 8 GiB Instabox machine; all 300 passed their tests and committed. Other providers (E2B, Daytona, Modal, Vercel) are untested so far.

*In bookbinding, the **verso** is the reverse side of a printed leaf — the safe, isolated page where edits happen before they ever touch your real repository.*

Verso is written in Rust (`edition = "2024"`, MSRV `1.89`) and is **100% harness-agnostic**. Run one-shot commands from the CLI (`verso run`), connect any MCP client directly (`verso mcp`), orchestrate fleets of concurrent sandboxes over duplex JSONL RPC (`verso rpc`) using the zero-dependency **TypeScript, Python, and Go SDKs** ([sdks/](sdks/README.md)), or embed `verso-runtime` directly in Rust with **Typo**, Claude Code, Codex, `bash`, `cargo`, `git`, `node`, `python`, `go`, or any native binary.

> [!IMPORTANT]
> **Pre-1.0 / Unaudited Status & Platform Caveats:**
> Verso (`v0.1.1`) is pre-1.0 software and has **not** undergone an independent third-party human security audit.
> - **macOS (`arm64`)** enforces precompiled Seatbelt + loopback NFSv3 confinement + native `<libproc.h>` process-tree physical memory (`ri_phys_footprint`) & PID watchdogs. macOS `x86_64` is not verified in CI.
> - **Linux (`>= 5.13`, `>= 6.12` recommended for Landlock ABI v6)** enforces Landlock + Seccomp-BPF + user/net/ipc/uts namespaces, automatic unprivileged userns OverlayFS zero-repo-walk execution, and delegated cgroup v2 (`pids.max`, `memory.max`, `cgroup.kill`) when available.
> - **Windows** enforces per-exec Win32 **AppContainer** filesystem/network isolation + race-free `CREATE_SUSPENDED` Job Object limits (with least-privilege Modify DACLs excluding `WRITE_DAC`/`WRITE_OWNER` and NTFS junction protection). Per-port loopback egress proxy confinement inside AppContainer fails closed rather than widening to unrestricted internet (see [SECURITY.md](SECURITY.md)).
> - **Optional Tier 2 MicroVM (`--features microvm`):** Live-verified on Apple Silicon (`Virtualization.framework`, including `MicroVmWarmPool` at **5.7 ms p50** warm checkout vs **2.3 s** cold boot — **408x speedup**); Linux Firecracker (with `jailer` chroot support) is unit-tested against mock Unix sockets and mock jailer processes (live `/dev/kvm` CI verification is pending). See [SECURITY.md](SECURITY.md) for the full threat model and honest limitations.

### Why Verso?
- **Copy-on-write by default:** Layer a sandbox over any host directory in microseconds without mutating it. Inspect changes with `-D`/`--diff`, roll back snapshots in O(1), or apply verified changes with `-c`/`--commit` (only on exit code `0`, with symlink, NTFS junction, and `.git/hooks` protection).
- **Two isolation tiers — zero bloat by default:**
  - **Tier 1 (Default — `native`):** Sub-millisecond OS kernel confinement via macOS Seatbelt + loopback NFSv3, Linux Landlock (ABI v1–v6) + Seccomp-BPF + namespaces + userns OverlayFS + delegated cgroup v2, or Windows AppContainer + `CREATE_SUSPENDED` Job Objects.
  - **Tier 2 (Optional — `--features microvm`):** Hardware-virtualized Linux microVMs via **Apple `Virtualization.framework`** (macOS) and **Firecracker + `jailer`** (Linux `/dev/kvm`) over `virtio-vsock` with zero guest NICs and an optional pristine **`MicroVmWarmPool`** (`--vm-warm-pool` / `VERSO_VM_WARM_POOL`). Excluded from default builds (`0` lines of `verso-vm` compiled unless opted in).
- **First-class MCP, zero-dep SDKs, & opt-in task-container capabilities:** Built-in `verso mcp` stdio JSON-RPC 2.0 server for Claude Desktop / Cursor / Claude Code / MCP clients, plus zero-dependency TypeScript/Bun/Node, Python, and Go SDKs under [sdks/](sdks/README.md). Beyond fast one-shot commands, `verso rpc` and the SDKs optionally support **live streaming `stdout`/`stderr`**, **per-command `env`/`stdin`**, **binary file I/O (`base64`)**, **configurable CPU/memory/PID/output/24h limits**, **long-lived background & opt-in PTY sessions** (`spawn`/`stdin`/`resize`/`signal`/`kill`/`wait`/`ps`), **opt-in localhost port previews** (`--allow-port` / `allowed_bind_ports`), and **atomic disk `checkpoint`/`resume`** across restarts (with zero secret leakage).
- **Zero-exposure secrets (`-s`/`--secret`):** Keep real API keys on the host — sandboxes receive CSPRNG placeholders and Verso's host-side verified TLS 1.3 gateway (`$VERSO_HTTPS_GATEWAY`) injects real credentials only inside credential headers for matching hosts and canonical paths.
- **Massive density:** Parked sandboxes are immutable copy-on-write values (~2.5 KiB RAM each), so a single machine can hold hundreds of thousands of live branches while bounding active OS processes with `HostGovernor`.

---

## Quickstart (60 Seconds)

### 1. Install (One Line) & Inspect Your Host

Install prebuilt **Tier 1** binaries (`verso` + `verso-worker`, zero microVM bloat, SHA-256 verified before extraction):

```sh
# macOS (Apple Silicon) & Linux (x86_64 / arm64)
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh | sh

# Or Homebrew (macOS & Linux)
brew install TheFreeIntelligenceCompany/tap/verso

# Or Windows (PowerShell)
# irm https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.ps1 | iex

# Or binary-bundled SDKs / Cargo (see docs/distribution.md for all channels)
# npm install @thefreeintelligencecompany/verso-sdk   (or: npx -y @thefreeintelligencecompany/verso-sdk info)
# pip install verso-sdk                             (or: uvx --from verso-sdk verso info)
# cargo binstall verso-cli                          (or: cargo install verso-cli)
```

Or build from source with **Rust `1.89+`** (`cargo build --release`). Then inspect your host confinement backend and auto-detected toolchains:

```sh
verso info
verso profiles
```

*(Pass `-j`/`--json` to `info`, `profiles`, `vm`, or `run` for machine-readable output. See [docs/distribution.md](docs/distribution.md) for Windows, Homebrew, npm, PyPI, Go, crates.io, and prebuilt Tier 2 `--microvm` installs.)*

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

### Drive Concurrent Sandbox Fleets Over JSONL RPC (`verso rpc`), MCP (`verso mcp`), & SDKs
Use any language (TypeScript/Bun/Node, Python, Go, Rust) to create, O(1)-fork, read/write/edit/delete/grep, run commands concurrently, coordinate agents over `$VERSO_BUS_URL`, and optionally commit diffs (explicitly opt-in via `--allow-commit`):

```sh
printf '%s\n' \
  '{"id":1,"op":"create"}' \
  '{"id":2,"op":"write","sandbox_id":"sb-1","path":"hi.txt","content":"hello rpc\n"}' \
  '{"id":3,"op":"bash","sandbox_id":"sb-1","command":"cat hi.txt"}' \
  | ./target/release/verso rpc -c 8
```

Or connect any **MCP (Model Context Protocol)** client (Claude Code, Claude Desktop, Cursor, custom harnesses) directly over stdio with zero external dependencies:

```sh
# Claude Code
claude mcp add verso -- verso mcp -d .
# Or zero-install via npx:
claude mcp add verso -- npx -y @thefreeintelligencecompany/verso-sdk mcp -d .

# Direct stdio server (23 sandbox tools; host commit disabled by default)
verso mcp -d .
verso mcp -d . --allow-commit  # + sandbox_commit (24 tools; symlink & deny_paths safe)

# Install the Agent Skill for Claude Code / Cursor / Codex / skills.sh
npx skills add TheFreeIntelligenceCompany/verso
```

Claude Desktop / Cursor (`mcp.json`):

```json
{
  "mcpServers": {
    "verso": {
      "command": "verso",
      "args": ["mcp", "-d", "/path/to/your/repo"]
    }
  }
}
```

See [skills/verso/SKILL.md](skills/verso/SKILL.md) for the `skills.sh`-compatible Agent Skill, [docs/distribution.md](docs/distribution.md) for `npx` / `uvx` MCP snippets, [sdks/README.md](sdks/README.md) for the zero-dependency **TypeScript, Python, and Go SDKs**, [docs/rpc.md](docs/rpc.md) for all 26 RPC operations, and [examples/README.md](examples/README.md) for full runnable multi-agent swarms.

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
# 1. Install prebuilt Tier 2 binaries (or build from source: cargo build --release -p verso-cli --features microvm)
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --microvm

# 2. Download SHA-256-verified prebuilt guest assets (or build locally with ./scripts/build-vm-assets.sh)
#    Stored outside Git in ~/.cache/verso/vm/<arch>/ (macOS also compiles & signs verso-vm-macos)
verso vm init --download
verso vm          # defaults to `verso vm status`

# 3. Execute inside a hardware-virtualized, air-gapped Linux microVM
verso run --tier microvm -d . -D -- \
  /bin/sh -c 'uname -a && ls -la'

# 4. Pre-boot a pristine single-use MicroVM warm pool for ~5.7 ms p50 checkout (408x faster than cold boot!)
verso rpc --vm-warm-pool 2
```

See [docs/microvm.md](docs/microvm.md) for full Apple `Virtualization.framework`, Linux Firecracker + `jailer`, and `MicroVmWarmPool` details.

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
| **Tier 1 (`native`)** | macOS precompiled Seatbelt + loopback NFSv3 · Linux Landlock v1–v6 + Seccomp-BPF + namespaces + userns OverlayFS + delegated cgroup v2 · Windows AppContainer + `CREATE_SUSPENDED` Job Objects | Coding agents, local dev toolchains (`-p rust/node/python/go`), 100k-file repos, millisecond startup, massive sandbox density | **Yes** |
| **Tier 2 (`microvm`)** | Apple `Virtualization.framework` (macOS) · Firecracker + `jailer` `/dev/kvm` (Linux) · static musl `verso-guest-init` over `virtio-vsock` (zero NIC) · optional pristine `MicroVmWarmPool` (5.7 ms p50 warm) | Hostile untrusted code needing hardware CPU/MMU + separate Linux kernel isolation | Opt-in (`--features microvm`) |

---

## Verified Performance & Scale

<p><img src="site/img/compare-density.png" alt="Agents that fit in 8 GiB: Verso 300 measured; E2B 16, Daytona 8 and Vercel Sandbox 2 computed from sandbox sizes" width="100%"></p>
<p><img src="site/img/compare-cost.png" alt="Cost of 300 agents per hour at E2B and Daytona list prices: $32.67 and $19.98 with one sandbox per agent, $0.33 projected for one sandbox running Verso (untested on those providers)" width="100%"></p>
<p><img src="site/img/compare-startup.png" alt="Time to a new sandbox on a log scale: Verso 1.64 µs and 7.67 ms to first command; Daytona under 90 ms; Firecracker boot up to 125 ms; Docker and gVisor about 1.2 s; the operations differ" width="100%"></p>

Each chart prints its sources and assumptions. Comparison figures for other providers come from their published docs and pricing pages (accessed 2026-11-30). The $0.33 figure prices one 4 vCPU / 8 GiB sandbox at E2B and Daytona list rates; running Verso inside E2B or Daytona has not been tested yet. The startup chart compares different operations (a Verso fork or confined command versus a full container or VM start), so read it as orders of magnitude.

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
- [sdks/README.md](sdks/README.md) — Zero-dependency SDKs wrapping `verso rpc` in **TypeScript (Bun/Node)**, **Python 3.10+**, and **Go**
- [examples/README.md](examples/README.md) — Runnable zero-dependency LLM agent swarm examples in **Rust** (64 sandboxes), **TypeScript / Bun** (32 sandboxes), **Go** (24 sandboxes), and **Python** (16 `$VERSO_BUS_URL` sandboxes)
- [SECURITY.md](SECURITY.md) — Threat model, Tier 1 OS kernel controls & optional Tier 2 microVM isolation, zero-exposure TLS 1.3 gateway, `$VERSO_BUS_URL` ACLs, `safe_fs`, automated red-team & fuzz suites, and honest limitations
- [EVIDENCE.md](EVIDENCE.md) — Raw empirical kernel proofs (500k live sandboxes, CAS disk spill, 300 simultaneous `typo` agents, live-LLM apps & cross-sandbox swarms)
- [BENCHMARKS.md](BENCHMARKS.md) — Apple M1 Pro (macOS 26.6), Linux 6.8 (`aarch64`), and Linux 6.18 (`x86_64`) benchmark methodology and percentile tables

### Technical Reference (`docs/`)
- [docs/distribution.md](docs/distribution.md) — One-line installers (`install.sh`, `install.ps1`, `--microvm`), Homebrew tap, binary-bundled `npm`/`PyPI` SDKs, `go get`, `crates.io`, MCP client setup, and maintainer release pipeline
- [docs/cli.md](docs/cli.md) — Complete reference for `verso` (`run`, `rpc`, `mcp`, `info`, `profiles`, `vm`, `bench`) and `verso-worker`, every flag/short-flag/default, profile matrix, injected env vars, and exit codes
- [docs/microvm.md](docs/microvm.md) — Optional Tier 2 hardware microVMs (`--features microvm`): Apple `Virtualization.framework` & Linux Firecracker + `jailer`, `MicroVmWarmPool`, `virtio-vsock` binary sync, `verso-guest-init`, and verified asset downloads
- [docs/architecture.md](docs/architecture.md) — Crate dependency graph, sandbox-as-value model, Tier 1 & Tier 2 execution routing, `HostGovernor`, O(1) `vfork` worker spawning, and Linux `CLONE_NEWNET` bridge
- [docs/networking-and-bus.md](docs/networking-and-bus.md) — `EgressBroker`, forward HTTP/CONNECT proxy, anti-SSRF CIDRs, zero-exposure TLS 1.3 secret gateway (`$VERSO_HTTPS_GATEWAY`), and Inter-Sandbox Message Bus (`$VERSO_BUS_URL`)
- [docs/rpc.md](docs/rpc.md) — Complete duplex concurrent JSONL RPC protocol specification (all 17 ops including `delete` and `--allow-commit`-gated `commit`, `tier` selection, Python client example)
- [docs/vfs.md](docs/vfs.md) — 16-way Persistent HAMT, disk-backed CAS (`BlobStore`) + GC, `VirtualFs`, confused-deputy-proof `safe_fs`, selective CoW, and pure-Rust RFC 1813 NFSv3 server
- [docs/rust-api.md](docs/rust-api.md) — Embedding `verso-runtime`, `verso-policy`, `verso-vfs`, `verso-net`, `verso-sys`, and optional `verso-vm` in Rust
- [docs/testing-and-roadmap.md](docs/testing-and-roadmap.md) — Running default and `--features microvm` test suites, platform readiness matrix, and engineering roadmap

---

## Crate Layout

Core crates (built by default via workspace `default-members`):
- `crates/verso-policy` — Default-deny policies, `FsBridgeMode`, `IsolationTier`, Unicode-folding deferred-exec path guard, ANSI/C1 escape stripper, secret injection rules, strict domain validation
- `crates/verso-vfs` — 16-way Persistent HAMT `VirtualFs`, sharded disk-backed CAS with true LRU + GC, descriptor-relative & NTFS-junction-safe `safe_fs`, selective native CoW + Linux OverlayFS upperdir sync, pure-Rust loopback NFSv3 + MOUNTv3 server
- `crates/verso-net` — Multiplexed anti-SSRF / DNS-pinning `EgressBroker`, verified TLS 1.3 secret gateway (`rustls` + `webpki-roots`), capability-scoped `MessageBus`
- `crates/verso-sys` — OS kernel confinement backends (`macos` Seatbelt, `linux` Landlock v1–v6 + Seccomp-BPF + namespaces + userns OverlayFS + delegated cgroup v2, `windows` Win32 AppContainer + `CREATE_SUSPENDED` Job Objects) + `IsolationBackend` trait
- `crates/verso-runtime` — `VersoRuntime`, `Sandbox`, `HostGovernor`, `BucketLeaseGuard`, pristine `WarmWorkerPool`, concurrent JSONL RPC server (`RpcOptions`), and `tests/redteam.rs`
- `crates/verso-cli` — Standalone `verso` CLI (including zero-dep `verso mcp` server) + `verso-worker` disposable confined micro-exec binary

Optional opt-in crate (excluded from default builds; enabled only with `--features microvm`):
- `crates/verso-vm` — Zero-bloat Tier 2 hardware microVM backend: bounded binary `vsock` protocol, static musl `verso-guest-init` PID 1, macOS `Virtualization.framework` helper (`verso-vm-macos`, embedded via `include_str!`), pure-Rust Linux Firecracker + `jailer` controller, pristine disposable `MicroVmWarmPool`, fail-closed HTTPS asset downloader, and `vsock:5001` egress relay

---

## License

MIT — see [LICENSE](LICENSE).
