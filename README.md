# Vessel

**Vessel** is a standalone, ultra-fast, high-density sandbox engine written in Rust for running **hundreds to thousands of isolated AI coding-agent sandboxes concurrently on a single regular computer** (macOS, Linux, Windows) without grinding the host to a halt.

Vessel is **100% decoupled** from any specific coding-agent harness — it works seamlessly with **Typo** (`typo --mode rpc` / `typo -p`), Claude Code, Codex, `bash`, `cargo`, `git`, `python`, `node`, or any native binary via CLI, Rust library, or duplex JSONL RPC (`vessel rpc`).

---

## Core Breakthrough: Sandboxes as Immutable Values

Traditional sandboxes pay RAM, boot time, and kernel overhead **per parked sandbox** (hundreds of MiB per container/VM). Vessel decouples **sandbox state** from **execution**:

- **A sandbox is an immutable ~64-byte value** pointing to a structural-sharing **16-way Persistent HAMT `VirtualFs`** + policy. Idle RAM is ~4 KiB per sandbox; `fork()` and `snapshot()` take **~1.5 µs**.
- **In-engine coding tools** (`read`, `write`, `edit`, `ls`, `find`, `grep`, `diff`) execute directly against the `VirtualFs` in **~2 µs** with zero process spawn.
- **Native binary execution** (`bash`, `git`, `cargo`, `python`, `typo`) leases a **brand-new, never-reused kernel-confined OS process** backed by a **zero-repo-walk virtual mount** (single-mount multiplexed loopback NFSv3 on macOS with zero kext/root and 24-byte CSPRNG file handles) and an adaptive **E-core / QoS Host Governor** — so you pay per *simultaneously executing command burst* (~6 cores), never per parked sandbox (1,000+).

---

## Measured Whole-Host Performance (Apple M1 Pro, 16 GiB RAM, macOS 26.6.2)

See [BENCHMARKS.md](BENCHMARKS.md) for full methodology and percentile tables:

| Benchmark | Measured Result |
|---|---:|
| **Runtime Boot** (multiplexed NFSv3 mount + egress broker) | **16.8 – 18.7 ms** |
| **1,000 Live CoW Sandboxes over 117k-LOC Repo** (fork + snapshot + write) | **1.71 – 2.03 ms total (1.2–1.5 µs p50)** |
| **4,000 In-Process VFS Ops** (`read` / `edit` / `grep` / `restore`) | **7.20 – 9.94 ms (1.8 – 2.5 µs/op)** |
| **Whole-Tree Live RSS for 1,001 Active Sandboxes** (`ps -o rss=`) | **6.0 MiB (+4.3 MiB delta)** |
| **Hot Confined Native Exec** (`/bin/cat`, precompiled Seatbelt) | **3.97 – 4.46 ms min · 4.3 – 5.2 ms p50** |
| **Foreground Host Wakeup Jitter During 100-Sandbox Burst** | **1.13 – 1.47 ms p99** |
| **100,000-File Repo × 1,000-Branch Zero-Walk Torture Test** (pin + fork 1k + 1k confined native reads) | **47 µs pin · 1.98 ms fork · 1.74 – 2.66 s total (376 – 573 branches/sec) · 19.8 MiB RSS** |

---

## Quick Start

```sh
# Build release binaries (`vessel` + `vessel-worker`) with zero warnings
RUSTFLAGS="-D warnings" cargo build --release

# Run full unit + 13-vector red-team security + decoupled Typo integration test suite
RUSTFLAGS="-D warnings" cargo test --workspace

# Inspect host backend, capabilities, and auto-detected toolchain profiles
./target/release/vessel info
./target/release/vessel profiles

# Run any command confined over a repository with zero host mutations and inspect diff
./target/release/vessel run --dir /path/to/repo --diff -- /bin/sh -c 'git status --short && echo hi > note.txt'

# Run a Rust build/test suite using built-in profiles (zero manual --allow-ro / --env boilerplate)
./target/release/vessel run --dir /path/to/rust-repo --profile rust -- cargo test --offline

# Run a live coding agent with ZERO-EXPOSURE secret injection (real API key NEVER enters sandbox!)
# Vessel upgrades $VESSEL_HTTPS_GATEWAY/<domain>/... to verified TLS 1.3 and injects the real key on the host
./target/release/vessel run --dir /path/to/repo --profile rust,typo \
  --secret MORPH_API_KEY@api.morphllm.com/v1 --diff -- \
  /bin/sh -c 'echo "sandbox only sees: $MORPH_API_KEY"'

# Run the whole-host benchmark + 100,000-file × 1,000-branch zero-walk torture test
./target/release/vessel bench --sandboxes 1000 --execs 100 --dir /path/to/repo --torture-100k

# Start duplex JSONL RPC server for Typo or any external orchestrator
./target/release/vessel rpc
```

---

## Documentation & Crate Layout

- [BENCHMARKS.md](BENCHMARKS.md) — Whole-host RSS, latency percentiles, foreground host jitter, and 100k-file torture test results
- [SECURITY.md](SECURITY.md) — Threat model, macOS/Linux/Windows kernel enforcement, anti-SSRF egress broker, confused-deputy FS defenses, and 13-vector red-team verification suite
- `crates/vessel-policy` — Default-deny policies, deferred-exec guards, ANSI sanitizer, secret rules
- `crates/vessel-vfs` — 16-way Persistent HAMT `VirtualFs`, bounded disk-backed CAS with GC, descriptor-relative `safe_fs`, selective native CoW, multiplexed pure-Rust loopback NFSv3 server
- `crates/vessel-sys` — Cross-platform OS kernel backends (`macos` precompiled Seatbelt + E-core QoS, `linux` Landlock v1–v6 + Seccomp-BPF + namespaces, `windows` Job Objects) + pluggable `IsolationBackend` trait
- `crates/vessel-net` — Multiplexed anti-SSRF / DNS-pinning egress broker with scoped host-side secret injection
- `crates/vessel-runtime` — `VesselRuntime`, `Sandbox`, `BucketLeaseGuard`, pristine disposable `WarmWorkerPool`, `HostGovernor`, duplex JSONL RPC server, and `tests/redteam.rs`
- `crates/vessel-cli` — `vessel` CLI + `vessel-worker` disposable confined worker binary
