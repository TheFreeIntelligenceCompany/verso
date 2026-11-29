# Vessel Benchmarks

All numbers below were measured empirically on real hardware with **zero Docker daemon, zero root privileges, and zero kernel extensions**. For full overnight stress tests, kernel `/proc/self/smaps_rollup` accounting, and real-LLM / 300-agent `typo` hardware concurrency sweeps, see [EVIDENCE.md](EVIDENCE.md).

---

## Reproducing

```sh
RUSTFLAGS="-D warnings" cargo build --release

# Standard whole-host benchmark + 100,000-file × 1,000-branch zero-walk torture test
./target/release/vessel bench --sandboxes 1000 --execs 100 --dir /path/to/git/repo --torture-100k

# Extraordinary-evidence scale proofs (500k live sandboxes, forced disk-CAS spill, egress leases)
./target/release/vessel bench --prove-scale 500000
./target/release/vessel bench --prove-scale 100000 --payload-bytes 4096
./target/release/vessel bench --prove-scale 100000 --with-egress

# Truly simultaneous overlapping confined OS processes proof
./target/release/vessel bench --concurrent-procs 128
```

---

## 1. Apple M1 Pro Laptop (`macOS 26.6.2`, `arm64`, 8 cores [6P + 2E], 16 GiB RAM)

- **Backend:** `macos-seatbelt-precompiled` (Chromium-style `sandbox_compile_string` + `sandbox_apply` + minimal named `mach-lookup` + Apple Silicon `QOS_CLASS_BACKGROUND` E-core pinning + `IOPOL_THROTTLE`)
- **Filesystem Bridge:** 16-way Persistent HAMT `VirtualFs` + Single-Mount Multiplexed Loopback NFSv3 (`locallocks,actimeo=0,nonegnamecache`, 24-byte CSPRNG file handles, zero repo walks)
- **Host Governor:** Max 6 concurrent OS executions (`(8 - 2).clamp(2, 16)`)

### 1A. 1,000 Simultaneous Live Sandboxes on a 117k-LOC Repo

| Metric | Measured Result |
|---|---:|
| **Runtime Boot** (multiplexed NFSv3 mount + egress broker) | **16.8 – 18.7 ms** |
| **Baseline Whole-Tree Live RSS** (`ps -o rss=`) | **1.73 MiB** |
| **1,000× (Fork + Snapshot + Divergent Write)** | **1.71 – 2.03 ms total** |
| **Per-Sandbox Fork + Snapshot + Write** | **p50 1.2–1.5 µs · p95 2.8–3.2 µs · p99 4.3–5.0 µs** |
| **4,000 In-Process VFS Ops** (`read` / `edit` / `grep` / `restore`) | **7.20 – 9.94 ms total (1.80 – 2.49 µs/op)** |
| **Live Whole-Tree RSS for 1,001 Active Sandboxes** | **6.00 – 6.03 MiB (+4.3 MiB delta = ~4.3 KiB/sandbox)** |

### 1B. Kernel-Confined Execution & Foreground Host Responsiveness

Every execution runs in a **brand-new, never-reused OS process** inside a precompiled Seatbelt sandbox with a **128-bit CSPRNG lease name (`L_<32 hex>`)** and **24-byte unforgeable NFSv3 file handles**:

| Metric | Measured Result |
|---|---:|
| **Hot `/bin/cat` Confined Exec Latency** (30 runs) | **min 3.97–4.46 ms · p50 4.34–5.19 ms** |
| **100 Parallel Governed Sandboxes** (`bash` + file write + readback) | **403 – 545 ms total (183 – 248 execs/sec, peak 6 active)** |
| **Foreground Host Wakeup Jitter** (2 ms foreground timer during 100-sandbox burst) | **p50 0.63–0.86 ms · p95 1.06–1.18 ms · p99 1.13–1.47 ms** |

### 1C. 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test

Generates **100,000 real files** on disk (`100 dirs × 1,000 files`), pins the base repository in O(1), forks **1,000 isolated sandboxes**, writes 1 unique divergent file per branch, and executes confined `/bin/cat divergent.txt pkg_050/mod_0500.txt` across **all 1,000 branches** with zero repository walks:

| Metric | Measured Result |
|---|---:|
| **Pin 100,000-File Base Directory** | **47.2 – 73.7 µs (0 files walked)** |
| **Fork 1,000 Branches + Write 1 Divergent File Each** | **1.72 – 2.05 ms total** |
| **1,000 Confined Native Reads Across 100k-File Tree** | **1.74 – 2.66 s total (376 – 573 branches/sec)** |
| **Per-Branch Confined Exec Latency** | **p50 10.0–15.0 ms · p95 13.5–19.4 ms · p99 16.0–23.9 ms** |
| **Live Whole-Tree RSS After 1,000 Branches on 100k Files** | **19.8 – 23.7 MiB** |

---

## 2. Cloud Linux VM — Instabox (`Linux 6.18.60-instabox`, `x86_64`, 4 vCPU, 8 GiB RAM)

- **Backend:** `linux-landlock-seccomp-ns` (Landlock ABI v6 + Seccomp-BPF + `CLONE_NEWUSER`/`CLONE_NEWNET`/`CLONE_NEWIPC`/`CLONE_NEWUTS` + `0600` `egress.sock` bridge + pristine disposable `WarmWorkerPool` using O(1) `posix_spawn`/`vfork`)

| Benchmark | Measured Result (Linux 6.18.60) |
|---|---:|
| **500,000 Live Stateful Sandboxes** (`--prove-scale 500000`, 64 B unique payload each) | **1,297 ms create (`2.59 µs/sb`) · `1.21 GiB` RSS (`2.48 KiB/sb`, `Swap = 0`, `10` FDs)** |
| **200 Confined OS Execs Across `0..499,999` While All 500k Remain Live** | **200/200 exact matches · `min 4.17 ms · p50 7.67 ms · p95 14.51 ms · p99 16.13 ms`** |
| **100,000 Sandboxes × 4 KiB Unique Payloads** (390.6 MiB → forced disk CAS spill) | **487.6 MiB RSS (`Swap = 0`), `40,960` blobs spilled cleanly, `200/200` execs at `p50 8.39 ms`** |
| **100,000 Sandboxes with Active `EgressLease` Tokens** (`--with-egress`) | **`404.8 MiB` RSS (`4.12 KiB/sb`), `10` FDs, `200/200` execs at `p50 11.48 ms`** |
| **128 Truly Simultaneous Overlapping Confined OS PIDs** (`--concurrent-procs 128`) | **`540 ms` wall time (vs. `44,800 ms` serial), `42.1 MiB` RSS, `1.95 ms` p99 host jitter** |
| **300 Simultaneous Real `typo` Coding Agents (`node --test` + `git commit`)** | **300 / 300 passed in `47.92 s` (~1,500 OS procs, `~24.7 MiB/agent`)** |

---

## 3. Linux 6.8 Container VM (`Ubuntu Linux 6.8.0-117-generic`, `aarch64`, 6 vCPU)

- **Backend:** `linux-landlock-seccomp-ns` (Landlock ABI v4 + Seccomp-BPF + namespaces + 4-slot pristine disposable `WarmWorkerPool`)

| Metric | Measured Result (Linux 6.8) |
|---|---:|
| **Runtime Boot** (4 pristine pre-confined warm workers + egress broker) | **3.99 ms** |
| **Baseline Whole-Tree Live RSS** | **2.34 MiB** |
| **1,000× (Fork + Snapshot + Divergent Write)** | **3.19 ms total (p50 2.0 µs · p95 7.0 µs · p99 13.0 µs)** |
| **4,000 In-Process VFS Ops** | **6.53 ms total (1.63 µs/op)** |
| **Live Whole-Tree RSS for 1,001 Active Sandboxes** | **13.91 MiB (+11.57 MiB delta)** |
| **Hot `/bin/cat` Confined Exec Latency** (30 runs, pristine warm worker) | **min 0.87 ms · p50 1.25 ms · p95 2.65 ms · p99 4.95 ms** |
| **50 Parallel Governed Burst** | **70.93 ms total (705.0 execs/sec, peak 4 active)** |
| **Foreground Host Wakeup Jitter** | **p50 0.24 ms · p95 2.36 ms · p99 2.79 ms** |

---

## Methodology Notes

- **Whole-Tree RSS:** Measured via `/bin/ps -o rss=` over the engine PID plus all parked worker PIDs (and cross-checked with `/proc/self/smaps_rollup` and `/proc/meminfo` `MemAvailable` on Linux in `--prove-scale`), rather than `RUSAGE_SELF` alone.
- **Foreground Responsiveness:** A normal-priority thread sleeps in 2 ms intervals throughout parallel bursts and records wakeup overshoot (`actual - 2 ms`).
- **macOS `git` performance:** `vessel-policy` places `/Library/Developer/CommandLineTools/usr/bin` ahead of `/usr/bin` in child `PATH` and sets `SDKROOT` automatically so `git`, `rustc`, `cc`, and `clang` bypass Apple's `xcrun` shims cleanly under minimal `mach-lookup`.
