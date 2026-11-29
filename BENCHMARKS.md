# Vessel Benchmarks

All numbers below were measured empirically on a regular stock developer laptop with **zero Docker daemon, zero root privileges, and zero kernel extensions**.

## Hardware & Environment

- **Machine:** Apple M1 Pro (8 logical CPUs: 6 P-cores + 2 E-cores), 16 GiB RAM
- **OS:** macOS 26.6.2 (`Darwin 25.6.0`, `arm64`)
- **Compiler:** `rustc 1.92.0` (`--release`, `opt-level = 3`, `lto = "thin"`)
- **Kernel Backend:** `macos-seatbelt-precompiled` (Chromium-style `sandbox_compile_string` + `sandbox_apply` + minimal named `mach-lookup` allowlist + Apple Silicon `QOS_CLASS_BACKGROUND` E-core pinning + `IOPOL_THROTTLE`)
- **Filesystem Bridge:** Persistent 16-way HAMT `VirtualFs` + Single-Mount Multiplexed Loopback NFSv3 Router (`actimeo=0,nonegnamecache`, 24-byte CSPRNG file handles, zero repo walks)
- **Host Governor:** Max 6 concurrent OS executions (`cores - 2`)

## Reproducing

```sh
cargo build --release
./target/release/vessel bench --sandboxes 1000 --execs 100 --dir /path/to/git/repo --torture-100k
```

---

## Measured Results

### 1. High-Density Sandbox Fleet (1,000 Simultaneous Live Sandboxes on a 117k-LOC Repo)

| Metric | Measured Result |
|---|---:|
| **Runtime Boot** (including multiplexed NFSv3 mount + egress broker) | **16.8 – 18.7 ms** |
| **Baseline Whole-Tree Live RSS** (`ps -o rss=`) | **1.73 MiB** |
| **1,000× (Fork + Snapshot + Divergent Write)** | **1.71 – 2.03 ms total** |
| **Per-Sandbox Fork + Snapshot + Write** | **p50 1.2–1.5 µs · p95 2.8–3.2 µs · p99 4.3–5.0 µs** |
| **4,000 In-Process VFS Ops** (`read` / `edit` / `grep` / `restore`) | **7.20 – 9.94 ms total (1.80 – 2.49 µs/op)** |
| **Live Whole-Tree RSS for 1,001 Active Sandboxes** | **6.00 – 6.03 MiB (+4.3 MiB delta = ~4.3 KiB/sandbox)** |

### 2. Kernel-Confined Native Execution & Foreground Host Responsiveness

Every execution runs in a **brand-new, never-reused OS process** inside a precompiled Seatbelt sandbox with a **128-bit CSPRNG lease name** and **24-byte unforgeable NFSv3 file handles** (zero cross-tenant worker reuse, zero parked worker RAM):

| Metric | Measured Result |
|---|---:|
| **Hot `/bin/cat` Confined Exec Latency** (30 runs) | **min 3.97–4.46 ms · p50 4.34–5.19 ms** |
| **100 Parallel Governed Sandboxes** (`bash` + file write + readback) | **403 – 545 ms total (183 – 248 execs/sec, peak 6 active)** |
| **Foreground Host Wakeup Jitter** (2 ms foreground timer during 100-sandbox burst) | **p50 0.63–0.86 ms · p95 1.06–1.18 ms · p99 1.13–1.47 ms** |

### 3. The 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test

Generates **100,000 real files** on disk (`100 dirs × 1,000 files`), pins the base repository in O(1), forks **1,000 isolated sandboxes**, writes 1 unique divergent file per branch, and executes a confined native `/bin/cat divergent.txt pkg_050/mod_0500.txt` across **all 1,000 branches** verifying every branch sees its exact divergent file plus untouched base files with **zero repository walks**:

| Metric | Measured Result |
|---|---:|
| **Pin 100,000-File Base Directory** | **47.2 – 73.7 µs (0 files walked)** |
| **Fork 1,000 Branches + Write 1 Divergent File Each** | **1.72 – 2.05 ms total** |
| **1,000 Confined Native Reads Across 100k-File Tree** | **1.74 – 2.66 s total (376 – 573 branches/sec)** |
| **Per-Branch Confined Exec Latency** | **p50 10.0–15.0 ms · p95 13.5–19.4 ms · p99 16.0–23.9 ms** |
| **Live Whole-Tree RSS After 1,000 Branches on 100k Files** | **19.8 – 23.7 MiB** |

### 4. Real `git status --short` Inside Confined Zero-Walk Sandbox

Measured against a live 117k-LOC git repository with an untracked probe file created in the sandbox's CoW overlay:

- **Exit Code:** `0`
- **Saw Untracked Sandbox File:** `true`
- **Host Repository Untouched:** `true`
- **Note:** On macOS, `vessel-policy` places `/Library/Developer/CommandLineTools/usr/bin` ahead of `/usr/bin` in the sanitized child `PATH` so `git` bypasses Apple's slow `xcrun` shim cleanly under minimal `mach-lookup`.

### 5. Verified Real Linux 6.8 Benchmarks (`linux-landlock-seccomp-ns`)

Measured inside Ubuntu Linux kernel `6.8.0-117-generic` (`aarch64`, 6 vCPUs) with **Landlock ABI v4 + Seccomp-BPF + User/Net/IPC/UTS Namespaces + Pristine Disposable Warm Worker Pool** (all 29 Linux unit + red-team tests passing):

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

- **Whole-Tree RSS:** Measured via `/bin/ps -o rss=` over the engine PID plus any child/worker PIDs, rather than `RUSAGE_SELF` alone.
- **Foreground Responsiveness:** A normal-priority thread sleeps for 2 ms intervals continuously throughout the 100-sandbox parallel burst and measures scheduling wakeup overshoot (`actual - 2 ms`). Because Vessel pins sandboxed processes to Apple Silicon Efficiency cores (`QOS_CLASS_BACKGROUND` + `IOPOL_THROTTLE`) and caps active executions at `cores - 2`, interactive foreground jitter stays at ~1.1–1.5 ms p99.
