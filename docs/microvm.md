# Optional Tier 2 Hardware MicroVM Isolation (`--features microvm`)

Verso defaults to **Tier 1 (`IsolationTier::NativeKernel`)** OS confinement so standard builds stay tiny, fast, and capable of holding hundreds of thousands of parked sandboxes per host.

For **hostile untrusted workloads** that require a dedicated Linux kernel and hardware CPU/MMU virtualization boundary (defending against host-kernel 0-days), Verso provides an **optional, opt-in Tier 2 (`IsolationTier::MicroVm`)** backend in `crates/verso-vm` behind `--features microvm`.

---

## 1. Zero-Bloat Design Guarantee

MicroVM support is strictly opt-in and never bloats the default core binary or dependency graph:

- **Excluded from workspace defaults:** `Cargo.toml` defines `default-members` containing only the 6 core crates (`verso-policy`, `verso-vfs`, `verso-net`, `verso-sys`, `verso-runtime`, `verso-cli`). Running `cargo build` or `cargo test` compiles **0 lines** of `verso-vm`.
- **Feature-gated integration:** `verso-runtime` and `verso-cli` depend on `verso-vm` strictly via `optional = true` behind `microvm = ["dep:verso-vm"]` (off by default).
- **Minimal crate footprint:** `crates/verso-vm` has **zero** `tokio`, **zero** HTTP client/server crates, **zero** `objc2` bindings, and **zero** `verso-vfs`/`verso-net` dependencies. Even with `--features microvm` enabled, `target/release/verso` grows by only **~148 KiB (+4.5%)** (`3.18 MiB` → `3.33 MiB`) and `verso-worker` grows by **0 bytes**.
- **Separate entitlements & cached guest assets:** On macOS, `com.apple.security.virtualization` lives exclusively on the standalone ad-hoc signed helper binary (`~/.cache/verso/vm/<arch>/verso-vm-macos`), never on the main `verso` binary. Guest kernels and initramfs images are generated locally into `~/.cache/verso/vm/<arch>/` and are never checked into Git.

---

## 2. Architecture & Transport

Both hypervisor backends share a single guest runtime (`verso-guest-init`, a static Linux musl PID 1) and a single guest-initiated `virtio-vsock` protocol with **zero virtual network interfaces (`virtio-net`)**:

```mermaid
flowchart LR
    subgraph Host ["Host Process (verso / verso-runtime)"]
        VFS["VirtualFs\n(Persistent HAMT + CAS)"]
        RT["Sandbox::exec_microvm\n(transactional fork staging)"]
        EB["EgressBroker\n(anti-SSRF + TLS 1.3 Secrets + Bus)"]
        RELAY["VmEgressRelay\n(0600 Unix socket, max 32 conns)"]
        CTRL["macos_vf.rs / linux_fc.rs\n(MicroVmExecutor)"]
    end

    subgraph VMM ["Isolated Hypervisor Process"]
        HELPER["macOS: verso-vm-macos (Virtualization.framework)\nLinux: firecracker (/dev/kvm, default seccomp)"]
    end

    subgraph Guest ["Hardware-Virtualized Linux Guest (Zero NIC)"]
        INIT["PID 1: verso-guest-init (static musl)"]
        CMD["Target Command in /workspace\n(RLIMIT_DATA/CPU/NOFILE + timeout)"]
        LO["Guest 127.0.0.1:<port>\n(optional egress bridge)"]
    end

    VFS <-->|bounded binary sync\n+ SHA-256/mode diff| RT
    RT <--> CTRL
    CTRL <-->|"c.sock (0600) + STDIN liveness pipe"| HELPER
    HELPER <-->|"virtio-vsock CID=2 port 5000"| INIT
    INIT --> CMD
    CMD -->|"optional HTTP_PROXY / VERSO_HTTPS_GATEWAY / VERSO_BUS_URL"| LO
    LO <-->|"virtio-vsock CID=2 port 5001"| HELPER
    HELPER <-->|"e.sock (0600)"| RELAY
    RELAY <--> EB
```

### Platform Backends

| Host OS | Hypervisor Backend | Implementation | Process / Orphan Safety |
|---|---|---|---|
| **macOS (`aarch64` / `x86_64`)** | **Apple `Virtualization.framework`** | `crates/verso-vm/helpers/verso-vm-macos.swift` + `crates/verso-vm/src/macos_vf.rs` | Separate ad-hoc signed `verso-vm-macos` helper (`com.apple.security.virtualization`), zero NIC, dedicated relay threads with graceful `guestDidStop` drain, STDIN parent-liveness pipe watcher (if parent `verso` is `SIGKILL`ed, helper immediately stops the VM and exits — zero orphans), atomic CSPRNG `/tmp/vvm-<16hex>/` Unix socket dir (`0700`, stays well under macOS `SUN_LEN = 104`), independent Condvar host watchdog (`timeout + 15s` grace, joined before PID reap). |
| **Linux (`x86_64` / `aarch64`, `/dev/kvm`)** | **Firecracker + `jailer`** | Pure-Rust controller in `crates/verso-vm/src/linux_fc.rs` (zero external HTTP/async crates) | Drives Firecracker's Unix API socket (`PUT /machine-config`, `/boot-source`, `/drives/rootfs`, `/vsock`, `/actions`, zero `/network-interfaces`) with Firecracker's default seccomp, `setpgid` + `PR_SET_PDEATHSIG(SIGKILL)`, atomic CSPRNG `/tmp/vfc-<16hex>/` dir (`0700`), and Condvar watchdog. Supports full Firecracker **`jailer`** chroot wrapping via `VERSO_FIRECRACKER_JAILER` (plus `VERSO_FIRECRACKER_JAILER_UID`, `_GID`, `_CHROOT_BASE`, `_NEW_PID_NS`), isolated chroot asset staging, UID-verified PID-file tracking, and symlink-safe chroot teardown. Listens on `<uds>_5000` (control) and optional `<uds>_5001` (egress). |

### Pristine Disposable MicroVM Warm Pool (`MicroVmWarmPool`)

Enable pre-booted, strictly air-gapped, single-use microVMs with `verso rpc --vm-warm-pool <N>`, `verso mcp --vm-warm-pool <N>`, `VERSO_VM_WARM_POOL=<N>` (`0..=16`), or `RuntimeConfig::vm_warm_pool_size`:
- **Zero state reuse enforced at compile time:** `WarmMicroVm::exec_once(self, ...)` consumes the VM by value and tears it down immediately after one command while background replenishers pre-boot fresh replacements.
- **Measured Apple Silicon speedup (`warm_pool_live`):** `5.7 ms p50` warm checkout vs `2,322 ms p50` cold boot (**408x faster**), with seamless cold-boot fallback for requests needing egress relays or higher RAM.

---

## 3. Wire Protocol, Workspace Sync & Transactional Commit Safety

Implemented in `crates/verso-vm/src/protocol.rs` and `crates/verso-runtime/src/sandbox.rs`:

1. **Guest-initiated `vsock` handshake:** Inside the VM, `verso-guest-init` mounts `/proc`, `/sys`, `/dev`, `/tmp`, and `/workspace` (tmpfs), brings up loopback `lo`, auto-loads `/lib/modules/vsock/*.ko` if `AF_VSOCK` is modular in the kernel, and connects to `AF_VSOCK(CID=2, port=5000)`.
2. **Bounded binary framing:** Control headers use compact JSON frames, while file payloads stream as raw binary frames (eliminating JSON byte-array expansion). Strict host & guest caps defend against untrusted guest DoS:
   - `MAX_FRAME_BYTES`: `64 MiB + 64 KiB` (incremental `64 KiB` chunked reads)
   - `MAX_SYNC_ENTRIES`: `8,192` files/directories per sync by default (configurable via `VERSO_VM_MAX_SYNC_ENTRIES`, clamped to hard ceiling `65,536`)
   - `MAX_SYNC_TOTAL_BYTES`: `64 MiB` total workspace payload per sync by default (configurable via `VERSO_VM_MAX_SYNC_BYTES`, clamped to hard ceiling `512 MiB`)
   - `MAX_PATH_DEPTH`: `64` segments (rejects absolute paths, `..`, `.`, `\0`, and symlinks)
   - Mode masking: POSIX permissions masked to `0o777`
3. **Deterministic guest teardown before diffing:** After running the command under `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, bounded stdout/stderr capture, and wall-clock timeout, PID 1 calls `terminate_all_guest_descendants()` (`kill(-1, SIGKILL)` + `waitpid` reap loop) so no detached background child can race workspace hashing.
4. **SHA-256 + mode diffing (`SyncOut`):** Guest hashes every file in `/workspace` with SHA-256 and compares `(sha256, mode & 0o777)` plus directory presence against the `SyncIn` manifest — catching same-size in-place edits, `chmod` changes, new empty directories, and deletions.
5. **Transactional host staging (`VirtualFs::fork()`):** Host applies every `SyncOut` delta to a cloned `VirtualFs::fork()` first (enforcing all `is_deferred_exec_path` protections such as `.git/hooks/*`, `.git/config`, `.bashrc`, `.envrc`). If **any** entry is rejected or exceeds limits, the entire delta is aborted and the sandbox's `VirtualFs` remains untouched.

---

## 4. Networking & Zero-Exposure Secret Injection Inside MicroVMs

- **Default air-gap:** MicroVMs are booted with **zero** `virtio-net` devices (`networkDevices = []` on macOS; no `/network-interfaces` on Firecracker). Direct internet access (`curl http://1.1.1.1`) fails at the hardware/kernel level.
- **Fail-closed policy validation (`crates/verso-policy/src/lib.rs`):** `SandboxPolicy::validate()` rejects `read_only_paths`, `read_write_paths`, and `allow_direct_network = true` whenever `policy.tier == IsolationTier::MicroVm` — enforced even in default builds without `--features microvm`.
- **Optional `vsock:5001` egress relay:** When `--allow-domain`, `--secret`, or `bus_channels` are configured:
  1. Host starts `VmEgressRelay` (`crates/verso-vm/src/egress_relay.rs`, `0600` Unix socket, max `32` concurrent connections, `35 s` idle timeout) forwarding to the runtime's existing `EgressBroker`.
  2. Guest `verso-guest-init` listens on guest `127.0.0.1:<proxy_port>` and forwards each stream over `AF_VSOCK(CID=2, port=5001)`.
  3. The guest command uses the exact same `$HTTP_PROXY`, `$HTTPS_PROXY`, `$VERSO_HTTPS_GATEWAY`, and `$VERSO_BUS_URL` environment variables as Tier 1 — real secret values never enter guest RAM or guest environment variables.

---

## 5. Quick Start (Installing or Building Tier 2 MicroVMs)

### 1. Install prebuilt Tier 2 binaries (or build with `--features microvm`)
```sh
# Option A: Prebuilt Tier 2 release binaries (macOS arm64, Linux x86_64/arm64)
curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.sh \
  | sh -s -- --microvm

# Option B: Build from source (requires Rust 1.89+)
RUSTFLAGS="-D warnings" cargo build --release -p verso-cli --features microvm
```

### 2. Build local guest assets into `~/.cache/verso/vm/<arch>/`
The reproducible script [`scripts/build-vm-assets.sh`](../scripts/build-vm-assets.sh) builds the minimal base guest assets:
- On **macOS**: compiles & ad-hoc signs `verso-vm-macos` with `com.apple.security.virtualization` (via `swiftc` + `codesign`), plus uses Docker/Colima/Podman (or native Linux cross-toolchain) to build the uncompressed Linux 6.12 `Image` (automatically extracting Apple `VZLinuxBootLoader`-compatible uncompressed `ARMd` kernels from Alpine EFI `zimg` images) and `initramfs.cpio.gz` (Alpine 3.21 busybox + `curl` + `vsock` modules + static musl `verso-guest-init`).
- On **Linux**: builds static musl `verso-guest-init`, `vmlinux`, and `initramfs.cpio.gz` (bring your own `firecracker` binary on `PATH` or `$VERSO_FIRECRACKER_BIN`).

For full agent dev toolchains inside Tier 2 microVMs (`git`, `node`, `npm`, `python3`, `bash`, `ripgrep`, `curl`, and optionally Claude Code via `--with-claude-code`), run [`scripts/build-vm-dev-rootfs.sh`](../scripts/build-vm-dev-rootfs.sh) to build an ext4 rootfs image and point `VERSO_VM_ROOTFS` at it.

```sh
./scripts/build-vm-assets.sh
./target/release/verso vm status

# Optional: build a dev-toolchain ext4 rootfs (git, node, python3, ripgrep, optional Claude Code)
./scripts/build-vm-dev-rootfs.sh --out ~/.cache/verso/vm/dev-rootfs.ext4
```

*(On macOS, you can also run `./target/release/verso vm init` to compile & sign just the `verso-vm-macos` helper if you already have a kernel/initrd.)*

### 3. Run commands inside a hardware microVM
```sh
# Hardware-isolated air-gapped execution over a host repo (zero host mutations, with diff)
./target/release/verso run --tier microvm --dir /path/to/repo --diff -- \
  /bin/sh -c 'uname -a && ip link && ls -la && echo "from-vm" > note.txt'

# Hardware-isolated execution with zero-exposure TLS 1.3 secret injection over vsock:5001
export OPENAI_API_KEY="sk-..."
./target/release/verso run --tier microvm \
  -s OPENAI_API_KEY@api.openai.com/v1/ -- \
  /bin/sh -c 'curl -sS "$VERSO_HTTPS_GATEWAY/api.openai.com/v1/models" -H "Authorization: Bearer $OPENAI_API_KEY"'
```

### 4. Asset Discovery & Environment Overrides

Assets default to `~/.cache/verso/vm/<arch>/` (overridable with `VERSO_VM_CACHE_DIR`) and are checked against SHA-256 digests in `manifest.json` (when present) or explicit `VERSO_VM_*_SHA256` variables:

| Environment Variable | Purpose |
|---|---|
| `VERSO_VM_CACHE_DIR` | Override default `~/.cache/verso/vm/<arch>` asset directory |
| `VERSO_VM_KERNEL` / `VERSO_VM_KERNEL_SHA256` | Custom Linux kernel (`Image` on macOS ARM64, `vmlinux` on Linux) + optional SHA-256 pin |
| `VERSO_VM_INITRD` / `VERSO_VM_INITRD_SHA256` | Custom `initramfs.cpio.gz` containing `/init` (`verso-guest-init`) + optional SHA-256 pin |
| `VERSO_VM_ROOTFS` / `VERSO_VM_ROOTFS_SHA256` | Optional ext4 rootfs image (primarily for Firecracker rootfs workflows) + optional SHA-256 pin |
| `VERSO_VM_HELPER` / `VERSO_VM_HELPER_SHA256` | Override path to signed macOS `verso-vm-macos` helper + optional SHA-256 pin |
| `VERSO_FIRECRACKER_BIN` | Override path to Linux `firecracker` binary (defaults to `PATH` lookup) |
| `VERSO_FIRECRACKER_JAILER` | Optional path to Linux Firecracker `jailer` binary |
| `VERSO_VM_MAX_SYNC_BYTES` | Override per-exec workspace `vsock` sync byte budget (default `64 MiB`, hard ceiling `512 MiB`) |
| `VERSO_VM_MAX_SYNC_ENTRIES` | Override per-exec workspace `vsock` sync entry cap (default `8,192`, hard ceiling `65,536`) |

---

## 6. Current Limitations & Scope

- **Per-exec cold microVM lifecycle:** Each `exec()` / `bash()` call on `IsolationTier::MicroVm` currently boots a fresh disposable microVM (~1.5 s cold boot on Apple Silicon with Linux 6.12 initramfs) and destroys it immediately afterward. Parked sandboxes still stay in-memory as `VirtualFs` values (~2.5 KiB each), so you can fork thousands of sandboxes in microseconds and invoke Tier 2 hardware execution only on untrusted steps.
- **Workspace size cap:** Binary `vsock` workspace sync is intentionally bounded to `8,192` files / `64 MiB` per execution to keep guest RAM and sync latency predictable. For very large repositories or native host toolchains (`--profile rust`, `--allow-ro`), use Tier 1 `NativeKernel`.
- **Host toolchain profiles:** Because a microVM runs Linux inside a separate kernel without host bind mounts, host macOS binaries and `--allow-ro` host paths cannot be mounted into the guest; tools executed inside `--tier microvm` must live inside the guest `initramfs` / `rootfs`.
- **Linux Firecracker validation:** `crates/verso-vm/src/linux_fc.rs` is unit-tested against mock Unix Firecracker API + `vsock CONNECT` sockets on all platforms; live end-to-end booting on Linux requires a host with `/dev/kvm` and `firecracker` installed.
