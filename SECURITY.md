# Vessel Security Architecture & Threat Model

Vessel is designed around **defense-in-depth, fail-closed OS kernel confinement, zero cross-tenant process reuse, and confused-deputy-proof host brokers**.

---

## 1. Threat Model

Vessel defends the host machine and sibling sandboxes against **compromised, buggy, or prompt-injected AI coding agents** executing arbitrary code, shell commands, compilers, and file operations inside sandboxes:

- **Host confidentiality:** Blocking reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, `~/Documents`, browser profiles, and host environment secrets.
- **Host integrity:** Blocking writes outside the sandbox workspace, preventing symlink/hardlink/TOCTOU confused-deputy attacks during host sync/commit, and blocking deferred host-execution poisoning (`.git/hooks`, `.git/config`, `.vscode/tasks.json`, shell rc files).
- **Cross-sandbox isolation:** Preventing one sandbox from reading, modifying, signaling, or discovering sibling sandboxes — even via `setsid` background daemons or loopback RPC probing.
- **Network exfiltration & SSRF:** Default-deny air-gap at the kernel layer; optional multiplexed egress broker with strict domain allowlisting, anti-SSRF / anti-DNS-rebinding IP pinning, HTTP smuggling defenses, and scoped zero-trust host-side secret injection.
- **Host availability (DoS):** Preventing fork/CPU/memory/FD/output/sparse-file bombs from hanging or slowing down the host computer.

### Honest Isolation Boundary (Tier 1 vs. Tier 2)

Vessel v1 uses **Tier 1 (`NativeKernel`)** OS isolation behind the pluggable `IsolationBackend` trait (`crates/vessel-sys/src/lib.rs`). Native kernel isolation shares the host OS kernel, enabling **~1.9 µs sandbox creation, ~4 KiB idle memory per sandbox, and 1,000+ live sandboxes on a 16 GiB laptop**. For **hostile untrusted multi-tenant cloud workloads** requiring defense against Linux/macOS kernel 0-day exploits (or running Linux OCI containers on macOS), plug a **Tier 2 (`MicroVm`: Firecracker / `libkrun` / Apple Virtualization.framework)** backend into `IsolationBackend`.

---

## 2. Defense-in-Depth Controls

### A. OS Kernel Confinement (`vessel-sys`)

| Platform | Enforced Kernel Controls |
|---|---|
| **macOS (Apple Silicon / Intel)** | Default-deny Seatbelt SBPL compiled via `sandbox_compile_string` + applied via `sandbox_apply` (bounded cache, fallback to `sandbox_init`). **Minimal named `mach-lookup` allowlist** (`com.apple.system.logger`, `notification_center`, `opendirectoryd.libinfo`, `bsd.dirhelper`, `logd`) — blocks LaunchServices (`open`), Pasteboard (`pbcopy`/`pbpaste`), Keychain (`SecurityServer`), `tccd`, `cfprefsd`, `iokit-open`, and `(deny signal (target others))`. E-core pinning (`QOS_CLASS_BACKGROUND`) + `IOPOL_THROTTLE` + `setrlimit` + `FD_CLOEXEC`-preserving FD hygiene + `setpgid`/`killpg` + bounded pipe-drain join (immune to `setsid` stdout-holding hangs). |
| **Linux** | **Strictly fail-closed**: `PR_SET_NO_NEW_PRIVS`, unprivileged `CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWIPC \| CLONE_NEWUTS` (with verified `uid_map`/`gid_map`), dynamic **Landlock LSM ABI v1–v6** (file-only rights on device nodes, ABI v4 TCP proxy port scoping, ABI v6 scoped signals & abstract Unix sockets), **Seccomp-BPF** validating `AUDIT_ARCH` + rejecting x32 ABI (`nr >= 0x4000_0000`) + blocking `io_uring_*`, `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `mount`, `unshare`, `setns`, `open_by_handle_at`, `pidfd_getfd`, `kexec_*`, `perf_event_open`, `init_module`. |
| **Windows** | **Fail-closed Win32 Job Objects** (`CreateJobObjectW`, `KILL_ON_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, `ACTIVE_PROCESS`, `JOB_MEMORY`, `BELOW_NORMAL_PRIORITY_CLASS`, `TerminateJobObject` on drop). *Note: For hostile untrusted Windows code, full LPAC AppContainer SID + workspace ACL confinement should be enabled before production multi-tenant deployment.* |

### B. Zero-Reuse Execution & Unforgeable Virtual Filesystem (`vessel-vfs`, `vessel-runtime`)

- **Never reuse a dirty process:** On macOS multiplexed execution, every command spawns a **brand-new OS process** confined to an exclusive bucket + **128-bit CSPRNG lease name (`L_<32 hex>`)**; on non-NFS warm pools, every `vessel-worker` runs `--one-shot` and is killed & replaced asynchronously by a fresh pristine worker.
- **Unforgeable 24-byte NFSv3 File Handles:** Every active NFSv3 slot embeds a **128-bit CSPRNG capability secret** (`[16-byte secret | 4-byte slot_id | 4-byte inode]`), verified on every RPC. Root and bucket `READDIR` never enumerate sibling slots or leases, and unbinding a lease immediately returns `NFS3ERR_STALE`.
- **Confused-Deputy Host FS Broker (`safe_fs.rs`):** All host-side reads, writes, and `commit_to_host` operations traverse strictly via `openat` + `O_NOFOLLOW` + `O_NONBLOCK` from an `OwnedFd` root, publish writes atomically via temp-file + `renameat` (defeating hardlink in-place overwrite attacks), reject FIFOs/symlinks, cap symlink recursion depth (16), and bound file growth/truncation (`MAX_VFS_FILE_BYTES = 64 MiB`) and total RPC record size (`16 MiB`) before host allocation.
- **Deferred Host-Execution Protection:** Writes to `.git/hooks/**`, `.git/config`, `.gitmodules`, `.vscode/tasks.json`, `.vscode/settings.json`, `.envrc`, and shell init rc files are blocked by default at both the VFS API and NFSv3 layers.

### C. Multiplexed Zero-Trust Egress Broker (`vessel-net`)

- Single shared broker authenticating each sandbox via a **128-bit OS-random bearer token** (`Proxy-Authorization`, stripped before upstream forwarding).
- Bounded pre-auth line reading (immune to newline-free OOM floods), strict `Host`/URI authority matching, and duplicate `Content-Length` rejection (anti-HTTP-smuggling).
- Host-side single DNS resolution + **anti-SSRF / anti-DNS-rebinding validation** blocking RFC1918, loopback, link-local / cloud metadata (`169.254.169.254`), CGNAT, IPv4-mapped IPv6 (`::ffff:0:0/96`), and NAT64 (`64:ff9b::/96`), connecting strictly to the validated pinned `SocketAddr`.
- **Scoped Secret Injection:** Real credentials never enter sandbox memory/env; the host broker substitutes placeholders **only** inside designated credential headers (`Authorization`, `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`, `X-Auth-Token` — anti-reflection) when host, HTTP method, and canonical traversal-free path prefix all match. *(Note: HTTPS `CONNECT` operates as an opaque tunnel; for TLS secret injection on external HTTPS APIs, route via a TLS-originating host gateway or brokered HTTPS client API.)*

---

## 3. Automated Red-Team Verification Suite (`crates/vessel-runtime/tests/redteam.rs`)

Run all 30 unit + red-team + integration tests (including decoupled external `typo` binary verification) with:

```sh
RUSTFLAGS="-D warnings" cargo test --workspace -- --nocapture
```

Verified attack vectors (all passing):
1. Host `/tmp` file write escape & `~/.ssh` / `Library/Keychains` read attempts -> **BLOCKED**
2. `.git/hooks/pre-commit`, `.git/config`, `.vscode/tasks.json`, `.bashrc`, `.envrc` poisoning (VFS + POSIX shell) -> **BLOCKED**
3. Confused-deputy symlink escape in `EagerCow` reverse-sync & `commit_to_host` + hardlink atomic replacement -> **BLOCKED**
4. `setsid` detached background daemon persistence across sandbox leases -> **BLOCKED**
5. macOS Seatbelt `mach-lookup`: `pbpaste` (Pasteboard), `open` (LaunchServices), `security dump-keychain` (SecurityServer) -> **BLOCKED**
6. Direct outbound TCP network (`curl http://1.1.1.1`) in air-gapped sandbox -> **BLOCKED**
7. Unauthenticated broker (`407`), SSRF to `169.254.169.254` & `127.0.0.1` (`403`), Host/URI mismatch (`400`), conflicting `Content-Length` (`400`), real secret absent from child env -> **BLOCKED**
8. Timeout infinite loop (`exit 124`), output flood truncation, and ANSI/OSC 52 clipboard-hijack stripping -> **BLOCKED**
9. End-to-end confined `curl` secret injection through authenticated `EgressBroker` -> **VERIFIED**
10. Decoupled external `typo --version` & `typo --mode rpc --no-session --offline -ne` confined inside Vessel -> **VERIFIED**
11. Path traversal (`/v1/../admin`, `/v1/%2e%2e/admin`), non-credential header reflection (`X-Echo`), and oversized newline-free header flood (`414`) -> **BLOCKED**
12. Symlink loop (`loop_a <-> loop_b`) stack-overflow protection & Unix FIFO (`mkfifo`) non-blocking read rejection -> **BLOCKED**
13. Duplex JSONL RPC (`vessel rpc`) multi-sandbox end-to-end isolation -> **VERIFIED**

---

## 4. Multi-Model Adversarial Audit History

Vessel's architecture and implementation underwent independent line-by-line adversarial security & performance audits by **Codex (`gpt-6.2-astra`)** and **Claude Code (`fable` 5.2)**, directly catching and driving fixes for: HAMT hash-collision node splitting, atomic CAS spill-before-evict, atomic `renameat` hardlink-safe commits, bounded RPC/truncate host allocation limits, O(page) NFSv3 pagination, 24-byte CSPRNG unforgeable NFS handles, 128-bit CSPRNG lease names, `FD_CLOEXEC`-preserving FD cleanup, bounded pipe-join anti-hang, Linux x32 seccomp & Landlock device-node permissions, and egress path-traversal/reflection/bounded-line defenses.
