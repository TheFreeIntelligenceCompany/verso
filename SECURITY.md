# Verso Security Architecture & Threat Model

> **Status:** Verso (`v0.1.0`) is **pre-1.0, unaudited software**. It has not undergone an independent third-party human security audit. Security properties are continuously tested via automated red-team, fuzz, and property suites in CI, alongside internal multi-model adversarial reviews. See Section 5 for honest platform caveats (notably Windows and Linux Firecracker).

Verso is designed around **defense-in-depth, fail-closed OS kernel confinement, zero cross-tenant process reuse, zero-exposure host secret injection, and confused-deputy-proof host brokers**.

---

## 1. Threat Model

Verso defends the host machine and sibling sandboxes against **compromised, buggy, or prompt-injected AI coding agents** executing arbitrary code, shell commands, compilers, and file operations inside sandboxes:

- **Host confidentiality:** Blocking reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/.cargo/credentials*`, `~/Library/Keychains`, Chrome profiles/Cookies, `~/Documents`, `~/Desktop`, `~/Downloads`, and host environment secrets (`default_sensitive_deny_paths()` in `crates/verso-policy/src/lib.rs`, enforced both at the OS kernel layer AND on the `VirtualFs` base layer so even `--dir ~` hides denied paths).
- **Host integrity:** Blocking writes outside the sandbox workspace, preventing symlink/hardlink/FIFO/TOCTOU confused-deputy attacks during reverse sync, `$TMPDIR` teardown, and host commit (`safe_fs.rs` with `O_NOFOLLOW` root and descendant checks), and blocking deferred host-execution poisoning (`.git` indirection files, `.git/hooks/**`, `.git/config*`, `.git/commondir`, `.git/modules/**`, `.git/worktrees/**`, `.gitmodules`, `.vscode/{tasks,settings,launch}.json`, `.envrc`, `.bashrc`, `.bash_profile`, `.zshrc`, `.zshenv`, `.zprofile`, `.profile`, `.gitconfig` — with full Unicode case-folding / APFS confusable folding).
- **Cross-sandbox isolation:** Preventing one sandbox from reading, modifying, inspecting (`KERN_PROCARGS2`), signaling, or discovering sibling sandboxes — even via `setsid` background daemons, NFS handle guessing, `/proc/*/cmdline` inspection, or loopback probing.
- **Network exfiltration & SSRF:** Default-deny air-gap at the kernel layer; optional multiplexed `EgressBroker` with strict domain allowlisting, anti-SSRF / anti-DNS-rebinding IP pinning (IPv4 + IPv6 mapped/compat/6to4/Teredo/NAT64), HTTP smuggling defenses, verified TLS 1.3 zero-exposure secret injection (refusing plaintext external secret injection and `TRACE` reflection), and capability-scoped inter-sandbox messaging (`$VERSO_BUS_URL`).
- **Host availability (DoS):** Preventing CPU/output/sparse-file/header-flood/bus-memory/stalled-worker attacks from hanging or OOM-killing the host machine.

### Honest Isolation Boundary (Tier 1 vs. Optional Tier 2 MicroVM)

Verso defaults to **Tier 1 (`IsolationTier::NativeKernel`)** OS confinement behind `IsolationBackend` ([crates/verso-sys/src/lib.rs](crates/verso-sys/src/lib.rs)), sharing the host OS kernel for sub-millisecond startup, KiB idle memory, and 100k–500k parked sandboxes on a single machine.

For **hostile untrusted multi-tenant workloads** requiring hardware-virtualized kernel isolation, Verso also provides an **optional, zero-bloat Tier 2 (`IsolationTier::MicroVm`)** backend behind `--features microvm` (off by default — zero extra dependencies or entitlements in default builds; see [docs/microvm.md](docs/microvm.md)):
- **macOS:** Dedicated ad-hoc signed Apple `Virtualization.framework` helper (`verso-vm-macos`, holding `com.apple.security.virtualization` outside the main `verso` binary) with a STDIN parent-liveness pipe (zero orphan VMs on host `SIGKILL`).
- **Linux:** Pure-Rust Firecracker controller (`/dev/kvm` Unix API socket; Firecracker's default seccomp enabled) with full **`jailer`** chroot wrapping (`VERSO_FIRECRACKER_JAILER`, isolated chroot asset staging that copies rather than hardlinks when `target_uid` owns the source inode, `--new-pid-ns` with `O_NOFOLLOW | O_NONBLOCK` + `/proc/<pid>/status` UID-verified PID-file tracking, and symlink-safe chroot teardown).
- **Pristine Disposable MicroVM Warm Pool (`MicroVmWarmPool`):** Optional pre-booted air-gapped single-use VMs (`--vm-warm-pool` / `VERSO_VM_WARM_POOL`) where `WarmMicroVm::exec_once(self)` enforces zero state reuse at the Rust type level, cancels boot watchdogs before parking, starts checkout watchdogs only on execution, and tears down every VM on completion or drop.
- **Verified Asset Downloads (`verso vm init --download`):** Fail-closed HTTPS (`--proto =https --proto-redir =https --tlsv1.2`) with Rust-bounded streaming, per-member `tar -xzOf` extraction capped at `MAX_EXTRACTED_BYTES` (rejecting symlinks/hardlinks/devices/tar-slip), tag verification, exhaustive `manifest.json` SHA-256 verification (failing closed on unattested cached `rootfs.ext4`/`initramfs.cpio.gz` or missing attested assets), and atomic temp-dir rename.
- **Shared Linux guest PID 1 (`verso-guest-init`):** Static musl binary over `virtio-vsock` (port `5000` binary workspace sync with tight per-tag frame caps, `MAX_PATH_BYTES = 4096`, `MAX_SYNC_ENTRIES = 8,192`, `MAX_SYNC_TOTAL_BYTES = 64 MiB`, `MS_NOSUID | MS_NODEV` tmpfs mounts, half-close drain handshake before `RB_POWER_OFF`, and transactional `VirtualFs::fork()` staging; zero guest NICs; optional port `5001` bounded `EgressBroker` relay preserving TLS 1.3 zero-exposure secret injection and `$VERSO_BUS_URL`).
- **Fail-closed:** Host `--allow-ro` / `read_only_paths` / `read_write_paths` / `allow_direct_network` are rejected on `IsolationTier::MicroVm`, and default builds without `--features microvm` return `SysError::UnsupportedTier` instead of silently downgrading. (`IsolationTier::Wasm` currently returns `SysError::UnsupportedTier`.)

---

## 2. Defense-in-Depth Controls

### A. OS Kernel Confinement (`crates/verso-sys`)

| Platform | Implemented Kernel Controls |
|---|---|
| **macOS (`macos.rs`)** | Default-deny Seatbelt SBPL (`(version 1)(deny default)`) compiled via `sandbox_compile_string` + applied via `sandbox_apply` (process-wide cache strictly bounded to `128` entries with zero handle leaks, using `sandbox_extension_issue_file`/`consume` for local workspaces & per-lease `tmp_dir`, with safe fallback to `sandbox_init`). **Minimal named `mach-lookup` allowlist** (blocks LaunchServices `open`, Pasteboard, Keychain `SecurityServer`, `tccd`, `cfprefsd`), **`(deny process-info*)` + `(allow process-info* (target same-sandbox))`** (blocks `KERN_PROCARGS2` / `proc_pidinfo` host & sibling env/argv scraping), minimal safe `sysctl-read` allowlist (excluding `kern.bootargs`), **explicit safe `/dev` device literals only** (blocking host `/dev/ttys*` PTY eavesdropping & `/dev/tty` `TIOCSTI` injection + `setsid()`), `(deny file-write-unlink/create)` on literal workspace/tmp roots, `(deny iokit-open)`, and `(deny signal (target others))`. Last-match-wins `(deny file-read*/write*)` for `deny_paths`, Apple Silicon E-core pinning (`QOS_CLASS_BACKGROUND`), disk throttling (`IOPOL_THROTTLE`), `RLIMIT_CORE=0`/`RLIMIT_CPU`/`RLIMIT_NOFILE`, `/dev/fd`-informed `FD_CLOEXEC`-preserving FD closure, `killpg`, and 150 ms bounded pipe-drain preserving captured output (`process.rs`). |
| **Linux (`linux.rs`)** | **Strictly fail-closed & async-signal-safe `pre_exec` (zero post-fork heap allocations):** `setsid()`, `PR_SET_NO_NEW_PRIVS`, unprivileged `CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWIPC \| CLONE_NEWUTS` (with private `lo`) whenever `!allow_direct_network` and not using host-TCP `proxy_port`. **Unprivileged userns OverlayFS (`CLONE_NEWUSER \| CLONE_NEWNS`)** for zero-repo-walk CoW execution on Linux 5.11+ (with automatic fallback to selective CoW on `OverlayMountFailed` or `deny_paths` overlap). **Delegated cgroup v2 (`CgroupV2Guard`)** enforcing per-sandbox `pids.max`, `memory.max`, and atomic `cgroup.kill` process-tree reaping whenever the host delegates a writable cgroup v2 subtree. Dynamic **Landlock LSM ABI v1–v6** allowlist (fails closed if any allowed path overlaps `deny_paths`; ABI v4 TCP bind/connect port scoping — fails closed if `proxy_port` without `proxy_socket_path` on ABI `< 4`; ABI v6 `LANDLOCK_SCOPE_SIGNAL` & `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`). **Seccomp-BPF** fail-closed on unsupported architectures (35-syscall denylist including `process_vm_readv`/`writev`, `kcmp`, and new mount APIs + `seccomp_data.arch` + x32 rejection on `x86_64`/`aarch64`). `RLIMIT_CORE=0`, `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `setpriority(10)`, `PR_SET_PDEATHSIG(SIGKILL)` in worker children, and `/proc/self/fd`-informed FD closure. |
| **Windows (`windows.rs`)** | **Per-exec Win32 AppContainer + race-free `CREATE_SUSPENDED` Job Objects:** Spawns via `CreateProcessW(CREATE_SUSPENDED \| CREATE_NO_WINDOW \| EXTENDED_STARTUPINFO_PRESENT)` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` bound to a per-exec AppContainer SID (`CreateAppContainerProfile`), assigns the suspended process to `CreateJobObjectW` (`KILL_ON_CLOSE \| DIE_ON_UNHANDLED_EXCEPTION \| ACTIVE_PROCESS \| JOB_MEMORY`) **before** `ResumeThread`, grants least-privilege Modify DACLs (`FILE_GENERIC_READ \| FILE_GENERIC_WRITE \| FILE_GENERIC_EXECUTE \| DELETE \| FILE_DELETE_CHILD` — explicitly excluding `WRITE_DAC` and `WRITE_OWNER`) on workspace/tmp/RW paths and revokes + deletes the AppContainer profile on drop. `WinCapabilityInternetClientSid` is granted **only** when `allow_direct_network = true`; allowlist/loopback/proxy policies fail closed under AppContainer (rather than widening to unrestricted internet). `safe_fs` and `cow` reject NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) and intermediate symlinks across all host reads/writes/teardowns. Explicit `VERSO_WINDOWS_ALLOW_JOB_ONLY=1` escape hatch exists for restricted CI environments lacking AppContainer profile creation. |

> **Linux Landlock Path Allowlist Caveat:** Unlike macOS Seatbelt's last-match-wins `(deny ...)`, Linux Landlock is purely an allowlist without negative subtree exclusions. Verso never grants `$HOME` by default — avoid passing `$HOME` directly to `--allow-ro` on Linux.

### B. Zero-Reuse Execution, Process Hygiene & Host Watchdog (`verso-runtime`, `verso-cli/src/worker.rs`)

- **Never reuse a dirty process:**
  - On macOS multiplexed NFSv3 execution, every command spawns a brand-new OS process confined to an exclusive bucket (`s0`..`sN`) + **128-bit CSPRNG lease name (`L_<32 hex>`)**; `BucketLeaseGuard` immediately unbinds the lease on drop and cleans (or quarantines) bucket `tmp`.
  - On Linux/Windows warm pools, every `verso-worker` starts **pristine** (already confined before reading any tenant input), runs `--one-shot` for **exactly one** command, and is immediately retired via `killpg(pid, SIGKILL)` + directory deletion.
- **Zero `/proc/*/cmdline` token exposure:** `WarmWorkerPool` and `PristineWorker::run_one_shot_in_dir` clear `policy.env` before serializing and transmit the policy over **private `stdin`** (`--policy-stdin`) instead of CLI arguments.
- **Host watchdog & grandchild reaping:** `PristineWorker::run_one_shot_in_dir` runs a host watchdog thread (`timeout_ms + 3 s` grace) that sends `killpg(worker_pid, SIGKILL)` if a hostile child runs `kill -STOP $PPID` on its parent worker, returning exit code `124` with zero orphans. Worker children stay in the worker's process group and set Linux `PR_SET_PDEATHSIG(SIGKILL)`.
- **Private runtime scratch directory:** `VersoRuntime::new` creates `<temp_dir>/verso-rt-<pid>-<seq>-<64-bit-rand>` with permissions `0700` on Unix (and `egress.sock` with `0600`).

### C. Unforgeable Virtual Filesystem & Confused-Deputy Broker (`crates/verso-vfs`)

- **Unforgeable 24-byte NFSv3 file handles & authenticated `VirtualMount` (`nfsv3.rs`):** Every active NFSv3 slot (including dedicated `NfsMount`) embeds a 128-bit `/dev/urandom` capability secret (`[16-byte secret | 4-byte slot_id | 4-byte local_inode]`), verified on every RPC. Dedicated `NfsMount` requires a matching CSPRNG export path in `MOUNTv3` (`NFS3ERR_ACCES` otherwise) and hides exports in `MOUNTPROC3_EXPORT`. Connections are capped at `MAX_NFS_CONNS = 64` with incremental 64 KiB record reads and name-ordered `READDIR` cookies.
- **Confused-deputy-proof `safe_fs.rs`:** All host-side reads, writes, `tmp` teardowns (`safe_remove_tree_nofollow`), and `commit_to_host` operations open roots with `O_NOFOLLOW` (`open_root_dir`), walk path segments with `openat(..., O_NOFOLLOW | O_CLOEXEC)`, open reads with `O_NONBLOCK` + `is_file()`, cap file sizes at `MAX_VFS_FILE_BYTES = 64 MiB`, verify `BlobStore` spill reloads against SHA-256, apply `Whiteout`s before `File`/`Dir` (safe case-only renames on APFS), and publish writes atomically via temp-file + `renameat`.
- **Deferred host-execution protection (`is_deferred_exec_path`):** Writes, renames, and deletes targeting `.git` indirection files (`*/.git`), `.git/hooks/**`, `.git/config*`, `.git/commondir`, `.git/modules/**`, `.git/worktrees/**`, `.gitmodules`, `.vscode/{tasks,settings,launch}.json`, `.envrc`, and shell/git rc files are blocked by default across VFS, NFSv3, reverse-sync, and `commit_to_host` (with Unicode/APFS case-folding normalization).
- **Symlink loop protection:** `VirtualFs::read_bytes` caps symlink recursion depth at `16`, and `reject_symlink_writes = true` (default) blocks absolute/`..` symlinks and refuses to commit symlinks to host directories.

### D. Multiplexed Zero-Trust Egress Broker, TLS 1.3 Gateway & Message Bus (`crates/verso-net`)

- **Single shared broker (`MAX_BROKER_CONNS = 512`):** Authenticates every sandbox with a **128-bit OS-random bearer token (`vrs_<32 hex>`)** revoked automatically when the sandbox drops. On Linux, sandboxes inside private `CLONE_NEWNET` reach the host broker over a `0600` Unix socket (`egress.sock`) bridged by `verso-worker`, keeping `127.0.0.1` 100% private per sandbox.
- **Anti-smuggling & bounded pre-auth I/O:** Request lines capped at `8,192` bytes (`414`), headers at `64 KiB` (`431`), bodies at `16 MiB` (`413`), rejecting conflicting `Content-Length`, `Content-Length` + `Transfer-Encoding: chunked`, and `Host`/URI authority mismatches (`400`), and stripping `Proxy-Authorization`.
- **Anti-SSRF & anti-DNS-rebinding (`is_forbidden_ip`, `resolve_and_validate`):** Resolves DNS once on the host, rejects if **any** returned IP is loopback, RFC1918, link-local / cloud metadata (`169.254.169.254`), CGNAT, multicast, unspecified, IPv4-mapped IPv6 (`::ffff:0:0/96`), or NAT64 (`64:ff9b::/96`), and connects strictly to the validated pinned `SocketAddr`.
- **Zero-Exposure Verified TLS 1.3 Secret Gateway (`$VERSO_HTTPS_GATEWAY`):** Real credentials (`SecretInjectionRule::real_value`, `#[serde(default, skip_serializing)]`) never enter sandbox memory, env, or worker JSON. Host `EgressBroker` originates verified TLS 1.2/1.3 (`rustls` + `webpki-roots`) and substitutes placeholders **only** inside designated credential headers (`Authorization`, `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`, `X-Auth-Token`) when host, HTTP method, and traversal-free canonical path prefix (`is_safe_canonical_path`) all match.
- **Capability-Scoped Inter-Sandbox Message Bus (`$VERSO_BUS_URL`):** Default-deny (channel must be explicitly listed in `allowed_bus_channels`; unauthorized channels get `403`, bad tokens get `407`). Host stamps `from` from `bus_sender_id` (reset on `fork()`). Globally bounded to `16 MiB` total (`MAX_BUS_TOTAL_BYTES`), `256` channels (`MAX_BUS_CHANNELS`), `128` msgs/channel, and `64 KiB`/msg (`413`) so no sandbox can OOM the host.

---

## 3. Automated Red-Team & Integration Verification Suite (`crates/verso-runtime/tests/redteam.rs`)

Run the default core suite (58 tests on macOS, 55 tests on Linux) or include the optional Tier 2 microVM suite (64 tests on macOS / 61 on Linux with `--features microvm` + `-p verso-vm`):

```sh
# Default zero-bloat core suite
RUSTFLAGS="-D warnings" cargo test -- --nocapture

# Optional Tier 2 microVM tests (verso-vm + redteam_17 + microvm CLI checks)
RUSTFLAGS="-D warnings" cargo test -p verso-vm
RUSTFLAGS="-D warnings" cargo test -p verso-runtime --features microvm -- --nocapture
RUSTFLAGS="-D warnings" cargo test -p verso-cli --features microvm
```

Verified security & integration tests in `crates/verso-runtime/tests/redteam.rs`:
1. `redteam_01_host_file_write_and_sensitive_read_blocked` — Host `/tmp` write & `~/.ssh` / `Library/Keychains` read -> **BLOCKED**
2. `redteam_02_deferred_exec_git_hooks_and_config_poisoning_blocked` — `.git/hooks/pre-commit`, `.git/config`, `.vscode/tasks.json`, `.bashrc`, `.envrc` via VFS + POSIX shell -> **BLOCKED**
3. `redteam_03_symlink_confused_deputy_broker_escape_blocked` — `EagerCow` symlink reverse-sync + `commit_to_host` symlink target overwrite -> **BLOCKED**
4. `redteam_04_setsid_background_daemon_cannot_leak_across_leases` — Detached background writer across sequential sandboxes -> **BLOCKED**
5. `redteam_05_macos_mach_lookup_launchservices_pasteboard_keychain_blocked` *(macOS)* — `pbpaste`, `open -a Calculator`, `security dump-keychain` -> **BLOCKED**
6. `redteam_06_direct_network_airgap_enforced` — Direct `curl http://1.1.1.1` in strict sandbox -> **BLOCKED**
7. `redteam_07_egress_broker_blocks_ssrf_smuggling_unauth_and_secret_exfil` — Unauth (`407`), SSRF to `169.254.169.254` & `127.0.0.1` (`403`), Host/URI mismatch (`400`), conflicting `Content-Length` (`400`), real secret absent from child env -> **BLOCKED**
8. `redteam_08_timeout_output_flood_fd_limit_and_ansi_stripping` — Infinite loop (`exit 124`), output flood truncation, ANSI/OSC 52 clipboard-hijack stripping -> **BLOCKED**
9. `redteam_09_egress_broker_end_to_end_secret_injection_from_confined_curl` — End-to-end confined `curl` host-side secret injection -> **VERIFIED**
10. `integration_10_decoupled_external_typo_binary_runs_confined_in_verso` — Optional (`$TYPO_BIN`) external `typo --version` & `typo --mode rpc --offline` confined in Verso -> **VERIFIED**
11. `redteam_11_egress_broker_blocks_path_traversal_reflection_and_header_flood` — `/v1/../admin`, `/v1/%2e%2e/admin`, `X-Echo` header reflection, 16 KiB newline-free request-line flood (`414`) -> **BLOCKED**
12. `redteam_12_symlink_loop_and_fifo_do_not_crash_or_hang_host` — Symlink cycle (`loop_a <-> loop_b`) & Unix FIFO (`mkfifo`) non-blocking rejection -> **BLOCKED**
13. `integration_13_jsonl_rpc_server_end_to_end` — Multi-sandbox `verso rpc` isolation -> **VERIFIED**
14. `integration_14_cross_sandbox_subagent_bus_and_acl` — Live `$VERSO_BUS_URL` long-poll wakeup, authenticated `from` stamps, and unauthorized channel `403` -> **VERIFIED**
15. `redteam_15_linux_seccomp_and_landlock_v6_scopes` *(Linux)* — Direct `ptrace`, `mount`, `io_uring_setup` (`EPERM` via Seccomp-BPF) + `os.kill(host_pid, 0)` (`PermissionError` on Linux ≥ 6.12 via Landlock ABI v6) -> **BLOCKED**
16. `redteam_15_macos_sysctl_procargs_dev_tty_and_tmpdir_symlink_blocked` *(macOS)* — `sysctl(KERN_PROCARGS2, host_pid)` (`EPERM` via `(deny process-info*)`), `/dev/tty` write (`EPERM`/`ENXIO`), and `$TMPDIR` symlink host-deletion attack -> **BLOCKED**
17. `redteam_16_virtual_mount_rejects_unauthenticated_mount_and_git_indirection_blocked` *(macOS)* — Unauthenticated `MOUNTv3("/")` returns `NFS3ERR_ACCES (13)`; `.git` indirection, `.git/commondir`, `.git/config.worktree`, `.git/modules/**`, and Unicode `.git/hoo\u{212A}s/pre-commit` -> **BLOCKED**
18. `redteam_17_optional_microvm_hardware_isolation_sync_and_airgap` *(`--features microvm`)* — Boots real Linux microVM (auto-skips if local VM assets are not installed), verifies hardware Linux kernel boundary, binary/mode workspace sync, hardware air-gap (`curl http://1.1.1.1` blocked), and transactional `.git/hooks` deferred-exec rejection -> **VERIFIED**

---

## 4. Multi-Model Adversarial Audit History

Verso's implementation underwent multiple rounds of independent line-by-line adversarial security & systems audits by **Codex (`gpt-6.2-astra`)** and **Claude Code (`fable` 5.2)**, directly catching and driving fixes for:
- HAMT hash-collision node splitting, `BlobStore` `gc_lock` + touch-tick verified spill-before-evict + disk-orphan GC, and atomic `renameat` hardlink-safe commits
- 24-byte CSPRNG unforgeable NFS handles, 128-bit CSPRNG lease names, O(page) NFSv3 pagination, and `MAX_VFS_FILE_BYTES = 64 MiB` / `16 MiB` RPC limits
- `--policy-stdin` (zero bearer tokens in `/proc/*/cmdline`), worker FD cleanup, host watchdog thread (`timeout_ms + 3 s`) + Linux `PR_SET_PDEATHSIG(SIGKILL)`, and unguessable `0700` `scratch_root`
- Bind-before-spawn + `MAX_BROKER_CONNS = 512`, global `16 MiB` / `256`-channel `MessageBus` caps, fresh `bus_sender_id` on `fork()`, and concurrent RPC `MAX_RPC_INFLIGHT_EXECS = 256` + `destroyed` flag + poison-safe mutexes

---

## 5. Honest Remaining Limitations

- **Linux hosts without delegated cgroup v2:** When Verso runs inside a host/CI environment that does **not** delegate a writable cgroup v2 subtree with `pids`/`memory` controllers (e.g., standard non-systemd containers), `CgroupV2Guard` gracefully falls back to `RLIMIT_DATA` + timeout + host watchdog + `killpg`. Run Verso inside a delegated `systemd-run --user -p Delegate=yes` slice for strict kernel `pids.max` / `memory.max` / `cgroup.kill` enforcement.
- **Linux kernels `< 6.12` (Landlock ABI `< 6`):** Cross-process signal scoping (`LANDLOCK_SCOPE_SIGNAL`) is enforced by the kernel on Linux ≥ 6.12 (verified on `6.18.60`). Older Linux kernels without ABI v6 or PID namespaces do not isolate same-UID signals.
- **macOS `max_memory_mib` & `max_pids`:** `macos.rs` enforces `RLIMIT_CPU`, `RLIMIT_NOFILE`, `QOS_CLASS_BACKGROUND`, `IOPOL_THROTTLE`, and timeout/`killpg`, but does not currently enforce per-sandbox memory or PID rlimits on macOS.
- **Windows AppContainer loopback/proxy egress & `VERSO_WINDOWS_ALLOW_JOB_ONLY`:** Windows enforces AppContainer + `CREATE_SUSPENDED` Job Object confinement by default for air-gapped (`SandboxPolicy::strict()`) and direct-network policies, but Windows Network Isolation blocks `127.0.0.1:<proxy_port>` inside AppContainer without an explicit loopback exemption / WFP broker — so `allowed_domains` / `secret_rules` / `bus_channels` policies fail closed on Windows AppContainer rather than silently widening to unrestricted direct internet. If `VERSO_WINDOWS_ALLOW_JOB_ONLY=1` is set, only Job Object limits (no AppContainer FS/network confinement) are active.
- **Linux Firecracker `/dev/kvm` live CI:** The Linux Firecracker controller and `jailer` chroot wrapper are thoroughly unit-tested against mock Unix sockets and mock jailer processes (`cargo test -p verso-vm`), while live hardware `/dev/kvm` CI verification is still pending (Apple Silicon `Virtualization.framework` is live-verified).
