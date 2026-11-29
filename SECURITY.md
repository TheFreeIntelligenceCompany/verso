# Vessel Security Architecture & Threat Model

Vessel is designed around **defense-in-depth, fail-closed OS kernel confinement, zero cross-tenant process reuse, zero-exposure host secret injection, and confused-deputy-proof host brokers**.

---

## 1. Threat Model

Vessel defends the host machine and sibling sandboxes against **compromised, buggy, or prompt-injected AI coding agents** executing arbitrary code, shell commands, compilers, and file operations inside sandboxes:

- **Host confidentiality:** Blocking reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/Library/Keychains`, Chrome profiles/Cookies, `~/Documents`, `~/Desktop`, `~/Downloads`, and host environment secrets (`default_sensitive_deny_paths()` in `crates/vessel-policy/src/lib.rs`).
- **Host integrity:** Blocking writes outside the sandbox workspace, preventing symlink/hardlink/FIFO/TOCTOU confused-deputy attacks during reverse sync and host commit (`safe_fs.rs`), and blocking deferred host-execution poisoning (`.git/hooks/**`, `.git/config`, `.gitmodules`, `.vscode/tasks.json`, `.vscode/settings.json`, `.envrc`, `.bashrc`, `.bash_profile`, `.zshrc`, `.zshenv`, `.zprofile`, `.profile`, `.gitconfig`).
- **Cross-sandbox isolation:** Preventing one sandbox from reading, modifying, signaling, or discovering sibling sandboxes — even via `setsid` background daemons, NFS handle guessing, `/proc/*/cmdline` inspection, or loopback probing.
- **Network exfiltration & SSRF:** Default-deny air-gap at the kernel layer; optional multiplexed `EgressBroker` with strict domain allowlisting, anti-SSRF / anti-DNS-rebinding IP pinning, HTTP smuggling defenses, verified TLS 1.3 zero-exposure secret injection, and capability-scoped inter-sandbox messaging (`$VESSEL_BUS_URL`).
- **Host availability (DoS):** Preventing CPU/output/sparse-file/header-flood/bus-memory/stalled-worker attacks from hanging or OOM-killing the host machine.

### Honest Isolation Boundary (Tier 1 vs. Tier 2)

Vessel currently implements **Tier 1 (`IsolationTier::NativeKernel`)** OS isolation behind the pluggable `IsolationBackend` trait (`crates/vessel-sys/src/lib.rs`). Native kernel isolation shares the host OS kernel, enabling microsecond sandbox forks, KiB idle memory, and 100k–500k parked sandboxes on a single host. For **hostile untrusted multi-tenant cloud workloads** requiring defense against Linux/macOS kernel 0-day exploits, implement a **Tier 2 (`IsolationTier::MicroVm`: Firecracker / `libkrun` / Apple `Virtualization.framework`)** backend against `IsolationBackend`. (`IsolationTier::MicroVm` and `IsolationTier::Wasm` currently return `SysError::UnsupportedTier`.)

---

## 2. Defense-in-Depth Controls

### A. OS Kernel Confinement (`crates/vessel-sys`)

| Platform | Implemented Kernel Controls |
|---|---|
| **macOS (`macos.rs`)** | Default-deny Seatbelt SBPL (`(version 1)(deny default)`) compiled via `sandbox_compile_string` + applied via `sandbox_apply` (process-wide cache bounded to `128` entries, with `sandbox_extension_issue_file`/`consume` on non-NFS workspaces and fallback to `sandbox_init`). **Minimal named `mach-lookup` allowlist** (`com.apple.system.logger`, `com.apple.system.notification_center`, `com.apple.system.opendirectoryd.libinfo`, `com.apple.bsd.dirhelper`, `com.apple.logd`) — blocks LaunchServices (`open`), Pasteboard (`pbcopy`/`pbpaste`), Keychain (`SecurityServer`), `tccd`, `cfprefsd`, `iokit-open`, and `(deny signal (target others))`. Last-match-wins explicit `(deny file-read* ...)` / `(deny file-write* ...)` rules for `deny_paths`. Apple Silicon E-core pinning (`QOS_CLASS_BACKGROUND`), disk throttling (`IOPOL_THROTTLE`), `setpriority(10)`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `FD_CLOEXEC`-preserving FD hygiene (`3..max_fd`), `setpgid`/`killpg`, and bounded 150 ms pipe-drain join (`process.rs`). |
| **Linux (`linux.rs`)** | **Strictly fail-closed:** `PR_SET_NO_NEW_PRIVS`, unprivileged `CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWIPC \| CLONE_NEWUTS` (with `/proc/self/setgroups = deny`, `uid_map`, `gid_map`, and private `lo` via `bring_up_loopback()`) whenever air-gapped OR using the `egress.sock` bridge. Dynamic **Landlock LSM ABI v1–v6** allowlist (file-only rights on device nodes, writable `/dev/null`, ABI v4 `LANDLOCK_ACCESS_NET_CONNECT_TCP` port scoping when using host TCP proxy without `CLONE_NEWNET`, ABI v6 `LANDLOCK_SCOPE_SIGNAL` & `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`). **Seccomp-BPF** validating `seccomp_data.arch` (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`), rejecting x32 ABI (`nr >= 0x4000_0000` on `x86_64`), and returning `EPERM` on 25 dangerous syscalls (`ptrace`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `open_by_handle_at`, `reboot`, `swapon`, `swapoff`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `bpf`, `userfaultfd`, `perf_event_open`, `add_key`, `request_key`, `keyctl`, `io_uring_setup`/`enter`/`register`, `pidfd_getfd`). `RLIMIT_DATA`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `setpriority(10)`, `PR_SET_PDEATHSIG(SIGKILL)` in worker children, and `FD_CLOEXEC`-preserving FD closure (`3..4096`). |
| **Windows (`windows.rs`)** | **Fail-closed Win32 Job Objects:** `CreateJobObjectW` with `JOB_OBJECT_LIMIT_KILL_ON_CLOSE \| DIE_ON_UNHANDLED_EXCEPTION \| ACTIVE_PROCESS` (`max_pids`) + `JOB_OBJECT_LIMIT_JOB_MEMORY` (`max_memory_mib`), `CREATE_NO_WINDOW`, `BELOW_NORMAL_PRIORITY_CLASS`, and `TerminateJobObject` on drop. *(See Section 5 for remaining Windows AppContainer caveats.)* |

> **Linux Landlock Path Allowlist Caveat:** Unlike macOS Seatbelt's last-match-wins `(deny ...)`, Linux Landlock is purely an allowlist without negative subtree exclusions. Vessel never grants `$HOME` by default — avoid passing `$HOME` directly to `--allow-ro` on Linux.

### B. Zero-Reuse Execution, Process Hygiene & Host Watchdog (`vessel-runtime`, `vessel-cli/src/worker.rs`)

- **Never reuse a dirty process:**
  - On macOS multiplexed NFSv3 execution, every command spawns a brand-new OS process confined to an exclusive bucket (`s0`..`sN`) + **128-bit CSPRNG lease name (`L_<32 hex>`)**; `BucketLeaseGuard` immediately unbinds the lease on drop and cleans (or quarantines) bucket `tmp`.
  - On Linux/Windows warm pools, every `vessel-worker` starts **pristine** (already confined before reading any tenant input), runs `--one-shot` for **exactly one** command, and is immediately retired via `killpg(pid, SIGKILL)` + directory deletion.
- **Zero `/proc/*/cmdline` token exposure:** `WarmWorkerPool` and `PristineWorker::run_one_shot_in_dir` clear `policy.env` before serializing and transmit the policy over **private `stdin`** (`--policy-stdin`) instead of CLI arguments.
- **Host watchdog & grandchild reaping:** `PristineWorker::run_one_shot_in_dir` runs a host watchdog thread (`timeout_ms + 3 s` grace) that sends `killpg(worker_pid, SIGKILL)` if a hostile child runs `kill -STOP $PPID` on its parent worker, returning exit code `124` with zero orphans. Worker children stay in the worker's process group and set Linux `PR_SET_PDEATHSIG(SIGKILL)`.
- **Private runtime scratch directory:** `VesselRuntime::new` creates `<temp_dir>/vessel-rt-<pid>-<seq>-<64-bit-rand>` with permissions `0700` on Unix (and `egress.sock` with `0600`).

### C. Unforgeable Virtual Filesystem & Confused-Deputy Broker (`crates/vessel-vfs`)

- **Unforgeable 24-byte NFSv3 file handles (`nfsv3.rs`):** Every active NFSv3 slot embeds a 128-bit `/dev/urandom` capability secret (`[16-byte secret | 4-byte slot_id | 4-byte local_inode]`), verified on every RPC. Root and bucket `READDIR`/`READDIRPLUS` never enumerate sibling slots or leases, `..` clamps at slot root, cross-slot `RENAME`/`LINK` returns `NFS3ERR_ACCES`, and unbinding a lease immediately returns `NFS3ERR_STALE`.
- **Confused-deputy-proof `safe_fs.rs`:** All host-side reads, writes, and `commit_to_host` operations anchor to an `OwnedFd` root, walk path segments with `openat(..., O_NOFOLLOW | O_CLOEXEC)`, open reads with `O_NONBLOCK` + `is_file()` (immediately rejecting FIFOs and symlinks), cap file reads/writes/truncates at `MAX_VFS_FILE_BYTES = 64 MiB` (and NFSv3 RPC records at `16 MiB`), and publish writes atomically via unique `.vessel-tmp-*` + `renameat` (defeating hardlink in-place overwrite attacks).
- **Deferred host-execution protection (`is_deferred_exec_path`):** Writes to `.git/hooks/**`, `.git/config`, `.gitmodules`, `.vscode/tasks.json`, `.vscode/settings.json`, `.envrc`, `.bashrc`, `.bash_profile`, `.zshrc`, `.zshenv`, `.zprofile`, `.profile`, and `.gitconfig` are blocked by default at VFS, NFSv3, reverse-sync, and `commit_to_host` layers.
- **Symlink loop protection:** `VirtualFs::read_bytes` caps symlink recursion depth at `16`, and `reject_symlink_writes = true` (default) blocks absolute/`..` symlinks and refuses to commit symlinks to host directories.

### D. Multiplexed Zero-Trust Egress Broker, TLS 1.3 Gateway & Message Bus (`crates/vessel-net`)

- **Single shared broker (`MAX_BROKER_CONNS = 512`):** Authenticates every sandbox with a **128-bit OS-random bearer token (`vsl_<32 hex>`)** revoked automatically when the sandbox drops. On Linux, sandboxes inside private `CLONE_NEWNET` reach the host broker over a `0600` Unix socket (`egress.sock`) bridged by `vessel-worker`, keeping `127.0.0.1` 100% private per sandbox.
- **Anti-smuggling & bounded pre-auth I/O:** Request lines capped at `8,192` bytes (`414`), headers at `64 KiB` (`431`), bodies at `16 MiB` (`413`), rejecting conflicting `Content-Length`, `Content-Length` + `Transfer-Encoding: chunked`, and `Host`/URI authority mismatches (`400`), and stripping `Proxy-Authorization`.
- **Anti-SSRF & anti-DNS-rebinding (`is_forbidden_ip`, `resolve_and_validate`):** Resolves DNS once on the host, rejects if **any** returned IP is loopback, RFC1918, link-local / cloud metadata (`169.254.169.254`), CGNAT, multicast, unspecified, IPv4-mapped IPv6 (`::ffff:0:0/96`), or NAT64 (`64:ff9b::/96`), and connects strictly to the validated pinned `SocketAddr`.
- **Zero-Exposure Verified TLS 1.3 Secret Gateway (`$VESSEL_HTTPS_GATEWAY`):** Real credentials (`SecretInjectionRule::real_value`, `#[serde(default, skip_serializing)]`) never enter sandbox memory, env, or worker JSON. Host `EgressBroker` originates verified TLS 1.2/1.3 (`rustls` + `webpki-roots`) and substitutes placeholders **only** inside designated credential headers (`Authorization`, `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`, `X-Auth-Token`) when host, HTTP method, and traversal-free canonical path prefix (`is_safe_canonical_path`) all match.
- **Capability-Scoped Inter-Sandbox Message Bus (`$VESSEL_BUS_URL`):** Default-deny (channel must be explicitly listed in `allowed_bus_channels`; unauthorized channels get `403`, bad tokens get `407`). Host stamps `from` from `bus_sender_id` (reset on `fork()`). Globally bounded to `16 MiB` total (`MAX_BUS_TOTAL_BYTES`), `256` channels (`MAX_BUS_CHANNELS`), `128` msgs/channel, and `64 KiB`/msg (`413`) so no sandbox can OOM the host.

---

## 3. Automated Red-Team & Integration Verification Suite (`crates/vessel-runtime/tests/redteam.rs`)

Run the full suite (32 tests on macOS, 31 tests on Linux):

```sh
RUSTFLAGS="-D warnings" cargo test --workspace -- --nocapture
```

Verified security & integration tests in `crates/vessel-runtime/tests/redteam.rs`:
1. `redteam_01_host_file_write_and_sensitive_read_blocked` — Host `/tmp` write & `~/.ssh` / `Library/Keychains` read -> **BLOCKED**
2. `redteam_02_deferred_exec_git_hooks_and_config_poisoning_blocked` — `.git/hooks/pre-commit`, `.git/config`, `.vscode/tasks.json`, `.bashrc`, `.envrc` via VFS + POSIX shell -> **BLOCKED**
3. `redteam_03_symlink_confused_deputy_broker_escape_blocked` — `EagerCow` symlink reverse-sync + `commit_to_host` symlink target overwrite -> **BLOCKED**
4. `redteam_04_setsid_background_daemon_cannot_leak_across_leases` — Detached background writer across sequential sandboxes -> **BLOCKED**
5. `redteam_05_macos_mach_lookup_launchservices_pasteboard_keychain_blocked` *(macOS)* — `pbpaste`, `open -a Calculator`, `security dump-keychain` -> **BLOCKED**
6. `redteam_06_direct_network_airgap_enforced` — Direct `curl http://1.1.1.1` in strict sandbox -> **BLOCKED**
7. `redteam_07_egress_broker_blocks_ssrf_smuggling_unauth_and_secret_exfil` — Unauth (`407`), SSRF to `169.254.169.254` & `127.0.0.1` (`403`), Host/URI mismatch (`400`), conflicting `Content-Length` (`400`), real secret absent from child env -> **BLOCKED**
8. `redteam_08_timeout_output_flood_fd_limit_and_ansi_stripping` — Infinite loop (`exit 124`), output flood truncation, ANSI/OSC 52 clipboard-hijack stripping -> **BLOCKED**
9. `redteam_09_egress_broker_end_to_end_secret_injection_from_confined_curl` — End-to-end confined `curl` host-side secret injection -> **VERIFIED**
10. `integration_10_decoupled_external_typo_binary_runs_confined_in_vessel` — Optional (`$TYPO_BIN`) external `typo --version` & `typo --mode rpc --offline` confined in Vessel -> **VERIFIED**
11. `redteam_11_egress_broker_blocks_path_traversal_reflection_and_header_flood` — `/v1/../admin`, `/v1/%2e%2e/admin`, `X-Echo` header reflection, 16 KiB newline-free request-line flood (`414`) -> **BLOCKED**
12. `redteam_12_symlink_loop_and_fifo_do_not_crash_or_hang_host` — Symlink cycle (`loop_a <-> loop_b`) & Unix FIFO (`mkfifo`) non-blocking rejection -> **BLOCKED**
13. `integration_13_jsonl_rpc_server_end_to_end` — Multi-sandbox `vessel rpc` isolation -> **VERIFIED**
14. `integration_14_cross_sandbox_subagent_bus_and_acl` — Live `$VESSEL_BUS_URL` long-poll wakeup, authenticated `from` stamps, and unauthorized channel `403` -> **VERIFIED**
15. `redteam_15_linux_seccomp_and_landlock_v6_scopes` *(Linux)* — Direct `ptrace`, `mount`, `io_uring_setup` (`EPERM` via Seccomp-BPF) + `os.kill(host_pid, 0)` (`PermissionError` on Linux ≥ 6.12 via Landlock ABI v6) -> **BLOCKED**

---

## 4. Multi-Model Adversarial Audit History

Vessel's implementation underwent multiple rounds of independent line-by-line adversarial security & systems audits by **Codex (`gpt-6.2-astra`)** and **Claude Code (`fable` 5.2)**, directly catching and driving fixes for:
- HAMT hash-collision node splitting, `BlobStore` `gc_lock` + touch-tick verified spill-before-evict + disk-orphan GC, and atomic `renameat` hardlink-safe commits
- 24-byte CSPRNG unforgeable NFS handles, 128-bit CSPRNG lease names, O(page) NFSv3 pagination, and `MAX_VFS_FILE_BYTES = 64 MiB` / `16 MiB` RPC limits
- `--policy-stdin` (zero bearer tokens in `/proc/*/cmdline`), worker FD cleanup, host watchdog thread (`timeout_ms + 3 s`) + Linux `PR_SET_PDEATHSIG(SIGKILL)`, and unguessable `0700` `scratch_root`
- Bind-before-spawn + `MAX_BROKER_CONNS = 512`, global `16 MiB` / `256`-channel `MessageBus` caps, fresh `bus_sender_id` on `fork()`, and concurrent RPC `MAX_RPC_INFLIGHT_EXECS = 256` + `destroyed` flag + poison-safe mutexes

---

## 5. Honest Remaining Limitations

- **Linux per-sandbox `max_pids`:** Per-UID `RLIMIT_NPROC` is intentionally not clamped to a low value on Linux because it counts all processes/threads across the host UID and starves parallel sandbox bursts. True per-sandbox fork-bomb PID caps require delegated **cgroup v2 `pids.max`** (not yet wired; sandboxes are bounded by timeout + host watchdog + `killpg`).
- **Linux kernels `< 6.12` (Landlock ABI `< 6`):** Cross-process signal scoping (`LANDLOCK_SCOPE_SIGNAL`) is enforced by the kernel on Linux ≥ 6.12 (verified on `6.18.60`). Older Linux kernels without ABI v6 or PID namespaces do not isolate same-UID signals.
- **macOS `max_memory_mib` & `max_pids`:** `macos.rs` enforces `RLIMIT_CPU`, `RLIMIT_NOFILE`, `QOS_CLASS_BACKGROUND`, `IOPOL_THROTTLE`, and timeout/`killpg`, but does not currently enforce per-sandbox memory or PID rlimits on macOS.
- **Windows:** `windows.rs` enforces Win32 Job Object limits (`ACTIVE_PROCESS`, `JOB_MEMORY`, `KILL_ON_CLOSE`), but spawns before `AssignProcessToJobObject` (not `CREATE_SUSPENDED` yet) and does not yet enforce AppContainer filesystem/network ACLs. Do not rely on Windows alone for untrusted hostile workloads until AppContainer isolation is implemented.
