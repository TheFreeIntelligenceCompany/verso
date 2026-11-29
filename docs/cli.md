# Verso CLI Reference

The `verso-cli` crate compiles two binaries:

- `verso` (`crates/verso-cli/src/main.rs`) — user-facing CLI, JSONL RPC daemon, and benchmark/scale-proof suite.
- `verso-worker` (`crates/verso-cli/src/worker.rs`) — lightweight disposable confined micro-exec worker automatically discovered next to `verso` (or via `$VERSO_WORKER_BIN`).

Build both binaries in release mode with zero warnings:

```sh
RUSTFLAGS="-D warnings" cargo build --release
```

---

## 1. Subcommand Summary

```text
verso info
verso profiles
verso vm [status|init]
verso run [OPTIONS] -- <COMMAND> [ARGS...]
verso rpc [--warm-pool <N>] [--max-concurrent <N>]
verso bench [OPTIONS]
verso help [COMMAND] | -h | --help
verso version | -V | --version
```

Every subcommand supports `-h` / `--help` (and `verso help <COMMAND>`) writing detailed, subcommand-specific documentation to **`stdout`** (so `verso run --help | less` and `verso rpc --help | grep bus` work cleanly) and exiting `0`. Missing option values and unknown flags print concise actionable errors to **`stderr`** and exit `1`.

---

## 2. `verso info`

Boots a default `VersoRuntime`, prints host platform details and active subsystems, and exits cleanly:

- `OS / Arch`
- `Logical CPUs`
- `Kernel Backend` (`macos-seatbelt-precompiled`, `linux-landlock-seccomp-ns`, or `windows-job-sandbox`)
- `Governor Max Execs` (`(cpus - 2).clamp(2, 16)`)
- `Multiplexed VFS` (`active` on macOS when `mount_nfs` succeeds, `inactive` elsewhere)
- `Pristine Warm Pool` (`active` with slot count on Linux/Windows when `verso-worker` is found; `not needed` on macOS when `mux-vfs` is active)
- `MicroVM Tier 2` (`not compiled (build with --features microvm)` by default, or live backend/asset status when built with `--features microvm`)

---

## 3. `verso profiles`

Inspects all built-in composable toolchain/egress profiles (`rust`, `node`, `python`, `go`, `dev`, `llm`, `typo`) on the current host and prints the exact read-only paths and allowed domains each profile resolves to.

### Built-In Profile Matrix (`apply_profile` in `crates/verso-cli/src/main.rs`)

Profiles are composable via repeatable `--profile` flags or comma-separated lists (e.g. `--profile rust,typo`).

| Profile | Auto-Detected Read-Only Host Paths | Child Env / `PATH` Additions | Allowed Egress Domains |
|---|---|---|---|
| `rust` | `$RUSTUP_HOME` (or `~/.rustup`), `$CARGO_HOME` (or `~/.cargo`) if present | Sets `RUSTUP_HOME`, `CARGO_HOME`; prepends `$CARGO_HOME/bin` to `PATH` | None |
| `node` | `~/.nvm`, `~/.fnm`, `~/.volta`, `~/.nodenv` (if present) + parent directory of `node` found on host `PATH` | Prepends `node`'s parent dir to `PATH` | None |
| `python` | `~/.pyenv`, `~/.local/share/uv` (if present) + parent directory of `python3` found on host `PATH` | Prepends `python3`'s parent dir to `PATH` | None |
| `go` | `/usr/local/go`, `/opt/homebrew/opt/go/libexec` (if present) + parent directory of `go` found on host `PATH` | Prepends Go `bin/` dirs to `PATH` | None |
| `dev` | Composition of `rust` + `node` + `python` + `go` | All of the above | None |
| `llm` | None | Enables egress broker (`allow_loopback = true`) | `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.morphllm.com`, `openrouter.ai` |
| `typo` | Parent directory of `$TYPO_BIN` (if set and is a file) or `typo` on host `PATH`. Errors if neither is found. | Prepends `typo`'s parent dir to `PATH` | None |

> **Important:** Passing an explicit `--env PATH=...` overrides profile `PATH` merging. Otherwise, profile `extra_path_dirs` are prepended ahead of Verso's safe platform default `PATH`.

---

## 4. `verso run`

Executes a single command inside an isolated sandbox and exits with the command's exit code (after explicitly dropping the sandbox and runtime so macOS NFSv3 mounts and scratch directories clean up cleanly).

```sh
verso run [OPTIONS] -- <COMMAND> [ARGS...]
```

*(You may omit `--` when `<COMMAND>` does not start with `-`, though `--` is recommended so command flags are never parsed as `verso run` options.)*

### Options

| Flag | Default | Description |
|---|---|---|
| `--dir <PATH>` | *(empty VFS)* | Layer the sandbox's CoW `VirtualFs` over host directory `<PATH>` without mutating it. |
| `--tier <TIER>` | `native` | Isolation tier: `native` (Tier 1 kernel sandbox) or `microvm` (Tier 2 optional hardware microVM; requires building with `--features microvm` and rejects `--allow-ro` host mounts). |
| `--mode <MODE>` | `hybrid` | Filesystem bridge mode: `hybrid` (`FsBridgeMode::HybridCow`), `virtual-mount` (`VirtualMount`, macOS NFSv3 only), `cow` (`EagerCow`), or `virtual` (`VirtualOnly`). Note: `verso run` disables the warm pool (`warm_pool_size = 0`) and only starts `mux-vfs` when `--mode hybrid`. |
| `--profile <NAME>` | none | Repeatable or comma-separated built-in profile(s): `rust`, `node`, `python`, `go`, `dev`, `llm`, `typo`. |
| `--secret <SPEC>` | none | Repeatable zero-exposure secret binding: `ENV_VAR@DOMAIN[/PATH]` (reads real secret from host `$ENV_VAR`) or `ENV_VAR=VAL@DOMAIN[/PATH]`. Generates a random placeholder `VERSO_SECRET_<ENV_VAR>_<16-hex>` inside the sandbox, automatically allows `DOMAIN`, and swaps the real secret only on the host broker when host and optional canonical `/PATH` prefix match inside allowed credential headers. |
| `--allow-ro <PATH>` | none | Repeatable read-only host path allowlist entry. **Linux note:** Landlock does not support deny subtrees inside an allowed parent — avoid passing `$HOME` directly. |
| `--allow-domain <HOST>` | none | Repeatable outbound domain allowlist entry (`api.github.com`, `*.openai.com`, or `*`) routed through `EgressBroker`. |
| `--allow-private-ips` | `false` | Permits `EgressBroker` to connect to loopback/RFC1918/private IPs (e.g., local Ollama or mock LLM servers). Blocked by default to prevent SSRF. |
| `--env <KEY=VAL>` | none | Repeatable explicit environment variable set inside the sandbox. |
| `--env-pass <KEY>` | none | Repeatable: forwards host environment variable `<KEY>` into the sandbox (errors if unset on host). |
| `--timeout <MS>` | `30000` | Wall-clock timeout in milliseconds. Timed-out processes return exit code `124`. |
| `--memory <MIB>` | `512` | Memory limit in MiB (`RLIMIT_DATA` on Linux; `JOB_OBJECT_LIMIT_JOB_MEMORY` on Windows; not enforced via rlimit on macOS). |
| `--max-pids <N>` | `64` | Process limit (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` on Windows; validated `> 0` on all platforms). |
| `--strip-ansi` | `false` | Strips ANSI CSI, OSC (including OSC 52 clipboard hijack), DCS/APC/PM/SOS, and C0 control bytes from stdout/stderr before printing. |
| `--diff` | `false` | Prints structured filesystem changes (`Created` / `Modified` / `Deleted`, path, size) to `stderr` after execution. |
| `--commit` | `false` | If exit code is `0` (and not timed out) and `--dir <PATH>` was provided, commits overlay changes back to `<PATH>` via confused-deputy-proof `safe_fs` (rejects symlinks and deferred-exec paths). |

> **CLI Note on Message Bus:** Inter-sandbox message bus channels (`$VERSO_BUS_URL`) are designed for multi-sandbox fleets orchestrated through `verso rpc` (`bus_channels` in `create`) or the Rust API (`SandboxPolicy::allow_bus_channel`). Single-shot `verso run` does not expose a `--bus-channel` flag.

### Environment Variables Injected Inside the Sandbox (`build_child_env` + `wrap_sandbox`)

Sandboxes start with a **clean-room environment** (`env_clear()`). Verso sets:

| Variable | Value |
|---|---|
| `PATH` | **macOS:** `/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin` (prepended with profile dirs)<br>**Linux / other Unix:** `/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`<br>**Windows:** host `PATH` fallback `C:\Windows\System32;C:\Windows` |
| `SDKROOT` | *(macOS only, when `safe_default_path = true`)* First existing of `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` or Xcode's `MacOSX.sdk` so `rustc`/`cc`/`clang` link without `xcrun` shims |
| `XCRUN_CACHE_PATH` | *(macOS `MacOsSeatbeltBackend::exec` only)* `<tmp_dir>/xcrun_db` |
| `HOME` | Sandbox workspace root path |
| `TMPDIR`, `TEMP`, `TMP` | Sandbox private temp directory |
| `LANG` | `C.UTF-8` |
| `TERM` | `dumb` |
| `VERSO_SANDBOX` | `1` |
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | *(When egress/secrets/bus enabled)* `http://verso:<token>@127.0.0.1:<port>` |
| `VERSO_HTTPS_GATEWAY` | *(When egress/secrets/bus enabled)* `http://127.0.0.1:<port>/__verso_tls__/<token>` |
| `VERSO_BUS_URL` | *(When `allowed_bus_channels` is non-empty)* `http://127.0.0.1:<port>/__verso_bus__/<token>` |
| `VERSO_EGRESS_SOCKET` | *(Linux when `proxy_socket_path` is active)* Path to host `egress.sock` |
| `<SECRET_ENV_VAR>` | Random placeholder `VERSO_SECRET_<ENV_VAR>_<16-hex>` (never the real secret!) |

### Exit Codes

- `0`..`255`: Exact exit code of the confined child process.
- `124`: Command timed out (or host watchdog reaped a stalled worker).
- `128 + signal`: Child terminated by Unix signal.
- `127`: Worker failed to spawn target program.
- `1`: CLI argument error or runtime failure.

### Practical `verso run` Examples

```sh
# 1. Air-gapped repo inspection + diff (zero host mutations)
verso run --dir /path/to/repo --diff -- /bin/sh -c 'git status --short && echo ok > note.txt'

# 2. Offline Rust test run with profile auto-detection
verso run --dir /path/to/rust-repo --profile rust -- cargo test --offline

# 3. Node.js or Go tests with elevated memory limit (RLIMIT_DATA on Linux)
verso run --dir /path/to/app --profile node --memory 1024 -- node --test
verso run --dir /path/to/go-app --profile go --memory 2048 -- go test -v ./...

# 4. Outbound HTTPS allowlist (blocks unlisted domains & SSRF)
verso run --allow-domain api.github.com -- curl -sS https://api.github.com/zen

# 5. Zero-exposure TLS 1.3 secret injection (real API key never enters sandbox!)
export MORPH_API_KEY="sk-..."
verso run --dir /path/to/repo --profile rust,typo \
  --secret MORPH_API_KEY@api.morphllm.com/v1 \
  --diff -- \
  /bin/sh -c 'curl -sS "$VERSO_HTTPS_GATEWAY/api.morphllm.com/v1/models" -H "Authorization: Bearer $MORPH_API_KEY"'

# 6. Commit verified changes back to host directory only if tests pass (exit 0)
verso run --dir /path/to/repo --profile python --commit -- /bin/sh -c 'python3 fix.py && pytest'
```

---

## 5. `verso vm`

Inspects or initializes optional Tier 2 hardware microVM assets (`~/.cache/verso/vm/<arch>/`) when compiled with `--features microvm` (see [docs/microvm.md](microvm.md)). On default builds (without `--features microvm`), prints a clear message explaining how to enable the optional feature.

```sh
verso vm status   # Show compiled backend, cached kernel/initrd/helper assets, and readiness
verso vm init     # On macOS, compile & ad-hoc sign verso-vm-macos helper; prints kernel/initrd build hint
```

---

## 6. `verso rpc`

Starts the concurrent, multiplexed duplex JSONL RPC server over `stdin`/`stdout`. See [docs/rpc.md](rpc.md) for the complete protocol specification.

```sh
verso rpc [--warm-pool <N>] [--max-concurrent <N>]
```

| Flag | Default | Description |
|---|---|---|
| `--warm-pool <N>` | `(cpus - 2).clamp(2, 8)` | Size of the pristine disposable `WarmWorkerPool` (`0` disables warm pool; unused on macOS when `mux-vfs` is active). |
| `--max-concurrent <N>` | `(cpus - 2).clamp(2, 16)` | `HostGovernor` cap on simultaneously executing OS processes. |

---

## 7. `verso bench`

Runs Verso's built-in whole-host benchmark suite, 100k-file torture test, extraordinary-evidence fleet scale proof, and truly simultaneous OS process concurrency proof.

```sh
verso bench [OPTIONS]
```

| Flag | Default | Description |
|---|---|---|
| `--sandboxes <N>` | `1000` | Number of simultaneous live sandboxes in the standard benchmark. |
| `--execs <N>` | `100` | Number of parallel governed executions in the standard benchmark. |
| `--dir <PATH>` | *(synthetic)* | Real repository directory for CoW fleet + `git status --short` benchmark (or base repo for `--prove-scale`). |
| `--torture-100k` | `false` | Generates 100,000 files (`100 dirs × 1,000 files`), pins in O(1), forks 1,000 branches, writes 1 divergent file each, and executes confined `/bin/cat` across all 1,000 branches. |
| `--prove-scale <N>` | none | Extraordinary-evidence proof: creates `N` live sandboxes with SplitMix64 unique payloads, audits `/proc/self/smaps_rollup`, `/proc/meminfo` `MemAvailable`, `ps -o rss=`, open FDs, and `BlobStore` RAM vs. disk spill, executes 200 real confined OS processes across `0..N-1` (plus `/etc/shadow` denial checks every 20th sample) while all `N` remain live, then runs full GC and verifies teardown. |
| `--payload-bytes <B>` | `64` | Unique per-sandbox payload size in bytes for `--prove-scale` (e.g., `4096` to force `BlobStore` disk CAS spill). |
| `--with-egress` | `false` | Gives every sandbox in `--prove-scale` an active `EgressLease` token (`allow_domain("api.openai.com")`). |
| `--concurrent-procs <M>` | none | Launches `M` sandboxes behind a `std::sync::Barrier` running `sleep 0.35 && cat id.txt && echo $$` simultaneously, proving true wall-clock OS PID overlap plus foreground wakeup jitter. Can be run alone or combined with `--prove-scale`. |

---

## 8. `verso-worker` (Internal Helper Binary)

`verso-worker` is spawned automatically by `WarmWorkerPool` and Linux `exec_via_runtime`. It is not meant to be invoked directly by end users, but its exact contract is documented here for auditing:

```text
verso-worker --workspace <DIR> --tmp <DIR> [--policy-stdin | --policy-json <JSON>] [--one-shot]
verso-worker --help | -h | --version | -V
```

Startup sequence (`crates/verso-cli/src/worker.rs`):
1. Calls `setpgid(0, 0)` and closes any non-`FD_CLOEXEC` FDs in `3..4096`.
2. Reads `SandboxPolicy` JSON from private `stdin` line 1 (`--policy-stdin`, default in `WarmWorkerPool` so zero bearer tokens appear in `/proc/<pid>/cmdline`).
3. Calls `verso_sys::confine_current_process(&workspace, &tmp, &policy, &[])` (exits `2` fail-closed on any error).
4. On Linux, if `policy.network.proxy_socket_path` and `proxy_port` are set, starts `start_netns_egress_bridge` binding `127.0.0.1:<proxy_port>` inside the private `CLONE_NEWNET` and forwarding to the host `egress.sock` (exits `3` on error).
5. Prints `VERSO_WORKER_READY` on `stdout` and flushes.
6. Reads `WorkerExecRequest` JSONL lines from `stdin`, spawns the child inside the worker's own process group (with Linux `PR_SET_PDEATHSIG(SIGKILL)` and FD cleanup), waits via `wait_with_limits`, writes `WorkerExecResponse` JSONL on `stdout`, and exits immediately when `--one-shot` is set.
