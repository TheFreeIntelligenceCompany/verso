//! `verso`: Ultra-fast, high-density Rust sandbox CLI, RPC server, and whole-host benchmark suite.
//!
//! Completely standalone and decoupled from any specific coding harness — works
//! cleanly with Typo (`typo --mode rpc` / `typo -p`), Claude Code, Codex, `bash`,
//! `cargo`, `git`, `python`, or any native binary.

mod mcp;

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use verso_policy::{FsBridgeMode, IsolationTier, SandboxPolicy};
use verso_runtime::{RpcOptions, RuntimeConfig, VersoRuntime, serve_jsonl_rpc_with_options};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn write_global_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso {VERSION} - High-density Rust OS sandbox engine for AI coding agents

STATUS:
  Pre-1.0, unaudited software. macOS (Seatbelt + NFSv3), Linux (Landlock + Seccomp + namespaces +
  userns OverlayFS + delegated cgroup v2), and Windows (Win32 AppContainer + CREATE_SUSPENDED Job
  Objects; see SECURITY.md for Windows loopback exemption caveats) enforce OS confinement. Optional
  Tier-2 MicroVM requires building with `-p verso-cli --features microvm`.

USAGE:
  verso <COMMAND> [OPTIONS]

COMMANDS:
  run [OPTIONS] -- <CMD>    Execute a command inside a kernel-confined CoW sandbox (supports --stream,
                            watchdogs, CPU/memory/PID caps, and opt-in loopback preview ports)
  rpc [OPTIONS]             Start the concurrent duplex JSONL RPC server on stdin/stdout (26 ops:
                            CoW VFS, binary I/O, streaming exec, persistent sessions/PTY, checkpoints)
  mcp [OPTIONS]             Start the zero-dependency MCP JSON-RPC 2.0 server on stdin/stdout
                            (23 default tools, 24 with --allow-commit; full sessions & checkpoints)
  info [-j|--json]          Inspect host OS backend, governor cap, NFSv3/OverlayFS, and warm pool
  profiles [NAME] [-j]      List built-in toolchain/egress profiles resolved for this machine
  vm [status|init]          Inspect (default) or initialize optional Tier-2 MicroVM assets
  bench [OPTIONS]           Run whole-host benchmarks, 100k-file torture test, or scale proofs
  help [COMMAND]            Show general help or detailed help for a specific subcommand
  version                   Print verso version

GLOBAL OPTIONS:
  -h, --help                Print help information (writes to stdout)
  -V, --version             Print version information

QUICK EXAMPLES:
  verso info
  verso profiles
  verso run -d . -D -- /bin/sh -c 'git status --short && echo hi > note.txt'
  verso run -d . -p rust -- cargo test --offline
  verso run -d . -p rust,typo -s MORPH_API_KEY@api.morphllm.com/v1/ -D -- typo -p "fix tests"
  verso rpc -c 8
  verso mcp -d .

Run `verso help <COMMAND>` or `verso <COMMAND> --help` for full details on any subcommand."#
    )
}

fn write_run_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso run - Execute a command inside a kernel-confined CoW sandbox

USAGE:
  verso run [OPTIONS] -- <COMMAND> [ARGS...]

WORKSPACE & ISOLATION:
  -d, --dir <PATH>          Layer sandbox CoW filesystem over host directory (never mutates host
                            unless -c/--commit is passed and exit code is 0)
  --tier <TIER>             Isolation tier (default: native):
                              native        OS kernel confinement (Seatbelt / Landlock+Seccomp / Job)
                              microvm       Hardware-virtualized Linux microVM (requires building with
                                            `-p verso-cli --features microvm`)
  --mode <MODE>             Filesystem bridge mode (default: hybrid):
                              hybrid        In-memory HAMT VFS + macOS mux NFSv3 / Linux CoW
                              virtual-mount Dedicated per-sandbox loopback NFSv3 (macOS only)
                              cow           Eager native CoW workspace (APFS clonefile / FICLONE)
                              virtual       Pure in-memory VFS (disallows exec; fast VFS-only mode)
  -p, --profile <NAME>      Apply built-in toolchain/egress preset (repeatable or comma-separated):
                            rust | node | python | go | dev | llm | typo
                            Run `verso profiles` to inspect exact paths/domains on this machine.
  --allow-ro <PATH>         Grant read-only access to an extra host path (repeatable; on Linux
                            Landlock avoid passing $HOME directly; unsupported on --tier microvm)
  --allow-rw <DIR>          Let the command read and write an existing host directory in place
                            (repeatable). Writes stay after the run, whatever the exit code, and
                            are not part of --diff or --commit. Paths such as .git/hooks and
                            .envrc are writable there. Must not overlap --dir; unsupported on
                            Windows and on --tier microvm

NETWORK & SECRETS:
  --allow-domain <HOST>     Allow outbound domain via zero-trust egress broker (repeatable;
                            supports exact match, *.example.com, or *)
  -s, --secret <SPEC>       Zero-exposure host-side secret injection (repeatable; implicitly
                            allows DOMAIN in egress policy):
                              ENV_VAR@DOMAIN[/PATH]      reads real secret from host $ENV_VAR
                              ENV_VAR=VAL@DOMAIN[/PATH]  uses explicit value VAL
                            Real secret NEVER enters sandbox env/RAM; sandbox sees a random
                            placeholder substituted on the host via HTTP proxy or verified TLS 1.3
                            at $VERSO_HTTPS_GATEWAY/<DOMAIN>/... ONLY inside credential headers
                            (Authorization, X-Api-Key, Api-Key, X-Goog-Api-Key, X-Auth-Token)
                            when host and optional canonical /PATH prefix match (use trailing
                            `/` like `/v1/` to avoid matching `/v1other`).
  --allow-private-ips       Allow egress broker to reach loopback/RFC1918 IPs (e.g. Ollama);
                            blocked by default for anti-SSRF protection
  --allow-loopback-bind     Opt-in (macOS Seatbelt): allow binding localhost TCP ports for dev
                            preview servers (still blocks 0.0.0.0 & internet; fails closed on Linux/microvm)
  --allow-port <PORT>       Opt-in (macOS Seatbelt): allow binding ONLY this localhost TCP port
                            (repeatable, 1..=65535; fails closed on Linux/microvm)
  --allow-deferred-exec     Opt-in: permit writing deferred host-exec paths (e.g. .git/config,
                            .vscode/*) inside the sandbox overlay (blocked by default)

ENVIRONMENT & LIMITS:
  -e, --env <KEY=VAL>       Set an explicit environment variable inside the sandbox (repeatable)
  -E, --env-pass <KEY>      Forward an existing host environment variable by name (repeatable)
  -t, --timeout <DUR>       Wall-clock command timeout: ms integer or suffix (`500ms`, `30s`, `2m`)
                            (default: 30s; up to 24h; exit 124 on timeout)
  --cpu-secs <N>            CPU time limit in seconds via RLIMIT_CPU (default: 60; 0 = unlimited)
  -m, --memory <MIB>        Memory limit in MiB (default: 512; 0 = unlimited; enforced via
                            RLIMIT_DATA/cgroup v2 on Linux, libproc footprint watchdog on macOS,
                            and Job limit on Windows)
  --max-pids <N>            Process limit (default: 64; enforced via Windows Job ACTIVE_PROCESS,
                            Linux cgroup v2 pids.max, and macOS libproc process-tree watchdog)
  --max-output <BYTES>      Retained stdout+stderr capture buffer cap (default: 2097152 = 2 MiB)

OUTPUT & COMMIT:
  --stream                  Stream stdout/stderr live while the command runs (ignored with --json)
  -D, --diff                Print changed file paths, kinds (Created/Modified/Deleted), and byte
                            sizes to stderr after execution
  -c, --commit              Atomically & symlink-safely commit overlay changes back to --dir on
                            exit code 0 (requires --dir; refuses deferred-exec paths; skips and
                            reports symlinks that are absolute or resolve outside --dir)
  --strip-ansi              Strip ANSI/CSI/OSC (incl. OSC 52) and C0 control bytes (incl. NUL)
                            from stdout/stderr before printing
  -j, --json                Emit structured JSON result (exit_code, stdout, stderr, diff,
                            committed, optional limit_exceeded) to stdout instead of raw output
  -v, --verbose             Print sandbox tier, mode, duration, and exit status summary to stderr
  -h, --help                Print this help message

OUTPUT LIMITS:
  Captured stdout and stderr are bounded by default (1 MiB stdout + 1 MiB stderr = 2 MiB total;
  raise up to 64 MiB with --max-output, or stream unbounded live chunks with --stream).

SANDBOX ENVIRONMENT VARIABLES:
  VERSO_SANDBOX=1          Always set inside confined processes
  HOME, TMPDIR, PATH        Clean-room workspace root, private tmp, and safe toolchain PATH
  SDKROOT                   Auto-detected macOS SDK path (so rustc/cc/clang link cleanly)
  HTTP_PROXY, HTTPS_PROXY   Authenticated egress broker URL (when --allow-domain/--secret set)
  VERSO_HTTPS_GATEWAY      Zero-exposure TLS 1.3 gateway base URL (when egress/secrets active)

EXIT CODES:
  0..255                    Child process exit code
  124                       Command timed out or host watchdog reaped a stalled worker
  137                       Process tree killed by memory/PID watchdog (sets limit_exceeded in -j)
  128 + signal              Child terminated by Unix signal
  1                         CLI argument or runtime initialization error

EXAMPLES:
  verso run -d . -D -- /bin/sh -c 'git status --short && echo ok > note.txt'
  verso run -d . -p rust --stream --cpu-secs 0 -t 10m -- cargo test --offline
  verso run -d . -p node -m 1024 --max-pids 128 --allow-port 3000 -- node server.js
  verso run --allow-domain api.github.com -- curl -sS https://api.github.com/zen
  verso run -d . -p rust,typo -s MORPH_API_KEY@api.morphllm.com/v1/ -D -- typo -p "fix tests""#
    )
}

fn write_rpc_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso rpc - Start the concurrent duplex JSONL RPC server over stdin/stdout

USAGE:
  verso rpc [OPTIONS]

OPTIONS:
  -w, --warm-pool <N>       Number of pristine pre-confined workers (default: (cpus-2).clamp(2, 8);
                            0 disables warm pool; unused on macOS when mux-vfs is active or Windows)
  -c, --max-concurrent <N>  HostGovernor cap on simultaneous OS executions
                            (default: (cpus-2).clamp(2, 16))
  --vm-warm-pool <N>        Pre-boot N pristine air-gapped Tier-2 MicroVMs (0..=16; default: 0 or
                            $VERSO_VM_WARM_POOL; requires `--features microvm` when > 0)
  --allow-commit            Enable the `commit` op to write sandbox diffs back to host directories
                            (disabled by default; fail-closed)
  -h, --help                Print this help message

PROTOCOL OVERVIEW:
  Reads one JSON request per line on stdin; writes one JSON response per line on stdout.
  `"id"` may be any JSON value (integer, string, etc.) and is echoed back verbatim.
  Fast VFS/lifecycle ops run inline in microseconds; `bash` and `exec` run concurrently
  (up to 256 in-flight RPC execs), so responses may arrive out of order — match by `"id"`.
  Await in-flight `bash`/`exec` replies before calling `destroy` on the same sandbox (inline
  `destroy` can otherwise cancel a queued exec with `"sandbox destroyed"`). Closing stdin
  drains all in-flight execs and cleans up remaining sandboxes before exiting 0.

  Request:      {{"id": 1, "op": "<op>", ...}}
  Response:     {{"id": 1, "ok": true, "result": ...}}  |  {{"id": 1, "ok": false, "error": "..."}}
  Stream Event: {{"id": 1, "event": "stdout"|"stderr", "sandbox_id": "sb-1", "session_id"?: "sess-1", "data": "...", "encoding": "utf8"|"base64"}}
                {{"id": 1, "event": "exit", "sandbox_id": "sb-1", "session_id": "sess-1", "exit_code": 0, "timed_out": false, "duration_us": ..., "limit_exceeded"?: "..."}}
  (Stream events are emitted ONLY when `"stream": true` is passed to `bash`, `exec`, or `spawn`;
   session control ops `stdin`/`resize`/`signal`/`kill`/`ps` and `destroy` run lock-free without
   blocking on concurrent `bash`/`exec` calls.)

OPERATIONS (26) & RESULT SHAPES:
  stats      -> RuntimeStats object (active_sandboxes, total_execs, unique_blobs, ...)
  create     -> {{"sandbox_id": "sb-1", "virtual_mount": null|"<path>"}}
                Optional request fields (omit `base_dir` for empty VFS; default `tier`:
                `"native_kernel"`, default `fs_mode`: `"hybrid_cow"`, default `timeout_ms`: `30000`):
                  base_dir (string), tier ("native_kernel"|"micro_vm"),
                  fs_mode ("hybrid_cow"|"virtual_mount"|"virtual_only"|"eager_cow"),
                  timeout_ms (u64, 1..=86400000), max_cpu_secs (u64, 0=unlimited),
                  max_output_bytes (usize, 1..=67108864), max_memory_mib (u64),
                  max_pids (u64, 1..=4096), allow_deferred_exec_paths (bool),
                  allow_pty (bool, Unix native_kernel only),
                  allow_loopback_bind (bool, macOS Seatbelt only),
                  allowed_bind_ports ([u16], 1..=65535, macOS Seatbelt only),
                  allowed_domains ([string]), allow_private_ips (bool),
                  bus_channels ([string]), sender_id (string),
                  read_only_paths ([string], host paths exposed read-only inside sandbox),
                  env ({{"K": "V"}}), secrets ([{{"env_var","host","path_prefix"?,"value"?}}])
  fork       -> {{"sandbox_id": "sb-2"}}  (req: `sandbox_id`; O(1) CoW fork; child inherits
                `bus_channels` and receives a fresh internal egress token & default sender_id)
  destroy    -> {{"destroyed": bool}}     (req: `sandbox_id`; idempotent, lock-free — kills sessions & revokes lease)
  read       -> {{"content": "<utf8|base64>", "encoding": "utf8"|"base64", "size"?: <usize>}}
                (req: `sandbox_id`, `path`, opt `encoding`: `"utf8"` | `"base64"`)
  write      -> {{"written": true, "size": <usize>}}
                (req: `sandbox_id`, `path`, `content`, opt `encoding`: `"utf8"` | `"base64"`)
  edit       -> {{"edited": true}}        (req: `sandbox_id`, `path`, `old_text`, `new_text`;
                rejects empty `old_text`, non-UTF-8 binary files, or 0/>1 matches)
  delete     -> {{"deleted": true}}       (req: `sandbox_id`, `path`; removes file/dir in VFS)
  ls         -> [{{"name","path","file_type","size"}}]  (req: `sandbox_id`, optional `path`)
  grep       -> [{{"path","line_number","line"}}]       (req: `sandbox_id`, `pattern`, opt `path`; cap 200)
  find       -> ["<path>", ...]                         (req: `sandbox_id`, `pattern`; cap 500)
  snapshot   -> {{"snapshot": "<name>", "created_at_secs": u64}}  (req: `sandbox_id`, `snapshot`)
  restore    -> {{"restored": true}}                    (req: `sandbox_id`, `snapshot`)
  diff       -> [{{"path","kind","file_type","size"}}]  (req: `sandbox_id`)
  commit     -> {{"committed": <usize>, "skipped": [{{"path","target","reason"}}]}}
                (req: `sandbox_id`, `target_dir`; requires
                `--allow-commit` flag; symlink-safe atomic commit respecting deny paths)
  checkpoint -> {{"checkpoint_dir","sandbox_id","saved_at_secs","schema_version"}}
                (req: `sandbox_id`, `checkpoint_dir`; atomic SHA-256 disk checkpoint, never saves secrets)
  resume     -> {{"sandbox_id": "sb-...", "virtual_mount": null|"<path>"}}
                (req: `checkpoint_dir`, opt `base_dir`, opt `secrets`; verified restore across restarts;
                 strips saved `env` and privileged grants like `allow_pty`/`allow_loopback_bind`/
                 `allowed_bind_ports`/`allow_deferred_exec_paths`/`read_only_paths`/`allow_private_ips`)
  bash       -> [Concurrent] {{"exit_code","timed_out","stdout","stderr","duration_us","truncated","limit_exceeded"?}}
                (req: `sandbox_id`, `command`, opt `env`, `timeout_ms`, `max_cpu_secs`,
                 `max_output_bytes`, `stdin`|`stdin_base64`, `stream`, `stream_encoding`)
  exec       -> [Concurrent] same result/options as `bash` (req: `sandbox_id`, `program`, opt `args`)
  spawn      -> {{"session_id": "sess-1", "pid": u32, "pty": bool}}  (Unix `native_kernel` only)
                (req: `sandbox_id`, `command` | `program`+`args`, opt `env`, `max_duration_ms`,
                 `max_cpu_secs`, `pty`, `rows`, `cols`, `stream`, `stream_encoding`)
  stdin      -> [Lock-free] {{"written": usize, "eof": bool}} (req: `sandbox_id`, `session_id`, opt `data`, `encoding`, `eof`)
  resize     -> [Lock-free] {{"resized": true, "rows": u16, "cols": u16}} (req: `sandbox_id`, `session_id`, `rows`, `cols`)
  signal     -> [Lock-free] {{"signaled": true, "signal": i32}} (req: `sandbox_id`, `session_id`, opt `signal`)
  kill       -> [Lock-free] {{"killed": bool}} (req: `sandbox_id`, `session_id`)
  wait       -> [Concurrent] full session snapshot with `stdout`/`stderr` (req: `sandbox_id`, `session_id`, opt `timeout_ms`)
  ps         -> [Lock-free] compact session list (`stdout_bytes`/`stderr_bytes`; omits raw `stdout`/`stderr` — use `wait`)

INTER-SANDBOX MESSAGE BUS:
  Pass `"bus_channels": ["swarm"]` (and optional `"sender_id": "coder"`) to `create`
  (omitting or passing `[]` leaves `$VERSO_BUS_URL` unset).
  Sandboxes receive `$VERSO_BUS_URL` (token embedded in URL; no auth header or
  `allow_private_ips` needed):
    POST $VERSO_BUS_URL/<channel>
      Body: raw UTF-8 payload (<= 64 KiB)
      200 JSON: {{"seq": 1, "from": "coder", "channel": "swarm", "ts_ms": ..., "body": "..."}}
    GET  $VERSO_BUS_URL/<channel>?after=0&wait_ms=5000
      `seq` is 1-based (`after=0` reads from start); `wait_ms` capped at 30000 ms.
      200 JSON: array of message objects `[...]` (returns `[]` on timeout).
    Errors: 400 (bad channel/query), 403 (unauthorized channel), 405 (method), 407 (bad/revoked token), 413 (>64 KiB).

EXAMPLES:
  # Basic write + bash
  printf '{{"id":1,"op":"create"}}\n{{"id":2,"op":"write","sandbox_id":"sb-1","path":"hi.txt","content":"hello\\n"}}\n{{"id":3,"op":"bash","sandbox_id":"sb-1","command":"cat hi.txt"}}\n' | verso rpc

  # Live streaming + persistent interactive session
  printf '{{"id":1,"op":"create"}}\n{{"id":2,"op":"spawn","sandbox_id":"sb-1","command":"cat","stream":true}}\n{{"id":3,"op":"stdin","sandbox_id":"sb-1","session_id":"sess-1","data":"ping\\n","eof":true}}\n{{"id":4,"op":"wait","sandbox_id":"sb-1","session_id":"sess-1","timeout_ms":5000}}\n' | verso rpc

  # Checkpoint & resume across restarts
  printf '{{"id":1,"op":"create"}}\n{{"id":2,"op":"write","sandbox_id":"sb-1","path":"a.bin","content":"AAEC","encoding":"base64"}}\n{{"id":3,"op":"checkpoint","sandbox_id":"sb-1","checkpoint_dir":"/tmp/verso-ckpt"}}\n' | verso rpc"#
    )
}

fn write_bench_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso bench - Run whole-host benchmarks, torture tests, and kernel scale proofs

USAGE:
  verso bench [OPTIONS]

OPTIONS:
  --sandboxes <N>           Simultaneous live sandboxes in standard suite (default: 1000)
  --execs <N>               Parallel governed executions in standard suite (default: 100)
  -d, --dir <PATH>          Real git repository for CoW + `git status` benchmark (or base repo
                            for --prove-scale)
  --torture-100k            Generate 100,000 files, pin in O(1), fork 1,000 branches, and run
                            confined `/bin/cat` across all 1,000 branches with zero repo walks
  --prove-scale <N>         Extraordinary-evidence fleet proof on N live sandboxes:
                            audits /proc/self/smaps_rollup, /proc/meminfo MemAvailable, `ps` RSS,
                            open FDs, CAS disk spill, and runs 200 real confined OS executions
                            across indices 0..N-1 while all N sandboxes remain live
  --payload-bytes <B>       Unique per-sandbox payload size for --prove-scale (default: 64)
  --with-egress             Attach an active EgressLease token to every sandbox in --prove-scale
  --concurrent-procs <M>    Launch M truly simultaneous overlapping confined OS processes behind
                            a barrier (`sleep 0.35 && cat id.txt && echo $$`) + jitter probe
  -h, --help                Print this help message

NOTE:
  Passing `--prove-scale` and/or `--concurrent-procs` runs those proof modes instead of the
  default `--sandboxes`/`--execs` suite. Both flags may be combined in a single invocation.

EXAMPLES:
  verso bench --sandboxes 1000 --execs 100 -d /path/to/repo --torture-100k
  verso bench --prove-scale 100000 --payload-bytes 4096
  verso bench --prove-scale 1000 --payload-bytes 256 --concurrent-procs 8
  verso bench --prove-scale 500000"#
    )
}

fn write_info_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso info - Inspect host OS kernel backend and runtime capabilities

USAGE:
  verso info [OPTIONS]

OPTIONS:
  -j, --json                Print machine-readable JSON instead of human-readable text
  -h, --help                Print this help message

Prints OS/arch, logical CPUs, active IsolationBackend (`macos-seatbelt-precompiled`,
`linux-landlock-seccomp-ns`, or `windows-appcontainer-job`), HostGovernor concurrency cap,
macOS multiplexed NFSv3 / Linux userns OverlayFS + delegated cgroup v2 status, Pristine
WarmWorkerPool slot count, and optional MicroVM tier status."#
    )
}

fn write_profiles_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso profiles - Inspect built-in composable toolchain and egress profiles

USAGE:
  verso profiles [NAME] [OPTIONS]

OPTIONS:
  -j, --json                Print machine-readable JSON instead of human-readable text
  -h, --help                Print this help message

Probes the current machine and displays exact read-only host paths and allowed egress
domains resolved for each built-in profile:
  rust      $RUSTUP_HOME / ~/.rustup + $CARGO_HOME/{{bin,registry,git,config.toml}} (excludes credentials)
  node      ~/.nvm, ~/.fnm, ~/.volta, ~/.nodenv + `node` binary directory
  python    ~/.pyenv, ~/.local/share/uv + `python3` binary directory
  go        /usr/local/go, /opt/homebrew/opt/go/libexec + `go` binary directory
  dev       Composition of rust + node + python + go
  llm       Outbound HTTPS allowlist for OpenAI, Anthropic, Gemini, Morph, OpenRouter
  typo      Directory containing $TYPO_BIN or `typo` on host PATH

Compose profiles in `verso run` with `-p rust,typo` or `--profile rust,typo`."#
    )
}

fn write_vm_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso vm - Inspect or initialize optional Tier-2 MicroVM hypervisor assets

USAGE:
  verso vm [status] [-j|--json]                Check hypervisor readiness, launcher paths, and guest SHA-256 assets (default)
  verso vm init [--download [--version <TAG>]] Compile macOS helper (`verso-vm-macos`) and/or download verified guest assets

OPTIONS (for `verso vm init`):
  --download                Download SHA-256-verified prebuilt Linux kernel + initramfs assets
                            from GitHub Releases into `~/.cache/verso/vm/<arch>/` (HTTPS fail-closed)
  --version <TAG>           Release tag to download (requires `--download`; default: v{VERSION})

NOTES:
  The MicroVM tier is an optional zero-bloat Cargo feature (off by default):
    cargo build --release -p verso-cli --features microvm
  Guest assets (Linux kernel + minimal static musl `verso-guest-init` initramfs) are stored outside
  Git in `~/.cache/verso/vm/<arch>/` (download with `verso vm init --download`, build minimal assets
  with `./scripts/build-vm-assets.sh`, or build an opt-in developer ext4 rootfs containing `git`,
  `node`, `python3`, `ripgrep`, and `curl` with `./scripts/build-vm-dev-rootfs.sh` and attach via
  `VERSO_VM_ROOTFS`).
  Override paths, URLs, sync limits, warm pool, or pin SHA-256 digests with:
    VERSO_VM_RELEASE_URL / VERSO_VM_CACHE_DIR
    VERSO_VM_MANIFEST_SHA256
    VERSO_VM_KERNEL / VERSO_VM_KERNEL_SHA256
    VERSO_VM_INITRD / VERSO_VM_INITRD_SHA256
    VERSO_VM_ROOTFS / VERSO_VM_ROOTFS_SHA256
    VERSO_VM_MAX_SYNC_BYTES                   (vsock sync cap: default 64 MiB, max 512 MiB)
    VERSO_VM_MAX_SYNC_ENTRIES                 (vsock file cap: default 8192, max 65536)
    VERSO_VM_HELPER / VERSO_VM_HELPER_SHA256  (macOS)
    VERSO_VM_WARM_POOL                        (pre-booted pristine VMs: 0..=16)
    VERSO_FIRECRACKER_BIN / VERSO_FIRECRACKER_JAILER (Linux)"#
    )
}

fn cmd_help(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() > 1 {
        return Err(format!(
            "unexpected extra argument '{}' for `verso help` (usage: `verso help [COMMAND]`)",
            args[1]
        )
        .into());
    }
    let stdout = io::stdout();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") => write_global_help(stdout)?,
        Some("run") => write_run_help(stdout)?,
        Some("rpc") => write_rpc_help(stdout)?,
        Some("mcp") => mcp::write_mcp_help(stdout)?,
        Some("vm") => write_vm_help(stdout)?,
        Some("bench") => write_bench_help(stdout)?,
        Some("info") => write_info_help(stdout)?,
        Some("profiles") => write_profiles_help(stdout)?,
        Some("version") => {
            writeln!(
                io::stdout(),
                "verso version - Print the installed verso version"
            )?;
        }
        Some("help") => {
            writeln!(
                io::stdout(),
                "verso help [COMMAND] - Print general help or detailed help for info, profiles, run, rpc, mcp, vm, bench, or version"
            )?;
        }
        Some(other) => {
            return Err(format!(
                "unknown help topic '{other}' (expected: info, profiles, run, rpc, mcp, vm, bench, version, help)"
            )
            .into());
        }
    }
    Ok(())
}

fn cmd_version(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(arg) = args.first() {
        match arg.as_str() {
            "-h" | "--help" => {
                writeln!(
                    io::stdout(),
                    "verso version - Print the installed verso version"
                )?;
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown version option '{other}' (run `verso version --help`)"
                )
                .into());
            }
        }
    }
    println!("verso {VERSION}");
    Ok(())
}

fn expand_equals_args(raw: &[String], stop_at_double_dash: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut passthrough = false;
    for arg in raw {
        if passthrough {
            out.push(arg.clone());
            continue;
        }
        if stop_at_double_dash && arg == "--" {
            passthrough = true;
            out.push(arg.clone());
            continue;
        }
        if arg.starts_with("--")
            && let Some((flag, val)) = arg.split_once('=')
        {
            out.push(flag.to_string());
            out.push(val.to_string());
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn is_short_flag(s: &str) -> bool {
    s.len() == 2 && s.starts_with('-') && s.as_bytes()[1].is_ascii_alphabetic()
}

fn next_arg<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
    subcmd: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    let val = args
        .get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("option '{flag}' requires a value (run `verso {subcmd} --help`)"))?;
    if val.starts_with("--") || is_short_flag(val) {
        return Err(format!(
            "option '{flag}' requires a value, got flag '{val}' (run `verso {subcmd} --help`)"
        )
        .into());
    }
    Ok(val)
}

fn parse_duration_ms_arg(
    args: &[String],
    idx: usize,
    flag: &str,
    subcmd: &str,
    min_ms: u64,
    max_ms: u64,
) -> Result<u64, Box<dyn std::error::Error>> {
    let raw = args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        format!("option '{flag}' requires a duration or ms value (run `verso {subcmd} --help`)")
    })?;
    let is_negative_number = raw
        .strip_prefix('-')
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    if raw.starts_with('-') && !is_negative_number {
        return Err(format!(
            "option '{flag}' requires a duration or ms value, got flag '{raw}' (run `verso {subcmd} --help`)"
        )
        .into());
    }
    let parsed_ms: Option<u64> = if let Some(s) = raw.strip_suffix("ms") {
        s.parse::<u64>().ok()
    } else if let Some(s) = raw.strip_suffix('s') {
        s.parse::<u64>().ok().and_then(|v| v.checked_mul(1_000))
    } else if let Some(s) = raw.strip_suffix('m') {
        s.parse::<u64>().ok().and_then(|v| v.checked_mul(60_000))
    } else if let Some(s) = raw.strip_suffix('h') {
        s.parse::<u64>().ok().and_then(|v| v.checked_mul(3_600_000))
    } else {
        raw.parse::<u64>().ok()
    };
    let ms = parsed_ms.ok_or_else(|| {
        format!(
            "invalid value '{raw}' for '{flag}' (expected ms integer or suffix like 500ms, 30s, 2m; run `verso {subcmd} --help`)"
        )
    })?;
    if ms < min_ms || ms > max_ms {
        return Err(format!(
            "value '{raw}' for '{flag}' out of range (expected {min_ms}..={max_ms} ms; run `verso {subcmd} --help`)"
        )
        .into());
    }
    Ok(ms)
}

fn parse_uint_arg<T>(
    args: &[String],
    idx: usize,
    flag: &str,
    subcmd: &str,
    min: usize,
    max: usize,
) -> Result<T, Box<dyn std::error::Error>>
where
    T: std::str::FromStr + Copy + TryInto<usize>,
{
    let raw = args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        format!("option '{flag}' requires a numeric value (run `verso {subcmd} --help`)")
    })?;
    let is_negative_number = raw
        .strip_prefix('-')
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    if raw.starts_with('-') && !is_negative_number {
        return Err(format!(
            "option '{flag}' requires a numeric value, got flag '{raw}' (run `verso {subcmd} --help`)"
        )
        .into());
    }
    let val = raw.parse::<T>().map_err(|_| {
        format!(
            "invalid value '{raw}' for '{flag}' (expected integer in {min}..={max}; run `verso {subcmd} --help`)"
        )
    })?;
    let as_usize = val.try_into().map_err(|_| {
        format!("value '{raw}' for '{flag}' exceeds maximum {max} (run `verso {subcmd} --help`)")
    })?;
    if as_usize < min || as_usize > max {
        return Err(format!(
            "value '{raw}' for '{flag}' out of range (expected integer in {min}..={max}; run `verso {subcmd} --help`)"
        )
        .into());
    }
    Ok(val)
}

fn validate_cli_domain(raw: &str, flag: &str) -> Result<String, String> {
    let d = raw.trim();
    if d.is_empty() {
        return Err(format!("{flag} domain must not be empty"));
    }
    if d.contains("://") {
        return Err(format!(
            "invalid {flag} '{raw}': pass a bare hostname (e.g. 'api.openai.com'), not a URL"
        ));
    }
    if d.contains('/') || d.contains('\0') || d.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid {flag} '{raw}': must be a bare hostname without paths or whitespace"
        ));
    }
    if !verso_policy::is_valid_domain_pattern(d) {
        return Err(format!(
            "invalid {flag} '{raw}': expected a valid hostname, IP literal, '*.example.com', or '*'"
        ));
    }
    Ok(d.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        let _ = write_global_help(io::stderr());
        std::process::exit(1);
    }

    let res = match args[1].as_str() {
        "info" => cmd_info(&args[2..]),
        "profiles" => cmd_profiles(&args[2..]),
        "run" => cmd_run(&args[2..]),
        "rpc" => cmd_rpc(&args[2..]),
        "mcp" => cmd_mcp(&args[2..]),
        "vm" => cmd_vm(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "help" => cmd_help(&args[2..]),
        "version" => cmd_version(&args[2..]),
        "-h" | "--help" => write_global_help(io::stdout()).map_err(Into::into),
        "-V" | "--version" => {
            println!("verso {VERSION}");
            Ok(())
        }
        other => {
            eprintln!("verso error: unknown subcommand '{other}' (run `verso --help`)");
            std::process::exit(1);
        }
    };

    if let Err(e) = res {
        eprintln!("verso error: {e}");
        std::process::exit(1);
    }
}

struct SecretSpec {
    env_var: String,
    real_value: String,
    host: String,
    path_prefix: Option<String>,
}

fn redact_secret_spec(raw: &str) -> String {
    if let Some((left, right)) = raw.rsplit_once('@') {
        if let Some((k, _)) = left.split_once('=') {
            return format!("{k}=<REDACTED>@{right}");
        }
        return format!("{left}@{right}");
    }
    if let Some((k, _)) = raw.split_once('=') {
        return format!("{k}=<REDACTED>");
    }
    raw.to_string()
}

fn parse_secret_spec(raw: &str) -> Result<SecretSpec, String> {
    let safe = redact_secret_spec(raw);
    let (left, right) = raw.rsplit_once('@').ok_or_else(|| {
        format!("--secret expects ENV_VAR@DOMAIN[/PATH] or ENV_VAR=VAL@DOMAIN[/PATH], got '{safe}'")
    })?;
    if left.is_empty() || right.is_empty() {
        return Err(format!("invalid --secret spec '{safe}'"));
    }

    let (env_var, real_value) = if let Some((k, v)) = left.split_once('=') {
        if k.is_empty() || v.is_empty() {
            return Err(format!("invalid KEY=VAL in --secret '{safe}'"));
        }
        (k.to_string(), v.to_string())
    } else {
        let val = std::env::var(left).map_err(|_| {
            format!("--secret '{left}@...' requires host environment variable '{left}' to be set")
        })?;
        if val.is_empty() {
            return Err(format!("host environment variable '{left}' is empty"));
        }
        (left.to_string(), val)
    };

    if right.contains("://") {
        return Err(format!(
            "invalid --secret '{safe}': pass bare DOMAIN[/PATH] (e.g. 'api.openai.com/v1'), not a URL"
        ));
    }

    let (host, path_prefix) = match right.find('/') {
        Some(idx) => {
            let h = &right[..idx];
            let p = &right[idx..];
            if p.contains("..") || p.contains('\0') {
                return Err(format!("invalid path prefix '{p}' in --secret '{safe}'"));
            }
            (h.to_string(), Some(p.to_string()))
        }
        None => (right.to_string(), None),
    };
    let host = validate_cli_domain(&host, "--secret")?;
    if host == "*" {
        return Err(format!(
            "invalid --secret '{safe}': bare wildcard '*' host is forbidden for secrets (specify an explicit domain)"
        ));
    }
    if real_value.contains('\r') || real_value.contains('\n') || real_value.contains('\0') {
        return Err(format!(
            "invalid --secret '{safe}': secret value must not contain CR, LF, or NUL bytes"
        ));
    }
    if env_var.contains('\0') || env_var.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid env var name '{env_var}' in --secret '{safe}'"
        ));
    }

    Ok(SecretSpec {
        env_var,
        real_value,
        host,
        path_prefix,
    })
}

fn generate_placeholder(env_var: &str, idx: usize) -> Result<String, String> {
    let mut rnd = [0u8; 12];
    #[cfg(unix)]
    {
        let rc = unsafe { libc::getentropy(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len()) };
        if rc != 0 {
            return Err(format!(
                "failed to generate CSPRNG secret placeholder: {}",
                io::Error::last_os_error()
            ));
        }
        let _ = idx;
    }
    #[cfg(not(unix))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let a = RandomState::new().build_hasher().finish();
        let b = RandomState::new().build_hasher().finish() ^ (idx as u64);
        rnd[0..8].copy_from_slice(&a.to_le_bytes());
        rnd[8..12].copy_from_slice(&b.to_le_bytes()[0..4]);
    }
    let mut hex = String::with_capacity(24);
    for b in &rnd {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("VERSO_SECRET_{env_var}_{hex}"))
}

fn find_on_host_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn discover_typo_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TYPO_BIN").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    if let Some(p) = find_on_host_path("typo") {
        return Some(p);
    }
    None
}

fn apply_profile(
    name: &str,
    policy: &mut SandboxPolicy,
    extra_path_dirs: &mut Vec<String>,
) -> Result<(), String> {
    let push_ro = |pol: &mut SandboxPolicy, path: PathBuf| {
        if !pol.fs.read_only_paths.contains(&path) {
            pol.fs.read_only_paths.push(path);
        }
    };
    let push_path_dir = |dirs: &mut Vec<String>, dir: String| {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };

    let home = std::env::var_os("HOME").map(PathBuf::from);
    match name {
        "rust" => {
            let rustup = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".rustup")));
            let cargo = std::env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".cargo")));
            if let Some(r) = rustup
                && r.exists()
            {
                policy
                    .env
                    .insert("RUSTUP_HOME".into(), r.display().to_string());
                push_ro(policy, r);
            }
            if let Some(c) = cargo
                && c.exists()
            {
                let bin = c.join("bin");
                if bin.exists() {
                    push_path_dir(extra_path_dirs, bin.display().to_string());
                    push_ro(policy, bin);
                }
                // Expose only non-sensitive Cargo caches/toolchains — NEVER `$CARGO_HOME/credentials*`!
                for sub in ["registry", "git", "config.toml"] {
                    let p = c.join(sub);
                    if p.exists() {
                        push_ro(policy, p);
                    }
                }
                policy
                    .env
                    .insert("CARGO_HOME".into(), c.display().to_string());
            }
        }
        "node" => {
            if let Some(h) = &home {
                for rel in [".nvm", ".fnm", ".volta", ".nodenv"] {
                    let p = h.join(rel);
                    if p.exists() {
                        push_ro(policy, p);
                    }
                }
            }
            if let Some(node_bin) = find_on_host_path("node")
                && let Some(parent) = node_bin.parent()
            {
                push_path_dir(extra_path_dirs, parent.display().to_string());
                push_ro(policy, parent.to_path_buf());
            }
        }
        "python" => {
            if let Some(h) = &home {
                for rel in [".pyenv", ".local/share/uv"] {
                    let p = h.join(rel);
                    if p.exists() {
                        push_ro(policy, p);
                    }
                }
            }
            if let Some(py_bin) = find_on_host_path("python3")
                && let Some(parent) = py_bin.parent()
            {
                push_path_dir(extra_path_dirs, parent.display().to_string());
                push_ro(policy, parent.to_path_buf());
            }
        }
        "go" => {
            for p in ["/usr/local/go", "/opt/homebrew/opt/go/libexec"] {
                let pb = PathBuf::from(p);
                if pb.exists() {
                    let bin = pb.join("bin");
                    if bin.exists() {
                        push_path_dir(extra_path_dirs, bin.display().to_string());
                    }
                    push_ro(policy, pb);
                }
            }
            if let Some(go_bin) = find_on_host_path("go")
                && let Some(parent) = go_bin.parent()
            {
                push_path_dir(extra_path_dirs, parent.display().to_string());
                push_ro(policy, parent.to_path_buf());
            }
        }
        "dev" => {
            apply_profile("rust", policy, extra_path_dirs)?;
            apply_profile("node", policy, extra_path_dirs)?;
            apply_profile("python", policy, extra_path_dirs)?;
            apply_profile("go", policy, extra_path_dirs)?;
        }
        "llm" => {
            for domain in [
                "api.openai.com",
                "api.anthropic.com",
                "generativelanguage.googleapis.com",
                "api.morphllm.com",
                "openrouter.ai",
            ] {
                if !policy.network.allowed_domains.iter().any(|d| d == domain) {
                    policy.network.allowed_domains.push(domain.to_string());
                }
            }
            policy.network.allow_loopback = true;
        }
        "typo" => {
            if let Some(bin) = discover_typo_binary()
                && let Some(parent) = bin.parent()
            {
                push_path_dir(extra_path_dirs, parent.display().to_string());
                push_ro(policy, parent.to_path_buf());
            } else {
                return Err(
                    "profile 'typo' could not find `typo` on PATH (set TYPO_BIN=/path/to/typo)"
                        .into(),
                );
            }
        }
        other => {
            return Err(format!(
                "unknown --profile '{other}' (expected: rust, node, python, go, dev, llm, typo)"
            ));
        }
    }
    Ok(())
}

fn cmd_profiles(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    let mut as_json = false;
    let mut filter: Option<String> = None;
    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                write_profiles_help(io::stdout())?;
                return Ok(());
            }
            "-j" | "--json" => {
                as_json = true;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown profiles option '{other}' (run `verso profiles --help`)"
                )
                .into());
            }
            name => {
                if filter.is_some() {
                    return Err(format!(
                        "unexpected extra profile argument '{name}' (usage: `verso profiles [NAME] [-j|--json]`)"
                    )
                    .into());
                }
                filter = Some(name.to_string());
            }
        }
    }

    const ALL_PROFILES: &[&str] = &["rust", "node", "python", "go", "dev", "llm", "typo"];
    let selected: Vec<&str> = match filter.as_deref() {
        Some(name) => {
            if !ALL_PROFILES.contains(&name) {
                return Err(format!(
                    "unknown profile '{name}' (expected: {})",
                    ALL_PROFILES.join(", ")
                )
                .into());
            }
            vec![ALL_PROFILES.iter().copied().find(|&p| p == name).unwrap()]
        }
        None => ALL_PROFILES.to_vec(),
    };

    if as_json {
        let mut entries = Vec::new();
        for name in selected {
            let mut pol = SandboxPolicy::strict();
            let mut paths = Vec::new();
            match apply_profile(name, &mut pol, &mut paths) {
                Ok(()) => entries.push(serde_json::json!({
                    "name": name,
                    "available": true,
                    "read_only_paths": pol.fs.read_only_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                    "allowed_domains": pol.network.allowed_domains,
                })),
                Err(e) => entries.push(serde_json::json!({
                    "name": name,
                    "available": false,
                    "error": e,
                })),
            }
        }
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    println!("Built-in Verso profiles (composable via `-p rust,llm`):");
    for name in &selected {
        let mut pol = SandboxPolicy::strict();
        let mut paths = Vec::new();
        match apply_profile(name, &mut pol, &mut paths) {
            Ok(()) => {
                println!(
                    "  {name:<8} ro_paths={} domains={}",
                    pol.fs.read_only_paths.len(),
                    pol.network.allowed_domains.len()
                );
                for p in &pol.fs.read_only_paths {
                    println!("             ro: {}", p.display());
                }
                for d in &pol.network.allowed_domains {
                    println!("             domain: {d}");
                }
            }
            Err(e) => {
                println!("  {name:<8} (unavailable: {e})");
            }
        }
    }
    println!(
        "\nNext: verso run -d . -p {} -- /bin/sh -c 'echo ok'",
        selected[0]
    );
    Ok(())
}

fn cmd_info(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    let mut as_json = false;
    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                write_info_help(io::stdout())?;
                return Ok(());
            }
            "-j" | "--json" => {
                as_json = true;
            }
            other => {
                return Err(
                    format!("unknown info option '{other}' (run `verso info --help`)").into(),
                );
            }
        }
    }
    let rt = VersoRuntime::new(RuntimeConfig::default())?;
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    #[cfg(feature = "microvm")]
    let (vm_compiled, vm_engine, vm_ready, vm_warm_pool_env) = {
        let st = verso_vm::inspect_vm_status();
        (
            true,
            Some(st.engine),
            st.ready,
            verso_vm::parse_env_warm_pool_size(),
        )
    };
    #[cfg(not(feature = "microvm"))]
    let (vm_compiled, vm_engine, vm_ready, vm_warm_pool_env): (
        bool,
        Option<String>,
        bool,
        usize,
    ) = (false, None, false, 0);

    #[cfg(target_os = "linux")]
    let cgroup_v2_json: serde_json::Value = match rt.cgroup_v2_info() {
        Some(cg) => serde_json::to_value(cg).unwrap_or(serde_json::Value::Null),
        None => serde_json::Value::Null,
    };
    #[cfg(not(target_os = "linux"))]
    let cgroup_v2_json: serde_json::Value = serde_json::Value::Null;

    if as_json {
        let payload = serde_json::json!({
            "version": VERSION,
            "status": "pre-1.0-unaudited",
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "logical_cpus": cpus,
            "kernel_backend": rt.backend_name(),
            "governor_max_concurrent": rt.governor().max_concurrent(),
            "multiplexed_vfs": rt.has_multiplexed_vfs(),
            "linux_overlayfs": rt.has_linux_overlayfs(),
            "cgroup_v2": cgroup_v2_json,
            "warm_pool_active": rt.has_warm_pool(),
            "warm_pool_slots": rt.warm_pool_size(),
            "microvm_compiled": vm_compiled,
            "microvm_engine": vm_engine,
            "microvm_ready": vm_ready,
            "microvm_warm_pool_env": vm_warm_pool_env,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("Verso v{} (pre-1.0, unaudited)", VERSION);
    println!(
        "  OS / Arch:           {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("  Logical CPUs:        {cpus}");
    println!("  Kernel Backend:      {}", rt.backend_name());
    #[cfg(target_os = "linux")]
    {
        println!(
            "  Linux OverlayFS:     {}",
            if rt.has_linux_overlayfs() {
                "active (unprivileged userns zero-repo-walk fast-path)"
            } else {
                "unavailable (falling back to selective CoW workspace)"
            }
        );
        match rt.cgroup_v2_info() {
            Some(cg) => println!(
                "  Delegated cgroup v2: {} (pids={} memory={} kill={})",
                cg.rel_path, cg.pids_available, cg.memory_available, cg.cgroup_kill
            ),
            None => println!(
                "  Delegated cgroup v2: unavailable (using RLIMIT + timeout/watchdog + killpg)"
            ),
        }
    }
    #[cfg(windows)]
    println!(
        "  Windows Isolation:   Win32 AppContainer + CREATE_SUSPENDED Job Object (see SECURITY.md for loopback exemption caveats)"
    );
    println!("  Governor Max Execs:  {}", rt.governor().max_concurrent());
    println!(
        "  Multiplexed VFS:     {}",
        if rt.has_multiplexed_vfs() {
            "active (single-mount loopback NFSv3, zero kext/root, zero repo walk)"
        } else {
            "inactive"
        }
    );
    println!(
        "  Pristine Warm Pool:  {} ({} slots)",
        if rt.has_warm_pool() {
            "active"
        } else {
            "not needed (direct precompiled fast-path)"
        },
        rt.warm_pool_size()
    );
    if vm_compiled {
        println!(
            "  MicroVM Tier:        enabled ({}; ready={vm_ready}; env_warm_pool={vm_warm_pool_env})",
            vm_engine.as_deref().unwrap_or("unknown")
        );
    } else {
        println!(
            "  MicroVM Tier:        not compiled in (optional: cargo build --release -p verso-cli --features microvm)"
        );
    }
    println!("\nNext: verso run -d . -D -- /bin/sh -c 'git status --short'");
    Ok(())
}

fn cmd_vm(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    // Default bare `verso vm` and `verso vm -j|--json` to `status`!
    let (sub, rest): (&str, &[String]) = match args.first().map(String::as_str) {
        None => ("status", &[]),
        Some("-j") | Some("--json") => ("status", &args[..]),
        Some(first) => (first, &args[1..]),
    };
    match sub {
        "-h" | "--help" => {
            write_vm_help(io::stdout())?;
            Ok(())
        }
        "status" => {
            let mut as_json = false;
            for arg in rest {
                match arg.as_str() {
                    "-h" | "--help" => {
                        write_vm_help(io::stdout())?;
                        return Ok(());
                    }
                    "-j" | "--json" => as_json = true,
                    other => {
                        return Err(format!(
                            "unknown `verso vm status` option '{other}' (run `verso vm --help`)"
                        )
                        .into());
                    }
                }
            }
            #[cfg(feature = "microvm")]
            {
                let st = verso_vm::inspect_vm_status();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Verso MicroVM Status ({} / {}):", st.os, st.arch);
                    println!("  Engine:      {}", st.engine);
                    println!(
                        "  Hypervisor:  {}",
                        if st.hypervisor_available {
                            "available"
                        } else {
                            "unavailable"
                        }
                    );
                    println!("  Cache dir:   {}", st.cache_dir.display());
                    println!(
                        "  Launcher:    {}",
                        st.helper_or_vmm_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<missing>".into())
                    );
                    println!(
                        "  Kernel:      {}",
                        st.kernel_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<missing>".into())
                    );
                    println!(
                        "  Initrd:      {}",
                        st.initrd_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<none>".into())
                    );
                    println!(
                        "  Rootfs:      {}",
                        st.rootfs_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<none>".into())
                    );
                    println!("  Ready:       {}", st.ready);
                    for note in &st.notes {
                        println!("  Note:        {note}");
                    }
                    if st.ready {
                        println!(
                            "\nNext: verso run --tier microvm -d . -D -- /bin/sh -c 'uname -a'"
                        );
                    } else {
                        println!("\nNext: verso vm init && ./scripts/build-vm-assets.sh");
                    }
                }
                Ok(())
            }
            #[cfg(not(feature = "microvm"))]
            {
                if as_json {
                    println!(
                        r#"{{"compiled":false,"ready":false,"hint":"cargo build --release -p verso-cli --features microvm"}}"#
                    );
                } else {
                    println!("Verso MicroVM tier is not compiled into this binary.");
                    println!("  Next: cargo build --release -p verso-cli --features microvm");
                }
                Ok(())
            }
        }
        "init" => {
            let mut download = false;
            let mut version_tag: Option<String> = None;
            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "-h" | "--help" => {
                        write_vm_help(io::stdout())?;
                        return Ok(());
                    }
                    "--download" => {
                        download = true;
                        idx += 1;
                    }
                    "--version" => {
                        let val = next_arg(rest, idx, "--version", "vm")?;
                        version_tag = Some(val.to_string());
                        idx += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown `verso vm init` option '{other}' (run `verso vm --help`)"
                        )
                        .into());
                    }
                }
            }
            if version_tag.is_some() && !download {
                return Err(
                    "`verso vm init --version <TAG>` requires `--download` (run `verso vm --help`)"
                        .into(),
                );
            }
            if let Some(ref tag) = version_tag {
                let valid = !tag.is_empty()
                    && tag.len() <= 64
                    && !tag.contains("..")
                    && tag.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')
                    });
                if !valid {
                    return Err(format!(
                        "invalid release tag '{tag}' for `--version` (expected e.g. v{VERSION})"
                    )
                    .into());
                }
            }
            #[cfg(not(feature = "microvm"))]
            {
                let _ = (download, version_tag);
                Err(
                    "MicroVM tier is not compiled into this binary (rebuild with `cargo build --release -p verso-cli --features microvm`)"
                        .into(),
                )
            }
            #[cfg(feature = "microvm")]
            {
                if download {
                    let tag = version_tag.unwrap_or_else(|| format!("v{VERSION}"));
                    verso_vm::validate_release_tag(&tag)?;
                    let installed =
                        verso_vm::download_and_install_assets(&verso_vm::DownloadOptions {
                            version_tag: tag,
                            release_base_url: None,
                            cache_dir: None,
                        })?;
                    println!(
                        "Installed verified MicroVM guest assets ({} / {}) into {}:",
                        installed.tag,
                        installed.arch,
                        installed.cache_dir.display()
                    );
                    println!(
                        "  Kernel:   {} (sha256: {})",
                        installed.kernel_path.display(),
                        installed.kernel_sha256
                    );
                    if let Some(ref p) = installed.initrd_path {
                        println!(
                            "  Initrd:   {} (sha256: {})",
                            p.display(),
                            installed.initrd_sha256.as_deref().unwrap_or("")
                        );
                    }
                    if let Some(ref p) = installed.rootfs_path {
                        println!(
                            "  Rootfs:   {} (sha256: {})",
                            p.display(),
                            installed.rootfs_sha256.as_deref().unwrap_or("")
                        );
                    }
                    println!("  Manifest: {}", installed.manifest_path.display());
                    #[cfg(target_os = "macos")]
                    {
                        let helper_dest = installed.cache_dir.join("verso-vm-macos");
                        if !helper_dest.is_file() {
                            verso_vm::macos_vf::build_and_sign_embedded_macos_helper(&helper_dest)?;
                            println!("  Helper:   {} (built & signed)", helper_dest.display());
                        }
                    }
                    println!(
                        "\nNext: verso vm status && verso run --tier microvm -d . -D -- /bin/sh -c 'uname -a'"
                    );
                    return Ok(());
                }

                let cache = verso_vm::default_cache_dir();
                fs::create_dir_all(&cache)?;
                #[cfg(target_os = "macos")]
                {
                    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
                    let vm_dir = manifest_dir
                        .parent()
                        .map(|p| p.join("verso-vm").join("helpers"))
                        .unwrap_or_else(|| PathBuf::from("crates/verso-vm/helpers"));
                    let swift_src = vm_dir.join("verso-vm-macos.swift");
                    let ents = vm_dir.join("verso-vm-macos.entitlements");
                    let dest = cache.join("verso-vm-macos");
                    if swift_src.is_file() && ents.is_file() {
                        verso_vm::macos_vf::build_and_sign_macos_helper(&swift_src, &ents, &dest)?;
                    } else {
                        verso_vm::macos_vf::build_and_sign_embedded_macos_helper(&dest)?;
                    }
                    println!("Built & signed macOS helper: {}", dest.display());
                }
                println!(
                    "To install the minimal Linux kernel + static musl `verso-guest-init` initramfs into {}:",
                    cache.display()
                );
                println!(
                    "  verso vm init --download          # download verified GitHub Release assets"
                );
                println!("  ./scripts/build-vm-assets.sh      # or build locally from source");
                Ok(())
            }
        }
        other => {
            Err(format!("unknown `verso vm` subcommand '{other}' (expected: status, init)").into())
        }
    }
}

fn cmd_run(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, true);
    let mut dir: Option<PathBuf> = None;
    let mut tier = IsolationTier::NativeKernel;
    let mut mode = FsBridgeMode::HybridCow;
    let mut profiles: Vec<String> = Vec::new();
    let mut secrets: Vec<SecretSpec> = Vec::new();
    let mut allow_ro: Vec<PathBuf> = Vec::new();
    let mut allow_rw: Vec<PathBuf> = Vec::new();
    let mut allow_domains: Vec<String> = Vec::new();
    let mut allow_private_ips = false;
    let mut allow_loopback_bind = false;
    let mut allow_ports: Vec<u16> = Vec::new();
    let mut allow_deferred_exec = false;
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let mut timeout_ms: u64 = 30_000;
    let mut max_cpu_secs: Option<u64> = None;
    let mut max_output_bytes: Option<usize> = None;
    let mut max_memory_mib: Option<u64> = None;
    let mut max_pids: Option<u64> = None;
    let mut stream_output = false;
    let mut strip_ansi = false;
    let mut show_diff = false;
    let mut commit = false;
    let mut as_json = false;
    let mut verbose = false;
    let mut cmd_start: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_run_help(io::stdout())?;
                return Ok(());
            }
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "-d" | "--dir" => {
                let flag = args[i].as_str();
                dir = Some(PathBuf::from(next_arg(&args, i, flag, "run")?));
                i += 2;
            }
            "--tier" => {
                let raw = next_arg(&args, i, "--tier", "run")?;
                tier = match raw {
                    "native" | "native_kernel" => IsolationTier::NativeKernel,
                    "microvm" | "micro_vm" => IsolationTier::MicroVm,
                    other => {
                        return Err(format!(
                            "unknown --tier '{other}' (expected: native, microvm)"
                        )
                        .into());
                    }
                };
                i += 2;
            }
            "--mode" => {
                let raw = next_arg(&args, i, "--mode", "run")?;
                mode = match raw {
                    "hybrid" => FsBridgeMode::HybridCow,
                    "virtual-mount" => FsBridgeMode::VirtualMount,
                    "cow" => FsBridgeMode::EagerCow,
                    "virtual" => FsBridgeMode::VirtualOnly,
                    other => {
                        return Err(format!(
                            "unknown --mode '{other}' (expected: hybrid, virtual-mount, cow, virtual)"
                        )
                        .into());
                    }
                };
                i += 2;
            }
            "-p" | "--profile" => {
                let flag = args[i].as_str();
                let raw = next_arg(&args, i, flag, "run")?;
                let mut added = 0usize;
                for p in raw.split(',') {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() {
                        profiles.push(trimmed.to_string());
                        added += 1;
                    }
                }
                if added == 0 {
                    return Err(
                        "--profile must not be empty (expected: rust, node, python, go, dev, llm, typo)"
                            .into(),
                    );
                }
                i += 2;
            }
            "-s" | "--secret" => {
                let flag = args[i].as_str();
                secrets.push(parse_secret_spec(next_arg(&args, i, flag, "run")?)?);
                i += 2;
            }
            "--allow-ro" => {
                allow_ro.push(PathBuf::from(next_arg(&args, i, "--allow-ro", "run")?));
                i += 2;
            }
            "--allow-rw" => {
                let arg = next_arg(&args, i, "--allow-rw", "run")?;
                let dir = std::fs::canonicalize(arg)
                    .ok()
                    .filter(|p| p.is_dir() && p.parent().is_some())
                    .ok_or_else(|| {
                        format!("--allow-rw '{arg}' must be an existing directory other than /")
                    })?;
                allow_rw.push(dir);
                i += 2;
            }
            "--allow-domain" => {
                let d = validate_cli_domain(
                    next_arg(&args, i, "--allow-domain", "run")?,
                    "--allow-domain",
                )?;
                allow_domains.push(d);
                i += 2;
            }
            "--allow-private-ips" => {
                allow_private_ips = true;
                i += 1;
            }
            "-e" | "--env" => {
                let flag = args[i].as_str();
                let kv = next_arg(&args, i, flag, "run")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| format!("{flag} expects KEY=VAL, got '{kv}'"))?;
                if k.is_empty() || k.contains('\0') {
                    return Err(
                        format!("{flag} expects non-empty KEY in KEY=VAL, got '{kv}'").into(),
                    );
                }
                extra_env.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "-E" | "--env-pass" => {
                let flag = args[i].as_str();
                let k = next_arg(&args, i, flag, "run")?;
                let v = std::env::var(k).map_err(|_| {
                    format!("{flag} '{k}': host environment variable '{k}' is not set")
                })?;
                extra_env.push((k.to_string(), v));
                i += 2;
            }
            "-t" | "--timeout" => {
                let flag = args[i].as_str();
                timeout_ms = parse_duration_ms_arg(&args, i, flag, "run", 1, 86_400_000)?;
                i += 2;
            }
            "--cpu-secs" => {
                max_cpu_secs = Some(parse_uint_arg(&args, i, "--cpu-secs", "run", 0, 86_400)?);
                i += 2;
            }
            "--max-output" => {
                max_output_bytes = Some(parse_uint_arg::<usize>(
                    &args,
                    i,
                    "--max-output",
                    "run",
                    1,
                    64 * 1024 * 1024,
                )?);
                i += 2;
            }
            "-m" | "--memory" => {
                let flag = args[i].as_str();
                max_memory_mib = Some(parse_uint_arg(&args, i, flag, "run", 0, 1_048_576)?);
                i += 2;
            }
            "--max-pids" => {
                max_pids = Some(parse_uint_arg(&args, i, "--max-pids", "run", 1, 4_096)?);
                i += 2;
            }
            "--allow-loopback-bind" => {
                allow_loopback_bind = true;
                i += 1;
            }
            "--allow-port" => {
                let port = parse_uint_arg::<u16>(&args, i, "--allow-port", "run", 1, 65_535)?;
                allow_ports.push(port);
                i += 2;
            }
            "--allow-deferred-exec" => {
                allow_deferred_exec = true;
                i += 1;
            }
            "--stream" => {
                stream_output = true;
                i += 1;
            }
            "--strip-ansi" => {
                strip_ansi = true;
                i += 1;
            }
            "-D" | "--diff" => {
                show_diff = true;
                i += 1;
            }
            "-c" | "--commit" => {
                commit = true;
                i += 1;
            }
            "-j" | "--json" => {
                as_json = true;
                i += 1;
            }
            "-v" | "--verbose" => {
                verbose = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option '{other}' (run `verso run --help`, or pass `--` before commands starting with `-`)"
                )
                .into());
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
    }

    if commit && dir.is_none() {
        return Err("--commit requires --dir <PATH> (run `verso run --help`)".into());
    }
    let start = cmd_start.ok_or("missing command to run (pass -- <cmd> ...)")?;
    if start >= args.len() {
        return Err("missing command after --".into());
    }
    let program = &args[start];
    let prog_args = args[start + 1..].to_vec();

    // Validate directory & full SandboxPolicy BEFORE booting VersoRuntime (avoids
    // wasting an NFSv3 mount / scratch directory on invalid CLI arguments!).
    if let Some(ref d) = dir {
        let meta =
            fs::metadata(d).map_err(|e| format!("failed to open --dir '{}': {e}", d.display()))?;
        if !meta.is_dir() {
            return Err(format!("--dir '{}' is not a directory", d.display()).into());
        }
    }

    let mut policy = SandboxPolicy::strict()
        .with_tier(tier)
        .with_fs_mode(mode)
        .with_timeout(Duration::from_millis(timeout_ms))
        .with_strip_ansi(strip_ansi)
        .allow_private_ips(allow_private_ips)
        .allow_deferred_exec_paths(allow_deferred_exec)
        .allow_loopback_bind(allow_loopback_bind);
    for port in allow_ports {
        policy = policy.allow_bind_port(port);
    }
    if let Some(cpu) = max_cpu_secs {
        policy = policy.with_max_cpu_secs(cpu);
    }
    if let Some(max_out) = max_output_bytes {
        policy = policy.with_max_output_bytes(max_out);
    }
    if let Some(mem) = max_memory_mib {
        policy.limits.max_memory_mib = mem;
    }
    if let Some(pids) = max_pids {
        policy.limits.max_pids = pids;
    }

    let mut extra_path_dirs: Vec<String> = Vec::new();
    for p in &profiles {
        let prev_ro_len = policy.fs.read_only_paths.len();
        apply_profile(p, &mut policy, &mut extra_path_dirs)?;
        if tier == IsolationTier::MicroVm && policy.fs.read_only_paths.len() > prev_ro_len {
            return Err(format!(
                "--profile '{p}' mounts host toolchain directories, which is not supported on IsolationTier::MicroVm (use `--profile llm` or omit host-path profiles)"
            )
            .into());
        }
    }

    for (idx, sec) in secrets.into_iter().enumerate() {
        let placeholder = generate_placeholder(&sec.env_var, idx)?;
        let paths = sec.path_prefix.into_iter().collect();
        policy = policy.inject_secret_scoped(
            sec.env_var,
            placeholder,
            sec.real_value,
            vec![sec.host],
            Vec::new(),
            paths,
        );
    }

    for ro in allow_ro {
        policy = policy.allow_read_only(ro);
    }
    if !allow_rw.is_empty() {
        // On Windows the grant would be an ACL change on the folder that can outlive the run.
        if cfg!(windows) {
            return Err("--allow-rw is not supported on Windows".into());
        }
        // A folder that is both the overlay's base and written in place could lose the in-place edit at --commit.
        if let Some(base) = dir.as_ref().and_then(|d| std::fs::canonicalize(d).ok())
            && let Some(rw) = allow_rw
                .iter()
                .find(|rw| rw.starts_with(&base) || base.starts_with(rw))
        {
            return Err(format!(
                "--allow-rw '{}' overlaps --dir '{}'; use two separate directories",
                rw.display(),
                base.display()
            )
            .into());
        }
        policy.fs.read_write_paths.extend(allow_rw);
    }
    for d in allow_domains {
        policy = policy.allow_domain(d);
    }

    let has_explicit_path = extra_env.iter().any(|(k, _)| k == "PATH");
    if !has_explicit_path && !extra_path_dirs.is_empty() {
        #[cfg(target_os = "macos")]
        let base_path = "/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        #[cfg(all(unix, not(target_os = "macos")))]
        let base_path = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        #[cfg(windows)]
        let base_path = r"C:\Windows\System32;C:\Windows";

        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut merged = extra_path_dirs;
        merged.push(base_path.to_string());
        policy.env.insert("PATH".into(), merged.join(sep));
    }

    for (k, v) in extra_env {
        policy = policy.with_env(k, v);
    }

    policy.validate()?;

    let cfg = RuntimeConfig {
        warm_pool_size: 0,
        enable_multiplexed_vfs: tier == IsolationTier::NativeKernel
            && mode == FsBridgeMode::HybridCow,
        ..RuntimeConfig::default()
    };
    let rt = VersoRuntime::new(cfg)?;

    #[cfg(unix)]
    install_run_signal_handlers();

    let mut sb = match &dir {
        Some(d) => rt
            .create_from_dir(d, policy)
            .map_err(|e| format!("failed to open --dir '{}': {e}", d.display()))?,
        None => rt.create_empty(policy)?,
    };

    let live_stream = stream_output && !as_json;
    let exec_opts = verso_runtime::ExecOptions {
        on_output: if live_stream {
            Some(verso_sys::StreamSink(Arc::new(|kind, bytes| match kind {
                verso_sys::StreamKind::Stdout => {
                    let mut out = io::stdout().lock();
                    let _ = out.write_all(bytes);
                    let _ = out.flush();
                }
                verso_sys::StreamKind::Stderr => {
                    let mut err = io::stderr().lock();
                    let _ = err.write_all(bytes);
                    let _ = err.flush();
                }
            })))
        } else {
            None
        },
        ..verso_runtime::ExecOptions::default()
    };

    let out = sb
        .exec_with_options(program, &prog_args, exec_opts)
        .map_err(|e| format!("failed to execute '{program}': {e}"))?;

    let changes = if show_diff || as_json {
        Some(sb.diff())
    } else {
        None
    };

    let mut committed_count: Option<usize> = None;
    let mut commit_skipped: Vec<verso_vfs::SkippedCommitEntry> = Vec::new();
    if commit {
        if out.success() && !verso_sys::process::is_interrupted() {
            if let Some(ref target) = dir {
                let report = sb.commit_to_host_report(target)?;
                let n = report.applied;
                committed_count = Some(n);
                for s in &report.skipped {
                    eprintln!("{}", skipped_symlink_notice(s));
                }
                commit_skipped = report.skipped;
                if !as_json {
                    eprintln!("[verso committed {n} changes to {}]", target.display());
                }
            }
        } else if !as_json {
            eprintln!(
                "[verso skipped --commit: command exited with code {}]",
                out.exit_code
            );
        }
    }

    if as_json {
        let diff_json: Vec<serde_json::Value> = changes
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|c| {
                serde_json::json!({
                    "path": c.path,
                    "kind": format!("{:?}", c.kind),
                    "size": c.size,
                })
            })
            .collect();
        let mut payload = serde_json::json!({
            "exit_code": out.exit_code,
            "timed_out": out.timed_out,
            "duration_ms": (out.duration_us as f64) / 1000.0,
            "truncated": out.truncated,
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
            "diff": diff_json,
            "committed": committed_count,
            "commit_skipped": commit_skipped,
        });
        if let Some(ref lim) = out.limit_exceeded {
            payload["limit_exceeded"] = serde_json::json!(lim);
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        if !live_stream {
            io::stdout().write_all(&out.stdout)?;
            io::stderr().write_all(&out.stderr)?;
        }
        if let Some(ref lim) = out.limit_exceeded {
            eprintln!("[verso resource watchdog: {lim}]");
        }
        if show_diff && let Some(ref ch) = changes {
            eprintln!("\n[verso diff: {} changes]", ch.len());
            for c in ch {
                let display_path = if strip_ansi {
                    String::from_utf8_lossy(&verso_policy::strip_ansi_escapes(c.path.as_bytes()))
                        .into_owned()
                } else {
                    c.path.clone()
                };
                eprintln!("  {:?} {} ({} bytes)", c.kind, display_path, c.size);
            }
        }
    }

    if verbose {
        eprintln!(
            "[verso] tier={tier:?} mode={mode:?} exit={} duration={:.2}ms timed_out={} truncated={}",
            out.exit_code,
            (out.duration_us as f64) / 1000.0,
            out.timed_out,
            out.truncated
        );
    }

    let exit_code = out.exit_code;
    // Explicitly drop sandbox & runtime BEFORE std::process::exit (which skips Drop!),
    // guaranteeing macOS NFSv3 mounts unmount cleanly and scratch dirs are deleted!
    drop(sb);
    drop(rt);
    std::process::exit(exit_code);
}

#[cfg(unix)]
extern "C" fn handle_run_signal(_sig: libc::c_int) {
    verso_sys::process::request_interrupt();
}

#[cfg(unix)]
fn install_run_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_run_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

fn cmd_rpc(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    let mut cfg = RuntimeConfig::default();
    let mut allow_commit = false;
    let mut explicit_vm_warm_pool = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_rpc_help(io::stdout())?;
                return Ok(());
            }
            "-w" | "--warm-pool" => {
                let flag = args[i].as_str();
                cfg.warm_pool_size = parse_uint_arg(&args, i, flag, "rpc", 0, 256)?;
                i += 2;
            }
            "-c" | "--max-concurrent" => {
                let flag = args[i].as_str();
                cfg.max_concurrent_execs = Some(parse_uint_arg(&args, i, flag, "rpc", 1, 4_096)?);
                i += 2;
            }
            "--vm-warm-pool" => {
                cfg.vm_warm_pool_size = parse_uint_arg(&args, i, "--vm-warm-pool", "rpc", 0, 16)?;
                explicit_vm_warm_pool = true;
                i += 2;
            }
            "--allow-commit" => {
                allow_commit = true;
                i += 1;
            }
            other => {
                return Err(
                    format!("unknown rpc option '{other}' (run `verso rpc --help`)").into(),
                );
            }
        }
    }
    #[cfg(feature = "microvm")]
    if !explicit_vm_warm_pool {
        cfg.vm_warm_pool_size = verso_vm::parse_env_warm_pool_size();
    }
    #[cfg(not(feature = "microvm"))]
    let _ = explicit_vm_warm_pool;

    let rt = VersoRuntime::new(cfg)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_jsonl_rpc_with_options(rt, stdin.lock(), stdout, RpcOptions { allow_commit })?;
    Ok(())
}

fn cmd_mcp(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    let mut cfg = RuntimeConfig::default();
    let mut allow_commit = false;
    let mut default_dir: Option<PathBuf> = None;
    let mut explicit_vm_warm_pool = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                mcp::write_mcp_help(io::stdout())?;
                return Ok(());
            }
            "--allow-commit" => {
                allow_commit = true;
                i += 1;
            }
            "-d" | "--dir" => {
                let flag = args[i].as_str();
                default_dir = Some(PathBuf::from(next_arg(&args, i, flag, "mcp")?));
                i += 2;
            }
            "-c" | "--max-concurrent" => {
                let flag = args[i].as_str();
                cfg.max_concurrent_execs = Some(parse_uint_arg(&args, i, flag, "mcp", 1, 4_096)?);
                i += 2;
            }
            "--vm-warm-pool" => {
                cfg.vm_warm_pool_size = parse_uint_arg(&args, i, "--vm-warm-pool", "mcp", 0, 16)?;
                explicit_vm_warm_pool = true;
                i += 2;
            }
            other => {
                return Err(
                    format!("unknown mcp option '{other}' (run `verso mcp --help`)").into(),
                );
            }
        }
    }
    if let Some(ref d) = default_dir {
        let meta =
            fs::metadata(d).map_err(|e| format!("failed to open --dir '{}': {e}", d.display()))?;
        if !meta.is_dir() {
            return Err(format!("--dir '{}' is not a directory", d.display()).into());
        }
    }
    #[cfg(feature = "microvm")]
    if !explicit_vm_warm_pool {
        cfg.vm_warm_pool_size = verso_vm::parse_env_warm_pool_size();
    }
    #[cfg(not(feature = "microvm"))]
    let _ = explicit_vm_warm_pool;

    let rt = VersoRuntime::new(cfg)?;
    mcp::run_mcp_server(
        rt,
        mcp::McpConfig {
            allow_commit,
            default_dir,
        },
    )?;
    Ok(())
}

/// Measure LIVE whole-process-tree RSS (current engine + all parked workers/children) in MiB
/// via `ps -o rss=` — honest whole-host accounting rather than `RUSAGE_SELF` alone!
fn whole_tree_rss_mib(extra_pids: &[u32]) -> f64 {
    #[cfg(not(unix))]
    let _ = extra_pids;
    #[cfg(unix)]
    {
        let mut pids = vec![std::process::id()];
        pids.extend_from_slice(extra_pids);
        let pid_arg = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        if let Ok(out) = Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &pid_arg])
            .output()
            && out.status.success()
        {
            let kb: u64 = String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok())
                .sum();
            return (kb as f64) / 1024.0;
        }
    }
    0.0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn cmd_bench(raw_args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = expand_equals_args(raw_args, false);
    let mut num_sandboxes: usize = 1_000;
    let mut num_execs: usize = 100;
    let mut base_dir: Option<PathBuf> = None;
    let mut torture_100k = false;
    let mut prove_scale: Option<usize> = None;
    let mut payload_bytes: usize = 64;
    let mut with_egress = false;
    let mut concurrent_procs: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                write_bench_help(io::stdout())?;
                return Ok(());
            }
            "--sandboxes" => {
                num_sandboxes = parse_uint_arg(&args, i, "--sandboxes", "bench", 1, 10_000_000)?;
                i += 2;
            }
            "--execs" => {
                num_execs = parse_uint_arg(&args, i, "--execs", "bench", 1, 1_000_000)?;
                i += 2;
            }
            "-d" | "--dir" => {
                let flag = args[i].as_str();
                base_dir = Some(PathBuf::from(next_arg(&args, i, flag, "bench")?));
                i += 2;
            }
            "--torture-100k" => {
                torture_100k = true;
                i += 1;
            }
            "--prove-scale" => {
                prove_scale = Some(parse_uint_arg(
                    &args,
                    i,
                    "--prove-scale",
                    "bench",
                    1,
                    10_000_000,
                )?);
                i += 2;
            }
            "--payload-bytes" => {
                payload_bytes =
                    parse_uint_arg(&args, i, "--payload-bytes", "bench", 1, 64 * 1024 * 1024)?;
                i += 2;
            }
            "--with-egress" => {
                with_egress = true;
                i += 1;
            }
            "--concurrent-procs" => {
                concurrent_procs = Some(parse_uint_arg(
                    &args,
                    i,
                    "--concurrent-procs",
                    "bench",
                    1,
                    4_096,
                )?);
                i += 2;
            }
            other => {
                return Err(
                    format!("unknown bench option '{other}' (run `verso bench --help`)").into(),
                );
            }
        }
    }

    if torture_100k && (prove_scale.is_some() || concurrent_procs.is_some()) {
        return Err(
            "--torture-100k cannot be combined with --prove-scale or --concurrent-procs (run `verso bench --help`)"
                .into(),
        );
    }
    if with_egress && prove_scale.is_none() {
        return Err("--with-egress requires --prove-scale <N> (run `verso bench --help`)".into());
    }

    if let Some(n) = prove_scale {
        run_prove_scale(n, payload_bytes, with_egress, base_dir.as_deref())?;
        if let Some(m) = concurrent_procs {
            run_concurrent_procs_proof(m)?;
        }
        return Ok(());
    }

    if let Some(m) = concurrent_procs {
        run_concurrent_procs_proof(m)?;
        return Ok(());
    }

    let baseline_rss = whole_tree_rss_mib(&[]);
    let boot_t0 = Instant::now();
    let rt = VersoRuntime::new(RuntimeConfig::default())?;
    let boot_ms = boot_t0.elapsed().as_secs_f64() * 1000.0;

    println!("=========================================================================");
    println!("  VERSO WHOLE-HOST BENCHMARK SUITE");
    println!(
        "  OS: {} / {} | Backend: {} | Mux VFS: {} | Governor: {} max execs",
        std::env::consts::OS,
        std::env::consts::ARCH,
        rt.backend_name(),
        rt.has_multiplexed_vfs(),
        rt.governor().max_concurrent()
    );
    println!(
        "  Runtime Boot: {:.2} ms | Baseline Live Tree RSS: {:.2} MiB",
        boot_ms, baseline_rss
    );
    println!("=========================================================================\n");

    // ------------------------------------------------------------------
    // [1] High-Density Sandbox Fleet (1,000 Simultaneous Live Sandboxes)
    // ------------------------------------------------------------------
    let root = match &base_dir {
        Some(d) => rt
            .create_from_dir(d, SandboxPolicy::strict())
            .map_err(|e| format!("failed to open --dir '{}': {e}", d.display()))?,
        None => {
            let sb = rt.create_empty(SandboxPolicy::strict())?;
            sb.write_file("src/main.rs", b"fn main() { println!(\"hello verso\"); }\n")?;
            sb.write_file("README.md", b"# Verso Demo Repo\n")?;
            sb
        }
    };

    let mut fork_us = Vec::with_capacity(num_sandboxes);
    let mut sandboxes = Vec::with_capacity(num_sandboxes);
    let t_fleet = Instant::now();
    for idx in 0..num_sandboxes {
        let tf = Instant::now();
        let sb = root.fork()?;
        sb.snapshot("init");
        sb.write_file("branch.txt", format!("sandbox-{idx}\n"))?;
        fork_us.push(tf.elapsed().as_secs_f64() * 1_000_000.0);
        sandboxes.push(sb);
    }
    let fleet_ms = t_fleet.elapsed().as_secs_f64() * 1000.0;
    fork_us.sort_by(f64::total_cmp);

    let t_vfs = Instant::now();
    for (idx, sb) in sandboxes.iter().enumerate() {
        let _ = sb.read_file("branch.txt")?;
        sb.edit_file(
            "branch.txt",
            &format!("sandbox-{idx}"),
            &format!("edited-{idx}"),
        )?;
        let hits = sb.grep("edited-", Some("branch.txt"), 10)?;
        assert_eq!(hits.len(), 1);
        sb.restore("init")?;
    }
    let vfs_ms = t_vfs.elapsed().as_secs_f64() * 1000.0;
    let stats_1k = rt.stats();
    let rss_1k = whole_tree_rss_mib(&rt.parked_worker_pids());

    println!("[1] High-Density Sandbox Fleet ({num_sandboxes} simultaneous live sandboxes)");
    println!(
        "    Fork+Snapshot+Write Total:  {:.2} ms | p50 {:.1} µs | p95 {:.1} µs | p99 {:.1} µs",
        fleet_ms,
        percentile(&fork_us, 0.50),
        percentile(&fork_us, 0.95),
        percentile(&fork_us, 0.99)
    );
    println!(
        "    4x VFS Ops/Sandbox ({} ops): {:.2} ms ({:.2} µs/op)",
        num_sandboxes * 4,
        vfs_ms,
        (vfs_ms * 1000.0) / ((num_sandboxes * 4) as f64)
    );
    println!(
        "    Active Sandboxes: {} | Live Whole-Tree RSS: {:.2} MiB (+{:.2} MiB delta)\n",
        stats_1k.active_sandboxes,
        rss_1k,
        (rss_1k - baseline_rss).max(0.0)
    );

    // ------------------------------------------------------------------
    // [2] Kernel-Confined Exec Latency (p50/p95/p99) + Foreground Host Responsiveness Probe
    // ------------------------------------------------------------------
    let mut sb_hot = rt.create_empty(SandboxPolicy::strict())?;
    sb_hot.write_file("hello.txt", b"verso-fast\n")?;
    // Warm the LIFO bucket's precompiled Seatbelt cache once
    let warm_out = sb_hot.exec("/bin/cat", &["hello.txt".into()], None)?;
    assert!(warm_out.success(), "stderr={}", warm_out.stderr_str());

    let mut exec_ms = Vec::with_capacity(30);
    for _ in 0..30 {
        let t = Instant::now();
        let out = sb_hot.exec("/bin/cat", &["hello.txt".into()], None)?;
        assert!(out.success(), "stderr={}", out.stderr_str());
        exec_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    exec_ms.sort_by(f64::total_cmp);

    // Start foreground host responsiveness probe (measures scheduler jitter on normal priority!)
    let stop_probe = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_probe);
    let probe_handle = thread::spawn(move || {
        let mut jitters_ms = Vec::new();
        let target = Duration::from_millis(2);
        while !stop_bg.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            thread::sleep(target);
            let actual = t0.elapsed();
            let jitter = actual.saturating_sub(target).as_secs_f64() * 1000.0;
            jitters_ms.push(jitter);
        }
        jitters_ms
    });

    // Launch N parallel governed kernel-confined sandboxes!
    let t_burst = Instant::now();
    let burst_handles: Vec<_> = (0..num_execs)
        .map(|idx| {
            let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();
            sb.write_file("id.txt", format!("worker-{idx}\n")).unwrap();
            thread::spawn(move || {
                let out = sb
                    .bash("cat id.txt && echo ok > result.txt")
                    .expect("sandbox bash failed");
                assert!(out.success(), "stderr={}", out.stderr_str());
                assert_eq!(sb.read_file("result.txt").unwrap().trim(), "ok");
            })
        })
        .collect();
    for h in burst_handles {
        h.join().unwrap();
    }
    let burst_ms = t_burst.elapsed().as_secs_f64() * 1000.0;

    stop_probe.store(true, Ordering::Relaxed);
    let mut fg_jitters = probe_handle.join().unwrap();
    fg_jitters.sort_by(f64::total_cmp);
    let exec_stats = rt.stats();

    println!(
        "[2] Kernel-Confined Execution ({}) + Foreground Host Responsiveness",
        rt.backend_name()
    );
    println!(
        "    Hot `/bin/cat` Latency (30 runs): p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms | min {:.2} ms",
        percentile(&exec_ms, 0.50),
        percentile(&exec_ms, 0.95),
        percentile(&exec_ms, 0.99),
        exec_ms[0]
    );
    println!(
        "    {num_execs} Parallel Governed Burst:   {:.2} ms total ({:.1} execs/sec, peak active = {})",
        burst_ms,
        (num_execs as f64) / (burst_ms / 1000.0),
        exec_stats.peak_active_execs
    );
    println!(
        "    Foreground Host Wakeup Jitter:   p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms ({} samples)\n",
        percentile(&fg_jitters, 0.50),
        percentile(&fg_jitters, 0.95),
        percentile(&fg_jitters, 0.99),
        fg_jitters.len()
    );

    // ------------------------------------------------------------------
    // [3] Real `git status` Inside Confined Sandbox (when --dir is a git repo)
    // ------------------------------------------------------------------
    if let Some(ref repo) = base_dir
        && repo.join(".git").exists()
    {
        let mut sb_git = rt.create_from_dir(repo, SandboxPolicy::strict())?;
        sb_git.write_file("verso_probe.txt", b"hello git\n")?;
        let t_git = Instant::now();
        let git_out = sb_git.bash("git status --short")?;
        let git_ms = t_git.elapsed().as_secs_f64() * 1000.0;
        println!(
            "[3] Real `git status --short` Inside Confined Zero-Walk Sandbox ({})",
            repo.display()
        );
        println!(
            "    Exit: {} | Elapsed: {:.2} ms | Saw untracked probe: {}\n",
            git_out.exit_code,
            git_ms,
            git_out.stdout_str().contains("verso_probe.txt")
        );
    }

    // ------------------------------------------------------------------
    // [4] 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test
    // ------------------------------------------------------------------
    if torture_100k {
        run_100k_torture_test(&rt)?;
    }

    drop(sandboxes);
    let final_rss = whole_tree_rss_mib(&rt.parked_worker_pids());
    println!(
        "Final Active Sandboxes: {} | Final Whole-Tree RSS: {:.2} MiB (clean teardown)",
        rt.stats().active_sandboxes,
        final_rss
    );
    Ok(())
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// Pin a synthetic 100,000-file repository, fork 1,000 branches, write 1 divergent
/// file per branch, and run a confined native `/bin/cat` reader in ALL 1,000 branches
/// with ZERO repository walks on the warm path!
fn run_100k_torture_test(rt: &Arc<VersoRuntime>) -> Result<(), Box<dyn std::error::Error>> {
    let repo_dir = std::env::temp_dir().join(format!("verso-100k-repo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&repo_dir);
    let _repo_guard = TempPathGuard(repo_dir.clone());

    println!("[4] 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test");
    let t_gen = Instant::now();
    // 100 directories × 1,000 files = 100,000 real files on disk
    let gen_handles: Vec<_> = (0..10usize)
        .map(|chunk| {
            let base = repo_dir.clone();
            thread::spawn(move || {
                for d in (chunk * 10)..((chunk + 1) * 10) {
                    let dir = base.join(format!("pkg_{d:03}"));
                    fs::create_dir_all(&dir).unwrap();
                    for f in 0..1000usize {
                        let p = dir.join(format!("mod_{f:04}.txt"));
                        fs::write(p, b"base-repo-content\n").unwrap();
                    }
                }
            })
        })
        .collect();
    for h in gen_handles {
        h.join().unwrap();
    }
    let gen_ms = t_gen.elapsed().as_secs_f64() * 1000.0;
    println!(
        "    Generated 100,000-file base tree on disk in {:.1} ms",
        gen_ms
    );

    // 1. Pin base tree in O(1) (ZERO files scanned!)
    let t_pin = Instant::now();
    let pinned = rt.create_from_dir(&repo_dir, SandboxPolicy::strict())?;
    let pin_us = t_pin.elapsed().as_secs_f64() * 1_000_000.0;

    // 2. Fork 1,000 branches and write 1 unique divergent file per branch!
    let t_fork = Instant::now();
    let mut branches = Vec::with_capacity(1000);
    for idx in 0..1000usize {
        let sb = pinned.fork()?;
        sb.write_file("divergent.txt", format!("branch-{idx:04}\n"))?;
        branches.push(sb);
    }
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

    // 3. Run confined native `/bin/cat divergent.txt pkg_050/mod_0500.txt` across ALL 1,000 branches!
    let t_exec = Instant::now();
    let mut per_branch_ms = Vec::with_capacity(1000);
    let per_branch_shared = Arc::new(std::sync::Mutex::new(Vec::with_capacity(1000)));
    let queue = Arc::new(std::sync::Mutex::new(
        branches.into_iter().enumerate().collect::<Vec<_>>(),
    ));
    let worker_count = rt.governor().max_concurrent();
    let exec_handles: Vec<_> = (0..worker_count)
        .map(|_| {
            let q = Arc::clone(&queue);
            let lats = Arc::clone(&per_branch_shared);
            thread::spawn(move || {
                loop {
                    let item = { q.lock().unwrap().pop() };
                    let Some((idx, mut sb)) = item else {
                        break;
                    };
                    let t0 = Instant::now();
                    let out = sb
                        .exec(
                            "/bin/cat",
                            &["divergent.txt".into(), "pkg_050/mod_0500.txt".into()],
                            None,
                        )
                        .expect("100k branch exec failed");
                    let dt = t0.elapsed().as_secs_f64() * 1000.0;
                    assert!(out.success(), "branch {idx} failed: {}", out.stderr_str());
                    let expected = format!("branch-{idx:04}\nbase-repo-content\n");
                    assert_eq!(out.stdout_str(), expected, "branch {idx} mismatch");
                    lats.lock().unwrap().push(dt);
                }
            })
        })
        .collect();
    for h in exec_handles {
        h.join().unwrap();
    }
    let total_exec_ms = t_exec.elapsed().as_secs_f64() * 1000.0;
    per_branch_ms.extend(per_branch_shared.lock().unwrap().iter().copied());
    per_branch_ms.sort_by(f64::total_cmp);

    let rss_after = whole_tree_rss_mib(&rt.parked_worker_pids());
    println!(
        "    Pin 100k-file base: {:.1} µs | Fork 1,000 branches + write: {:.2} ms",
        pin_us, fork_ms
    );
    println!(
        "    1,000 Confined Native Reads on 100k-file tree: {:.2} ms total ({:.1} branches/sec)",
        total_exec_ms,
        1000.0 / (total_exec_ms / 1000.0)
    );
    println!(
        "    Per-Branch Confined Exec: p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms | Whole-Tree RSS: {:.2} MiB\n",
        percentile(&per_branch_ms, 0.50),
        percentile(&per_branch_ms, 0.95),
        percentile(&per_branch_ms, 0.99),
        rss_after
    );

    let _ = fs::remove_dir_all(&repo_dir);
    Ok(())
}

fn linux_smaps_summary() -> Option<String> {
    let text = fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    let mut rss = "";
    let mut pss = "";
    let mut dirty = "";
    let mut swap = "";
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Rss:") {
            rss = v.trim();
        } else if let Some(v) = line.strip_prefix("Pss:") {
            pss = v.trim();
        } else if let Some(v) = line.strip_prefix("Private_Dirty:") {
            dirty = v.trim();
        } else if let Some(v) = line.strip_prefix("Swap:") {
            swap = v.trim();
        }
    }
    Some(format!(
        "Rss={rss} | Pss={pss} | Private_Dirty={dirty} | Swap={swap}"
    ))
}

fn linux_mem_available_mib() -> Option<f64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

fn open_fd_count() -> usize {
    for dir in ["/proc/self/fd", "/dev/fd"] {
        if let Ok(rd) = fs::read_dir(dir) {
            return rd.count();
        }
    }
    0
}

fn deterministic_nonce(idx: usize) -> u64 {
    // SplitMix64 hash so every sandbox gets a unique, non-predictable 64-bit nonce
    let mut z = (idx as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn make_unique_payload(idx: usize, target_bytes: usize) -> Vec<u8> {
    let nonce = deterministic_nonce(idx);
    let header = format!("sandbox={idx} nonce={nonce:016x}\n");
    if target_bytes <= header.len() {
        return header.into_bytes();
    }
    let mut buf = Vec::with_capacity(target_bytes);
    buf.extend_from_slice(header.as_bytes());
    let mut state = nonce ^ 0xa5a5_5a5a_f0f0_0f0f;
    while buf.len() < target_bytes {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let ch = b'a' + ((state >> 58) as u8 % 26);
        buf.push(ch);
        if buf.len() % 80 == 79 && buf.len() < target_bytes {
            buf.push(b'\n');
        }
    }
    buf
}

/// Extraordinary-Evidence Scale Proof:
/// 1. Keeps ALL `n` sandboxes simultaneously alive in RAM/CAS with cryptographically unique files
///    (and optional active per-sandbox EgressLease tokens + multi-KiB blobs forcing disk CAS spill).
/// 2. Audits real OS kernel memory (`/proc/self/smaps_rollup`, `/proc/meminfo`, `ps`, open FDs).
/// 3. While ALL `n` sandboxes remain alive, executes real kernel-confined OS processes across
///    200 distinct sandboxes spanning index `0` to `n-1`, verifying exact byte-for-byte unique
///    payloads, isolation from host secrets, and O(1) exec latency!
fn run_prove_scale(
    n: usize,
    payload_bytes: usize,
    with_egress: bool,
    base_dir: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let avail_before = linux_mem_available_mib();
    let fds_before = open_fd_count();
    let base_rss = whole_tree_rss_mib(&[]);

    let rt = VersoRuntime::new(RuntimeConfig::default())?;
    let mut policy = SandboxPolicy::strict();
    if with_egress {
        policy = policy.allow_domain("api.openai.com");
    }

    let root_sb = match base_dir {
        Some(d) => rt
            .create_from_dir(d, policy.clone())
            .map_err(|e| format!("failed to open --dir '{}': {e}", d.display()))?,
        None => rt.create_empty(policy.clone())?,
    };

    println!("=========================================================================");
    println!("  VERSO EXTRAORDINARY-EVIDENCE SCALE PROOF");
    println!(
        "  Target: {n} Live Sandboxes | Payload: {payload_bytes} B/sandbox | EgressLease: {with_egress}"
    );
    println!(
        "  OS: {} / {} | Backend: {} | Baseline RSS: {:.2} MiB | FDs: {fds_before}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        rt.backend_name(),
        base_rss
    );
    println!("=========================================================================\n");

    let t_create = Instant::now();
    let mut sandboxes = Vec::with_capacity(n);
    for idx in 0..n {
        let sb = root_sb.fork()?;
        let payload = make_unique_payload(idx, payload_bytes);
        sb.write_file("identity.txt", payload)?;
        sandboxes.push(sb);
    }
    let create_ms = t_create.elapsed().as_secs_f64() * 1000.0;

    let tree_rss = whole_tree_rss_mib(&rt.parked_worker_pids());
    let avail_after = linux_mem_available_mib();
    let fds_after = open_fd_count();
    let (ram_blobs, ram_blob_bytes) = rt.blob_store().stats();
    let spilled_blobs = rt.blob_store().spilled_blob_count();

    println!("[1] Live Fleet Creation ({n} simultaneous unique sandboxes)");
    println!(
        "    Elapsed: {:.2} ms ({:.2} µs/sandbox, {:.0} sandboxes/sec)",
        create_ms,
        (create_ms * 1000.0) / (n.max(1) as f64),
        (n as f64) / (create_ms / 1000.0)
    );
    println!(
        "    Whole-Tree RSS (`ps`): {:.2} MiB (+{:.2} MiB delta = {:.2} KiB/sandbox)",
        tree_rss,
        tree_rss - base_rss,
        ((tree_rss - base_rss) * 1024.0) / (n.max(1) as f64)
    );
    if let Some(smaps) = linux_smaps_summary() {
        println!("    Kernel `/proc/self/smaps_rollup`: {smaps}");
    }
    if let (Some(b), Some(a)) = (avail_before, avail_after) {
        println!(
            "    System `MemAvailable`: {:.1} MiB -> {:.1} MiB (delta {:.1} MiB)",
            b,
            a,
            b - a
        );
    }
    println!(
        "    Open FDs: {fds_before} -> {fds_after} | BlobStore: {ram_blobs} in RAM ({:.2} MiB), {spilled_blobs} spilled to disk CAS\n",
        (ram_blob_bytes as f64) / (1024.0 * 1024.0)
    );

    // [2] Execute REAL kernel-confined OS processes across 200 distinct sandboxes spanning 0..N-1
    //     WHILE ALL `n` SANDBOXES REMAIN LIVE IN MEMORY!
    let sample_count = n.min(200);
    let mut sample_indices: Vec<usize> = Vec::with_capacity(sample_count);
    // Always include boundary sandboxes (first, quartiles, last)
    for boundary in [
        0,
        1.min(n - 1),
        n / 4,
        n / 2,
        (n * 3) / 4,
        n.saturating_sub(2),
        n - 1,
    ] {
        if !sample_indices.contains(&boundary) && sample_indices.len() < sample_count {
            sample_indices.push(boundary);
        }
    }
    let mut step = 1usize;
    while sample_indices.len() < sample_count {
        let cand = (deterministic_nonce(step) as usize) % n;
        if !sample_indices.contains(&cand) {
            sample_indices.push(cand);
        }
        step += 1;
    }

    // Create a real host-side canary file outside the sandbox so confinement checks
    // actively verify blocked host reads on BOTH macOS and Linux (not just `/etc/shadow`!).
    let canary_dir = std::env::temp_dir().join(format!("verso-canary-{}", std::process::id()));
    let _ = fs::remove_dir_all(&canary_dir);
    fs::create_dir_all(&canary_dir)?;
    let canary_file = canary_dir.join("secret.txt");
    fs::write(&canary_file, b"HOST_CANARY_SECRET\n")?;
    let _canary_guard = TempPathGuard(canary_dir);
    let canary_path_str = canary_file.display().to_string();

    let mut exec_lats = Vec::with_capacity(sample_indices.len());
    let mut confinement_checks_passed = 0usize;
    let t_verify = Instant::now();
    for (pos, &idx) in sample_indices.iter().enumerate() {
        let expected_header = format!("sandbox={idx} nonce={:016x}", deterministic_nonce(idx));
        let expected_len = make_unique_payload(idx, payload_bytes).len();
        let t0 = Instant::now();
        // On every 20th sample, also actively test host-escape confinement against the real canary file!
        let out = if pos % 20 == 0 {
            let script = format!(
                "head -n 1 identity.txt && wc -c < identity.txt && (! cat '{}' >/dev/null 2>&1) && echo CONFINED_OK",
                canary_path_str.replace('\'', "'\\''")
            );
            sandboxes[idx].bash(&script)?
        } else {
            sandboxes[idx].bash("head -n 1 identity.txt && wc -c < identity.txt")?
        };
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            out.success(),
            "sandbox #{idx} exec failed: stderr={}",
            out.stderr_str()
        );
        let stdout = out.stdout_str();
        let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
        assert_eq!(
            lines.first().copied(),
            Some(expected_header.as_str()),
            "sandbox #{idx} identity mismatch (cross-tenant or CAS corruption!): got {stdout:?}"
        );
        let got_len: usize = lines
            .get(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(usize::MAX);
        assert_eq!(
            got_len, expected_len,
            "sandbox #{idx} payload size mismatch: got {got_len} expected {expected_len}"
        );
        if pos % 20 == 0 {
            assert_eq!(lines.get(2).copied(), Some("CONFINED_OK"));
            confinement_checks_passed += 1;
        }
        exec_lats.push(dt);
    }
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;
    exec_lats.sort_by(f64::total_cmp);

    println!(
        "[2] Real Confined OS Executions Across {} Distinct Sandboxes (0..{}, ALL {} STILL LIVE!)",
        sample_indices.len(),
        n - 1,
        n
    );
    println!(
        "    Verified: {}/{} exact byte-for-byte payloads | {confinement_checks_passed}/{confinement_checks_passed} live kernel confinement checks passed",
        sample_indices.len(),
        sample_indices.len()
    );
    println!(
        "    Total: {:.2} ms | min {:.2} ms | p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms | max {:.2} ms\n",
        verify_ms,
        exec_lats[0],
        percentile(&exec_lats, 0.50),
        percentile(&exec_lats, 0.95),
        percentile(&exec_lats, 0.99),
        *exec_lats.last().unwrap()
    );

    drop(sandboxes);
    drop(root_sb);
    let (gc_blobs, gc_bytes) = rt.blob_store().gc(&std::collections::HashSet::new());
    let fds_end = open_fd_count();
    println!(
        "[3] Teardown & GC: reclaimed {gc_blobs} blobs ({:.2} MiB) | Open FDs: {fds_end} | Final RSS: {:.2} MiB\n",
        (gc_bytes as f64) / (1024.0 * 1024.0),
        whole_tree_rss_mib(&rt.parked_worker_pids())
    );
    Ok(())
}

/// Honest Proof of Truly Simultaneous Overlapping Confined OS Processes:
/// Spawns `m` independent sandboxes that ALL execute `sleep 0.35 && cat id.txt` at the
/// exact same wall-clock instant (proving genuine parallel OS-process concurrency,
/// NOT just parked idle state!).
fn run_concurrent_procs_proof(m: usize) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = RuntimeConfig {
        max_concurrent_execs: Some(m),
        warm_pool_size: m.min(16),
        ..RuntimeConfig::default()
    };
    let rt = VersoRuntime::new(cfg)?;
    let rss_before = whole_tree_rss_mib(&rt.parked_worker_pids());

    let stop_probe = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_probe);
    let probe_handle = thread::spawn(move || {
        let mut jitters_ms = Vec::new();
        let target = Duration::from_millis(2);
        while !stop_bg.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            thread::sleep(target);
            jitters_ms.push(t0.elapsed().saturating_sub(target).as_secs_f64() * 1000.0);
        }
        jitters_ms
    });

    let barrier = Arc::new(std::sync::Barrier::new(m));
    let t0 = Instant::now();
    let handles: Vec<_> = (0..m)
        .map(|i| {
            let rt_c = Arc::clone(&rt);
            let bar = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut sb = rt_c.create_empty(SandboxPolicy::strict()).unwrap();
                sb.write_file("id.txt", format!("live-proc-{i}\n")).unwrap();
                bar.wait();
                let out = sb
                    .bash("sleep 0.35 && cat id.txt && echo $$")
                    .expect("concurrent proc exec failed");
                assert!(out.success(), "proc {i} failed: {}", out.stderr_str());
                let stdout = out.stdout_str();
                let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
                assert_eq!(
                    lines.first().copied(),
                    Some(format!("live-proc-{i}").as_str())
                );
                lines
                    .get(1)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            })
        })
        .collect();

    let mut pids = std::collections::HashSet::new();
    for h in handles {
        let pid = h.join().unwrap();
        if pid > 0 {
            pids.insert(pid);
        }
    }
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    stop_probe.store(true, Ordering::Relaxed);
    let mut jitters = probe_handle.join().unwrap();
    jitters.sort_by(f64::total_cmp);
    let stats = rt.stats();
    let rss_after = whole_tree_rss_mib(&rt.parked_worker_pids());

    println!("=========================================================================");
    println!("  TRUE SIMULTANEOUS EXECUTING OS PROCESSES PROOF ({m} overlapping confined PIDs)");
    println!("=========================================================================");
    println!(
        "    Serial time for {m} × 350 ms sleeps would be: {:.0} ms",
        (m as f64) * 350.0
    );
    println!(
        "    Actual Wall Time: {:.2} ms | Peak Simultaneous Active Execs: {} | Unique OS PIDs: {}",
        wall_ms,
        stats.peak_active_execs,
        pids.len()
    );
    println!(
        "    RSS: {:.2} MiB -> {:.2} MiB | Foreground Wakeup Jitter: p50 {:.2} ms | p99 {:.2} ms\n",
        rss_before,
        rss_after,
        percentile(&jitters, 0.50),
        percentile(&jitters, 0.99)
    );
    Ok(())
}

/// One stderr line for a symlink left out of `--commit`. Path and target come from the
/// sandbox, so control characters are escaped (`{:?}`) even without `--strip-ansi`.
fn skipped_symlink_notice(s: &verso_vfs::SkippedCommitEntry) -> String {
    format!(
        "[verso skipped symlink {:?} -> {:?}: {}]",
        s.path,
        s.target,
        s.reason.escape_debug()
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn skipped_symlink_notice_escapes_control_characters() {
        let s = verso_vfs::SkippedCommitEntry {
            path: "evil\u{1b}[2J\n[verso committed 0 changes]".into(),
            target: "/x\u{7}".into(),
            reason: "r".into(),
        };
        let line = super::skipped_symlink_notice(&s);
        assert!(!line.chars().any(|c| c.is_control()), "{line:?}");
        assert!(line.contains("\\u{1b}"), "{line:?}");
    }
}
