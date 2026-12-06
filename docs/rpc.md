# Duplex Concurrent JSONL RPC Reference (`verso rpc`)

`verso rpc` (`crates/verso-runtime/src/rpc.rs`) exposes a newline-delimited JSON (JSONL) control plane over `stdin` / `stdout` so any external orchestrator (TypeScript, Python, Go, Rust, or coding-agent harnesses like Typo) can drive hundreds or thousands of Verso sandboxes over a single pipe.

```sh
verso rpc [--warm-pool <N>] [--max-concurrent <N>] [--vm-warm-pool <N>] [--allow-commit]
```

*(See also [sdks/README.md](../sdks/README.md) for zero-dependency TypeScript, Python, and Go client SDKs, and `verso mcp --help` for the built-in MCP JSON-RPC 2.0 stdio server.)*

---

## 1. Concurrency & Framing Model

- **Framing:** One JSON object per line on `stdin`; one JSON response or streaming event object per line on `stdout` (flushed immediately by a dedicated bounded writer channel). Empty/whitespace lines are ignored. Lines are capped at `96 MiB` (`MAX_RPC_LINE_BYTES`).
- **Correlation:** Include any JSON value in `"id"` (integer, string, etc.) — Verso echoes it verbatim in both streaming event notifications and the final response. Because `bash`, `exec`, and `wait` run concurrently, responses **may arrive out of order**; always match by `"id"`.
- **Fast vs. Concurrent Dispatch:**
  - All VFS and lifecycle ops (`stats`, `create`, `fork`, `destroy`, `read`, `write`, `edit`, `delete`, `ls`, `grep`, `find`, `snapshot`, `restore`, `diff`, `commit`, `checkpoint`, `resume`, `spawn`, `stdin`, `resize`, `signal`, `kill`, `ps`) execute inline in microseconds when the sandbox has no in-flight ops, or offload automatically onto a scoped worker thread when the sandbox is busy (tracked via `AtomicUsize` `inflight_ops` so pipelined fast ops never head-of-line block other sandboxes; session control ops `stdin`/`resize`/`signal`/`kill` and `destroy` never block on `bash`/`exec`).
  - `bash`, `exec`, and `wait` spawn onto `std::thread::scope` worker threads immediately so multiple sandboxes can execute commands, stream output, and coordinate over `$VERSO_BUS_URL` simultaneously without head-of-line blocking.
- **Admission & Safety Limits:**
  - `MAX_RPC_INFLIGHT_EXECS = 256`: exceeding 256 concurrent in-flight RPC `bash`/`exec`/`wait` calls immediately returns `{"ok": false, "error": "max inflight RPC executions reached"}`.
  - Actual OS process execution is additionally bounded by `HostGovernor` (`--max-concurrent`, default `(cpus - 2).clamp(2, 16)`).
  - Each sandbox has its own `Mutex<Sandbox>` and an `AtomicBool` `destroyed` flag: calling `destroy` while an exec is queued marks the entry destroyed so queued execs fail cleanly with `"sandbox destroyed"`, and kills/reaps all running background/PTY sessions immediately.
  - Closing `stdin` waits cleanly for all in-flight scoped threads to finish, kills all remaining sessions, and flushes all queued responses before exiting.

---

## 2. Envelope Format

### Request
```json
{ "id": 1, "op": "<operation>", ... }
```

### Success Response
```json
{ "id": 1, "ok": true, "result": { ... } }
```

### Error Response
```json
{ "id": 1, "ok": false, "error": "<message>" }
```

### Streaming Event Notification *(when `"stream": true` on `bash`, `exec`, or `spawn`)*
Emitted live *before* the command or session exits (distinguished from final responses by `"event"` instead of `"ok"`):
```json
{ "id": 13, "event": "stdout", "sandbox_id": "sb-1", "data": "chunk\n", "encoding": "utf8" }
{ "id": 13, "event": "stderr", "sandbox_id": "sb-1", "data": "warn\n", "encoding": "utf8" }
```
For long-lived `spawn` sessions, events also include `"session_id": "sess-1"` and emit a terminal exit notification when the process finishes:
```json
{ "id": 20, "event": "exit", "sandbox_id": "sb-1", "session_id": "sess-1", "exit_code": 0, "timed_out": false, "limit_exceeded": null }
```

---

## 3. Operations Reference (All 26 Ops)

*(Core ops + `delete` + opt-in `--allow-commit` `commit` + disk persistence `checkpoint`/`resume` + long-lived session lifecycle `spawn`/`stdin`/`resize`/`signal`/`kill`/`wait`/`ps`.)*

### `stats`
Return live `RuntimeStats` for the daemon.

- **Request:** `{"id": 1, "op": "stats"}`
- **Result:**
  ```json
  {
    "max_concurrent_execs": 6,
    "active_execs": 0,
    "peak_active_execs": 4,
    "total_sandboxes_created": 12,
    "active_sandboxes": 3,
    "total_execs": 40,
    "warm_pool_hits": 38,
    "cold_execs": 2,
    "total_vfs_ops": 120,
    "unique_blobs": 18,
    "deduplicated_blob_bytes": 4096
  }
  ```

### `create`
Create a new empty sandbox or CoW sandbox layered over `base_dir`.

- **Request fields (all optional except `op`):**

  | Field | Type | Default | Description |
  |---|---|---|---|
  | `base_dir` | `string` | `null` | Host directory to layer CoW VFS over (empty VFS if omitted). |
  | `tier` | `string` | `"native_kernel"` | Isolation tier: `"native_kernel"` (Tier 1 default) or `"micro_vm"` (optional Tier 2 hardware microVM; requires building with `--features microvm`, rejects `read_only_paths` and `allow_direct_network`; see [docs/microvm.md](microvm.md)). |
  | `fs_mode` | `string` | `"hybrid_cow"` | One of `"hybrid_cow"`, `"virtual_mount"`, `"virtual_only"`, `"eager_cow"` (`serde(rename_all = "snake_case")`). |
  | `timeout_ms` | `u64` | `30000` | Per-command execution timeout in milliseconds (`1..=86400000`, up to 24h). |
  | `max_cpu_secs` | `u64` | `60` | Per-command `RLIMIT_CPU` cap in seconds (`0` = unlimited). |
  | `max_output_bytes` | `usize` | `2097152` | Buffered stdout+stderr capture cap in bytes (`1..=67108864`, up to 64 MiB). |
  | `max_memory_mib` | `u64` | `512` | Memory limit in MiB (`0` = unlimited; enforced via macOS `<libproc.h>` physical footprint watchdog, Linux cgroup v2 / `RLIMIT_DATA`, Windows Job Object). |
  | `max_pids` | `u64` | `64` | Live process-tree limit (`1..=4096`; enforced via macOS `<libproc.h>` tree watchdog, Linux cgroup v2, Windows Job Object). |
  | `allow_deferred_exec_paths` | `bool` | `false` | Opt-in: permit writing/committing `.git/config`, `.git/hooks/*`, `.vscode/*`, `.envrc`, etc. (blocked by default). |
  | `allow_pty` | `bool` | `false` | Opt-in *(Unix)*: permit `spawn` with `"pty": true` (dedicated host-opened slave PTY only; host `/dev/ttys*` stays denied; rejected on `micro_vm`/Windows). |
  | `allow_loopback_bind` | `bool` | `false` | Opt-in *(macOS Seatbelt)*: permit binding/accepting on `localhost:*` for dev/preview servers (fails closed on Linux to preserve `CLONE_NEWNET` air-gap and on `micro_vm`). |
  | `allowed_bind_ports` | `u16[]` | `[]` | Opt-in *(macOS Seatbelt)*: permit binding/accepting on specific `localhost:<port>` ports only (`1..=65535`; fails closed on Linux and `micro_vm`). |
  | `allowed_domains` | `string[]` | `[]` | Outbound domain allowlist (`api.openai.com`, `*.anthropic.com`, `*`). |
  | `allow_private_ips` | `bool` | `false` | Permit egress broker to connect to loopback/RFC1918 IPs. |
  | `bus_channels` | `string[]` | `[]` | Authorized `$VERSO_BUS_URL` channel names (or `["*"]`). |
  | `sender_id` | `string` | `<sandbox_id>` | Authenticated `from` identity stamped on published bus messages. |
  | `read_only_paths` | `string[]` | `[]` | Additional read-only host paths (e.g., toolchain dirs). |
  | `env` | `object` | `{}` | Explicit child environment variables (`{ "KEY": "VAL" }`). |
  | `secrets` | `RpcSecretSpec[]` | `[]` | Zero-exposure host secret bindings: `{ "env_var": "MORPH_API_KEY", "host": "api.morphllm.com", "path_prefix": "/v1", "value": "optional-override" }`. If `value` is omitted, Verso reads `env_var` from the host process environment. |

- **Result:**
  ```json
  { "sandbox_id": "sb-1", "virtual_mount": null }
  ```
  (`virtual_mount` is a host path string when `fs_mode == "virtual_mount"` on macOS.)

### `fork`
O(1) structural-sharing copy-on-write fork of an existing sandbox. The forked child receives a fresh `sandbox_id`, a fresh `EgressLease` token (if egress/secrets/bus were enabled), and a fresh default `bus_sender_id`.

- **Request:** `{"id": 2, "op": "fork", "sandbox_id": "sb-1"}`
- **Result:** `{"sandbox_id": "sb-2"}`

### `destroy`
Remove a sandbox from the RPC table, mark it destroyed, and revoke its `EgressLease` on drop.

- **Request:** `{"id": 3, "op": "destroy", "sandbox_id": "sb-2"}`
- **Result:** `{"destroyed": true}`

### `read`
Read a file directly from `VirtualFs` in microseconds as UTF-8 (`"utf8"`, default) or exact raw binary bytes (`"base64"`).

- **Request:** `{"id": 4, "op": "read", "sandbox_id": "sb-1", "path": "src/main.rs", "encoding": "utf8"}` *(optional `"encoding"`: `"utf8"` | `"base64"`)*
- **Result:** `{"content": "fn main() {}\n", "encoding": "utf8"}` *(for `"base64"`, also returns `"size": <bytes>`)*

### `write`
Write or overwrite a file directly in `VirtualFs` as UTF-8 (`"utf8"`, default) or strict RFC 4648 base64 (`"base64"`). Enforces deferred-exec path protection unless `allow_deferred_exec_paths: true`.

- **Request:** `{"id": 5, "op": "write", "sandbox_id": "sb-1", "path": "note.txt", "content": "hello\n", "encoding": "utf8"}`
- **Result:** `{"written": true, "size": 6}`

### `edit`
Exact single-match search-and-replace edit in `VirtualFs`. Fails if `old_text` matches 0 times or >1 times.

- **Request:** `{"id": 6, "op": "edit", "sandbox_id": "sb-1", "path": "note.txt", "old_text": "hello", "new_text": "verso"}`
- **Result:** `{"edited": true}`

### `ls`
List directory entries combining base layer and persistent overlay.

- **Request:** `{"id": 7, "op": "ls", "sandbox_id": "sb-1", "path": ""}` (`path` optional, defaults to `""` root)
- **Result:** Array of `DirEntry`:
  ```json
  [
    { "name": "src", "path": "src", "file_type": "directory", "size": 0 },
    { "name": "note.txt", "path": "note.txt", "file_type": "file", "size": 7 }
  ]
  ```

### `grep`
Regex search across text files (skips binary files and files `> 4 MiB`, capped at **200 matches** in RPC).

- **Request:** `{"id": 8, "op": "grep", "sandbox_id": "sb-1", "pattern": "fn main", "path": "src"}` (`path` optional)
- **Result:** Array of `GrepMatch`:
  ```json
  [
    { "path": "src/main.rs", "line_number": 1, "line": "fn main() {}" }
  ]
  ```

### `find`
Glob file search across `VirtualFs` (capped at **500 results** in RPC).

- **Request:** `{"id": 9, "op": "find", "sandbox_id": "sb-1", "pattern": "*.rs"}`
- **Result:** `["src/main.rs", "src/lib.rs"]`

### `snapshot`
Capture an O(1) named immutable snapshot of the sandbox's overlay.

- **Request:** `{"id": 10, "op": "snapshot", "sandbox_id": "sb-1", "snapshot": "before-refactor"}`
- **Result:** `{"snapshot": "before-refactor", "created_at_secs": 1764420000}`

### `restore`
Roll back the sandbox's overlay to a previously captured named snapshot in O(1).

- **Request:** `{"id": 11, "op": "restore", "sandbox_id": "sb-1", "snapshot": "before-refactor"}`
- **Result:** `{"restored": true}`

### `diff`
Return structured overlay changes relative to the base layer.

- **Request:** `{"id": 12, "op": "diff", "sandbox_id": "sb-1"}`
- **Result:** Array of `FileChange`:
  ```json
  [
    { "path": "note.txt", "kind": "created", "file_type": "file", "size": 7 }
  ]
  ```
  (`kind` is `"created"`, `"modified"`, or `"deleted"`; `file_type` is `"file"`, `"directory"`, or `"symlink"`.)

### `bash` *(Concurrent, Supports Live Streaming)*
Execute a shell script via `/bin/sh -c <command>` (Unix) or `cmd /C <command>` (Windows) inside the sandbox's OS kernel confinement.

- **Request:** `{"id": 13, "op": "bash", "sandbox_id": "sb-1", "command": "cat note.txt"}`
  - Optional per-command overrides: `env` (`{"K":"V"}`), `stdin` (UTF-8 string) or `stdin_base64` (mutually exclusive, up to 16 MiB), `timeout_ms` (`1..=86400000`), `max_cpu_secs` (`0` = unlimited), `max_output_bytes` (`1..=67108864`), `stream` (`bool`, emits live `"stdout"`/`"stderr"` event lines), `stream_encoding` (`"utf8"` | `"base64"`).
- **Result:**
  ```json
  {
    "exit_code": 0,
    "timed_out": false,
    "stdout": "verso\n",
    "stderr": "",
    "duration_us": 4210,
    "truncated": false
  }
  ```
  *(Includes `"limit_exceeded": "<reason>"` when killed by a memory or PID watchdog.)*

### `exec` *(Concurrent, Supports Live Streaming)*
Execute an explicit binary and argument array without shell interpolation. Supports the same per-command options (`env`, `stdin`/`stdin_base64`, `timeout_ms`, `max_cpu_secs`, `max_output_bytes`, `stream`, `stream_encoding`) and returns the same schema as `bash`.

- **Request:** `{"id": 14, "op": "exec", "sandbox_id": "sb-1", "program": "/bin/cat", "args": ["note.txt"]}` (`args` optional, defaults to `[]`)

### `checkpoint` & `resume` *(Disk Persistence Across Restarts)*
Atomically persist a sandbox's policy, CoW overlay, named snapshots, and SHA-256-verified CAS blobs to `checkpoint_dir`, then restore it in a later `verso rpc` process. **Real host secret values are never persisted** — pass `secrets` to `resume` to re-bind live credentials.

- **`checkpoint` Request:** `{"id": 15, "op": "checkpoint", "sandbox_id": "sb-1", "checkpoint_dir": "/tmp/sb1-ckpt"}`
- **`checkpoint` Result:** `{"checkpoint_dir": "/tmp/sb1-ckpt", "sandbox_id": "sb-1", "saved_at_secs": 1764420000, "schema_version": 1}`
- **`resume` Request:** `{"id": 16, "op": "resume", "checkpoint_dir": "/tmp/sb1-ckpt"}` *(optional `base_dir`, `secrets`)*
- **`resume` Result:** `{"sandbox_id": "sb-1", "virtual_mount": null, "quarantined": []}` (`quarantined` lists symlinks, as `{"path", "target", "reason"}`, that were dropped because they no longer pass the symlink check, e.g. an absolute venv link whose `read_only_paths` grant `resume` strips; a quarantined link is left out of the sandbox, so the base file shows through and a later commit does not touch that host path). The SDKs expose it as `Sandbox.quarantined` (Python, TypeScript) and `Sandbox.Quarantined()` (Go).

### Persistent Sessions: `spawn`, `stdin`, `resize`, `signal`, `kill`, `wait`, `ps`
Run long-lived background services, dev/preview servers, or interactive shells/PTYs that stay alive across turns and are reaped automatically on `destroy` or RPC shutdown (zero orphans).

- **`spawn`**: `{"id": 20, "op": "spawn", "sandbox_id": "sb-1", "command": "cat", "stream": true}` *(or `program`+`args`; optional `pty: true` requiring `allow_pty: true`, `rows`, `cols`, `env`, `max_duration_ms`, `stream`, `stream_encoding`)* -> `{"session_id": "sess-1", "pid": 12345, "pty": false}`
- **`stdin`**: `{"id": 21, "op": "stdin", "sandbox_id": "sb-1", "session_id": "sess-1", "data": "hi\n", "eof": true}` *(or `data_base64`)* -> `{"written": 3, "eof": true}`
- **`resize`**: `{"id": 22, "op": "resize", "sandbox_id": "sb-1", "session_id": "sess-1", "rows": 40, "cols": 120}` *(PTY sessions only)* -> `{"resized": true, "rows": 40, "cols": 120}`
- **`signal`**: `{"id": 23, "op": "signal", "sandbox_id": "sb-1", "session_id": "sess-1", "signal": "SIGTERM"}` *(supports `SIGINT`, `SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGUSR1`, `SIGUSR2` or matching signal numbers)* -> `{"signaled": true}`
- **`kill`**: `{"id": 24, "op": "kill", "sandbox_id": "sb-1", "session_id": "sess-1"}` -> `{"killed": true}`
- **`wait`** *(Concurrent)*: `{"id": 25, "op": "wait", "sandbox_id": "sb-1", "session_id": "sess-1", "timeout_ms": 5000}` -> `SessionInfo` (`session_id`, `pid`, `pty`, `running`, `exit_code`, `timed_out`, `limit_exceeded`, `stdout`, `stderr`, `truncated`, `duration_ms`)
- **`ps`**: `{"id": 26, "op": "ps", "sandbox_id": "sb-1"}` -> Array of `SessionInfo`

> **Commit Gating:** `commit` writes overlay changes to `target_dir` **only** when `verso rpc` is started with `--allow-commit`; otherwise it fails closed. All host commits enforce `deny_paths` and deferred-exec guards (unless `allow_deferred_exec_paths: true`); a violation fails the whole commit before anything is written.
>
> **Commit result:** `{"committed": <usize>, "skipped": [{"path": "venv/bin/python3", "target": "/opt/homebrew/bin/python3", "reason": "symlink target must be relative and reach its destination only through real directories inside the target directory (...)"}]}`. Relative symlinks that resolve inside `target_dir` (e.g. `node_modules/.bin/*`) are re-checked on the host and written as symlinks. Absolute or escaping symlinks, links whose target passes through any symlink or a protected/denied path, and links at a protected path or its parent (such as `.vscode`) are never written to the host; they are listed in `skipped` and the rest of the commit still applies. A skipped link never removes what was at its destination. `skipped` is `[]` when nothing was left out. The SDKs expose this as `commit_report()` (Python), `commitReport()` (TypeScript) and `CommitReport()` (Go); `commit` keeps returning the count. See [vfs.md](vfs.md) for the exact rule.

---

## 4. Python Concurrent Client Example (with Cross-Sandbox Bus)

```python
import json, subprocess, threading

proc = subprocess.Popen(
    ["./target/release/verso", "rpc", "--max-concurrent", "8"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
    bufsize=1,
)

pending = {}
lock = threading.Lock()
next_id = 0

def reader():
    for line in proc.stdout:
        msg = json.loads(line)
        with lock:
            ev, box = pending.pop(msg["id"])
        box.append(msg)
        ev.set()

threading.Thread(target=reader, daemon=True).start()

def rpc(op, **kwargs):
    global next_id
    ev, box = threading.Event(), []
    with lock:
        next_id += 1
        req_id = next_id
        pending[req_id] = (ev, box)
        proc.stdin.write(json.dumps({"id": req_id, "op": op, **kwargs}) + "\n")
        proc.stdin.flush()
    ev.wait()
    resp = box[0]
    if not resp["ok"]:
        raise RuntimeError(resp["error"])
    return resp["result"]

a = rpc("create", bus_channels=["swarm"], sender_id="coder")["sandbox_id"]
b = rpc("create", bus_channels=["swarm"], sender_id="reviewer")["sandbox_id"]

# Run both sandboxes concurrently: reviewer blocks on Condvar until coder publishes!
results = {}
def run_reviewer():
    results["reviewer"] = rpc(
        "bash",
        sandbox_id=b,
        command='curl -sS "$VERSO_BUS_URL/swarm?after=0&wait_ms=5000"',
    )

t = threading.Thread(target=run_reviewer)
t.start()
rpc("bash", sandbox_id=a, command='curl -sS -X POST "$VERSO_BUS_URL/swarm" -d "ready for review"')
t.join()
print("Reviewer received:", results["reviewer"]["stdout"])

rpc("destroy", sandbox_id=a)
rpc("destroy", sandbox_id=b)
proc.stdin.close()
proc.wait()
```
