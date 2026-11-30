# Duplex Concurrent JSONL RPC Reference (`verso rpc`)

`verso rpc` (`crates/verso-runtime/src/rpc.rs`) exposes a newline-delimited JSON (JSONL) control plane over `stdin` / `stdout` so any external orchestrator (TypeScript, Python, Go, Rust, or coding-agent harnesses like Typo) can drive hundreds or thousands of Verso sandboxes over a single pipe.

```sh
verso rpc [--warm-pool <N>] [--max-concurrent <N>] [--vm-warm-pool <N>] [--allow-commit]
```

*(See also [sdks/README.md](../sdks/README.md) for zero-dependency TypeScript, Python, and Go client SDKs, and `verso mcp --help` for the built-in MCP JSON-RPC 2.0 stdio server.)*

---

## 1. Concurrency & Framing Model

- **Framing:** One JSON object per line on `stdin`; one JSON response object per line on `stdout` (flushed immediately). Empty/whitespace lines are ignored. Lines are capped at `80 MiB` (`MAX_RPC_LINE_BYTES`).
- **Correlation:** Include any JSON value in `"id"` (integer, string, etc.) — Verso echoes it verbatim in the response. Because `bash` and `exec` run concurrently, responses **may arrive out of order**; always match by `"id"`.
- **Fast vs. Concurrent Dispatch:**
  - All VFS and lifecycle ops (`stats`, `create`, `fork`, `destroy`, `read`, `write`, `edit`, `delete`, `ls`, `grep`, `find`, `snapshot`, `restore`, `diff`, `commit`) execute inline in microseconds when the sandbox has no in-flight ops, or offload automatically onto a scoped worker thread when the sandbox is busy (tracked via `AtomicUsize` `inflight_ops` so pipelined fast ops never head-of-line block other sandboxes).
  - `bash` and `exec` spawn onto `std::thread::scope` worker threads immediately so multiple sandboxes can execute commands and coordinate over `$VERSO_BUS_URL` simultaneously without head-of-line blocking.
- **Admission & Safety Limits:**
  - `MAX_RPC_INFLIGHT_EXECS = 256`: exceeding 256 concurrent in-flight RPC `bash`/`exec` calls immediately returns `{"ok": false, "error": "max inflight RPC executions reached"}`.
  - Actual OS process execution is additionally bounded by `HostGovernor` (`--max-concurrent`, default `(cpus - 2).clamp(2, 16)`).
  - Each sandbox has its own `Mutex<Sandbox>` and an `AtomicBool` `destroyed` flag: calling `destroy` while an exec is queued marks the entry destroyed so queued execs fail cleanly with `"sandbox destroyed"`, and all mutexes recover safely from poison (`unwrap_or_else(|e| e.into_inner())`).
  - Closing `stdin` waits cleanly for all in-flight scoped threads to finish before exiting.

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

---

## 3. Operations Reference (All 17 Ops)

*(In addition to the core ops below, `delete` removes a file/directory in VFS returning `{"deleted": true}`, and `commit` writes overlay changes to `target_dir` returning `{"committed": <usize>}` **only** when `--allow-commit` is passed to `verso rpc`, enforcing symlink rejection, `..` rejection, deferred-exec blocking, and `deny_paths` checks.)*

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
  | `timeout_ms` | `u64` | `30000` | Per-command execution timeout in milliseconds. |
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
Read a UTF-8 (lossy) file directly from `VirtualFs` in microseconds.

- **Request:** `{"id": 4, "op": "read", "sandbox_id": "sb-1", "path": "src/main.rs"}`
- **Result:** `{"content": "fn main() {}\n"}`

### `write`
Write or overwrite a file directly in `VirtualFs` (enforces deferred-exec path protection).

- **Request:** `{"id": 5, "op": "write", "sandbox_id": "sb-1", "path": "note.txt", "content": "hello\n"}`
- **Result:** `{"written": true}`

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

### `bash` *(Concurrent)*
Execute a shell script via `/bin/sh -c <command>` (Unix) or `cmd /C <command>` (Windows) inside the sandbox's OS kernel confinement.

- **Request:** `{"id": 13, "op": "bash", "sandbox_id": "sb-1", "command": "cat note.txt"}`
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

### `exec` *(Concurrent)*
Execute an explicit binary and argument array without shell interpolation.

- **Request:** `{"id": 14, "op": "exec", "sandbox_id": "sb-1", "program": "/bin/cat", "args": ["note.txt"]}` (`args` optional, defaults to `[]`)
- **Result:** Same schema as `bash`.

> **Note:** `commit_to_host` and `delete` are available on the Rust `Sandbox` API (`docs/rust-api.md`), and `verso run --commit` exposes host commits on the CLI; `verso rpc` intentionally keeps host-directory mutation out of the RPC surface unless the orchestrator reads `diff`/`read` and applies changes itself.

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
