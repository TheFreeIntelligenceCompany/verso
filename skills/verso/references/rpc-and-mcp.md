# Verso JSONL RPC & MCP Reference

Read this reference when driving `verso rpc` or `verso mcp` programmatically.

## 1. `verso rpc` Wire Format (26 Operations)

Newline-delimited JSON on `stdin`/`stdout` (max line size `96 MiB`). Match responses by `"id"` because `bash`, `exec`, and `wait` execute concurrently (up to 256 in-flight).

```json
// Request
{"id": 1, "op": "<op>", ...}

// Response
{"id": 1, "ok": true, "result": ...}
{"id": 1, "ok": false, "error": "..."}

// Stream Events (emitted ONLY when "stream": true on bash, exec, or spawn)
{"id": 1, "event": "stdout", "sandbox_id": "sb-1", "session_id": "sess-1", "data": "...", "encoding": "utf8"}
{"id": 1, "event": "stderr", "sandbox_id": "sb-1", "session_id": "sess-1", "data": "...", "encoding": "base64"}
{"id": 1, "event": "exit",   "sandbox_id": "sb-1", "session_id": "sess-1", "exit_code": 0, "timed_out": false, "duration_us": 1234}
```

### Lock-Free Concurrency Guarantees
- `stdin`, `resize`, `signal`, `kill`, `ps`, and `destroy` run lock-free without blocking on concurrent `bash`/`exec` calls.
- `ps` returns **compact metadata** (`session_id`, `pid`, `running`, `pty`, `exit_code`, `stdout_bytes`, `stderr_bytes`, optional `limit_exceeded`) and omits raw `stdout`/`stderr` buffers; call `wait` to read full buffered output.
- Closing `stdin` waits up to 500ms for queued short ops, kills remaining background sessions so unbounded `wait` calls wake cleanly, drains all in-flight replies, and tears down all sandboxes.

### Operations Summary
- **Lifecycle**: `stats`, `create`, `fork`, `destroy`
- **VFS & Binary I/O**: `read` / `write` (optional `encoding: "utf8" | "base64"`), `edit`, `delete`, `ls`, `grep`, `find`, `diff`, `snapshot`, `restore`, `commit` (requires `--allow-commit`)
- **Persistence**: `checkpoint` (atomic SHA-256 disk checkpoint, strips secrets), `resume` (restores across restarts, strips saved `env` & privileged grants; accepts optional `base_dir` and `secrets`)
- **One-shot execution (concurrent)**: `bash`, `exec` (optional per-command `env`, `stdin` | `stdin_base64`, `timeout_ms` `1..=86400000`, `max_cpu_secs` `0=unlimited`, `max_output_bytes` `1..=67108864`, `stream`, `stream_encoding`)
- **Persistent sessions (Unix `native_kernel`)**: `spawn` (`command` | `program`+`args`, optional `env`, `max_duration_ms`, `max_cpu_secs`, `pty`, `rows`, `cols`, `stream`, `stream_encoding`), `stdin`, `resize`, `signal` (`SIGINT`/`SIGTERM`/`SIGKILL`/`SIGHUP`/`SIGUSR1`/`SIGUSR2` or `1..=64`), `kill`, `wait` (concurrent), `ps`

### Copy-Pasteable RPC Examples

**Interactive streaming session:**
```bash
printf '%s\n' \
  '{"id":1,"op":"create"}' \
  '{"id":2,"op":"spawn","sandbox_id":"sb-1","command":"cat","stream":true}' \
  '{"id":3,"op":"stdin","sandbox_id":"sb-1","session_id":"sess-1","data":"hello\n","eof":true}' \
  '{"id":4,"op":"wait","sandbox_id":"sb-1","session_id":"sess-1","timeout_ms":5000}' \
  | verso rpc
```

**Binary file + checkpoint + resume:**
```bash
printf '%s\n' \
  '{"id":1,"op":"create"}' \
  '{"id":2,"op":"write","sandbox_id":"sb-1","path":"data.bin","content":"AAECAw==","encoding":"base64"}' \
  '{"id":3,"op":"checkpoint","sandbox_id":"sb-1","checkpoint_dir":"/tmp/verso-ckpt"}' \
  | verso rpc

printf '%s\n' \
  '{"id":1,"op":"resume","checkpoint_dir":"/tmp/verso-ckpt"}' \
  '{"id":2,"op":"read","sandbox_id":"sb-1","path":"data.bin","encoding":"base64"}' \
  | verso rpc
```

## 2. `verso mcp` Server (23 Default Tools, 24 with `--allow-commit`)

Configure in Claude Code / Cursor / Codex / MCP hosts:
```json
{
  "mcpServers": {
    "verso": {
      "command": "verso",
      "args": ["mcp", "--dir", "/path/to/repo"]
    }
  }
}
```
Pass `--allow-commit` only when you want the agent to be able to invoke `sandbox_commit`.

### Exposed Tools
- **Lifecycle**: `sandbox_create`, `sandbox_fork`, `sandbox_destroy`
- **VFS & Binary I/O**: `sandbox_read`, `sandbox_write` (both support `encoding: "utf8" | "base64"`), `sandbox_edit`, `sandbox_delete`, `sandbox_ls`, `sandbox_grep`, `sandbox_find`, `sandbox_diff`, `sandbox_snapshot`, `sandbox_restore`
- **Persistence**: `sandbox_checkpoint`, `sandbox_resume`
- **Execution**: `sandbox_bash` (concurrent; supports per-command `env`, `stdin` | `stdin_base64`, `timeout_ms`, `max_cpu_secs`, `max_output_bytes`; returns `limit_exceeded` when triggered)
- **Persistent Sessions (Unix)**: `sandbox_spawn`, `sandbox_stdin`, `sandbox_resize`, `sandbox_signal`, `sandbox_kill`, `sandbox_wait` (concurrent), `sandbox_ps` (compact metadata, lock-free)
- **Host Commit (opt-in)**: `sandbox_commit` (only listed and permitted with `--allow-commit`)
