//! Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio (`verso mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` using only `std`, `serde`, and
//! `serde_json`. `stdout` carries strictly JSON-RPC 2.0 frames; fast VFS tools execute inline
//! in microseconds while `sandbox_bash` (and contended fast VFS ops) execute concurrently on
//! scoped worker threads with bounded admission and panic isolation.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use verso_policy::base64;
use verso_policy::{FsBridgeMode, IsolationTier, SandboxPolicy};
use verso_runtime::rpc::{commit_sandbox_to_target, validate_bus_channel, validate_domain_pattern};
use verso_runtime::{ExecOptions, ManagedSession, Sandbox, SessionOptions, VersoRuntime};
use verso_vfs::vfs::MAX_VFS_FILE_BYTES;

const MAX_MCP_LINE_BYTES: usize = 96 * 1024 * 1024;
const MAX_MCP_INFLIGHT_EXECS: usize = 256;
const MAX_MCP_SANDBOXES: usize = 65_536;
const MAX_MCP_TIMEOUT_MS: u64 = 86_400_000;
const MAX_MCP_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_MCP_PIDS: u64 = 4_096;
const MAX_MCP_STDIN_BYTES: usize = 16 * 1024 * 1024;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Configuration for the Verso MCP JSON-RPC 2.0 stdio server (`verso mcp`).
#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    /// Enable the `sandbox_commit` tool to commit overlay diffs back to existing host directories.
    /// Defaults to `false` (fail-closed; `sandbox_commit` is also omitted from `tools/list`).
    pub allow_commit: bool,
    /// Optional default host directory used as `base_dir` for `sandbox_create` (unless
    /// `empty: true` or explicit `base_dir` is given) and as default `target_dir` for
    /// `sandbox_commit` when omitted.
    pub default_dir: Option<PathBuf>,
}

struct McpSandboxEntry {
    sb: Mutex<Sandbox>,
    sessions: Arc<Mutex<HashMap<String, Arc<ManagedSession>>>>,
    destroyed: AtomicBool,
    inflight_ops: AtomicUsize,
}

impl McpSandboxEntry {
    fn kill_all_sessions(&self) {
        let drained: Vec<Arc<ManagedSession>> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, s)| s).collect()
        };
        for sess in drained {
            sess.kill();
        }
    }
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SandboxInflightGuard(Arc<McpSandboxEntry>);

impl Drop for SandboxInflightGuard {
    fn drop(&mut self) {
        self.0.inflight_ops.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCreateArgs {
    #[serde(default)]
    base_dir: Option<String>,
    #[serde(default)]
    empty: Option<bool>,
    #[serde(default)]
    tier: Option<IsolationTier>,
    #[serde(default)]
    fs_mode: Option<FsBridgeMode>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_cpu_secs: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
    #[serde(default)]
    max_memory_mib: Option<u64>,
    #[serde(default)]
    max_pids: Option<u64>,
    #[serde(default)]
    allow_deferred_exec_paths: Option<bool>,
    #[serde(default)]
    allow_pty: Option<bool>,
    #[serde(default)]
    allow_loopback_bind: Option<bool>,
    #[serde(default)]
    allowed_bind_ports: Option<Vec<u16>>,
    #[serde(default)]
    allowed_domains: Option<Vec<String>>,
    #[serde(default)]
    allow_private_ips: Option<bool>,
    #[serde(default)]
    bus_channels: Option<Vec<String>>,
    #[serde(default)]
    sender_id: Option<String>,
    #[serde(default)]
    read_only_paths: Option<Vec<String>>,
    #[serde(default)]
    env: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxIdArgs {
    sandbox_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxPathArgs {
    sandbox_id: String,
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxReadArgs {
    sandbox_id: String,
    path: String,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxWriteArgs {
    sandbox_id: String,
    path: String,
    content: String,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxEditArgs {
    sandbox_id: String,
    path: String,
    old_text: String,
    new_text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxLsArgs {
    sandbox_id: String,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxGrepArgs {
    sandbox_id: String,
    pattern: String,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFindArgs {
    sandbox_id: String,
    pattern: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxSnapshotArgs {
    sandbox_id: String,
    snapshot: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxBashArgs {
    sandbox_id: String,
    command: String,
    #[serde(default)]
    env: Option<HashMap<String, String>>,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    stdin_base64: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_cpu_secs: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCheckpointArgs {
    sandbox_id: String,
    checkpoint_dir: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxResumeArgs {
    checkpoint_dir: String,
    #[serde(default)]
    base_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxSpawnArgs {
    sandbox_id: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<HashMap<String, String>>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
    #[serde(default)]
    max_cpu_secs: Option<u64>,
    #[serde(default)]
    pty: Option<bool>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    cols: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxStdinArgs {
    sandbox_id: String,
    session_id: String,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    eof: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxResizeArgs {
    sandbox_id: String,
    session_id: String,
    rows: u16,
    cols: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxSignalArgs {
    sandbox_id: String,
    session_id: String,
    #[serde(default)]
    signal: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxSessionIdArgs {
    sandbox_id: String,
    session_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxWaitArgs {
    sandbox_id: String,
    session_id: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCommitArgs {
    sandbox_id: String,
    #[serde(default)]
    target_dir: Option<String>,
}

/// Write detailed help text for `verso mcp` / `verso help mcp`.
pub fn write_mcp_help<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        r#"verso mcp - Start the Model Context Protocol (MCP) JSON-RPC 2.0 stdio server

USAGE:
  verso mcp [OPTIONS]

OPTIONS:
  -d, --dir <PATH>          Default existing host directory layered by `sandbox_create` (unless
                            `empty: true` or explicit `base_dir` is given) and default `target_dir`
                            for `sandbox_commit` when omitted
  --allow-commit            Expose and enable `sandbox_commit` to commit overlay diffs back to
                            existing host directories (disabled by default; fail-closed)
  -c, --max-concurrent <N>  HostGovernor cap on simultaneous OS executions
                            (1..=4096; default: (cpus-2).clamp(2, 16))
  -h, --help                Print this help message

PROTOCOL OVERVIEW:
  Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout (MCP 2025-06-18 / 2025-03-26 / 2024-11-05).
  stdout carries strictly JSON-RPC 2.0 frames (96 MiB max line). Supports `initialize`,
  `notifications/initialized`, `notifications/cancelled`, `ping`, `tools/list`, and `tools/call`.
  `sandbox_bash` and `sandbox_wait` execute concurrently (up to 256 in-flight operations); session
  control tools (`sandbox_stdin`/`resize`/`signal`/`kill`/`ps`) and `sandbox_destroy` never block
  on a running `sandbox_bash`. Closing stdin drains short ops, kills remaining sessions, and cleans
  up all sandboxes cleanly before exiting 0.

TOOLS (23 default, 24 with --allow-commit):
  Core VFS & Lifecycle:
    sandbox_create          Create a CoW sandbox (configurable CPU/mem/PID/24h limits, opt-in PTY/ports)
    sandbox_fork            O(1) Copy-on-Write fork of an existing sandbox
    sandbox_destroy         Destroy a sandbox, kill its sessions, and revoke its egress lease
    sandbox_read            Read a file from the sandbox VFS (`utf8` or `base64` binary)
    sandbox_write           Write a file in the sandbox VFS (`utf8` or `base64` binary)
    sandbox_edit            Exact single-match string replacement in a sandbox UTF-8 file
    sandbox_delete          Delete a file or directory from the sandbox VFS (whiteout on base)
    sandbox_ls              List directory entries in the sandbox VFS
    sandbox_grep            Regex search across sandbox files (capped at 200 matches)
    sandbox_find            Glob search across sandbox file paths (capped at 500 paths)
    sandbox_diff            Structured overlay diff (created/modified/deleted)
    sandbox_snapshot        Capture an O(1) named VFS snapshot
    sandbox_restore         Roll back sandbox VFS to a named snapshot
    sandbox_bash            [Concurrent] Run shell command (per-cmd env/stdin/timeout/CPU/output caps)

  Disk Persistence:
    sandbox_checkpoint      Atomically save SHA-256 verified checkpoint to disk (never saves env/secrets)
    sandbox_resume          Fail-closed restore of a checkpointed sandbox across restarts

  Persistent Sessions (Unix; fails closed on Windows):
    sandbox_spawn           Start a long-lived background process, preview server, or opt-in PTY
    sandbox_stdin           Send UTF-8/base64 stdin (and/or EOF) to a running session (non-blocking)
    sandbox_resize          Resize a running PTY session (`rows`, `cols`)
    sandbox_signal          Send POSIX signal (SIGINT/SIGTERM/SIGKILL/SIGHUP/SIGUSR1/SIGUSR2) to session
    sandbox_kill            Force-kill and reap a running session
    sandbox_wait            [Concurrent] Wait for a session to exit and return full output snapshot
    sandbox_ps              List sessions in a sandbox (compact metadata; stdout/stderr in `sandbox_wait`)

  Opt-In Host Commit:
    sandbox_commit          [--allow-commit only] Symlink-safely commit overlay diff to host dir

EXAMPLES:
  verso mcp
  verso mcp -d .
  verso mcp -d . --allow-commit -c 8"#
    )
}

/// Run the Verso MCP JSON-RPC 2.0 server over process `stdin`/`stdout`.
pub fn run_mcp_server(runtime: Arc<VersoRuntime>, config: McpConfig) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_mcp_stdio(runtime, stdin.lock(), stdout, config)
}

/// Serve newline-delimited MCP JSON-RPC 2.0 requests from `reader` and write replies to `writer`.
pub fn serve_mcp_stdio<R: BufRead, W: Write + Send>(
    runtime: Arc<VersoRuntime>,
    mut reader: R,
    writer: W,
    config: McpConfig,
) -> io::Result<()> {
    let sandboxes: Mutex<HashMap<String, Arc<McpSandboxEntry>>> = Mutex::new(HashMap::new());
    let writer = Mutex::new(writer);
    let inflight = Arc::new(AtomicUsize::new(0));

    thread::scope(|scope| -> io::Result<()> {
        let mut raw_line = Vec::with_capacity(1024);
        loop {
            raw_line.clear();
            if raw_line.capacity() > 64 * 1024 {
                raw_line.shrink_to(64 * 1024);
            }
            let n = {
                use std::io::Read;
                (&mut reader)
                    .take((MAX_MCP_LINE_BYTES + 1) as u64)
                    .read_until(b'\n', &mut raw_line)?
            };
            if n == 0 {
                break;
            }
            if raw_line.len() > MAX_MCP_LINE_BYTES {
                if !raw_line.ends_with(b"\n") {
                    loop {
                        let avail = reader.fill_buf()?;
                        if avail.is_empty() {
                            break;
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = avail.len();
                        reader.consume(len);
                    }
                }
                write_protocol_error(
                    &writer,
                    Value::Null,
                    ERR_PARSE,
                    &format!(
                        "MCP request line exceeds {} MiB limit",
                        MAX_MCP_LINE_BYTES / (1024 * 1024)
                    ),
                );
                continue;
            }

            let line = match std::str::from_utf8(&raw_line) {
                Ok(s) => s,
                Err(_) => {
                    write_protocol_error(
                        &writer,
                        Value::Null,
                        ERR_PARSE,
                        "invalid UTF-8 on MCP stdin",
                    );
                    continue;
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let raw_val: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    write_protocol_error(
                        &writer,
                        Value::Null,
                        ERR_PARSE,
                        &format!("parse error: {e}"),
                    );
                    continue;
                }
            };

            let Some(obj) = raw_val.as_object() else {
                write_protocol_error(
                    &writer,
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "invalid request: expected JSON object",
                );
                continue;
            };

            let has_id = obj.contains_key("id");
            let id = obj.get("id").cloned().unwrap_or(Value::Null);

            if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                write_protocol_error(
                    &writer,
                    id,
                    ERR_INVALID_REQUEST,
                    "invalid request: jsonrpc must be \"2.0\"",
                );
                continue;
            }

            let Some(method) = obj.get("method").and_then(Value::as_str) else {
                write_protocol_error(
                    &writer,
                    id,
                    ERR_INVALID_REQUEST,
                    "invalid request: missing or non-string method",
                );
                continue;
            };

            // JSON-RPC 2.0 notifications omit the `"id"` field and MUST produce zero stdout output.
            if !has_id {
                continue;
            }

            let params = obj.get("params");

            match method {
                "initialize" => {
                    let negotiated = params
                        .and_then(Value::as_object)
                        .and_then(|p| p.get("protocolVersion"))
                        .and_then(Value::as_str)
                        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                    write_result(
                        &writer,
                        id,
                        json!({
                            "protocolVersion": negotiated,
                            "capabilities": {
                                "tools": {
                                    "listChanged": false
                                }
                            },
                            "serverInfo": {
                                "name": "verso",
                                "version": SERVER_VERSION
                            }
                        }),
                    );
                }
                "ping" | "notifications/initialized" | "notifications/cancelled" => {
                    write_result(&writer, id, json!({}));
                }
                "tools/list" => {
                    write_result(&writer, id, json!({ "tools": build_tool_list(&config) }));
                }
                "tools/call" => {
                    let Some(p_obj) = params.and_then(Value::as_object) else {
                        write_protocol_error(
                            &writer,
                            id,
                            ERR_INVALID_PARAMS,
                            "invalid params: expected object",
                        );
                        continue;
                    };
                    let Some(tool_name) = p_obj.get("name").and_then(Value::as_str) else {
                        write_protocol_error(
                            &writer,
                            id,
                            ERR_INVALID_PARAMS,
                            "invalid params: missing or non-string tool 'name'",
                        );
                        continue;
                    };
                    let arguments: Value = match p_obj.get("arguments") {
                        None | Some(Value::Null) => Value::Object(Map::new()),
                        Some(v @ Value::Object(_)) => v.clone(),
                        Some(_) => {
                            write_protocol_error(
                                &writer,
                                id,
                                ERR_INVALID_PARAMS,
                                "invalid params: 'arguments' must be a JSON object",
                            );
                            continue;
                        }
                    };

                    if !is_known_tool(tool_name) {
                        write_protocol_error(
                            &writer,
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("unknown tool '{tool_name}'"),
                        );
                        continue;
                    }

                    // Fail-closed gate for `sandbox_commit` BEFORE touching host disk or locking sandboxes.
                    if tool_name == "sandbox_commit" && !config.allow_commit {
                        write_tool_err(
                            &writer,
                            id,
                            "sandbox_commit is disabled (start `verso mcp --allow-commit`)",
                        );
                        continue;
                    }

                    // Concurrent dispatch for `sandbox_bash` and `sandbox_wait`
                    if tool_name == "sandbox_bash" {
                        let bash_args: SandboxBashArgs = match serde_json::from_value(arguments) {
                            Ok(a) => a,
                            Err(e) => {
                                write_tool_err(
                                    &writer,
                                    id,
                                    &format!("invalid arguments for sandbox_bash: {e}"),
                                );
                                continue;
                            }
                        };
                        let entry_arc = {
                            sandboxes
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&bash_args.sandbox_id)
                                .cloned()
                        };
                        let Some(entry_arc) = entry_arc else {
                            write_tool_err(&writer, id, "sandbox not found");
                            continue;
                        };
                        if inflight.fetch_add(1, Ordering::AcqRel) >= MAX_MCP_INFLIGHT_EXECS {
                            inflight.fetch_sub(1, Ordering::AcqRel);
                            write_tool_err(&writer, id, "max inflight MCP executions reached");
                            continue;
                        }

                        entry_arc.inflight_ops.fetch_add(1, Ordering::AcqRel);
                        let global_guard = InflightGuard(Arc::clone(&inflight));
                        let sb_guard = SandboxInflightGuard(Arc::clone(&entry_arc));
                        let w_ref = &writer;
                        scope.spawn(move || {
                            let _g = global_guard;
                            let _sb_g = sb_guard;
                            let outcome =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    run_bash_tool(&entry_arc, bash_args)
                                }))
                                .unwrap_or_else(|_| Err("internal MCP execution panic".into()));
                            match outcome {
                                Ok(val) => write_tool_ok(w_ref, id, &val),
                                Err(err) => write_tool_err(w_ref, id, &err),
                            }
                        });
                        continue;
                    }

                    if tool_name == "sandbox_wait" {
                        let wait_args: SandboxWaitArgs = match serde_json::from_value(arguments) {
                            Ok(a) => a,
                            Err(e) => {
                                write_tool_err(
                                    &writer,
                                    id,
                                    &format!("invalid arguments for sandbox_wait: {e}"),
                                );
                                continue;
                            }
                        };
                        let wait_dur = match wait_args.timeout_ms {
                            Some(t) if t == 0 || t > MAX_MCP_TIMEOUT_MS => {
                                write_tool_err(
                                    &writer,
                                    id,
                                    &format!(
                                        "timeout_ms must be between 1 and {MAX_MCP_TIMEOUT_MS}"
                                    ),
                                );
                                continue;
                            }
                            Some(t) => Some(Duration::from_millis(t)),
                            None => Some(Duration::from_millis(MAX_MCP_TIMEOUT_MS)),
                        };
                        let entry_arc = {
                            sandboxes
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&wait_args.sandbox_id)
                                .cloned()
                        };
                        let Some(entry_arc) = entry_arc else {
                            write_tool_err(&writer, id, "sandbox not found");
                            continue;
                        };
                        // Bind the live `Arc<ManagedSession>` synchronously BEFORE spawning so
                        // pipelined `sandbox_spawn -> sandbox_wait -> sandbox_kill` never races
                        // to `"session not found"`.
                        let sess = {
                            if entry_arc.destroyed.load(Ordering::Acquire) {
                                write_tool_err(&writer, id, "sandbox destroyed");
                                continue;
                            }
                            entry_arc
                                .sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&wait_args.session_id)
                                .cloned()
                        };
                        let Some(sess) = sess else {
                            write_tool_err(
                                &writer,
                                id,
                                &format!("session not found: {}", wait_args.session_id),
                            );
                            continue;
                        };
                        if inflight.fetch_add(1, Ordering::AcqRel) >= MAX_MCP_INFLIGHT_EXECS {
                            inflight.fetch_sub(1, Ordering::AcqRel);
                            write_tool_err(&writer, id, "max inflight MCP executions reached");
                            continue;
                        }

                        // `sandbox_wait` uses `sess` lock-free and never blocks on `entry.sb`.
                        let global_guard = InflightGuard(Arc::clone(&inflight));
                        let w_ref = &writer;
                        scope.spawn(move || {
                            let _g = global_guard;
                            let outcome =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    run_wait_tool(&entry_arc, &wait_args.session_id, sess, wait_dur)
                                }))
                                .unwrap_or_else(|_| Err("internal MCP wait panic".into()));
                            match outcome {
                                Ok(val) => write_tool_ok(w_ref, id, &val),
                                Err(err) => write_tool_err(w_ref, id, &err),
                            }
                        });
                        continue;
                    }

                    // Avoid head-of-line blocking if a fast VFS op targets a sandbox with
                    // any in-flight `sandbox_bash` or offloaded operation.
                    // Lock-free session control (`sandbox_stdin`/`resize`/`signal`/`kill`/`ps`)
                    // and `sandbox_destroy` never lock `entry.sb`, so they run immediately inline!
                    let contended_entry = if !matches!(
                        tool_name,
                        "sandbox_destroy"
                            | "sandbox_stdin"
                            | "sandbox_resize"
                            | "sandbox_signal"
                            | "sandbox_kill"
                            | "sandbox_ps"
                    ) && let Some(sid) =
                        arguments.get("sandbox_id").and_then(Value::as_str)
                        && let Some(entry) = sandboxes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(sid)
                            .cloned()
                        && entry.inflight_ops.load(Ordering::Acquire) > 0
                    {
                        Some(entry)
                    } else {
                        None
                    };

                    if let Some(entry_arc) = contended_entry {
                        if inflight.fetch_add(1, Ordering::AcqRel) >= MAX_MCP_INFLIGHT_EXECS {
                            inflight.fetch_sub(1, Ordering::AcqRel);
                            write_tool_err(&writer, id, "max inflight MCP operations reached");
                            continue;
                        }
                        entry_arc.inflight_ops.fetch_add(1, Ordering::AcqRel);
                        let global_guard = InflightGuard(Arc::clone(&inflight));
                        let sb_guard = SandboxInflightGuard(entry_arc);
                        let rt_ref = &runtime;
                        let sb_ref = &sandboxes;
                        let cfg_ref = &config;
                        let w_ref = &writer;
                        let tool_owned = tool_name.to_string();
                        scope.spawn(move || {
                            let _g = global_guard;
                            let _sb_g = sb_guard;
                            let outcome =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    handle_fast_tool(
                                        rt_ref,
                                        sb_ref,
                                        cfg_ref,
                                        &tool_owned,
                                        arguments,
                                    )
                                }))
                                .unwrap_or_else(|_| Err("internal MCP handler panic".into()));
                            match outcome {
                                Ok(val) => write_tool_ok(w_ref, id, &val),
                                Err(err) => write_tool_err(w_ref, id, &err),
                            }
                        });
                        continue;
                    }

                    match handle_fast_tool(&runtime, &sandboxes, &config, tool_name, arguments) {
                        Ok(val) => write_tool_ok(&writer, id, &val),
                        Err(err) => write_tool_err(&writer, id, &err),
                    }
                }
                other => {
                    write_protocol_error(
                        &writer,
                        id,
                        ERR_METHOD_NOT_FOUND,
                        &format!("method not found: {other}"),
                    );
                }
            }
        }

        // Client closed stdin: give already-queued short ops (e.g. pipelined
        // `sandbox_spawn -> sandbox_stdin(eof) -> sandbox_wait`) a brief grace window
        // before terminating remaining long-lived sessions so unbounded `sandbox_wait`
        // calls wake up promptly without cancelling queued `sandbox_bash` or `sandbox_checkpoint` ops.
        let grace_deadline = Instant::now() + Duration::from_millis(500);
        while inflight.load(Ordering::Acquire) > 0 && Instant::now() < grace_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        {
            let entries: Vec<Arc<McpSandboxEntry>> = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for entry in entries {
                entry.kill_all_sessions();
            }
        }
        while inflight.load(Ordering::Acquire) > 0 {
            thread::sleep(Duration::from_millis(2));
        }
        sandboxes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(())
    })
}

fn write_json_line<W: Write>(writer: &Mutex<W>, payload: &Value) {
    let serialized = serde_json::to_string(payload).unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"failed to serialize MCP response"}}"#
            .to_string()
    });
    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
    let _ = writeln!(w, "{serialized}");
    let _ = w.flush();
}

fn write_result<W: Write>(writer: &Mutex<W>, id: Value, result: Value) {
    write_json_line(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
    );
}

fn write_protocol_error<W: Write>(writer: &Mutex<W>, id: Value, code: i64, message: &str) {
    write_json_line(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            },
        }),
    );
}

fn write_tool_ok<W: Write>(writer: &Mutex<W>, id: Value, value: &Value) {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    write_result(
        writer,
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text,
                }
            ]
        }),
    );
}

fn write_tool_err<W: Write>(writer: &Mutex<W>, id: Value, message: &str) {
    write_result(
        writer,
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": message,
                }
            ],
            "isError": true,
        }),
    );
}

fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "sandbox_create"
            | "sandbox_fork"
            | "sandbox_destroy"
            | "sandbox_read"
            | "sandbox_write"
            | "sandbox_edit"
            | "sandbox_delete"
            | "sandbox_ls"
            | "sandbox_grep"
            | "sandbox_find"
            | "sandbox_diff"
            | "sandbox_snapshot"
            | "sandbox_restore"
            | "sandbox_checkpoint"
            | "sandbox_resume"
            | "sandbox_bash"
            | "sandbox_spawn"
            | "sandbox_stdin"
            | "sandbox_resize"
            | "sandbox_signal"
            | "sandbox_kill"
            | "sandbox_wait"
            | "sandbox_ps"
            | "sandbox_commit"
    )
}

fn parse_mcp_env(env: Option<HashMap<String, String>>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    if let Some(map) = env {
        for (k, v) in map {
            if k.is_empty() || k.contains('=') || k.contains('\0') {
                return Err(format!("invalid env var name '{k}'"));
            }
            if v.contains('\0') {
                return Err(format!("env var '{k}' value must not contain NUL bytes"));
            }
            out.insert(k, v);
        }
    }
    Ok(out)
}

fn parse_mcp_signal(val: Option<Value>) -> Result<i32, String> {
    #[cfg(unix)]
    let (s_int, s_term, s_kill, s_hup, s_usr1, s_usr2) = (
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGKILL,
        libc::SIGHUP,
        libc::SIGUSR1,
        libc::SIGUSR2,
    );
    #[cfg(not(unix))]
    let (s_int, s_term, s_kill, s_hup, s_usr1, s_usr2) = (2, 15, 9, 1, 10, 12);

    match val {
        None => Ok(s_term),
        Some(Value::Number(n)) => {
            let sig = n
                .as_i64()
                .ok_or_else(|| "signal number must be an integer".to_string())?;
            if !(1..=64).contains(&sig) {
                return Err(format!("invalid signal number {sig} (expected 1..=64)"));
            }
            Ok(sig as i32)
        }
        Some(Value::String(s)) => match s.trim().to_ascii_uppercase().as_str() {
            "INT" | "SIGINT" => Ok(s_int),
            "TERM" | "SIGTERM" => Ok(s_term),
            "KILL" | "SIGKILL" => Ok(s_kill),
            "HUP" | "SIGHUP" => Ok(s_hup),
            "USR1" | "SIGUSR1" => Ok(s_usr1),
            "USR2" | "SIGUSR2" => Ok(s_usr2),
            other => Err(format!(
                "unsupported signal name '{other}' (supported: SIGINT, SIGTERM, SIGKILL, SIGHUP, SIGUSR1, SIGUSR2, or integer 1..=64)"
            )),
        },
        Some(_) => Err("signal must be a string name or integer".into()),
    }
}

fn session_snapshot_to_json(
    sess_id: &str,
    snap: &verso_sys::session::SessionSnapshot,
    include_output: bool,
) -> Value {
    let mut obj = json!({
        "session_id": sess_id,
        "pid": snap.pid,
        "running": snap.running,
        "pty": snap.pty,
        "exit_code": snap.exit_code,
        "timed_out": snap.timed_out,
        "duration_us": snap.duration_us,
        "truncated": snap.truncated,
        "stdout_bytes": snap.stdout.len(),
        "stderr_bytes": snap.stderr.len(),
    });
    if include_output {
        obj["stdout"] = json!(String::from_utf8_lossy(&snap.stdout));
        obj["stderr"] = json!(String::from_utf8_lossy(&snap.stderr));
    }
    if let Some(ref lim) = snap.limit_exceeded {
        obj["limit_exceeded"] = json!(lim);
    }
    obj
}

fn lookup_live_session(
    sandboxes: &Mutex<HashMap<String, Arc<McpSandboxEntry>>>,
    sid: &str,
    sess_id: &str,
) -> Result<Arc<ManagedSession>, String> {
    let entry = sandboxes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(sid)
        .cloned()
        .ok_or_else(|| "sandbox not found".to_string())?;
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    entry
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(sess_id)
        .cloned()
        .ok_or_else(|| format!("session not found: {sess_id}"))
}

fn run_bash_tool(entry: &Arc<McpSandboxEntry>, args: SandboxBashArgs) -> Result<Value, String> {
    let mut opts = ExecOptions::default();
    if let Some(t) = args.timeout_ms {
        if t == 0 || t > MAX_MCP_TIMEOUT_MS {
            return Err(format!(
                "timeout_ms must be between 1 and {MAX_MCP_TIMEOUT_MS}"
            ));
        }
        opts.timeout_ms = Some(t);
    }
    if let Some(cpu) = args.max_cpu_secs {
        opts.max_cpu_secs = Some(cpu);
    }
    if let Some(max_out) = args.max_output_bytes {
        if max_out == 0 || max_out > MAX_MCP_OUTPUT_BYTES {
            return Err(format!(
                "max_output_bytes must be between 1 and {MAX_MCP_OUTPUT_BYTES}"
            ));
        }
        opts.max_output_bytes = Some(max_out);
    }
    opts.env = parse_mcp_env(args.env)?;

    if args.stdin.is_some() && args.stdin_base64.is_some() {
        return Err("stdin and stdin_base64 are mutually exclusive".into());
    }
    if let Some(s) = args.stdin {
        if s.len() > MAX_MCP_STDIN_BYTES {
            return Err(format!("stdin exceeds {MAX_MCP_STDIN_BYTES} byte limit"));
        }
        opts.stdin = Some(s.into_bytes());
    } else if let Some(b64) = args.stdin_base64 {
        let decoded = base64::decode(&b64, MAX_MCP_STDIN_BYTES)?;
        opts.stdin = Some(decoded);
    }

    let mut sb = entry.sb.lock().unwrap_or_else(|e| e.into_inner());
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    let out = sb
        .bash_with_options(&args.command, opts)
        .map_err(|e| e.to_string())?;
    let mut res = json!({
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "stdout": out.stdout_str(),
        "stderr": out.stderr_str(),
        "duration_us": out.duration_us,
        "truncated": out.truncated,
    });
    if let Some(limit) = out.limit_exceeded {
        res["limit_exceeded"] = json!(limit);
    }
    Ok(res)
}

fn run_wait_tool(
    entry: &Arc<McpSandboxEntry>,
    session_id: &str,
    sess: Arc<ManagedSession>,
    wait_dur: Option<Duration>,
) -> Result<Value, String> {
    let snap = sess.wait(wait_dur);
    if !entry.destroyed.load(Ordering::Acquire)
        && let Ok(mut sb) = entry.sb.try_lock()
    {
        let _ = sb.sync_eager_workspace();
    }
    Ok(session_snapshot_to_json(session_id, &snap, true))
}

fn with_live_sandbox<T>(
    sandboxes: &Mutex<HashMap<String, Arc<McpSandboxEntry>>>,
    sid: &str,
    f: impl FnOnce(&mut Sandbox) -> Result<T, String>,
) -> Result<T, String> {
    let entry = sandboxes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(sid)
        .cloned()
        .ok_or_else(|| "sandbox not found".to_string())?;
    let mut sb = entry.sb.lock().unwrap_or_else(|e| e.into_inner());
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    f(&mut sb)
}

fn handle_fast_tool(
    runtime: &Arc<VersoRuntime>,
    sandboxes: &Mutex<HashMap<String, Arc<McpSandboxEntry>>>,
    config: &McpConfig,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, String> {
    match tool_name {
        "sandbox_create" => {
            let args: SandboxCreateArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_create: {e}"))?;
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_MCP_SANDBOXES {
                return Err(format!(
                    "maximum live MCP sandboxes ({MAX_MCP_SANDBOXES}) reached"
                ));
            }
            if args.empty == Some(true) && args.base_dir.is_some() {
                return Err("cannot specify both 'empty: true' and 'base_dir'".into());
            }
            let mut pol = SandboxPolicy::strict();
            if let Some(t) = args.tier {
                pol.tier = t;
            }
            if let Some(m) = args.fs_mode {
                pol.fs_mode = m;
            }
            if let Some(t) = args.timeout_ms {
                if t == 0 || t > MAX_MCP_TIMEOUT_MS {
                    return Err(format!(
                        "timeout_ms must be between 1 and {MAX_MCP_TIMEOUT_MS}"
                    ));
                }
                pol = pol.with_timeout(Duration::from_millis(t));
            }
            if let Some(cpu) = args.max_cpu_secs {
                pol = pol.with_max_cpu_secs(cpu);
            }
            if let Some(max_out) = args.max_output_bytes {
                if max_out == 0 || max_out > MAX_MCP_OUTPUT_BYTES {
                    return Err(format!(
                        "max_output_bytes must be between 1 and {MAX_MCP_OUTPUT_BYTES}"
                    ));
                }
                pol = pol.with_max_output_bytes(max_out);
            }
            if let Some(mem) = args.max_memory_mib {
                pol = pol.with_max_memory_mib(mem);
            }
            if let Some(pids) = args.max_pids {
                if pids == 0 || pids > MAX_MCP_PIDS {
                    return Err(format!("max_pids must be between 1 and {MAX_MCP_PIDS}"));
                }
                pol = pol.with_max_pids(pids);
            }
            if let Some(allow_def) = args.allow_deferred_exec_paths {
                pol = pol.allow_deferred_exec_paths(allow_def);
            }
            if let Some(allow_pty) = args.allow_pty {
                pol = pol.allow_pty(allow_pty);
            }
            if let Some(allow_bind) = args.allow_loopback_bind {
                pol = pol.allow_loopback_bind(allow_bind);
            }
            if let Some(ports) = args.allowed_bind_ports {
                for p in ports {
                    if p == 0 {
                        return Err("allowed_bind_ports entries must be between 1 and 65535".into());
                    }
                    pol = pol.allow_bind_port(p);
                }
            }
            if let Some(priv_ips) = args.allow_private_ips {
                pol = pol.allow_private_ips(priv_ips);
            }
            if let Some(domains) = args.allowed_domains {
                for d in domains {
                    let clean = validate_domain_pattern(&d, true)?;
                    pol = pol.allow_domain(clean);
                }
            }
            if let Some(channels) = args.bus_channels {
                for ch in channels {
                    validate_bus_channel(&ch)?;
                    pol = pol.allow_bus_channel(ch);
                }
            }
            if let Some(sender) = args.sender_id {
                let s = sender.trim();
                if s.is_empty() || s.len() > 128 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err("invalid sender_id (must be 1..=128 printable chars)".into());
                }
                pol = pol.with_bus_sender_id(s.to_string());
            }
            if let Some(ros) = args.read_only_paths {
                for ro in ros {
                    if ro.is_empty() || ro.contains('\0') {
                        return Err("read_only_paths entries must be non-empty and NUL-free".into());
                    }
                    pol = pol.allow_read_only(ro);
                }
            }
            for (k, v) in parse_mcp_env(args.env)? {
                pol = pol.with_env(k, v);
            }

            let sb = if args.empty == Some(true) {
                runtime.create_empty(pol)
            } else if let Some(dir) = args.base_dir {
                if dir.contains('\0') || dir.trim().is_empty() {
                    return Err("base_dir must be non-empty and NUL-free".into());
                }
                runtime.create_from_dir(dir, pol)
            } else if let Some(ref default_dir) = config.default_dir {
                runtime.create_from_dir(default_dir.clone(), pol)
            } else {
                runtime.create_empty(pol)
            }
            .map_err(|e| e.to_string())?;

            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            let sessions = sb.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(McpSandboxEntry {
                    sb: Mutex::new(sb),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount }))
        }
        "sandbox_fork" => {
            let args: SandboxIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_fork: {e}"))?;
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_MCP_SANDBOXES {
                return Err(format!(
                    "maximum live MCP sandboxes ({MAX_MCP_SANDBOXES}) reached"
                ));
            }
            let child = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.fork().map_err(|e| e.to_string())
            })?;
            let cid = child.id().to_string();
            let sessions = child.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cid.clone(),
                Arc::new(McpSandboxEntry {
                    sb: Mutex::new(child),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": cid }))
        }
        "sandbox_destroy" => {
            let args: SandboxIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_destroy: {e}"))?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&args.sandbox_id);
            if let Some(ref e) = entry {
                e.destroyed.store(true, Ordering::Release);
                e.kill_all_sessions();
            }
            Ok(json!({ "destroyed": entry.is_some() }))
        }
        "sandbox_read" => {
            let args: SandboxReadArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_read: {e}"))?;
            match args.encoding.as_deref() {
                None | Some("utf8") => {
                    let content = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                        let _ = sb.sync_eager_workspace();
                        sb.read_file(&args.path).map_err(|e| e.to_string())
                    })?;
                    Ok(json!({ "content": content, "encoding": "utf8" }))
                }
                Some("base64") => {
                    let bytes = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                        let _ = sb.sync_eager_workspace();
                        sb.read_bytes(&args.path).map_err(|e| e.to_string())
                    })?;
                    Ok(json!({
                        "content": base64::encode(&bytes),
                        "encoding": "base64",
                        "size": bytes.len(),
                    }))
                }
                Some(other) => Err(format!(
                    "invalid encoding '{other}' (expected 'utf8' or 'base64')"
                )),
            }
        }
        "sandbox_write" => {
            let args: SandboxWriteArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_write: {e}"))?;
            let bytes = match args.encoding.as_deref() {
                None | Some("utf8") => args.content.into_bytes(),
                Some("base64") => base64::decode(&args.content, MAX_VFS_FILE_BYTES as usize)?,
                Some(other) => {
                    return Err(format!(
                        "invalid encoding '{other}' (expected 'utf8' or 'base64')"
                    ));
                }
            };
            with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.write_file(&args.path, &bytes).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "written": true, "size": bytes.len() }))
        }
        "sandbox_edit" => {
            let args: SandboxEditArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_edit: {e}"))?;
            with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.edit_file(&args.path, &args.old_text, &args.new_text)
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({ "edited": true }))
        }
        "sandbox_delete" => {
            let args: SandboxPathArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_delete: {e}"))?;
            with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.delete(&args.path).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "deleted": true }))
        }
        "sandbox_ls" => {
            let args: SandboxLsArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_ls: {e}"))?;
            let path = args.path.unwrap_or_default();
            let entries = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.list_dir(&path).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(entries).map_err(|e| e.to_string())
        }
        "sandbox_grep" => {
            let args: SandboxGrepArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_grep: {e}"))?;
            let hits = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.grep(&args.pattern, args.path.as_deref(), 200)
                    .map_err(|e| e.to_string())
            })?;
            serde_json::to_value(hits).map_err(|e| e.to_string())
        }
        "sandbox_find" => {
            let args: SandboxFindArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_find: {e}"))?;
            let files = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.find_glob(&args.pattern, 500).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(files).map_err(|e| e.to_string())
        }
        "sandbox_diff" => {
            let args: SandboxIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_diff: {e}"))?;
            let diff = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                Ok(sb.diff())
            })?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "sandbox_snapshot" => {
            let args: SandboxSnapshotArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_snapshot: {e}"))?;
            let snap = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                Ok(sb.snapshot(args.snapshot))
            })?;
            Ok(json!({ "snapshot": snap.id, "created_at_secs": snap.created_at_secs }))
        }
        "sandbox_restore" => {
            let args: SandboxSnapshotArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_restore: {e}"))?;
            with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.restore(&args.snapshot).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "restored": true }))
        }
        "sandbox_checkpoint" => {
            let args: SandboxCheckpointArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_checkpoint: {e}"))?;
            if args.checkpoint_dir.is_empty() || args.checkpoint_dir.contains('\0') {
                return Err("checkpoint_dir must be non-empty and NUL-free".into());
            }
            let meta = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.save_checkpoint(&args.checkpoint_dir)
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({
                "checkpoint_dir": args.checkpoint_dir,
                "sandbox_id": meta.sandbox_id,
                "saved_at_secs": meta.saved_at_secs,
                "schema_version": meta.schema_version,
            }))
        }
        "sandbox_resume" => {
            let args: SandboxResumeArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_resume: {e}"))?;
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_MCP_SANDBOXES {
                return Err(format!(
                    "maximum live MCP sandboxes ({MAX_MCP_SANDBOXES}) reached"
                ));
            }
            if args.checkpoint_dir.is_empty() || args.checkpoint_dir.contains('\0') {
                return Err("checkpoint_dir must be non-empty and NUL-free".into());
            }
            let override_base = match args.base_dir {
                Some(dir) => {
                    if dir.contains('\0') || dir.trim().is_empty() {
                        return Err("base_dir must be non-empty and NUL-free".into());
                    }
                    Some(PathBuf::from(dir))
                }
                None => None,
            };
            // MCP never injects raw host secrets on resume (same boundary as sandbox_create).
            let sb = runtime
                .load_checkpoint(&args.checkpoint_dir, override_base, Vec::new())
                .map_err(|e| e.to_string())?;
            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            let quarantined = sb.quarantined_symlinks();
            let sessions = sb.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(McpSandboxEntry {
                    sb: Mutex::new(sb),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount, "quarantined": quarantined }))
        }
        "sandbox_spawn" => {
            let args: SandboxSpawnArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_spawn: {e}"))?;
            let (program, prog_args) = if let Some(cmd) = args.command {
                if args.program.is_some() {
                    return Err("cannot specify both 'command' and 'program'".into());
                }
                #[cfg(unix)]
                {
                    ("/bin/sh".to_string(), vec!["-c".to_string(), cmd])
                }
                #[cfg(windows)]
                {
                    ("cmd".to_string(), vec!["/C".to_string(), cmd])
                }
            } else {
                let prog = args
                    .program
                    .ok_or_else(|| "missing 'command' or 'program'".to_string())?;
                (prog, args.args.unwrap_or_default())
            };
            let max_dur = match args.max_duration_ms {
                Some(t) if t == 0 || t > MAX_MCP_TIMEOUT_MS => {
                    return Err(format!(
                        "max_duration_ms must be between 1 and {MAX_MCP_TIMEOUT_MS}"
                    ));
                }
                Some(t) => Some(Duration::from_millis(t)),
                None => None,
            };
            let env = parse_mcp_env(args.env)?;
            let pty = args.pty.unwrap_or(false);
            let rows = args.rows.unwrap_or(24).clamp(1, 512);
            let cols = args.cols.unwrap_or(80).clamp(1, 512);
            let max_cpu_override = args.max_cpu_secs;

            let sess = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let sess_id = sb.alloc_session_id();
                let opts = SessionOptions {
                    env,
                    max_duration: max_dur,
                    max_cpu_secs: max_cpu_override,
                    pty,
                    rows,
                    cols,
                    session_id: Some(sess_id),
                    on_output: None,
                    on_exit: None,
                };
                sb.spawn_session(&program, &prog_args, opts)
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({
                "session_id": sess.id,
                "pid": sess.pid(),
                "pty": sess.is_pty(),
            }))
        }
        "sandbox_stdin" => {
            let args: SandboxStdinArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_stdin: {e}"))?;
            let sess = lookup_live_session(sandboxes, &args.sandbox_id, &args.session_id)?;
            let mut written = 0usize;
            if let Some(data) = args.data {
                let bytes = match args.encoding.as_deref() {
                    None | Some("utf8") => {
                        if data.len() > MAX_MCP_STDIN_BYTES {
                            return Err(format!(
                                "stdin data exceeds {MAX_MCP_STDIN_BYTES} byte limit"
                            ));
                        }
                        data.into_bytes()
                    }
                    Some("base64") => base64::decode(&data, MAX_MCP_STDIN_BYTES)?,
                    Some(other) => {
                        return Err(format!(
                            "invalid encoding '{other}' (expected 'utf8' or 'base64')"
                        ));
                    }
                };
                written = bytes.len();
                sess.write_stdin(&bytes).map_err(|e| e.to_string())?;
            }
            let eof = args.eof.unwrap_or(false);
            if eof {
                sess.close_stdin();
            }
            Ok(json!({ "written": written, "eof": eof }))
        }
        "sandbox_resize" => {
            let args: SandboxResizeArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_resize: {e}"))?;
            let sess = lookup_live_session(sandboxes, &args.sandbox_id, &args.session_id)?;
            sess.resize(args.rows, args.cols)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "resized": true,
                "rows": args.rows.clamp(1, 512),
                "cols": args.cols.clamp(1, 512),
            }))
        }
        "sandbox_signal" => {
            let args: SandboxSignalArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_signal: {e}"))?;
            let sig = parse_mcp_signal(args.signal)?;
            let sess = lookup_live_session(sandboxes, &args.sandbox_id, &args.session_id)?;
            sess.send_signal(sig).map_err(|e| e.to_string())?;
            Ok(json!({ "signaled": true, "signal": sig }))
        }
        "sandbox_kill" => {
            let args: SandboxSessionIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_kill: {e}"))?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&args.sandbox_id)
                .cloned()
                .ok_or_else(|| "sandbox not found".to_string())?;
            if entry.destroyed.load(Ordering::Acquire) {
                return Err("sandbox destroyed".into());
            }
            let removed = entry
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&args.session_id);
            let killed = if let Some(sess) = removed {
                sess.kill();
                if let Ok(mut sb) = entry.sb.try_lock() {
                    let _ = sb.sync_eager_workspace();
                }
                true
            } else {
                false
            };
            Ok(json!({ "killed": killed }))
        }
        "sandbox_ps" => {
            let args: SandboxIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_ps: {e}"))?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&args.sandbox_id)
                .cloned()
                .ok_or_else(|| "sandbox not found".to_string())?;
            if entry.destroyed.load(Ordering::Acquire) {
                return Err("sandbox destroyed".into());
            }
            let mut list: Vec<(String, verso_sys::session::SessionSnapshot)> = entry
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|(id, s)| (id.clone(), s.snapshot()))
                .collect();
            list.sort_by(|a, b| a.0.cmp(&b.0));
            let arr: Vec<Value> = list
                .iter()
                .map(|(id, snap)| session_snapshot_to_json(id, snap, false))
                .collect();
            Ok(Value::Array(arr))
        }
        "sandbox_commit" => {
            if !config.allow_commit {
                return Err("sandbox_commit is disabled (start `verso mcp --allow-commit`)".into());
            }
            let args: SandboxCommitArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_commit: {e}"))?;
            let target_dir = match args.target_dir {
                Some(t) => t,
                None => match config.default_dir {
                    Some(ref d) => d
                        .to_str()
                        .ok_or_else(|| "default --dir path is not valid UTF-8".to_string())?
                        .to_string(),
                    None => {
                        return Err(
                            "missing target_dir (pass target_dir or start `verso mcp --dir <PATH>`)"
                                .into(),
                        );
                    }
                },
            };
            let report = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                let _ = sb.sync_eager_workspace();
                commit_sandbox_to_target(sb, &target_dir)
            })?;
            Ok(json!({ "committed": report.applied, "skipped": report.skipped }))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

fn build_tool_list(config: &McpConfig) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "sandbox_create",
            "description": "Create an isolated Copy-on-Write sandbox (empty or layered over a host directory). Defaults to strict offline confinement with 30s wall timeout, 60s CPU limit, 2 MiB output cap, and deferred-exec path guards.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_dir": {
                        "type": "string",
                        "description": "Optional host directory to layer CoW VFS over (defaults to --dir if set, else empty VFS)."
                    },
                    "empty": {
                        "type": "boolean",
                        "description": "Create an empty VFS even if --dir is configured."
                    },
                    "tier": {
                        "type": "string",
                        "enum": ["native_kernel", "micro_vm"],
                        "description": "Isolation tier: native_kernel (Seatbelt/Linux, default) or micro_vm (requires microvm feature)."
                    },
                    "fs_mode": {
                        "type": "string",
                        "enum": ["hybrid_cow", "virtual_mount", "virtual_only", "eager_cow"],
                        "description": "Filesystem bridge mode (default: hybrid_cow)."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400000,
                        "description": "Per-command wall-clock timeout in milliseconds (default: 30000, max: 86400000 = 24h)."
                    },
                    "max_cpu_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Per-process CPU time limit in seconds (default: 60; 0 = unlimited)."
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 67108864,
                        "description": "Maximum captured stdout/stderr bytes per stream (default: 2097152 = 2 MiB, max: 67108864 = 64 MiB)."
                    },
                    "max_memory_mib": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Opt-in RSS memory cap in MiB enforced by watchdog on macOS / cgroups on Linux (0 = disabled; killed processes exit 137 with limit_exceeded)."
                    },
                    "max_pids": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 4096,
                        "description": "Opt-in live process tree cap enforced by watchdog on macOS / cgroups on Linux (1..=4096; killed processes exit 137 with limit_exceeded)."
                    },
                    "allow_deferred_exec_paths": {
                        "type": "boolean",
                        "description": "Allow writing .git/config, .git/hooks/*, .envrc, .vscode/*, etc. inside the sandbox (default: false; host commit remains safe unless explicitly committed)."
                    },
                    "allow_pty": {
                        "type": "boolean",
                        "description": "Opt in to allocating a private PTY for interactive sandbox_spawn sessions (native_kernel Unix only; default: false)."
                    },
                    "allow_loopback_bind": {
                        "type": "boolean",
                        "description": "Opt in to binding local TCP preview servers on 127.0.0.1/::1 (macOS Seatbelt only; default: false)."
                    },
                    "allowed_bind_ports": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "description": "Opt-in allowlist of specific loopback ports (1..=65535) for preview servers (macOS Seatbelt only; implies loopback bind)."
                    },
                    "allowed_domains": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Outbound HTTP/HTTPS domain allowlist routed through the host egress proxy."
                    },
                    "allow_private_ips": {
                        "type": "boolean",
                        "description": "Allow proxy egress to private/loopback IP ranges (default: false, SSRF-blocked)."
                    },
                    "bus_channels": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Swarm coordination bus channels this sandbox may publish/subscribe to via $VERSO_BUS_URL."
                    },
                    "sender_id": {
                        "type": "string",
                        "description": "Sender identity tag on swarm bus messages (1..=128 printable chars)."
                    },
                    "read_only_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional host paths readable inside the sandbox."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Baseline environment variables injected into every command in this sandbox."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_fork",
            "description": "Create an O(1) Copy-on-Write fork of an existing sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_destroy",
            "description": "Destroy a sandbox, immediately kill all its background sessions, and revoke its egress lease (idempotent, never blocks on concurrent bash).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_read",
            "description": "Read a file from the sandbox virtual filesystem (UTF-8 text by default, or raw binary via encoding='base64').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" },
                    "encoding": {
                        "type": "string",
                        "enum": ["utf8", "base64"],
                        "description": "Output encoding: 'utf8' (default) or 'base64' (returns raw bytes base64-encoded plus byte 'size')."
                    }
                },
                "required": ["sandbox_id", "path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_write",
            "description": "Write UTF-8 text or base64-encoded binary bytes to a file in the sandbox virtual filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "encoding": {
                        "type": "string",
                        "enum": ["utf8", "base64"],
                        "description": "Input encoding: 'utf8' (default) or 'base64' for arbitrary binary bytes (up to 64 MiB decoded)."
                    }
                },
                "required": ["sandbox_id", "path", "content"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_edit",
            "description": "Perform an exact single-match string replacement in a UTF-8 sandbox file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" }
                },
                "required": ["sandbox_id", "path", "old_text", "new_text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_delete",
            "description": "Delete a file or directory from the sandbox VFS (records whiteout without mutating host base).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["sandbox_id", "path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_ls",
            "description": "List entries in a sandbox directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_grep",
            "description": "Search sandbox files with a regular expression (up to 200 matches).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "pattern": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["sandbox_id", "pattern"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_find",
            "description": "Find sandbox file paths matching a glob pattern (up to 500 results).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "pattern": { "type": "string" }
                },
                "required": ["sandbox_id", "pattern"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_diff",
            "description": "Return the structured overlay diff (created, modified, deleted) for a sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_snapshot",
            "description": "Capture an O(1) immutable named in-memory snapshot of the sandbox VFS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "snapshot": { "type": "string" }
                },
                "required": ["sandbox_id", "snapshot"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_restore",
            "description": "Restore the sandbox VFS to a previously captured in-memory snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "snapshot": { "type": "string" }
                },
                "required": ["sandbox_id", "snapshot"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_checkpoint",
            "description": "Persist a sandbox's VFS overlay, snapshots, and non-secret policy to a host directory so it survives restarts. Sensitive env vars and secrets are intentionally stripped.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "checkpoint_dir": {
                        "type": "string",
                        "description": "Destination directory on host where checkpoint files will be atomically written."
                    }
                },
                "required": ["sandbox_id", "checkpoint_dir"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_resume",
            "description": "Restore a live sandbox from a previously saved checkpoint directory. Resumed sandboxes strip saved env and privileged grants (allow_pty, allow_loopback_bind, allowed_bind_ports, allow_deferred_exec_paths, read_only_paths, allow_private_ips) to fail closed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint_dir": {
                        "type": "string",
                        "description": "Directory previously written by sandbox_checkpoint."
                    },
                    "base_dir": {
                        "type": "string",
                        "description": "Optional override host base directory if the underlying repo moved."
                    }
                },
                "required": ["checkpoint_dir"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_bash",
            "description": "Execute a shell command inside the kernel-confined sandbox (runs concurrently). Supports per-command env, stdin/stdin_base64, and timeout/CPU/output overrides. Returns exit_code, stdout, stderr, timed_out, truncated, duration_us, and optional limit_exceeded.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "command": { "type": "string" },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Per-command environment overrides (merged over sandbox env)."
                    },
                    "stdin": {
                        "type": "string",
                        "description": "One-shot UTF-8 stdin payload (up to 16 MiB; mutually exclusive with stdin_base64)."
                    },
                    "stdin_base64": {
                        "type": "string",
                        "description": "One-shot base64-encoded binary stdin payload (up to 16 MiB decoded; mutually exclusive with stdin)."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400000,
                        "description": "Per-command wall-clock timeout override in milliseconds."
                    },
                    "max_cpu_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Per-command CPU limit override in seconds (0 = unlimited)."
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 67108864,
                        "description": "Per-command stdout/stderr capture limit override in bytes."
                    }
                },
                "required": ["sandbox_id", "command"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_spawn",
            "description": "Spawn a long-lived background or interactive process session inside a sandbox (Unix native_kernel). Persists across tool calls until it exits or is killed; interact via sandbox_stdin/resize/signal/kill/wait/ps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "command": {
                        "type": "string",
                        "description": "Shell command executed via /bin/sh -c (mutually exclusive with program)."
                    },
                    "program": {
                        "type": "string",
                        "description": "Direct executable path/name (mutually exclusive with command)."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Arguments passed to program."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Per-session environment overrides."
                    },
                    "max_duration_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400000,
                        "description": "Optional wall-clock lifetime cap in milliseconds (default: unlimited until killed or sandbox destroyed)."
                    },
                    "max_cpu_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional per-session CPU limit in seconds (0 = unlimited)."
                    },
                    "pty": {
                        "type": "boolean",
                        "description": "Allocate a private PTY for terminal programs (requires allow_pty: true on sandbox_create)."
                    },
                    "rows": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 512,
                        "description": "Initial PTY height in rows (default: 24)."
                    },
                    "cols": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 512,
                        "description": "Initial PTY width in columns (default: 80)."
                    }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_stdin",
            "description": "Write UTF-8 or base64 bytes to a running session's stdin and/or send EOF (lock-free, never blocks on concurrent bash).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "session_id": { "type": "string" },
                    "data": { "type": "string" },
                    "encoding": {
                        "type": "string",
                        "enum": ["utf8", "base64"],
                        "description": "Encoding of data: 'utf8' (default) or 'base64'."
                    },
                    "eof": {
                        "type": "boolean",
                        "description": "Close the session's stdin pipe after writing data (default: false)."
                    }
                },
                "required": ["sandbox_id", "session_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_resize",
            "description": "Resize a PTY session's terminal window (rows/cols clamped to 1..=512; lock-free).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "session_id": { "type": "string" },
                    "rows": { "type": "integer", "minimum": 1, "maximum": 512 },
                    "cols": { "type": "integer", "minimum": 1, "maximum": 512 }
                },
                "required": ["sandbox_id", "session_id", "rows", "cols"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_signal",
            "description": "Send a POSIX signal to a running session's process group (default: SIGTERM; lock-free).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "session_id": { "type": "string" },
                    "signal": {
                        "description": "Signal name (SIGINT, SIGTERM, SIGKILL, SIGHUP, SIGUSR1, SIGUSR2) or integer 1..=64 (default: SIGTERM)."
                    }
                },
                "required": ["sandbox_id", "session_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_kill",
            "description": "Forcefully terminate and remove a session and its entire process group (idempotent, lock-free).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "session_id": { "type": "string" }
                },
                "required": ["sandbox_id", "session_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_wait",
            "description": "Wait concurrently for a session to exit (or up to timeout_ms) and return its full snapshot including stdout, stderr, exit_code, timed_out, truncated, and optional limit_exceeded.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "session_id": { "type": "string" },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400000,
                        "description": "Optional wait timeout in milliseconds (returns running=true snapshot if still alive)."
                    }
                },
                "required": ["sandbox_id", "session_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_ps",
            "description": "List all sessions in a sandbox with compact metadata (session_id, pid, running, pty, exit_code, stdout_bytes, stderr_bytes). Omits raw stdout/stderr buffers—use sandbox_wait to read output (lock-free).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }),
    ];

    if config.allow_commit {
        let required = if config.default_dir.is_some() {
            json!(["sandbox_id"])
        } else {
            json!(["sandbox_id", "target_dir"])
        };
        tools.push(json!({
            "name": "sandbox_commit",
            "description": "Commit sandbox overlay changes symlink-safely to an existing host directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "target_dir": {
                        "type": "string",
                        "description": "Existing non-symlink host directory (defaults to --dir if configured)."
                    }
                },
                "required": required,
                "additionalProperties": false
            }
        }));
    }

    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use verso_runtime::RuntimeConfig;

    fn make_test_runtime() -> Arc<VersoRuntime> {
        VersoRuntime::new(RuntimeConfig {
            warm_pool_size: 0,
            enable_multiplexed_vfs: false,
            ..RuntimeConfig::default()
        })
        .expect("test runtime init")
    }

    fn run_mcp_bytes(input: &[u8], config: McpConfig) -> Vec<Value> {
        let rt = make_test_runtime();
        let mut out = Vec::new();
        serve_mcp_stdio(rt, Cursor::new(input), &mut out, config).expect("serve_mcp_stdio");
        String::from_utf8(out)
            .expect("stdout must be valid UTF-8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("each line must be valid JSON-RPC"))
            .collect()
    }

    fn parse_tool_payload(resp: &Value) -> Value {
        assert!(
            resp.get("error").is_none(),
            "expected tool success, got protocol error: {resp}"
        );
        let result = &resp["result"];
        assert_ne!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "expected non-error tool result, got: {resp}"
        );
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool content[0].text must be string");
        serde_json::from_str(text).expect("tool text payload must be JSON")
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "verso-mcp-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn mcp_initialize_notifications_ping_and_tools_list() {
        let script = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
            "\n",
        );

        let replies = run_mcp_bytes(script.as_bytes(), McpConfig::default());
        // Two notifications MUST produce zero replies -> 5 replies total.
        assert_eq!(replies.len(), 5, "replies: {replies:?}");

        assert_eq!(replies[0]["id"], 1);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(
            replies[0]["result"]["capabilities"]["tools"]["listChanged"],
            false
        );
        assert_eq!(replies[0]["result"]["serverInfo"]["name"], "verso");
        assert_eq!(
            replies[0]["result"]["serverInfo"]["version"],
            SERVER_VERSION
        );

        assert_eq!(replies[1]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(replies[2]["result"]["protocolVersion"], "2025-03-26");

        assert_eq!(replies[3]["id"], 4);
        assert_eq!(replies[3]["result"], json!({}));

        let tools = replies[4]["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(tools.len(), 23);
        for t in tools {
            assert_ne!(t["name"], "sandbox_commit");
            assert!(t["description"].as_str().is_some_and(|s| !s.is_empty()));
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }

        // With allow_commit == true, 24 tools including sandbox_commit
        let list_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let replies_commit = run_mcp_bytes(
            format!("{list_req}\n").as_bytes(),
            McpConfig {
                allow_commit: true,
                default_dir: None,
            },
        );
        let tools_commit = replies_commit[0]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools_commit.len(), 24);
        let commit_tool = tools_commit
            .iter()
            .find(|t| t["name"] == "sandbox_commit")
            .expect("sandbox_commit present");
        assert_eq!(
            commit_tool["inputSchema"]["required"],
            json!(["sandbox_id", "target_dir"])
        );

        // With allow_commit == true AND default_dir == Some(...), target_dir becomes optional
        let tmp = make_temp_dir("schema-default");
        let replies_default = run_mcp_bytes(
            format!("{list_req}\n").as_bytes(),
            McpConfig {
                allow_commit: true,
                default_dir: Some(tmp.clone()),
            },
        );
        let tools_default = replies_default[0]["result"]["tools"].as_array().unwrap();
        let commit_tool_def = tools_default
            .iter()
            .find(|t| t["name"] == "sandbox_commit")
            .unwrap();
        assert_eq!(
            commit_tool_def["inputSchema"]["required"],
            json!(["sandbox_id"])
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mcp_full_sandbox_tool_lifecycle() {
        #[cfg(unix)]
        let bash_cmd = "cat src/hello.txt";
        #[cfg(not(unix))]
        let bash_cmd = "echo forked";

        let script = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt","content":"hello world\nsecond line\n"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_edit","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt","old_text":"world","new_text":"verso"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_ls","arguments":{"sandbox_id":"sb-1","path":"src"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sandbox_grep","arguments":{"sandbox_id":"sb-1","pattern":"verso"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sandbox_find","arguments":{"sandbox_id":"sb-1","pattern":"*.txt"}}}),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sandbox_diff","arguments":{"sandbox_id":"sb-1"}}}),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sandbox_snapshot","arguments":{"sandbox_id":"sb-1","snapshot":"s1"}}}),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sandbox_delete","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt"}}}),
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt"}}}),
            json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"sandbox_restore","arguments":{"sandbox_id":"sb-1","snapshot":"s1"}}}),
            json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt"}}}),
            json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"sandbox_fork","arguments":{"sandbox_id":"sb-1"}}}),
            json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-2","path":"src/hello.txt","content":"forked\n"}}}),
            json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"src/hello.txt"}}}),
            json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"sandbox_destroy","arguments":{"sandbox_id":"sb-1"}}}),
            json!({"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"sandbox_destroy","arguments":{"sandbox_id":"sb-1"}}}),
            json!({"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-2","command":bash_cmd}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let replies = run_mcp_bytes(script.as_bytes(), McpConfig::default());
        assert_eq!(replies.len(), 19);
        let by_id: HashMap<i64, Value> = replies
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        assert_eq!(parse_tool_payload(&by_id[&1])["sandbox_id"], "sb-1");
        assert_eq!(parse_tool_payload(&by_id[&2])["written"], true);
        assert_eq!(
            parse_tool_payload(&by_id[&3])["content"],
            "hello world\nsecond line\n"
        );
        assert_eq!(parse_tool_payload(&by_id[&4])["edited"], true);
        assert_eq!(parse_tool_payload(&by_id[&5])[0]["name"], "hello.txt");
        assert_eq!(parse_tool_payload(&by_id[&6])[0]["path"], "src/hello.txt");
        assert_eq!(parse_tool_payload(&by_id[&7])[0], "src/hello.txt");
        assert!(
            parse_tool_payload(&by_id[&8])
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["path"] == "src/hello.txt" && c["kind"] == "created")
        );
        assert_eq!(parse_tool_payload(&by_id[&9])["snapshot"], "s1");
        assert_eq!(parse_tool_payload(&by_id[&10])["deleted"], true);
        assert_eq!(by_id[&11]["result"]["isError"], true);
        assert_eq!(parse_tool_payload(&by_id[&12])["restored"], true);
        assert_eq!(
            parse_tool_payload(&by_id[&13])["content"],
            "hello verso\nsecond line\n"
        );
        assert_eq!(parse_tool_payload(&by_id[&14])["sandbox_id"], "sb-2");
        assert_eq!(parse_tool_payload(&by_id[&15])["written"], true);
        assert_eq!(
            parse_tool_payload(&by_id[&16])["content"],
            "hello verso\nsecond line\n"
        );
        assert_eq!(parse_tool_payload(&by_id[&17])["destroyed"], true);
        assert_eq!(parse_tool_payload(&by_id[&18])["destroyed"], false);
        let bash_out = parse_tool_payload(&by_id[&19]);
        assert_eq!(bash_out["exit_code"], 0);
        assert_eq!(bash_out["stdout"].as_str().unwrap().trim(), "forked");
    }

    #[test]
    fn mcp_commit_fail_closed_and_enabled_validation() {
        let root = make_temp_dir("commit");
        let base_dir = root.join("base");
        let target_dir = root.join("target");
        let missing_dir = root.join("does-not-exist");
        let regular_file = root.join("plain.txt");
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(base_dir.join("keep.txt"), "old\n").unwrap();
        std::fs::write(base_dir.join("remove.txt"), "bye\n").unwrap();
        std::fs::write(target_dir.join("keep.txt"), "old\n").unwrap();
        std::fs::write(target_dir.join("remove.txt"), "bye\n").unwrap();
        std::fs::write(&regular_file, "file").unwrap();

        #[cfg(unix)]
        let symlink_dir = {
            let link = root.join("target-link");
            std::os::unix::fs::symlink(&target_dir, &link).unwrap();
            link
        };

        // 1. Fail-closed when allow_commit == false
        let denied_script = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"a.txt","content":"hi"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":missing_dir.display().to_string()}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let denied_replies = run_mcp_bytes(denied_script.as_bytes(), McpConfig::default());
        assert_eq!(denied_replies[2]["result"]["isError"], true);
        assert!(
            denied_replies[2]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("disabled")
        );
        assert!(!missing_dir.exists(), "must not create missing_dir");

        // 2. Enabled with default_dir + explicit validation rejections
        let mut reqs = vec![
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"base_dir":base_dir.display().to_string()}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"created.txt","content":"new\n"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"keep.txt","content":"updated\n"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_delete","arguments":{"sandbox_id":"sb-1","path":"remove.txt"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":""}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":missing_dir.display().to_string()}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":regular_file.display().to_string()}}}),
            // Omit target_dir -> defaults to config.default_dir (target_dir)
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1"}}}),
        ];
        #[cfg(unix)]
        {
            reqs.push(json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":symlink_dir.display().to_string()}}}));
            reqs.push(json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sandbox_commit","arguments":{"sandbox_id":"sb-1","target_dir":format!("{}/", symlink_dir.display())}}}));
        }

        let enabled_script = reqs.iter().map(|v| format!("{v}\n")).collect::<String>();
        let enabled_replies = run_mcp_bytes(
            enabled_script.as_bytes(),
            McpConfig {
                allow_commit: true,
                default_dir: Some(target_dir.clone()),
            },
        );
        let by_id: HashMap<i64, Value> = enabled_replies
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        assert_eq!(by_id[&5]["result"]["isError"], true);
        assert_eq!(by_id[&6]["result"]["isError"], true);
        assert!(
            !missing_dir.exists(),
            "missing target_dir must never be created"
        );
        assert_eq!(by_id[&7]["result"]["isError"], true);
        assert_eq!(parse_tool_payload(&by_id[&8])["committed"], 3);
        #[cfg(unix)]
        {
            assert_eq!(by_id[&9]["result"]["isError"], true);
            assert_eq!(by_id[&10]["result"]["isError"], true);
        }

        assert_eq!(
            std::fs::read_to_string(target_dir.join("created.txt")).unwrap(),
            "new\n"
        );
        assert_eq!(
            std::fs::read_to_string(target_dir.join("keep.txt")).unwrap(),
            "updated\n"
        );
        assert!(!target_dir.join("remove.txt").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_default_dir_empty_flag_and_no_secrets() {
        let base = make_temp_dir("default-dir");
        std::fs::write(base.join("seeded.txt"), "from-default-dir").unwrap();

        let script = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"seeded.txt"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"empty":true}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-2","path":"seeded.txt"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"secrets":[{"env_var":"HOME","host":"example.com"}]}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let replies = run_mcp_bytes(
            script.as_bytes(),
            McpConfig {
                allow_commit: false,
                default_dir: Some(base.clone()),
            },
        );
        assert_eq!(
            parse_tool_payload(&replies[1])["content"],
            "from-default-dir"
        );
        assert_eq!(replies[3]["result"]["isError"], true);
        assert_eq!(
            replies[4]["result"]["isError"], true,
            "sandbox_create must reject secrets field"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mcp_protocol_errors_utf8_recovery_and_security_guards() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"{not valid json\n");
        raw.extend_from_slice(&[0xff, 0xfe, b'\n']);
        raw.extend_from_slice(b"[1, 2, 3]\n");
        raw.extend_from_slice(br#"{"jsonrpc":"1.0","id":10,"method":"ping"}"#);
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":11}"#);
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":12,"method":"no/such"}"#);
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"no_such_tool"}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"sandbox_read","arguments":"not-an-object"}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-999","path":"a.txt"}}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"sandbox_delete","arguments":{"sandbox_id":"sb-1","path":".git/hooks/pre-commit"}}}"#,
        );
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":18,"method":"ping"}"#);
        raw.push(b'\n');

        let replies = run_mcp_bytes(&raw, McpConfig::default());
        assert_eq!(replies.len(), 12);

        assert_eq!(replies[0]["error"]["code"], ERR_PARSE);
        assert_eq!(replies[0]["id"], Value::Null);
        assert_eq!(replies[1]["error"]["code"], ERR_PARSE);
        assert_eq!(replies[1]["id"], Value::Null);
        assert_eq!(replies[2]["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(replies[3]["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(replies[3]["id"], 10);
        assert_eq!(replies[4]["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(replies[4]["id"], 11);
        assert_eq!(replies[5]["error"]["code"], ERR_METHOD_NOT_FOUND);
        assert_eq!(replies[5]["id"], 12);
        assert_eq!(replies[6]["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(replies[6]["id"], 13);
        assert_eq!(replies[7]["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(replies[7]["id"], 14);
        assert_eq!(replies[8]["result"]["isError"], true);
        assert_eq!(replies[8]["id"], 15);
        assert_eq!(parse_tool_payload(&replies[9])["sandbox_id"], "sb-1");
        assert_eq!(replies[10]["result"]["isError"], true);
        assert_eq!(replies[10]["id"], 17);
        // Server recovered after parse/UTF-8/tool errors and still answers ping
        assert_eq!(replies[11]["id"], 18);
        assert_eq!(replies[11]["result"], json!({}));
    }

    #[test]
    #[cfg(unix)]
    fn mcp_concurrent_bash_bus_no_head_of_line_blocking() {
        let script = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"bus_channels":["mcp-room"],"sender_id":"beta"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"bus_channels":["mcp-room"],"sender_id":"alpha"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-1","command":r#"curl -sS --max-time 5 "$VERSO_BUS_URL/mcp-room?after=0&wait_ms=4000""#}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-2","command":r#"sleep 0.08 && curl -sS --max-time 5 -X POST "$VERSO_BUS_URL/mcp-room" -d "hello-from-alpha""#}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let replies = run_mcp_bytes(script.as_bytes(), McpConfig::default());
        assert_eq!(replies.len(), 4);
        let by_id: HashMap<i64, Value> = replies
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        let beta = parse_tool_payload(&by_id[&3]);
        let alpha = parse_tool_payload(&by_id[&4]);
        assert_eq!(alpha["exit_code"], 0, "alpha: {alpha}");
        assert_eq!(beta["exit_code"], 0, "beta: {beta}");
        let beta_stdout = beta["stdout"].as_str().unwrap_or("");
        assert!(
            beta_stdout.contains("hello-from-alpha") && beta_stdout.contains("alpha"),
            "beta must receive alpha's concurrent bus message: {beta}"
        );
    }

    #[test]
    fn mcp_task_container_binary_io_checkpoint_and_adversarial_guards() {
        let ckpt_root = make_temp_dir("ckpt");
        let ckpt_dir = ckpt_root.join("saved");
        let raw_bin: Vec<u8> = vec![0x00, 0x89, b'P', b'N', b'G', 0xff, 0xfe, 0x0a];
        let raw_b64 = base64::encode(&raw_bin);

        // 1. Create sandbox with new knobs, verify adversarial rejections, binary I/O, per-cmd env/stdin, checkpoint.
        #[cfg(unix)]
        let bash_env_stdin_cmd = "printf '%s|%s' \"$TURN_TAG\" \"$(cat)\"";
        #[cfg(not(unix))]
        let bash_env_stdin_cmd = "echo %TURN_TAG%";

        let script1 = [
            // Adversarial rejections
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"timeout_ms":0}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"max_pids":0}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"max_pids":4097}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"allowed_bind_ports":[0]}}}),
            // Valid create with task-container knobs
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"max_cpu_secs":120,"max_output_bytes":4194304,"max_pids":64,"allow_deferred_exec_paths":true,"env":{"SECRET_LIKE":"must-strip"}}}}),
            // Binary write + read round-trip
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"blob.bin","content":raw_b64,"encoding":"base64"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"blob.bin","encoding":"base64"}}}),
            // Malformed base64 rejected
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sandbox_write","arguments":{"sandbox_id":"sb-1","path":"bad.bin","content":"!!!not-b64!!!","encoding":"base64"}}}),
            // Per-command env + stdin
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-1","command":bash_env_stdin_cmd,"env":{"TURN_TAG":"turn-42"},"stdin":"from-stdin","timeout_ms":15000,"max_cpu_secs":30,"max_output_bytes":1048576}}}),
            // Mutually exclusive stdin + stdin_base64 rejected
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-1","command":"echo hi","stdin":"a","stdin_base64":"YQ=="}}}),
            // Save checkpoint
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sandbox_checkpoint","arguments":{"sandbox_id":"sb-1","checkpoint_dir":ckpt_dir.display().to_string()}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let replies1 = run_mcp_bytes(script1.as_bytes(), McpConfig::default());
        let by_id1: HashMap<i64, Value> = replies1
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        for bad_id in [1, 2, 3, 4, 8, 10] {
            assert_eq!(
                by_id1[&bad_id]["result"]["isError"], true,
                "request {bad_id} must fail: {}",
                by_id1[&bad_id]
            );
        }
        assert_eq!(parse_tool_payload(&by_id1[&5])["sandbox_id"], "sb-1");
        let w = parse_tool_payload(&by_id1[&6]);
        assert_eq!(w["written"], true);
        assert_eq!(w["size"], raw_bin.len());
        let r = parse_tool_payload(&by_id1[&7]);
        assert_eq!(r["encoding"], "base64");
        assert_eq!(r["size"], raw_bin.len());
        assert_eq!(
            base64::decode(r["content"].as_str().unwrap(), 1024).unwrap(),
            raw_bin
        );
        let bash_res = parse_tool_payload(&by_id1[&9]);
        assert_eq!(bash_res["exit_code"], 0, "bash_res: {bash_res}");
        #[cfg(unix)]
        assert_eq!(bash_res["stdout"], "turn-42|from-stdin");
        let ckpt_res = parse_tool_payload(&by_id1[&11]);
        assert_eq!(ckpt_res["sandbox_id"], "sb-1");

        // 2. Resume in a brand-new VersoRuntime (simulating full daemon restart).
        // Verify secrets rejected on resume, binary bytes preserved, and saved env stripped.
        #[cfg(unix)]
        let check_env_cmd = "printf '%s' \"${SECRET_LIKE:-stripped}\"";
        #[cfg(not(unix))]
        let check_env_cmd = "echo ok";

        let script2 = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_resume","arguments":{"checkpoint_dir":ckpt_dir.display().to_string(),"secrets":[]}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_resume","arguments":{"checkpoint_dir":ckpt_dir.display().to_string()}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_read","arguments":{"sandbox_id":"sb-1","path":"blob.bin","encoding":"base64"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-1","command":check_env_cmd}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let replies2 = run_mcp_bytes(script2.as_bytes(), McpConfig::default());
        let by_id2: HashMap<i64, Value> = replies2
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        assert_eq!(
            by_id2[&1]["result"]["isError"], true,
            "sandbox_resume must reject secrets field"
        );
        assert_eq!(parse_tool_payload(&by_id2[&2])["sandbox_id"], "sb-1");
        let r2 = parse_tool_payload(&by_id2[&3]);
        assert_eq!(
            base64::decode(r2["content"].as_str().unwrap(), 1024).unwrap(),
            raw_bin
        );
        #[cfg(unix)]
        assert_eq!(parse_tool_payload(&by_id2[&4])["stdout"], "stripped");

        let _ = std::fs::remove_dir_all(&ckpt_root);
    }

    #[test]
    #[cfg(unix)]
    fn mcp_sessions_spawn_stdin_ps_wait_kill_and_lock_free_control() {
        let script = [
            // Create both sandboxes up front so IDs are sb-1 and sb-2
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{}}}),
            // sb-1: interactive pipe session (cat + stdin + EOF + wait -> exit_code 0)
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_spawn","arguments":{"sandbox_id":"sb-1","command":"cat && echo DONE"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_ps","arguments":{"sandbox_id":"sb-1"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sandbox_stdin","arguments":{"sandbox_id":"sb-1","session_id":"sess-1","data":"hello-mcp\n","eof":true}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sandbox_wait","arguments":{"sandbox_id":"sb-1","session_id":"sess-1","timeout_ms":5000}}}),
            // sb-2: long-lived sleeper + concurrent sandbox_bash holding entry.sb:
            // sandbox_ps, sandbox_signal, sandbox_kill & sandbox_destroy must run lock-free
            // and wake up an unbounded sandbox_wait immediately!
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sandbox_spawn","arguments":{"sandbox_id":"sb-2","command":"sleep 30"}}}),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sandbox_wait","arguments":{"sandbox_id":"sb-2","session_id":"sess-1"}}}),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sandbox_bash","arguments":{"sandbox_id":"sb-2","command":"sleep 0.25 && echo bash-ok"}}}),
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sandbox_ps","arguments":{"sandbox_id":"sb-2"}}}),
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sandbox_signal","arguments":{"sandbox_id":"sb-2","session_id":"sess-1","signal":"SIGTERM"}}}),
            json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"sandbox_kill","arguments":{"sandbox_id":"sb-2","session_id":"sess-1"}}}),
            json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"sandbox_destroy","arguments":{"sandbox_id":"sb-2"}}}),
        ]
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();

        let started = Instant::now();
        let replies = run_mcp_bytes(script.as_bytes(), McpConfig::default());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "lock-free kill/destroy must wake unbounded wait promptly, took {:?}",
            started.elapsed()
        );
        assert_eq!(replies.len(), 13);
        let by_id: HashMap<i64, Value> = replies
            .into_iter()
            .map(|r| (r["id"].as_i64().unwrap(), r))
            .collect();

        assert_eq!(parse_tool_payload(&by_id[&1])["sandbox_id"], "sb-1");
        assert_eq!(parse_tool_payload(&by_id[&2])["sandbox_id"], "sb-2");
        assert_eq!(parse_tool_payload(&by_id[&3])["session_id"], "sess-1");
        let ps1 = parse_tool_payload(&by_id[&4]);
        let ps_arr = ps1.as_array().expect("ps array");
        assert_eq!(ps_arr.len(), 1);
        assert_eq!(ps_arr[0]["session_id"], "sess-1");
        // Compact metadata: omits raw stdout/stderr
        assert!(ps_arr[0].get("stdout").is_none());
        assert!(ps_arr[0].get("stderr").is_none());
        assert!(ps_arr[0].get("stdout_bytes").is_some());

        let stdin_res = parse_tool_payload(&by_id[&5]);
        assert_eq!(stdin_res["written"], 10);
        assert_eq!(stdin_res["eof"], true);

        let wait1 = parse_tool_payload(&by_id[&6]);
        assert_eq!(wait1["running"], false);
        assert_eq!(wait1["exit_code"], 0);
        assert_eq!(wait1["stdout"], "hello-mcp\nDONE\n");

        assert_eq!(parse_tool_payload(&by_id[&7])["session_id"], "sess-1");
        let wait2 = parse_tool_payload(&by_id[&8]);
        assert_eq!(wait2["running"], false);
        assert_eq!(parse_tool_payload(&by_id[&12])["killed"], true);
        assert_eq!(parse_tool_payload(&by_id[&13])["destroyed"], true);
    }

    #[test]
    fn mcp_write_help_contains_flags_and_tools() {
        let mut buf = Vec::new();
        write_mcp_help(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        for needle in [
            "verso mcp",
            "--dir",
            "--allow-commit",
            "--max-concurrent",
            "sandbox_create",
            "sandbox_bash",
            "sandbox_checkpoint",
            "sandbox_resume",
            "sandbox_spawn",
            "sandbox_stdin",
            "sandbox_resize",
            "sandbox_signal",
            "sandbox_kill",
            "sandbox_wait",
            "sandbox_ps",
            "sandbox_commit",
        ] {
            assert!(text.contains(needle), "help missing '{needle}'");
        }
    }
}
