//! Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio (`verso mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` using only `std`, `serde`, and
//! `serde_json`. `stdout` carries strictly JSON-RPC 2.0 frames; fast VFS tools execute inline
//! in microseconds while `sandbox_bash` (and contended fast VFS ops) execute concurrently on
//! scoped worker threads with bounded admission and panic isolation.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use verso_policy::{FsBridgeMode, IsolationTier, SandboxPolicy};
use verso_runtime::rpc::{commit_sandbox_to_target, validate_bus_channel, validate_domain_pattern};
use verso_runtime::{Sandbox, VersoRuntime};

const MAX_MCP_LINE_BYTES: usize = 80 * 1024 * 1024;
const MAX_MCP_INFLIGHT_EXECS: usize = 256;
const MAX_MCP_SANDBOXES: usize = 65_536;
const MAX_MCP_TIMEOUT_MS: u64 = 3_600_000;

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
    destroyed: AtomicBool,
    inflight_ops: AtomicUsize,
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
struct SandboxWriteArgs {
    sandbox_id: String,
    path: String,
    content: String,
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
  stdout carries strictly JSON-RPC 2.0 frames. Supports `initialize`, `notifications/initialized`,
  `notifications/cancelled`, `ping`, `tools/list`, and `tools/call`.
  `sandbox_bash` executes concurrently (up to 256 in-flight operations); closing stdin drains all
  in-flight workers and cleans up sandboxes cleanly before exiting 0.

TOOLS (14 default, 15 with --allow-commit):
  sandbox_create            Create a CoW sandbox (empty or layered over `--dir` / `base_dir`)
  sandbox_fork              O(1) Copy-on-Write fork of an existing sandbox
  sandbox_destroy           Destroy a sandbox and revoke its egress lease
  sandbox_read              Read a file from the sandbox VFS
  sandbox_write             Write a file in the sandbox VFS (blocks deferred-exec paths)
  sandbox_edit              Exact single-match string replacement in a sandbox UTF-8 file
  sandbox_delete            Delete a file or directory from the sandbox VFS (whiteout on base)
  sandbox_ls                List directory entries in the sandbox VFS
  sandbox_grep              Regex search across sandbox files (capped at 200 matches)
  sandbox_find              Glob search across sandbox file paths (capped at 500 paths)
  sandbox_diff              Structured overlay diff (created/modified/deleted)
  sandbox_snapshot          Capture an O(1) named VFS snapshot
  sandbox_restore           Roll back sandbox VFS to a named snapshot
  sandbox_bash              [Concurrent] Execute a shell command inside the confined sandbox
  sandbox_commit            [--allow-commit only] Symlink-safely commit overlay diff to host dir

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

                    // Concurrent dispatch for `sandbox_bash`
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
                                    run_bash_tool(&entry_arc, &bash_args.command)
                                }))
                                .unwrap_or_else(|_| Err("internal MCP execution panic".into()));
                            match outcome {
                                Ok(val) => write_tool_ok(w_ref, id, &val),
                                Err(err) => write_tool_err(w_ref, id, &err),
                            }
                        });
                        continue;
                    }

                    // Avoid head-of-line blocking if a fast VFS op targets a sandbox with
                    // any in-flight `sandbox_bash` or offloaded operation.
                    let contended_entry = if tool_name != "sandbox_destroy"
                        && let Some(sid) = arguments.get("sandbox_id").and_then(Value::as_str)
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
            | "sandbox_bash"
            | "sandbox_commit"
    )
}

fn run_bash_tool(entry: &Arc<McpSandboxEntry>, command: &str) -> Result<Value, String> {
    let mut sb = entry.sb.lock().unwrap_or_else(|e| e.into_inner());
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    let out = sb.bash(command).map_err(|e| e.to_string())?;
    Ok(json!({
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "stdout": out.stdout_str(),
        "stderr": out.stderr_str(),
        "duration_us": out.duration_us,
        "truncated": out.truncated,
    }))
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
            if let Some(env_map) = args.env {
                for (k, v) in env_map {
                    if k.is_empty() || k.contains('=') || k.contains('\0') {
                        return Err(format!("invalid env var name '{k}'"));
                    }
                    if v.contains('\0') {
                        return Err(format!("env var '{k}' value must not contain NUL bytes"));
                    }
                    pol = pol.with_env(k, v);
                }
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
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(McpSandboxEntry {
                    sb: Mutex::new(sb),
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
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cid.clone(),
                Arc::new(McpSandboxEntry {
                    sb: Mutex::new(child),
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
            }
            Ok(json!({ "destroyed": entry.is_some() }))
        }
        "sandbox_read" => {
            let args: SandboxPathArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_read: {e}"))?;
            let content = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.read_file(&args.path).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "content": content }))
        }
        "sandbox_write" => {
            let args: SandboxWriteArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_write: {e}"))?;
            with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.write_file(&args.path, args.content.as_bytes())
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({ "written": true }))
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
                sb.list_dir(&path).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(entries).map_err(|e| e.to_string())
        }
        "sandbox_grep" => {
            let args: SandboxGrepArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_grep: {e}"))?;
            let hits = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.grep(&args.pattern, args.path.as_deref(), 200)
                    .map_err(|e| e.to_string())
            })?;
            serde_json::to_value(hits).map_err(|e| e.to_string())
        }
        "sandbox_find" => {
            let args: SandboxFindArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_find: {e}"))?;
            let files = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                sb.find_glob(&args.pattern, 500).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(files).map_err(|e| e.to_string())
        }
        "sandbox_diff" => {
            let args: SandboxIdArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_diff: {e}"))?;
            let diff = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| Ok(sb.diff()))?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "sandbox_snapshot" => {
            let args: SandboxSnapshotArgs = serde_json::from_value(arguments)
                .map_err(|e| format!("invalid arguments for sandbox_snapshot: {e}"))?;
            let snap = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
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
            let committed = with_live_sandbox(sandboxes, &args.sandbox_id, |sb| {
                commit_sandbox_to_target(sb, &target_dir)
            })?;
            Ok(json!({ "committed": committed }))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

fn build_tool_list(config: &McpConfig) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "sandbox_create",
            "description": "Create an isolated Copy-on-Write sandbox (empty or layered over a host directory).",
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
                        "enum": ["native_kernel", "micro_vm"]
                    },
                    "fs_mode": {
                        "type": "string",
                        "enum": ["hybrid_cow", "virtual_mount", "virtual_only", "eager_cow"]
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600000
                    },
                    "allowed_domains": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "allow_private_ips": { "type": "boolean" },
                    "bus_channels": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "sender_id": { "type": "string" },
                    "read_only_paths": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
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
            "description": "Destroy a sandbox and revoke its egress lease (idempotent).",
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
            "description": "Read a file from the sandbox virtual filesystem.",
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
            "name": "sandbox_write",
            "description": "Write UTF-8 content to a file in the sandbox virtual filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" }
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
            "description": "Capture an O(1) immutable named snapshot of the sandbox VFS.",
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
            "description": "Restore the sandbox VFS to a previously captured named snapshot.",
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
            "name": "sandbox_bash",
            "description": "Execute a shell command inside the kernel-confined sandbox (runs concurrently).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "command": { "type": "string" }
                },
                "required": ["sandbox_id", "command"],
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
        assert_eq!(tools.len(), 14);
        for t in tools {
            assert_ne!(t["name"], "sandbox_commit");
            assert!(t["description"].as_str().is_some_and(|s| !s.is_empty()));
            assert_eq!(t["inputSchema"]["type"], "object");
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
        }

        // With allow_commit == true, 15 tools including sandbox_commit
        let list_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let replies_commit = run_mcp_bytes(
            format!("{list_req}\n").as_bytes(),
            McpConfig {
                allow_commit: true,
                default_dir: None,
            },
        );
        let tools_commit = replies_commit[0]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools_commit.len(), 15);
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
            "sandbox_commit",
        ] {
            assert!(text.contains(needle), "help missing '{needle}'");
        }
    }
}
