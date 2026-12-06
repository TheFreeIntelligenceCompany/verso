//! Concurrent, multiplexed duplex JSONL RPC server (`verso rpc`) allowing any
//! external language (TypeScript, Python, Go, Rust) to drive hundreds or thousands
//! of Verso sandboxes — including simultaneous `exec`/`bash` runs and real-time
//! `$VERSO_BUS_URL` cross-sandbox coordination — over a single stdin/stdout pipe.

use crate::sandbox::{ExecOptions, ManagedSession, Sandbox, SessionOptions, VersoRuntime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use verso_policy::base64;
use verso_policy::{FsBridgeMode, SandboxPolicy, SecretInjectionRule};
use verso_sys::{StreamKind, StreamSink};
use verso_vfs::{FileChange, vfs::MAX_VFS_FILE_BYTES};

const MAX_RPC_INFLIGHT_EXECS: usize = 256;
const MAX_RPC_SANDBOXES: usize = 65_536;
const MAX_RPC_TIMEOUT_MS: u64 = 86_400_000; // 24 hour upper bound
const MAX_RPC_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_RPC_PIDS: u64 = 4_096;
const MAX_RPC_STDIN_BYTES: usize = 16 * 1024 * 1024;
const RPC_WRITER_CHANNEL_CAP: usize = 4_096;

/// Configuration options governing JSONL RPC server capabilities.
#[derive(Debug, Clone, Default)]
pub struct RpcOptions {
    /// Whether the `commit` operation is permitted to write sandbox overlay diffs back to
    /// existing host directories. Defaults to `false` (fail-closed).
    pub allow_commit: bool,
}

struct RpcSandboxEntry {
    sb: Mutex<Sandbox>,
    sessions: Arc<Mutex<HashMap<String, Arc<ManagedSession>>>>,
    destroyed: AtomicBool,
    inflight_ops: AtomicUsize,
}

impl RpcSandboxEntry {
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

struct SandboxInflightGuard(Arc<RpcSandboxEntry>);

impl Drop for SandboxInflightGuard {
    fn drop(&mut self) {
        self.0.inflight_ops.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Deserialize)]
struct RpcSecretSpec {
    env_var: String,
    host: String,
    #[serde(default)]
    path_prefix: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    id: Option<Value>,
    op: String,
    #[serde(default)]
    sandbox_id: Option<String>,
    #[serde(default)]
    base_dir: Option<String>,
    #[serde(default)]
    tier: Option<verso_policy::IsolationTier>,
    #[serde(default)]
    fs_mode: Option<FsBridgeMode>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    old_text: Option<String>,
    #[serde(default)]
    new_text: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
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
    #[serde(default)]
    secrets: Option<Vec<RpcSecretSpec>>,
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
    encoding: Option<String>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    stream_encoding: Option<String>,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    stdin_base64: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    pty: Option<bool>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    eof: Option<bool>,
    #[serde(default)]
    signal: Option<Value>,
    #[serde(default)]
    max_duration_ms: Option<u64>,
    #[serde(default)]
    checkpoint_dir: Option<String>,
    #[serde(default)]
    target_dir: Option<String>,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    id: Option<Value>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn write_response(tx: &SyncSender<String>, resp: &RpcResponse) {
    let serialized = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"id":null,"ok":false,"error":"failed to serialize RPC response"}"#.to_string()
    });
    let _ = tx.send(serialized);
}

fn write_event(tx: &SyncSender<String>, event: &Value) {
    if let Ok(serialized) = serde_json::to_string(event) {
        let _ = tx.send(serialized);
    }
}

/// Stateful UTF-8 stream decoder buffering up to 3 trailing incomplete sequence bytes
/// so multi-byte characters split across pipe `read()` boundaries never turn into `U+FFFD`.
#[derive(Default)]
struct Utf8ChunkDecoder {
    pending: Vec<u8>,
}

impl Utf8ChunkDecoder {
    fn decode_chunk(&mut self, incoming: &[u8]) -> String {
        let mut combined = Vec::with_capacity(self.pending.len() + incoming.len());
        combined.extend_from_slice(&self.pending);
        combined.extend_from_slice(incoming);
        self.pending.clear();

        let mut out = String::new();
        let mut rest = combined.as_slice();
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // SAFETY: `from_utf8` verified `..valid_up_to` is valid UTF-8.
                        out.push_str(std::str::from_utf8(&rest[..valid_up_to]).unwrap_or(""));
                    }
                    match err.error_len() {
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            rest = &rest[valid_up_to + bad_len..];
                        }
                        None => {
                            // Incomplete trailing multi-byte sequence — carry to next chunk!
                            self.pending.extend_from_slice(&rest[valid_up_to..]);
                            break;
                        }
                    }
                }
            }
        }
        out
    }
}

fn make_stream_sink(
    tx: SyncSender<String>,
    req_id: Option<Value>,
    sandbox_id: Option<String>,
    session_id: Option<String>,
    use_base64: bool,
) -> StreamSink {
    let stdout_dec = Mutex::new(Utf8ChunkDecoder::default());
    let stderr_dec = Mutex::new(Utf8ChunkDecoder::default());
    StreamSink(Arc::new(move |kind: StreamKind, bytes: &[u8]| {
        if bytes.is_empty() {
            return;
        }
        let ev_name = match kind {
            StreamKind::Stdout => "stdout",
            StreamKind::Stderr => "stderr",
        };
        let (data, enc) = if use_base64 {
            (base64::encode(bytes), "base64")
        } else {
            let dec = match kind {
                StreamKind::Stdout => &stdout_dec,
                StreamKind::Stderr => &stderr_dec,
            };
            let text = dec
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .decode_chunk(bytes);
            if text.is_empty() {
                return;
            }
            (text, "utf8")
        };
        let mut obj = serde_json::Map::new();
        if let Some(ref id) = req_id {
            obj.insert("id".into(), id.clone());
        }
        if let Some(ref sid) = sandbox_id {
            obj.insert("sandbox_id".into(), json!(sid));
        }
        if let Some(ref sess) = session_id {
            obj.insert("session_id".into(), json!(sess));
        }
        obj.insert("event".into(), json!(ev_name));
        obj.insert("data".into(), json!(data));
        obj.insert("encoding".into(), json!(enc));
        write_event(&tx, &Value::Object(obj));
    }))
}

fn generate_rpc_placeholder(env_var: &str) -> Result<String, String> {
    let mut rnd = [0u8; 12];
    #[cfg(unix)]
    {
        let rc = unsafe { libc::getentropy(rnd.as_mut_ptr().cast::<libc::c_void>(), rnd.len()) };
        if rc != 0 {
            return Err(format!(
                "failed to generate CSPRNG secret placeholder: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn SystemFunction036(buf: *mut u8, len: u32) -> u8;
        }
        let ok = unsafe { SystemFunction036(rnd.as_mut_ptr(), rnd.len() as u32) };
        if ok == 0 {
            return Err(format!(
                "failed to generate CSPRNG secret placeholder: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        return Err("CSPRNG secret placeholder generation is unsupported on this platform".into());
    }
    let mut hex = String::with_capacity(24);
    for b in &rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("VERSO_SECRET_{env_var}_{hex}"))
}

/// Serve newline-delimited JSON RPC requests from `reader` and write replies to `writer`
/// using default fail-closed [`RpcOptions`] (`allow_commit: false`).
///
/// Fast VFS operations execute inline in microseconds; OS execution operations (`bash`,
/// `exec`) run concurrently on scoped worker threads so multiple sandboxes can execute
/// and communicate over `$VERSO_BUS_URL` simultaneously without head-of-line blocking!
pub fn serve_jsonl_rpc<R: BufRead, W: Write + Send>(
    runtime: Arc<VersoRuntime>,
    reader: R,
    writer: W,
) -> std::io::Result<()> {
    serve_jsonl_rpc_with_options(runtime, reader, writer, RpcOptions::default())
}

/// Serve newline-delimited JSON RPC requests from `reader` and write replies to `writer`
/// with explicit [`RpcOptions`].
pub fn serve_jsonl_rpc_with_options<R: BufRead, W: Write + Send>(
    runtime: Arc<VersoRuntime>,
    mut reader: R,
    mut writer: W,
    options: RpcOptions,
) -> std::io::Result<()> {
    let sandboxes: Mutex<HashMap<String, Arc<RpcSandboxEntry>>> = Mutex::new(HashMap::new());
    let inflight = Arc::new(AtomicUsize::new(0));
    const MAX_RPC_LINE_BYTES: usize = 96 * 1024 * 1024;

    let (tx, rx) = mpsc::sync_channel::<String>(RPC_WRITER_CHANNEL_CAP);

    thread::scope(|scope| -> std::io::Result<()> {
        let _writer_thread = scope.spawn(move || {
            while let Ok(line) = rx.recv() {
                if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
                    break;
                }
            }
            let _ = writer.flush();
        });

        let loop_res: std::io::Result<()> = (|| {
            let mut raw_line = Vec::with_capacity(1024);
            loop {
                raw_line.clear();
                if raw_line.capacity() > 64 * 1024 {
                    raw_line.shrink_to(64 * 1024);
                }
                let n = {
                    use std::io::Read;
                    (&mut reader)
                        .take((MAX_RPC_LINE_BYTES + 1) as u64)
                        .read_until(b'\n', &mut raw_line)?
                };
                if n == 0 {
                    break;
                }
                if raw_line.len() > MAX_RPC_LINE_BYTES {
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
                    write_response(
                        &tx,
                        &RpcResponse {
                            id: None,
                            ok: false,
                            result: None,
                            error: Some(format!(
                                "RPC request line exceeds {} MiB limit",
                                MAX_RPC_LINE_BYTES / (1024 * 1024)
                            )),
                        },
                    );
                    continue;
                }
                let line = match std::str::from_utf8(&raw_line) {
                    Ok(s) => s,
                    Err(_) => {
                        write_response(
                            &tx,
                            &RpcResponse {
                                id: None,
                                ok: false,
                                result: None,
                                error: Some("invalid UTF-8 on RPC stdin".into()),
                            },
                        );
                        continue;
                    }
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                // Parse untyped JSON first so `"id"` is ALWAYS preserved on typed schema errors!
                let raw_val: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        write_response(
                            &tx,
                            &RpcResponse {
                                id: None,
                                ok: false,
                                result: None,
                                error: Some(format!("invalid JSON request: {e}")),
                            },
                        );
                        continue;
                    }
                };
                let preserved_id = raw_val.get("id").cloned();
                if !raw_val.is_object() {
                    write_response(
                        &tx,
                        &RpcResponse {
                            id: None,
                            ok: false,
                            result: None,
                            error: Some("invalid JSON request: expected JSON object".into()),
                        },
                    );
                    continue;
                }
                let req: RpcRequest = match serde_json::from_value(raw_val) {
                    Ok(r) => r,
                    Err(e) => {
                        write_response(
                            &tx,
                            &RpcResponse {
                                id: preserved_id,
                                ok: false,
                                result: None,
                                error: Some(format!("invalid RPC request: {e}")),
                            },
                        );
                        continue;
                    }
                };

                let id = req.id.clone();

                // Dispatch blocking OS executions & session waits concurrently with bounded inflight admission!
                if req.op == "bash" || req.op == "exec" || req.op == "wait" {
                    let sid = match req.sandbox_id.clone() {
                        Some(s) => s,
                        None => {
                            write_response(
                                &tx,
                                &RpcResponse {
                                    id,
                                    ok: false,
                                    result: None,
                                    error: Some("missing sandbox_id".into()),
                                },
                            );
                            continue;
                        }
                    };
                    let entry_arc = {
                        sandboxes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&sid)
                            .cloned()
                    };
                    let Some(entry_arc) = entry_arc else {
                        write_response(
                            &tx,
                            &RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some("sandbox not found".into()),
                            },
                        );
                        continue;
                    };

                    if inflight.fetch_add(1, Ordering::AcqRel) >= MAX_RPC_INFLIGHT_EXECS {
                        inflight.fetch_sub(1, Ordering::AcqRel);
                        write_response(
                            &tx,
                            &RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some("max inflight RPC executions reached".into()),
                            },
                        );
                        continue;
                    }

                    entry_arc.inflight_ops.fetch_add(1, Ordering::AcqRel);
                    let global_guard = InflightGuard(Arc::clone(&inflight));
                    let sb_guard = SandboxInflightGuard(Arc::clone(&entry_arc));
                    let tx_worker = tx.clone();
                    scope.spawn(move || {
                        let _g = global_guard;
                        let _sb_g = sb_guard;
                        let tx_for_exec = tx_worker.clone();
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                if req.op == "wait" {
                                    run_wait_request(&entry_arc, req)
                                } else {
                                    run_exec_request(&entry_arc, req, &tx_for_exec)
                                }
                            }))
                            .unwrap_or_else(|_| Err("internal RPC execution panic".into()));
                        let resp = match outcome {
                            Ok(val) => RpcResponse {
                                id,
                                ok: true,
                                result: Some(val),
                                error: None,
                            },
                            Err(err) => RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some(err),
                            },
                        };
                        write_response(&tx_worker, &resp);
                    });
                    continue;
                }

                // Avoid head-of-line blocking the single RPC reader thread if a fast VFS op targets
                // a sandbox with any in-flight `bash`/`exec` or offloaded operation.
                // Session control ops (`stdin`/`resize`/`signal`/`kill`/`ps`) and `destroy` use the
                // lock-free `entry.sessions` handle and NEVER block on `entry.sb`!
                let contended_entry = if req.op != "destroy"
                    && req.op != "stdin"
                    && req.op != "resize"
                    && req.op != "signal"
                    && req.op != "kill"
                    && req.op != "ps"
                    && (req.op != "commit" || options.allow_commit)
                    && let Some(ref sid) = req.sandbox_id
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
                    if inflight.fetch_add(1, Ordering::AcqRel) >= MAX_RPC_INFLIGHT_EXECS {
                        inflight.fetch_sub(1, Ordering::AcqRel);
                        write_response(
                            &tx,
                            &RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some("max inflight RPC operations reached".into()),
                            },
                        );
                        continue;
                    }
                    entry_arc.inflight_ops.fetch_add(1, Ordering::AcqRel);
                    let global_guard = InflightGuard(Arc::clone(&inflight));
                    let sb_guard = SandboxInflightGuard(entry_arc);
                    let rt_ref = &runtime;
                    let sb_ref = &sandboxes;
                    let opts_ref = &options;
                    let tx_worker = tx.clone();
                    scope.spawn(move || {
                        let _g = global_guard;
                        let _sb_g = sb_guard;
                        let tx_for_fast = tx_worker.clone();
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                handle_fast_request(rt_ref, sb_ref, opts_ref, req, &tx_for_fast)
                            }))
                            .unwrap_or_else(|_| Err("internal RPC handler panic".into()));
                        let resp = match outcome {
                            Ok(val) => RpcResponse {
                                id,
                                ok: true,
                                result: Some(val),
                                error: None,
                            },
                            Err(err) => RpcResponse {
                                id,
                                ok: false,
                                result: None,
                                error: Some(err),
                            },
                        };
                        write_response(&tx_worker, &resp);
                    });
                    continue;
                }

                let outcome = handle_fast_request(&runtime, &sandboxes, &options, req, &tx);
                let resp = match outcome {
                    Ok(val) => RpcResponse {
                        id,
                        ok: true,
                        result: Some(val),
                        error: None,
                    },
                    Err(err) => RpcResponse {
                        id,
                        ok: false,
                        result: None,
                        error: Some(err),
                    },
                };
                write_response(&tx, &resp);
            }
            Ok(())
        })();

        // Client closed stdin: give already-queued short ops (e.g. pipelined `spawn -> stdin(eof) -> wait`)
        // a brief grace window to drain naturally before force-killing remaining long-lived sessions
        // so unbounded `wait` calls wake up promptly without truncating pipelined short sessions!
        let grace_deadline = std::time::Instant::now() + Duration::from_millis(500);
        while inflight.load(Ordering::Acquire) > 0 && std::time::Instant::now() < grace_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        {
            let entries: Vec<Arc<RpcSandboxEntry>> = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for entry in entries {
                entry.kill_all_sessions();
            }
        }

        // Wait for all remaining in-flight worker threads to finish emitting responses before
        // tearing down sandboxes and closing the writer channel!
        while inflight.load(Ordering::Acquire) > 0 {
            thread::sleep(Duration::from_millis(2));
        }
        // Drop every live sandbox BEFORE dropping `tx` so `_writer_thread` flushes & exits cleanly!
        sandboxes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        drop(tx);
        loop_res
    })
}

fn parse_env_map(
    env_opt: Option<HashMap<String, String>>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    if let Some(env_map) = env_opt {
        for (k, v) in env_map {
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

fn parse_rpc_secrets(
    specs: Option<Vec<RpcSecretSpec>>,
) -> Result<Vec<SecretInjectionRule>, String> {
    let mut rules = Vec::new();
    if let Some(secs) = specs {
        for sec in secs {
            if sec.env_var.is_empty() || sec.env_var.contains('=') || sec.env_var.contains('\0') {
                return Err(format!("invalid secret env_var '{}'", sec.env_var));
            }
            let clean_host = validate_domain_pattern(&sec.host, false)?;
            if let Some(ref pp) = sec.path_prefix
                && (!pp.starts_with('/')
                    || pp.contains("..")
                    || pp.contains('\\')
                    || pp.contains('?')
                    || pp.contains('#')
                    || pp.bytes().any(|b| b <= 0x20 || b >= 0x7f))
            {
                return Err(format!(
                    "invalid secret path_prefix '{pp}' (must start with '/' and contain no '..', '\\', '?', '#', or control/whitespace chars)"
                ));
            }
            let real = match sec.value {
                Some(v) if !v.is_empty() => v,
                Some(_) => {
                    return Err(format!("secret '{}' value must not be empty", sec.env_var));
                }
                None => std::env::var(&sec.env_var)
                    .map_err(|_| format!("secret env var '{}' not set on host", sec.env_var))?,
            };
            if real.is_empty() {
                return Err(format!("host secret env var '{}' is empty", sec.env_var));
            }
            if real.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(format!(
                    "secret '{}' value must not contain CR/LF/NUL characters",
                    sec.env_var
                ));
            }
            let placeholder = generate_rpc_placeholder(&sec.env_var)?;
            let paths = sec.path_prefix.into_iter().collect();
            rules.push(SecretInjectionRule {
                env_var: sec.env_var,
                placeholder,
                real_value: real,
                allowed_hosts: vec![clean_host],
                allowed_methods: Vec::new(),
                allowed_path_prefixes: paths,
            });
        }
    }
    Ok(rules)
}

fn run_exec_request(
    entry: &Arc<RpcSandboxEntry>,
    req: RpcRequest,
    tx: &SyncSender<String>,
) -> Result<Value, String> {
    let mut opts = ExecOptions::default();
    if let Some(t) = req.timeout_ms {
        if t == 0 || t > MAX_RPC_TIMEOUT_MS {
            return Err(format!(
                "timeout_ms must be between 1 and {MAX_RPC_TIMEOUT_MS}"
            ));
        }
        opts.timeout_ms = Some(t);
    }
    if let Some(cpu) = req.max_cpu_secs {
        opts.max_cpu_secs = Some(cpu);
    }
    if let Some(max_out) = req.max_output_bytes {
        if max_out == 0 || max_out > MAX_RPC_OUTPUT_BYTES {
            return Err(format!(
                "max_output_bytes must be between 1 and {MAX_RPC_OUTPUT_BYTES}"
            ));
        }
        opts.max_output_bytes = Some(max_out);
    }
    opts.env = parse_env_map(req.env)?;

    if req.stdin.is_some() && req.stdin_base64.is_some() {
        return Err("stdin and stdin_base64 are mutually exclusive".into());
    }
    if let Some(s) = req.stdin {
        if s.len() > MAX_RPC_STDIN_BYTES {
            return Err(format!("stdin exceeds {MAX_RPC_STDIN_BYTES} byte limit"));
        }
        opts.stdin = Some(s.into_bytes());
    } else if let Some(b64) = req.stdin_base64 {
        let decoded = base64::decode(&b64, MAX_RPC_STDIN_BYTES)?;
        opts.stdin = Some(decoded);
    }

    if req.stream.unwrap_or(false) {
        let use_b64 = match req.stream_encoding.as_deref() {
            None | Some("utf8") => false,
            Some("base64") => true,
            Some(other) => {
                return Err(format!(
                    "invalid stream_encoding '{other}' (expected 'utf8' or 'base64')"
                ));
            }
        };
        opts.on_output = Some(make_stream_sink(
            tx.clone(),
            req.id.clone(),
            req.sandbox_id.clone(),
            None,
            use_b64,
        ));
    }

    let mut sb = entry.sb.lock().unwrap_or_else(|e| e.into_inner());
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    let out = if req.op == "bash" {
        let cmd = req.command.ok_or("missing command")?;
        sb.bash_with_options(&cmd, opts)
            .map_err(|e| e.to_string())?
    } else {
        let prog = req.program.ok_or("missing program")?;
        let args = req.args.unwrap_or_default();
        sb.exec_with_options(&prog, &args, opts)
            .map_err(|e| e.to_string())?
    };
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

fn run_wait_request(entry: &Arc<RpcSandboxEntry>, req: RpcRequest) -> Result<Value, String> {
    let sess_id = req.session_id.ok_or("missing session_id")?;
    let wait_dur = match req.timeout_ms {
        Some(t) if t == 0 || t > MAX_RPC_TIMEOUT_MS => {
            return Err(format!(
                "timeout_ms must be between 1 and {MAX_RPC_TIMEOUT_MS}"
            ));
        }
        Some(t) => Some(Duration::from_millis(t)),
        None => Some(Duration::from_millis(MAX_RPC_TIMEOUT_MS)),
    };
    let sess = {
        if entry.destroyed.load(Ordering::Acquire) {
            return Err("sandbox destroyed".into());
        }
        entry
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sess_id)
            .cloned()
            .ok_or_else(|| format!("session not found: {sess_id}"))?
    };
    let snap = sess.wait(wait_dur);
    if !entry.destroyed.load(Ordering::Acquire)
        && let Ok(mut sb) = entry.sb.try_lock()
    {
        let _ = sb.sync_eager_workspace();
    }
    Ok(session_snapshot_to_json(&sess_id, &snap, true))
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

fn parse_signal_value(val: Option<Value>) -> Result<i32, String> {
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
                "unsupported signal name '{other}' (supported: SIGINT, SIGTERM, SIGKILL, SIGHUP, SIGUSR1, SIGUSR2, or integer)"
            )),
        },
        Some(_) => Err("signal must be a string name or integer".into()),
    }
}

fn lookup_live_session(
    sandboxes: &Mutex<HashMap<String, Arc<RpcSandboxEntry>>>,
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

fn with_live_sandbox<T>(
    sandboxes: &Mutex<HashMap<String, Arc<RpcSandboxEntry>>>,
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

fn handle_fast_request(
    runtime: &Arc<VersoRuntime>,
    sandboxes: &Mutex<HashMap<String, Arc<RpcSandboxEntry>>>,
    options: &RpcOptions,
    req: RpcRequest,
    tx: &SyncSender<String>,
) -> Result<Value, String> {
    match req.op.as_str() {
        "stats" => serde_json::to_value(runtime.stats()).map_err(|e| e.to_string()),
        "create" => {
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_RPC_SANDBOXES {
                return Err(format!(
                    "maximum live RPC sandboxes ({MAX_RPC_SANDBOXES}) reached"
                ));
            }
            let mut pol = SandboxPolicy::strict();
            if let Some(t) = req.tier {
                pol.tier = t;
            }
            if let Some(m) = req.fs_mode {
                pol.fs_mode = m;
            }
            if let Some(t) = req.timeout_ms {
                if t == 0 || t > MAX_RPC_TIMEOUT_MS {
                    return Err(format!(
                        "timeout_ms must be between 1 and {MAX_RPC_TIMEOUT_MS}"
                    ));
                }
                pol = pol.with_timeout(Duration::from_millis(t));
            }
            if let Some(cpu) = req.max_cpu_secs {
                pol = pol.with_max_cpu_secs(cpu);
            }
            if let Some(max_out) = req.max_output_bytes {
                if max_out == 0 || max_out > MAX_RPC_OUTPUT_BYTES {
                    return Err(format!(
                        "max_output_bytes must be between 1 and {MAX_RPC_OUTPUT_BYTES}"
                    ));
                }
                pol = pol.with_max_output_bytes(max_out);
            }
            if let Some(mem) = req.max_memory_mib {
                pol = pol.with_max_memory_mib(mem);
            }
            if let Some(pids) = req.max_pids {
                if pids == 0 || pids > MAX_RPC_PIDS {
                    return Err(format!("max_pids must be between 1 and {MAX_RPC_PIDS}"));
                }
                pol = pol.with_max_pids(pids);
            }
            if let Some(allow_def) = req.allow_deferred_exec_paths {
                pol = pol.allow_deferred_exec_paths(allow_def);
            }
            if let Some(allow_pty) = req.allow_pty {
                pol = pol.allow_pty(allow_pty);
            }
            if let Some(allow_bind) = req.allow_loopback_bind {
                pol = pol.allow_loopback_bind(allow_bind);
            }
            if let Some(ports) = req.allowed_bind_ports {
                for p in ports {
                    if p == 0 {
                        return Err("allowed_bind_ports entries must be between 1 and 65535".into());
                    }
                    pol = pol.allow_bind_port(p);
                }
            }
            if let Some(priv_ips) = req.allow_private_ips {
                pol = pol.allow_private_ips(priv_ips);
            }
            if let Some(domains) = req.allowed_domains {
                for d in domains {
                    let clean = validate_domain_pattern(&d, true)?;
                    pol = pol.allow_domain(clean);
                }
            }
            if let Some(channels) = req.bus_channels {
                for ch in channels {
                    validate_bus_channel(&ch)?;
                    pol = pol.allow_bus_channel(ch);
                }
            }
            if let Some(sender) = req.sender_id {
                let s = sender.trim();
                if s.is_empty() || s.len() > 128 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err("invalid sender_id (must be 1..=128 printable chars)".into());
                }
                pol = pol.with_bus_sender_id(s.to_string());
            }
            if let Some(ros) = req.read_only_paths {
                for ro in ros {
                    if ro.is_empty() || ro.contains('\0') {
                        return Err("read_only_paths entries must be non-empty and NUL-free".into());
                    }
                    pol = pol.allow_read_only(ro);
                }
            }
            for (k, v) in parse_env_map(req.env)? {
                pol = pol.with_env(k, v);
            }
            for rule in parse_rpc_secrets(req.secrets)? {
                pol = pol.inject_secret_scoped(
                    rule.env_var,
                    rule.placeholder,
                    rule.real_value,
                    rule.allowed_hosts,
                    rule.allowed_methods,
                    rule.allowed_path_prefixes,
                );
            }
            let sb = match req.base_dir {
                Some(dir) => runtime.create_from_dir(dir, pol),
                None => runtime.create_empty(pol),
            }
            .map_err(|e| e.to_string())?;
            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            let sessions = sb.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(sb),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount }))
        }
        "fork" => {
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_RPC_SANDBOXES {
                return Err(format!(
                    "maximum live RPC sandboxes ({MAX_RPC_SANDBOXES}) reached"
                ));
            }
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let child =
                with_live_sandbox(sandboxes, &sid, |sb| sb.fork().map_err(|e| e.to_string()))?;
            let cid = child.id().to_string();
            let sessions = child.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(child),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": cid }))
        }
        "destroy" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&sid);
            if let Some(ref e) = entry {
                e.destroyed.store(true, Ordering::Release);
                // Immediately terminate & reap all sessions without waiting for any in-flight `bash`/`wait`!
                e.kill_all_sessions();
            }
            Ok(json!({ "destroyed": entry.is_some() }))
        }
        "read" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            match req.encoding.as_deref() {
                None | Some("utf8") => {
                    let content = with_live_sandbox(sandboxes, &sid, |sb| {
                        let _ = sb.sync_eager_workspace();
                        sb.read_file(&path).map_err(|e| e.to_string())
                    })?;
                    Ok(json!({ "content": content, "encoding": "utf8" }))
                }
                Some("base64") => {
                    let bytes = with_live_sandbox(sandboxes, &sid, |sb| {
                        let _ = sb.sync_eager_workspace();
                        sb.read_bytes(&path).map_err(|e| e.to_string())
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
        "write" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let content = req.content.ok_or("missing content")?;
            let bytes = match req.encoding.as_deref() {
                None | Some("utf8") => content.into_bytes(),
                Some("base64") => base64::decode(&content, MAX_VFS_FILE_BYTES as usize)?,
                Some(other) => {
                    return Err(format!(
                        "invalid encoding '{other}' (expected 'utf8' or 'base64')"
                    ));
                }
            };
            with_live_sandbox(sandboxes, &sid, |sb| {
                sb.write_file(&path, &bytes).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "written": true, "size": bytes.len() }))
        }
        "edit" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let old_text = req.old_text.ok_or("missing old_text")?;
            let new_text = req.new_text.ok_or("missing new_text")?;
            with_live_sandbox(sandboxes, &sid, |sb| {
                sb.edit_file(&path, &old_text, &new_text)
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({ "edited": true }))
        }
        "delete" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            with_live_sandbox(sandboxes, &sid, |sb| {
                sb.delete(&path).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "deleted": true }))
        }
        "commit" => {
            if !options.allow_commit {
                return Err(
                    "commit operation is disabled (start `verso rpc --allow-commit` or set RpcOptions::allow_commit = true)"
                        .into(),
                );
            }
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let target_dir = req.target_dir.ok_or("missing target_dir")?;
            let report = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                commit_sandbox_to_target(sb, &target_dir)
            })?;
            Ok(json!({ "committed": report.applied, "skipped": report.skipped }))
        }
        "ls" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.unwrap_or_default();
            let entries = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.list_dir(&path).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(entries).map_err(|e| e.to_string())
        }
        "grep" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let hits = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.grep(&pattern, req.path.as_deref(), 200)
                    .map_err(|e| e.to_string())
            })?;
            serde_json::to_value(hits).map_err(|e| e.to_string())
        }
        "find" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let files = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                sb.find_glob(&pattern, 500).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(files).map_err(|e| e.to_string())
        }
        "snapshot" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let snap = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                Ok(sb.snapshot(name))
            })?;
            Ok(json!({ "snapshot": snap.id, "created_at_secs": snap.created_at_secs }))
        }
        "restore" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            with_live_sandbox(sandboxes, &sid, |sb| {
                sb.restore(&name).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "restored": true }))
        }
        "diff" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let diff = with_live_sandbox(sandboxes, &sid, |sb| {
                let _ = sb.sync_eager_workspace();
                Ok(sb.diff())
            })?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "checkpoint" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let dir = req.checkpoint_dir.ok_or("missing checkpoint_dir")?;
            if dir.is_empty() || dir.contains('\0') {
                return Err("checkpoint_dir must be non-empty and NUL-free".into());
            }
            let meta = with_live_sandbox(sandboxes, &sid, |sb| {
                sb.save_checkpoint(&dir).map_err(|e| e.to_string())
            })?;
            Ok(json!({
                "checkpoint_dir": dir,
                "sandbox_id": meta.sandbox_id,
                "saved_at_secs": meta.saved_at_secs,
                "schema_version": meta.schema_version,
            }))
        }
        "resume" => {
            if sandboxes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_RPC_SANDBOXES {
                return Err(format!(
                    "maximum live RPC sandboxes ({MAX_RPC_SANDBOXES}) reached"
                ));
            }
            let dir = req.checkpoint_dir.ok_or("missing checkpoint_dir")?;
            if dir.is_empty() || dir.contains('\0') {
                return Err("checkpoint_dir must be non-empty and NUL-free".into());
            }
            let rebind_secrets = parse_rpc_secrets(req.secrets)?;
            let override_base = req.base_dir.map(PathBuf::from);
            let sb = runtime
                .load_checkpoint(&dir, override_base, rebind_secrets)
                .map_err(|e| e.to_string())?;
            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            let quarantined = sb.quarantined_symlinks();
            let sessions = sb.sessions_handle();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(sb),
                    sessions,
                    destroyed: AtomicBool::new(false),
                    inflight_ops: AtomicUsize::new(0),
                }),
            );
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount, "quarantined": quarantined }))
        }
        "spawn" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let (program, args) = if let Some(cmd) = req.command {
                #[cfg(unix)]
                {
                    ("/bin/sh".to_string(), vec!["-c".to_string(), cmd])
                }
                #[cfg(windows)]
                {
                    ("cmd".to_string(), vec!["/C".to_string(), cmd])
                }
            } else {
                let prog = req.program.ok_or("missing command or program")?;
                (prog, req.args.unwrap_or_default())
            };
            let max_dur = match req.max_duration_ms.or(req.timeout_ms) {
                Some(t) if t == 0 || t > MAX_RPC_TIMEOUT_MS => {
                    return Err(format!(
                        "max_duration_ms must be between 1 and {MAX_RPC_TIMEOUT_MS}"
                    ));
                }
                Some(t) => Some(Duration::from_millis(t)),
                None => None,
            };
            let pty = req.pty.unwrap_or(false);
            let rows = req.rows.unwrap_or(24).clamp(1, 512);
            let cols = req.cols.unwrap_or(80).clamp(1, 512);
            let env = parse_env_map(req.env)?;
            let stream_enabled = req.stream.unwrap_or(false);
            let use_b64 = match req.stream_encoding.as_deref() {
                None | Some("utf8") => false,
                Some("base64") => true,
                Some(other) => {
                    return Err(format!(
                        "invalid stream_encoding '{other}' (expected 'utf8' or 'base64')"
                    ));
                }
            };

            let req_id_for_ev = req.id.clone();
            let sid_for_ev = sid.clone();
            let tx_out = tx.clone();
            let tx_exit = tx.clone();
            let max_cpu_override = req.max_cpu_secs;

            // Pre-allocate `sess_id` BEFORE spawning so even immediate first-millisecond
            // `stdout`/`stderr`/`exit` events ALWAYS carry the exact `session_id`!
            let sess = with_live_sandbox(sandboxes, &sid, |sb| {
                let sess_id = sb.alloc_session_id();
                let on_output = if stream_enabled {
                    Some(make_stream_sink(
                        tx_out,
                        req_id_for_ev.clone(),
                        Some(sid_for_ev.clone()),
                        Some(sess_id.clone()),
                        use_b64,
                    ))
                } else {
                    None
                };
                let on_exit = if stream_enabled {
                    let rid = req_id_for_ev;
                    let s_id = sid_for_ev;
                    let sess_name = sess_id.clone();
                    Some(Arc::new(move |snap: &verso_sys::session::SessionSnapshot| {
                        let mut obj = serde_json::Map::new();
                        if let Some(ref id) = rid {
                            obj.insert("id".into(), id.clone());
                        }
                        obj.insert("sandbox_id".into(), json!(s_id));
                        obj.insert("session_id".into(), json!(sess_name));
                        obj.insert("event".into(), json!("exit"));
                        obj.insert("exit_code".into(), json!(snap.exit_code));
                        obj.insert("timed_out".into(), json!(snap.timed_out));
                        obj.insert("duration_us".into(), json!(snap.duration_us));
                        if let Some(ref lim) = snap.limit_exceeded {
                            obj.insert("limit_exceeded".into(), json!(lim));
                        }
                        write_event(&tx_exit, &Value::Object(obj));
                    })
                        as verso_sys::session::SessionExitCallback)
                } else {
                    None
                };
                let opts = SessionOptions {
                    env,
                    max_duration: max_dur,
                    max_cpu_secs: max_cpu_override,
                    pty,
                    rows,
                    cols,
                    session_id: Some(sess_id),
                    on_output,
                    on_exit,
                };
                sb.spawn_session(&program, &args, opts)
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({
                "session_id": sess.id,
                "pid": sess.pid(),
                "pty": sess.is_pty(),
            }))
        }
        "stdin" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sess_id = req.session_id.ok_or("missing session_id")?;
            let sess = lookup_live_session(sandboxes, &sid, &sess_id)?;
            let mut written = 0usize;
            if let Some(data) = req.data {
                let bytes = match req.encoding.as_deref() {
                    None | Some("utf8") => {
                        if data.len() > MAX_RPC_STDIN_BYTES {
                            return Err(format!(
                                "stdin data exceeds {MAX_RPC_STDIN_BYTES} byte limit"
                            ));
                        }
                        data.into_bytes()
                    }
                    Some("base64") => base64::decode(&data, MAX_RPC_STDIN_BYTES)?,
                    Some(other) => {
                        return Err(format!(
                            "invalid encoding '{other}' (expected 'utf8' or 'base64')"
                        ));
                    }
                };
                written = bytes.len();
                sess.write_stdin(&bytes).map_err(|e| e.to_string())?;
            }
            if req.eof.unwrap_or(false) {
                sess.close_stdin();
            }
            Ok(json!({ "written": written, "eof": req.eof.unwrap_or(false) }))
        }
        "resize" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sess_id = req.session_id.ok_or("missing session_id")?;
            let rows = req.rows.ok_or("missing rows")?;
            let cols = req.cols.ok_or("missing cols")?;
            let sess = lookup_live_session(sandboxes, &sid, &sess_id)?;
            sess.resize(rows, cols).map_err(|e| e.to_string())?;
            Ok(json!({ "resized": true, "rows": rows.clamp(1, 512), "cols": cols.clamp(1, 512) }))
        }
        "signal" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sess_id = req.session_id.ok_or("missing session_id")?;
            let sig = parse_signal_value(req.signal)?;
            let sess = lookup_live_session(sandboxes, &sid, &sess_id)?;
            sess.send_signal(sig).map_err(|e| e.to_string())?;
            Ok(json!({ "signaled": true, "signal": sig }))
        }
        "kill" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sess_id = req.session_id.ok_or("missing session_id")?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or_else(|| "sandbox not found".to_string())?;
            if entry.destroyed.load(Ordering::Acquire) {
                return Err("sandbox destroyed".into());
            }
            let removed = entry
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&sess_id);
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
        "ps" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let entry = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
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
            // Omit full `stdout`/`stderr` buffers from `ps` so listing sessions stays compact!
            let arr: Vec<Value> = list
                .iter()
                .map(|(id, snap)| session_snapshot_to_json(id, snap, false))
                .collect();
            Ok(Value::Array(arr))
        }
        other => Err(format!("unknown op '{other}'")),
    }
}

pub fn validate_domain_pattern(raw: &str, allow_star: bool) -> Result<String, String> {
    let d = raw.trim();
    if d.is_empty() {
        return Err("domain must not be empty".into());
    }
    if d.contains("://") {
        return Err(format!(
            "invalid domain '{raw}': pass a bare hostname (e.g. 'api.openai.com'), not a URL"
        ));
    }
    if !allow_star && d == "*" {
        return Err("bare '*' wildcard is forbidden for secret allowed hosts".into());
    }
    if !verso_policy::is_valid_domain_pattern(d) {
        return Err(format!(
            "invalid domain pattern '{raw}': must be a valid hostname, '*.domain', or IP literal"
        ));
    }
    Ok(d.to_string())
}

pub fn validate_bus_channel(raw: &str) -> Result<(), String> {
    if raw == "*" {
        return Ok(());
    }
    let ch = raw.trim_matches('/');
    if ch.is_empty()
        || ch.len() > 128
        || ch.contains("..")
        || ch.contains('\\')
        || ch.contains('?')
        || ch.contains('#')
        || ch.contains('\0')
        || ch.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "invalid bus channel '{raw}' (must be 1..=128 chars without '..', '\\', '?', '#', or whitespace)"
        ));
    }
    Ok(())
}

fn strip_trailing_separators(raw: &str) -> &str {
    let mut s = raw;
    loop {
        let prev = s;
        #[cfg(windows)]
        {
            let bytes = s.as_bytes();
            let is_drive_root = bytes.len() == 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/');
            if s.len() > 1 && !is_drive_root {
                if let Some(stripped) = s.strip_suffix('/').or_else(|| s.strip_suffix('\\')) {
                    s = stripped;
                } else if let Some(candidate) =
                    s.strip_suffix("/.").or_else(|| s.strip_suffix("\\."))
                {
                    if candidate.len() == 2
                        && candidate.as_bytes()[0].is_ascii_alphabetic()
                        && candidate.as_bytes()[1] == b':'
                        && let Some(drive_root) = s.strip_suffix('.')
                    {
                        s = drive_root;
                    } else if !candidate.is_empty() {
                        s = candidate;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            if s.len() > 1
                && let Some(stripped) = s.strip_suffix('/')
            {
                s = stripped;
            } else if s == "/." {
                s = "/";
            } else if let Some(stripped) = s.strip_suffix("/.")
                && !stripped.is_empty()
            {
                s = stripped;
            }
        }
        if s == prev {
            break;
        }
    }
    s
}

fn canonicalize_with_missing_tail(p: &Path) -> Option<PathBuf> {
    if let Ok(c) = std::fs::canonicalize(p) {
        return Some(c);
    }
    let mut tail = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon) = std::fs::canonicalize(parent) {
            for seg in tail.into_iter().rev() {
                canon.push(seg);
            }
            return Some(canon);
        }
        cur = parent;
    }
    None
}

fn expand_deny_paths(deny_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut expanded = Vec::with_capacity(deny_paths.len() * 2);
    for p in deny_paths {
        if let Some(canon) = canonicalize_with_missing_tail(p)
            && canon != *p
        {
            expanded.push(canon);
        }
        expanded.push(p.clone());
    }
    expanded
}

#[derive(Debug, PartialEq, Eq)]
enum PolicyPathRoot {
    Posix,
    Unc,
    Drive(char),
    Relative,
}

fn is_ignorable_policy_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

fn fold_policy_segment(raw_seg: &str) -> String {
    let mut folded = String::with_capacity(raw_seg.len());
    for ch in raw_seg.chars() {
        if is_ignorable_policy_char(ch) {
            continue;
        }
        match ch {
            '\u{212A}' => folded.push('k'), // KELVIN SIGN -> k
            '\u{017F}' => folded.push('s'), // LATIN SMALL LETTER LONG S -> s
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    folded.push(ascii.to_ascii_lowercase());
                }
            }
            other => {
                for lc in other.to_lowercase() {
                    folded.push(lc);
                }
            }
        }
    }
    folded
}

fn normalize_policy_path(path: &Path) -> (PolicyPathRoot, Vec<String>) {
    let raw = path.to_string_lossy();
    let slash_norm = raw.replace('\\', "/");
    let stripped = if let Some(rest) = slash_norm.strip_prefix("//?/") {
        if rest
            .as_bytes()
            .get(..4)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"unc/"))
        {
            format!("//{}", &rest[4..])
        } else {
            rest.to_string()
        }
    } else {
        slash_norm
    };

    let (root, body) = if let Some(unc_rest) = stripped.strip_prefix("//")
        && !unc_rest.starts_with('/')
    {
        (PolicyPathRoot::Unc, unc_rest)
    } else if stripped.starts_with('/') {
        (PolicyPathRoot::Posix, stripped.trim_start_matches('/'))
    } else if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        let drive = (stripped.as_bytes()[0] as char).to_ascii_lowercase();
        (
            PolicyPathRoot::Drive(drive),
            stripped[2..].trim_start_matches('/'),
        )
    } else {
        (PolicyPathRoot::Relative, stripped.as_str())
    };

    let mut comps: Vec<String> = Vec::new();
    for raw_seg in body.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let folded = fold_policy_segment(raw_seg);
        if folded.is_empty() || folded == "." {
            continue;
        }
        if folded == ".." {
            if comps.pop().is_none() && root == PolicyPathRoot::Relative {
                comps.push("..".to_string());
            }
            continue;
        }
        let without_ads = folded.split(':').next().unwrap_or(&folded);
        let cleaned = without_ads.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            comps.push(cleaned.to_string());
        }
    }
    (root, comps)
}

fn path_starts_with_policy(path: &Path, prefix: &Path) -> bool {
    if path.starts_with(prefix) {
        return true;
    }
    let (path_root, path_comps) = normalize_policy_path(path);
    let (prefix_root, prefix_comps) = normalize_policy_path(prefix);
    path_root == prefix_root && path_comps.starts_with(&prefix_comps)
}

#[cfg(target_os = "macos")]
fn is_macos_system_ancestor_symlink(cur: &Path, has_more_components: bool) -> bool {
    has_more_components && matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_ancestor_symlink(_cur: &Path, _has_more_components: bool) -> bool {
    false
}

/// Validate a host target directory for `commit` / `sandbox_commit`.
///
/// Rejects empty/whitespace/NUL paths and any `..` parent-directory components, strips trailing
/// path separators and `/.` (preventing POSIX `lstat("/path/link/")` from following a symlink),
/// rejects any symlink along existing path components, requires an existing non-symlink
/// directory (never auto-creating it), and rejects any canonical target falling inside
/// `deny_paths`.
pub fn validate_commit_target_dir(raw: &str, deny_paths: &[PathBuf]) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("commit target_dir must not contain NUL bytes".into());
    }
    if raw.trim().is_empty() {
        return Err("commit target_dir must not be empty".into());
    }
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "commit target_dir '{raw}' must not contain '..' components"
        ));
    }
    let clean = strip_trailing_separators(raw);
    let clean_path = Path::new(clean);
    if clean_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "commit target_dir '{}' must not contain '..' components",
            clean_path.display()
        ));
    }
    let comps: Vec<std::path::Component<'_>> = clean_path.components().collect();
    let mut cur = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        if let Ok(cmeta) = std::fs::symlink_metadata(&cur)
            && cmeta.file_type().is_symlink()
            && !is_macos_system_ancestor_symlink(&cur, idx + 1 < comps.len())
        {
            return Err(format!(
                "commit target_dir '{}' must not contain symlink component '{}'",
                clean_path.display(),
                cur.display()
            ));
        }
    }
    let meta = std::fs::symlink_metadata(clean_path).map_err(|e| {
        format!(
            "commit target_dir '{}' does not exist or is not accessible: {e}",
            clean_path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "commit target_dir '{}' must not be a symlink",
            clean_path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "commit target_dir '{}' is not a directory",
            clean_path.display()
        ));
    }
    let target_canon = std::fs::canonicalize(clean_path).map_err(|e| {
        format!(
            "failed to canonicalize commit target_dir '{}': {e}",
            clean_path.display()
        )
    })?;
    let expanded_deny = expand_deny_paths(deny_paths);
    if expanded_deny
        .iter()
        .any(|deny| path_starts_with_policy(&target_canon, deny))
    {
        return Err(format!(
            "commit target_dir '{}' is blocked by policy deny_paths",
            clean_path.display()
        ));
    }
    Ok(target_canon)
}

/// Verify that no overlay diff destination joined onto `target_canon` lands inside or
/// replaces an ancestor of any `deny_paths` entry.
pub fn check_commit_diff_deny_paths(
    target_canon: &Path,
    changes: &[FileChange],
    deny_paths: &[PathBuf],
) -> Result<(), String> {
    if deny_paths.is_empty() || changes.is_empty() {
        return Ok(());
    }
    let expanded_deny = expand_deny_paths(deny_paths);
    for change in changes {
        let mut dest = target_canon.to_path_buf();
        for seg in change.path.split(['/', '\\']).filter(|s| !s.is_empty()) {
            #[cfg(windows)]
            if seg.len() >= 2
                && seg.as_bytes()[0].is_ascii_alphabetic()
                && seg.as_bytes()[1] == b':'
            {
                let mut os = dest.into_os_string();
                os.push("\\");
                os.push(seg);
                dest = PathBuf::from(os);
                continue;
            }
            dest.push(seg);
        }
        if expanded_deny.iter().any(|deny| {
            path_starts_with_policy(&dest, deny) || path_starts_with_policy(deny, &dest)
        }) {
            return Err(format!(
                "commit destination '{}' is blocked by policy deny_paths",
                change.path
            ));
        }
    }
    Ok(())
}

/// Validate `raw_target_dir` and all overlay diff destinations against `sb.policy().fs.deny_paths`,
/// then commit the sandbox overlay to the host directory via [`Sandbox::commit_to_host`].
pub fn commit_sandbox_to_target(
    sb: &Sandbox,
    raw_target_dir: &str,
) -> Result<verso_vfs::CommitReport, String> {
    let deny_paths = &sb.policy().fs.deny_paths;
    let target_canon = validate_commit_target_dir(raw_target_dir, deny_paths)?;
    let changes = sb.diff();
    check_commit_diff_deny_paths(&target_canon, &changes, deny_paths)?;
    sb.commit_to_host_report(&target_canon)
        .map_err(|e| e.to_string())
}
