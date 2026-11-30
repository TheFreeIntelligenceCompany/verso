//! Concurrent, multiplexed duplex JSONL RPC server (`verso rpc`) allowing any
//! external language (TypeScript, Python, Go, Rust) to drive hundreds or thousands
//! of Verso sandboxes — including simultaneous `exec`/`bash` runs and real-time
//! `$VERSO_BUS_URL` cross-sandbox coordination — over a single stdin/stdout pipe.

use crate::sandbox::{Sandbox, VersoRuntime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use verso_policy::{FsBridgeMode, SandboxPolicy};
use verso_vfs::FileChange;

const MAX_RPC_INFLIGHT_EXECS: usize = 256;
const MAX_RPC_SANDBOXES: usize = 65_536;
const MAX_RPC_TIMEOUT_MS: u64 = 3_600_000; // 1 hour upper bound

/// Configuration options governing JSONL RPC server capabilities.
#[derive(Debug, Clone, Default)]
pub struct RpcOptions {
    /// Whether the `commit` operation is permitted to write sandbox overlay diffs back to
    /// existing host directories. Defaults to `false` (fail-closed).
    pub allow_commit: bool,
}

struct RpcSandboxEntry {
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

fn write_response<W: Write>(writer: &Mutex<W>, resp: &RpcResponse) {
    let serialized = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"id":null,"ok":false,"error":"failed to serialize RPC response"}"#.to_string()
    });
    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
    let _ = writeln!(w, "{serialized}");
    let _ = w.flush();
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
    writer: W,
    options: RpcOptions,
) -> std::io::Result<()> {
    let sandboxes: Mutex<HashMap<String, Arc<RpcSandboxEntry>>> = Mutex::new(HashMap::new());
    let writer = Mutex::new(writer);
    let inflight = Arc::new(AtomicUsize::new(0));
    const MAX_RPC_LINE_BYTES: usize = 80 * 1024 * 1024;

    thread::scope(|scope| -> std::io::Result<()> {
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
                // Drain remainder of the oversized line until '\n' or EOF without buffering it in RAM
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
                    &writer,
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
                        &writer,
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
                        &writer,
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
                    &writer,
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
                        &writer,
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

            // Dispatch OS executions concurrently with bounded inflight admission!
            if req.op == "bash" || req.op == "exec" {
                let sid = match req.sandbox_id.clone() {
                    Some(s) => s,
                    None => {
                        write_response(
                            &writer,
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
                        &writer,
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
                        &writer,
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
                let w_ref = &writer;
                scope.spawn(move || {
                    let _g = global_guard;
                    let _sb_g = sb_guard;
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_exec_request(&entry_arc, req)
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
                    write_response(w_ref, &resp);
                });
                continue;
            }

            // Avoid head-of-line blocking the single RPC reader thread if a fast VFS op targets
            // a sandbox with any in-flight `bash`/`exec` or offloaded operation.
            let contended_entry = if req.op != "destroy"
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
                        &writer,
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
                let w_ref = &writer;
                scope.spawn(move || {
                    let _g = global_guard;
                    let _sb_g = sb_guard;
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_fast_request(rt_ref, sb_ref, opts_ref, req)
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
                    write_response(w_ref, &resp);
                });
                continue;
            }

            let outcome = handle_fast_request(&runtime, &sandboxes, &options, req);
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
            write_response(&writer, &resp);
        }
        Ok(())
    })
}

fn run_exec_request(entry: &Arc<RpcSandboxEntry>, req: RpcRequest) -> Result<Value, String> {
    let mut sb = entry.sb.lock().unwrap_or_else(|e| e.into_inner());
    if entry.destroyed.load(Ordering::Acquire) {
        return Err("sandbox destroyed".into());
    }
    let out = if req.op == "bash" {
        let cmd = req.command.ok_or("missing command")?;
        sb.bash(&cmd).map_err(|e| e.to_string())?
    } else {
        let prog = req.program.ok_or("missing program")?;
        let args = req.args.unwrap_or_default();
        sb.exec(&prog, &args, None).map_err(|e| e.to_string())?
    };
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
            if let Some(env_map) = req.env {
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
            if let Some(secs) = req.secrets {
                for sec in secs {
                    if sec.env_var.is_empty()
                        || sec.env_var.contains('=')
                        || sec.env_var.contains('\0')
                    {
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
                            return Err(format!(
                                "secret '{}' value must not be empty",
                                sec.env_var
                            ));
                        }
                        None => std::env::var(&sec.env_var).map_err(|_| {
                            format!("secret env var '{}' not set on host", sec.env_var)
                        })?,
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
                    pol = pol.inject_secret_scoped(
                        sec.env_var,
                        placeholder,
                        real,
                        vec![clean_host],
                        Vec::new(),
                        paths,
                    );
                }
            }
            let sb = match req.base_dir {
                Some(dir) => runtime.create_from_dir(dir, pol),
                None => runtime.create_empty(pol),
            }
            .map_err(|e| e.to_string())?;
            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                sid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(sb),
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
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(child),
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
            }
            Ok(json!({ "destroyed": entry.is_some() }))
        }
        "read" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let content = with_live_sandbox(sandboxes, &sid, |sb| {
                sb.read_file(&path).map_err(|e| e.to_string())
            })?;
            Ok(json!({ "content": content }))
        }
        "write" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let content = req.content.ok_or("missing content")?;
            with_live_sandbox(sandboxes, &sid, |sb| {
                sb.write_file(&path, content.as_bytes())
                    .map_err(|e| e.to_string())
            })?;
            Ok(json!({ "written": true }))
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
            let committed = with_live_sandbox(sandboxes, &sid, |sb| {
                commit_sandbox_to_target(sb, &target_dir)
            })?;
            Ok(json!({ "committed": committed }))
        }
        "ls" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.unwrap_or_default();
            let entries = with_live_sandbox(sandboxes, &sid, |sb| {
                sb.list_dir(&path).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(entries).map_err(|e| e.to_string())
        }
        "grep" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let hits = with_live_sandbox(sandboxes, &sid, |sb| {
                sb.grep(&pattern, req.path.as_deref(), 200)
                    .map_err(|e| e.to_string())
            })?;
            serde_json::to_value(hits).map_err(|e| e.to_string())
        }
        "find" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let files = with_live_sandbox(sandboxes, &sid, |sb| {
                sb.find_glob(&pattern, 500).map_err(|e| e.to_string())
            })?;
            serde_json::to_value(files).map_err(|e| e.to_string())
        }
        "snapshot" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let snap = with_live_sandbox(sandboxes, &sid, |sb| Ok(sb.snapshot(name)))?;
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
            let diff = with_live_sandbox(sandboxes, &sid, |sb| Ok(sb.diff()))?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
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
pub fn commit_sandbox_to_target(sb: &Sandbox, raw_target_dir: &str) -> Result<usize, String> {
    let deny_paths = &sb.policy().fs.deny_paths;
    let target_canon = validate_commit_target_dir(raw_target_dir, deny_paths)?;
    let changes = sb.diff();
    check_commit_diff_deny_paths(&target_canon, &changes, deny_paths)?;
    sb.commit_to_host(&target_canon).map_err(|e| e.to_string())
}
