//! Concurrent, multiplexed duplex JSONL RPC server (`verso rpc`) allowing any
//! external language (TypeScript, Python, Go, Rust) to drive hundreds or thousands
//! of Verso sandboxes — including simultaneous `exec`/`bash` runs and real-time
//! `$VERSO_BUS_URL` cross-sandbox coordination — over a single stdin/stdout pipe.

use crate::sandbox::{Sandbox, VersoRuntime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use verso_policy::{FsBridgeMode, SandboxPolicy};

const MAX_RPC_INFLIGHT_EXECS: usize = 256;

struct RpcSandboxEntry {
    sb: Mutex<Sandbox>,
    destroyed: AtomicBool,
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
    if let Ok(mut w) = writer.lock() {
        let _ = writeln!(w, "{}", serde_json::to_string(resp).unwrap());
        let _ = w.flush();
    }
}

fn generate_rpc_placeholder(env_var: &str, idx: usize) -> String {
    use std::io::Read;
    let mut rnd = [0u8; 8];
    let got = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rnd))
        .is_ok();
    if !got {
        rnd = ((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_le_bytes();
    }
    let mut hex = String::with_capacity(16);
    for b in &rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("VERSO_SECRET_{env_var}_{hex}")
}

/// Serve newline-delimited JSON RPC requests from `reader` and write replies to `writer`.
///
/// Fast VFS operations execute inline in microseconds; OS execution operations (`bash`,
/// `exec`) run concurrently on scoped worker threads so multiple sandboxes can execute
/// and communicate over `$VERSO_BUS_URL` simultaneously without head-of-line blocking!
pub fn serve_jsonl_rpc<R: BufRead, W: Write + Send>(
    runtime: Arc<VersoRuntime>,
    mut reader: R,
    writer: W,
) -> std::io::Result<()> {
    let sandboxes: Mutex<HashMap<String, Arc<RpcSandboxEntry>>> = Mutex::new(HashMap::new());
    let writer = Mutex::new(writer);
    let inflight = Arc::new(AtomicUsize::new(0));
    const MAX_RPC_LINE_BYTES: usize = 80 * 1024 * 1024;

    thread::scope(|scope| -> std::io::Result<()> {
        let mut raw_line = Vec::with_capacity(1024);
        loop {
            raw_line.clear();
            let n = {
                use std::io::Read;
                (&mut reader)
                    .take((MAX_RPC_LINE_BYTES + 1) as u64)
                    .read_until(b'\n', &mut raw_line)?
            };
            if n == 0 {
                break;
            }
            if raw_line.len() > MAX_RPC_LINE_BYTES && !raw_line.ends_with(b"\n") {
                // Drain remainder of the oversized line until '\n' or EOF without buffering it in RAM
                let mut discard = [0u8; 8192];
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
                    let _ = &mut discard;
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

                let w_ref = &writer;
                let inflight_c = Arc::clone(&inflight);
                scope.spawn(move || {
                    struct InflightGuard(Arc<AtomicUsize>);
                    impl Drop for InflightGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _g = InflightGuard(inflight_c);
                    let outcome = run_exec_request(&entry_arc, req);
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
            // a sandbox whose mutex is currently held by a running `bash`/`exec`!
            let target_contended = if req.op != "destroy"
                && let Some(ref sid) = req.sandbox_id
                && let Some(entry) = sandboxes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(sid)
                    .cloned()
            {
                matches!(entry.sb.try_lock(), Err(std::sync::TryLockError::WouldBlock))
            } else {
                false
            };

            if target_contended {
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
                let rt_ref = &runtime;
                let sb_ref = &sandboxes;
                let w_ref = &writer;
                let inflight_c = Arc::clone(&inflight);
                scope.spawn(move || {
                    struct InflightGuard(Arc<AtomicUsize>);
                    impl Drop for InflightGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _g = InflightGuard(inflight_c);
                    let outcome = handle_fast_request(rt_ref, sb_ref, req);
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

            let outcome = handle_fast_request(&runtime, &sandboxes, req);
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

fn handle_fast_request(
    runtime: &Arc<VersoRuntime>,
    sandboxes: &Mutex<HashMap<String, Arc<RpcSandboxEntry>>>,
    req: RpcRequest,
) -> Result<Value, String> {
    match req.op.as_str() {
        "stats" => Ok(serde_json::to_value(runtime.stats()).unwrap()),
        "create" => {
            let mut pol = SandboxPolicy::strict();
            if let Some(t) = req.tier {
                pol.tier = t;
            }
            if let Some(m) = req.fs_mode {
                pol.fs_mode = m;
            }
            if let Some(t) = req.timeout_ms {
                pol = pol.with_timeout(Duration::from_millis(t));
            }
            if let Some(priv_ips) = req.allow_private_ips {
                pol = pol.allow_private_ips(priv_ips);
            }
            if let Some(domains) = req.allowed_domains {
                for d in domains {
                    validate_domain_pattern(&d)?;
                    pol = pol.allow_domain(d);
                }
            }
            if let Some(channels) = req.bus_channels {
                for ch in channels {
                    validate_bus_channel(&ch)?;
                    pol = pol.allow_bus_channel(ch);
                }
            }
            if let Some(sender) = req.sender_id {
                pol = pol.with_bus_sender_id(sender);
            }
            if let Some(ros) = req.read_only_paths {
                for ro in ros {
                    pol = pol.allow_read_only(ro);
                }
            }
            if let Some(env_map) = req.env {
                for (k, v) in env_map {
                    if k.is_empty() || k.contains('=') || k.contains('\0') {
                        return Err(format!("invalid env var name '{k}'"));
                    }
                    pol = pol.with_env(k, v);
                }
            }
            if let Some(secs) = req.secrets {
                for (idx, sec) in secs.into_iter().enumerate() {
                    if sec.env_var.is_empty()
                        || sec.env_var.contains('=')
                        || sec.env_var.contains('\0')
                    {
                        return Err(format!("invalid secret env_var '{}'", sec.env_var));
                    }
                    validate_domain_pattern(&sec.host)?;
                    if let Some(ref pp) = sec.path_prefix
                        && (!pp.starts_with('/') || pp.contains("..") || pp.contains('\0'))
                    {
                        return Err(format!(
                            "invalid secret path_prefix '{pp}' (must start with '/' and not contain '..')"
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
                        return Err(format!(
                            "host secret env var '{}' is empty",
                            sec.env_var
                        ));
                    }
                    let placeholder = generate_rpc_placeholder(&sec.env_var, idx);
                    let paths = sec.path_prefix.into_iter().collect();
                    pol = pol.inject_secret_scoped(
                        sec.env_var,
                        placeholder,
                        real,
                        vec![sec.host],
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
                }),
            );
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount }))
        }
        "fork" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let src_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let child = src_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .fork()
                .map_err(|e| e.to_string())?;
            let cid = child.id().to_string();
            sandboxes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                cid.clone(),
                Arc::new(RpcSandboxEntry {
                    sb: Mutex::new(child),
                    destroyed: AtomicBool::new(false),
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
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let content = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .read_file(&path)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "content": content }))
        }
        "write" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let content = req.content.ok_or("missing content")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write_file(&path, content.as_bytes())
                .map_err(|e| e.to_string())?;
            Ok(json!({ "written": true }))
        }
        "edit" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let old_text = req.old_text.ok_or("missing old_text")?;
            let new_text = req.new_text.ok_or("missing new_text")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .edit_file(&path, &old_text, &new_text)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "edited": true }))
        }
        "ls" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.unwrap_or_default();
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let entries = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .list_dir(&path)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(entries).unwrap())
        }
        "grep" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let hits = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .grep(&pattern, req.path.as_deref(), 200)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(hits).unwrap())
        }
        "find" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let files = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .find_glob(&pattern, 500)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(files).unwrap())
        }
        "snapshot" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let snap = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot(name);
            Ok(json!({ "snapshot": snap.id, "created_at_secs": snap.created_at_secs }))
        }
        "restore" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore(&name)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "restored": true }))
        }
        "diff" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sb_arc = sandboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&sid)
                .cloned()
                .ok_or("sandbox not found")?;
            let diff = sb_arc
                .sb
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .diff();
            Ok(serde_json::to_value(diff).unwrap())
        }
        other => Err(format!("unknown op '{other}'")),
    }
}

fn validate_domain_pattern(raw: &str) -> Result<(), String> {
    let d = raw.trim();
    if d.is_empty() {
        return Err("domain must not be empty".into());
    }
    if d.contains("://") {
        return Err(format!(
            "invalid domain '{raw}': pass a bare hostname (e.g. 'api.openai.com'), not a URL"
        ));
    }
    if d.contains('/') || d.contains('\0') || d.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid domain '{raw}': must be a bare hostname without paths or whitespace"
        ));
    }
    Ok(())
}

fn validate_bus_channel(raw: &str) -> Result<(), String> {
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
