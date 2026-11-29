//! Duplex JSONL RPC server (`vessel rpc`) allowing any external language
//! (TypeScript, Python, Go, Rust) to drive hundreds or thousands of Vessel
//! sandboxes over a single stdin/stdout pipe.

use crate::sandbox::{Sandbox, VesselRuntime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use vessel_policy::{FsBridgeMode, SandboxPolicy};

#[derive(Debug, Deserialize)]
struct RpcRequest {
    id: Option<Value>,
    op: String,
    #[serde(default)]
    sandbox_id: Option<String>,
    #[serde(default)]
    base_dir: Option<String>,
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

/// Serve newline-delimited JSON RPC requests from `reader` and write replies to `writer`.
pub fn serve_jsonl_rpc<R: BufRead, W: Write>(
    runtime: Arc<VesselRuntime>,
    reader: R,
    mut writer: W,
) -> std::io::Result<()> {
    let mut sandboxes: HashMap<String, Sandbox> = HashMap::new();

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: RpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let resp = RpcResponse {
                    id: None,
                    ok: false,
                    result: None,
                    error: Some(format!("invalid JSON request: {e}")),
                };
                writeln!(writer, "{}", serde_json::to_string(&resp).unwrap())?;
                writer.flush()?;
                continue;
            }
        };

        let id = req.id.clone();
        let outcome = handle_request(&runtime, &mut sandboxes, req);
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
        writeln!(writer, "{}", serde_json::to_string(&resp).unwrap())?;
        writer.flush()?;
    }

    Ok(())
}

fn handle_request(
    runtime: &Arc<VesselRuntime>,
    sandboxes: &mut HashMap<String, Sandbox>,
    req: RpcRequest,
) -> Result<Value, String> {
    match req.op.as_str() {
        "stats" => Ok(serde_json::to_value(runtime.stats()).unwrap()),
        "create" => {
            let mut pol = SandboxPolicy::strict();
            if let Some(m) = req.fs_mode {
                pol.fs_mode = m;
            }
            let sb = match req.base_dir {
                Some(dir) => runtime.create_from_dir(dir, pol),
                None => runtime.create_empty(pol),
            }
            .map_err(|e| e.to_string())?;
            let sid = sb.id().to_string();
            let mount = sb.virtual_mount_path().map(|p| p.display().to_string());
            sandboxes.insert(sid.clone(), sb);
            Ok(json!({ "sandbox_id": sid, "virtual_mount": mount }))
        }
        "fork" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let src = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let child = src.fork().map_err(|e| e.to_string())?;
            let cid = child.id().to_string();
            sandboxes.insert(cid.clone(), child);
            Ok(json!({ "sandbox_id": cid }))
        }
        "destroy" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let removed = sandboxes.remove(&sid).is_some();
            Ok(json!({ "destroyed": removed }))
        }
        "read" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let content = sb.read_file(&path).map_err(|e| e.to_string())?;
            Ok(json!({ "content": content }))
        }
        "write" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let content = req.content.ok_or("missing content")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            sb.write_file(&path, content.as_bytes())
                .map_err(|e| e.to_string())?;
            Ok(json!({ "written": true }))
        }
        "edit" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.ok_or("missing path")?;
            let old_text = req.old_text.ok_or("missing old_text")?;
            let new_text = req.new_text.ok_or("missing new_text")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            sb.edit_file(&path, &old_text, &new_text)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "edited": true }))
        }
        "ls" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let path = req.path.unwrap_or_default();
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let entries = sb.list_dir(&path).map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(entries).unwrap())
        }
        "grep" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let hits = sb
                .grep(&pattern, req.path.as_deref(), 200)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(hits).unwrap())
        }
        "find" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let pattern = req.pattern.ok_or("missing pattern")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let files = sb.find_glob(&pattern, 500).map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(files).unwrap())
        }
        "snapshot" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            let snap = sb.snapshot(name);
            Ok(json!({ "snapshot": snap.id, "created_at_secs": snap.created_at_secs }))
        }
        "restore" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let name = req.snapshot.ok_or("missing snapshot")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            sb.restore(&name).map_err(|e| e.to_string())?;
            Ok(json!({ "restored": true }))
        }
        "diff" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let sb = sandboxes.get(&sid).ok_or("sandbox not found")?;
            Ok(serde_json::to_value(sb.diff()).unwrap())
        }
        "bash" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let cmd = req.command.ok_or("missing command")?;
            let sb = sandboxes.get_mut(&sid).ok_or("sandbox not found")?;
            let out = sb.bash(&cmd).map_err(|e| e.to_string())?;
            Ok(json!({
                "exit_code": out.exit_code,
                "timed_out": out.timed_out,
                "stdout": out.stdout_str(),
                "stderr": out.stderr_str(),
                "duration_us": out.duration_us,
                "truncated": out.truncated,
            }))
        }
        "exec" => {
            let sid = req.sandbox_id.ok_or("missing sandbox_id")?;
            let prog = req.program.ok_or("missing program")?;
            let args = req.args.unwrap_or_default();
            let sb = sandboxes.get_mut(&sid).ok_or("sandbox not found")?;
            let out = sb.exec(&prog, &args, None).map_err(|e| e.to_string())?;
            Ok(json!({
                "exit_code": out.exit_code,
                "timed_out": out.timed_out,
                "stdout": out.stdout_str(),
                "stderr": out.stderr_str(),
                "duration_us": out.duration_us,
                "truncated": out.truncated,
            }))
        }
        other => Err(format!("unknown op '{other}'")),
    }
}
