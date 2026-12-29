//! Minimal JSONL IPC protocol between `WarmWorkerPool` and `verso-worker`.
//!
//! With `stream`, the worker also writes one line per output chunk before its response:
//! `1 <base64>` for stdout and `2 <base64>` for stderr.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerExecRequest {
    pub program: String,
    pub args: Vec<String>,
    /// Working directory relative to the slot's workspace root (empty = root).
    pub rel_cwd: String,
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    #[serde(default)]
    pub strip_ansi: bool,
    pub stdin: Option<Vec<u8>>,
    /// Only for one-shot workers; `PristineWorker::exec_once` reads a single response.
    #[serde(default)]
    pub stream: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerExecResponse {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_us: u64,
    pub truncated: bool,
    pub error: Option<String>,
}
