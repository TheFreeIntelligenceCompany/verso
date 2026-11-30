# Rust Library API Guide

Every layer of Verso is usable directly as a Rust library crate (`edition = "2024"`, MSRV `1.89`). Most Rust embedders depend on `verso-runtime` and `verso-policy` (and optionally `verso-vfs`, `verso-net`, `verso-sys`, or `verso-vm` via `--features microvm`).

---

## 1. Quick Start: Embedding `verso-runtime`

```rust
use std::path::Path;
use std::time::Duration;
use verso_policy::SandboxPolicy;
use verso_runtime::{RuntimeConfig, VersoRuntime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Boot one shared runtime (owns BlobStore, HostGovernor, EgressBroker,
    //    macOS MultiplexedNfsMount or Linux WarmWorkerPool).
    let rt = VersoRuntime::new(RuntimeConfig::default())?;

    // 2. Pin a host repository in O(1) with zero host mutations.
    let policy = SandboxPolicy::strict()
        .with_timeout(Duration::from_secs(15))
        .with_strip_ansi(true);
    let base = rt.create_from_dir("/path/to/repo", policy)?;

    // 3. Fork lightweight CoW branches in microseconds!
    let mut branch_a = base.fork()?;
    let mut branch_b = base.fork()?;

    // 4. Instant in-process VFS tools (~2 µs, zero process spawn).
    branch_a.snapshot("before-edit");
    branch_a.edit_file("src/lib.rs", "v1", "v2")?;
    let matches = branch_a.grep("v2", Some("src"), 50)?;
    println!("grep matches: {}", matches.len());

    // 5. Kernel-confined OS execution (Seatbelt / Landlock+Seccomp+NS / Win32 Job).
    let out = branch_a.bash("git status --short")?;
    assert!(out.success(), "stderr={}", out.stderr_str());
    println!("stdout:\n{}", out.stdout_str());

    // 6. Inspect diff, or roll back in O(1).
    let changes = branch_a.diff();
    println!("changed files: {}", changes.len());
    branch_b.write_file("probe.txt", b"isolated")?;
    assert!(branch_a.read_file("probe.txt").is_err());

    // 7. Confused-deputy-proof commit back to a host directory when ready.
    let committed = branch_a.commit_to_host(Path::new("/path/to/output"))?;
    println!("committed {committed} changes");

    Ok(())
}
```

---

## 2. `verso-policy` Public API (`crates/verso-policy/src/lib.rs`)

### Key Types
- `PolicyError::Invalid(String)`
- `IsolationTier`: `NativeKernel` (default, Tier 1 OS kernel confinement), `MicroVm` (optional Tier 2 hardware microVM via `verso-runtime` feature `microvm`; returns `SysError::UnsupportedTier` when compiled without `microvm` and rejects host `read_only_paths`/`read_write_paths`/`allow_direct_network` during `SandboxPolicy::validate()`), `Wasm` (pluggable stub).
- `FsBridgeMode`: `HybridCow` (default), `VirtualMount` (macOS NFSv3), `VirtualOnly`, `EagerCow`.
- `FsPolicy`:
  - `read_only_paths: Vec<PathBuf>`
  - `read_write_paths: Vec<PathBuf>`
  - `deny_paths: Vec<PathBuf>` (default `default_sensitive_deny_paths()`)
  - `cow_skip_dirs: Vec<String>` (default `["target", "node_modules", ".venv", "__pycache__"]`)
  - `allow_system_toolchain: bool` (default `true`)
  - `allow_deferred_exec_paths: bool` (default `false`)
  - `reject_symlink_writes: bool` (default `true`)
- `SecretInjectionRule`:
  - `env_var`, `placeholder`, `real_value` (`#[serde(default, skip_serializing)]`), `allowed_hosts`, `allowed_methods`, `allowed_path_prefixes`.
- `NetworkPolicy`:
  - `allow_direct_network` (`false`), `allowed_domains`, `allow_loopback` (`false`), `allow_private_ips` (`false`), `proxy_port`, `proxy_socket_path`, `secret_rules`, `allowed_bus_channels`, `bus_sender_id`.
- `ResourceLimits`:
  - `timeout_ms` (`30_000`), `max_memory_mib` (`512`), `max_cpu_secs` (`60`), `max_open_files` (`256`), `max_pids` (`64`), `max_output_bytes` (`2 MiB`), `background_qos` (`true`), `strip_ansi_output` (`false`).

### `SandboxPolicy` Builder Methods
```rust
SandboxPolicy::strict()
    .with_tier(IsolationTier::NativeKernel) // or IsolationTier::MicroVm with --features microvm
    .with_fs_mode(FsBridgeMode::HybridCow)
    .with_timeout(Duration::from_secs(30))
    .with_strip_ansi(true)
    .allow_read_only("/opt/custom-toolchain")
    .allow_domain("api.openai.com")
    .allow_private_ips(false)
    .allow_bus_channel("swarm-room")
    .with_bus_sender_id("coder-1")
    .inject_secret("OPENAI_API_KEY", "dummy-placeholder", "sk-real", vec!["api.openai.com".into()])
    .inject_secret_scoped(
        "MORPH_API_KEY",
        "dummy-placeholder",
        "sk-real",
        vec!["api.morphllm.com".into()],
        vec!["POST".into()],
        vec!["/v1/".into()],
    )
    .with_env("RUST_LOG", "info")
```
Helper functions:
- `default_sensitive_deny_paths() -> Vec<PathBuf>`
- `is_deferred_exec_path(norm_vpath: &str) -> bool`
- `domain_matches(pattern: &str, host: &str) -> bool`
- `strip_ansi_escapes(input: &[u8]) -> Vec<u8>`
- `SandboxPolicy::validate(&self) -> Result<(), PolicyError>`
- `SandboxPolicy::build_child_env(&self, workspace_root: &Path, tmp_dir: &Path) -> BTreeMap<String, String>`

---

## 3. `verso-runtime` Public API (`crates/verso-runtime/src/lib.rs`)

### `RuntimeConfig`
```rust
pub struct RuntimeConfig {
    pub scratch_root: PathBuf,              // Default: <temp_dir>/verso-rt-<pid>-<seq>-<64bit-rand>
    pub max_concurrent_execs: Option<usize>, // Default: None -> (cpus - 2).clamp(2, 16)
    pub warm_pool_size: usize,              // Default: (cpus - 2).clamp(2, 8)
    pub worker_bin: Option<PathBuf>,        // Default: auto-discovered ($VERSO_WORKER_BIN / sibling / parent)
    pub enable_multiplexed_vfs: bool,       // Default: cfg!(target_os = "macos")
    pub max_blob_ram_bytes: usize,          // Default: 256 MiB
}
```

### `VersoRuntime` Methods
- `VersoRuntime::new(config: RuntimeConfig) -> RuntimeResult<Arc<Self>>`
- `create_empty(self: &Arc<Self>, policy: SandboxPolicy) -> RuntimeResult<Sandbox>`
- `create_from_dir(self: &Arc<Self>, host_dir: impl Into<PathBuf>, policy: SandboxPolicy) -> RuntimeResult<Sandbox>`
- `blob_store(&self) -> &Arc<BlobStore>`
- `governor(&self) -> &Arc<HostGovernor>`
- `backend_name(&self) -> &'static str`
- `has_warm_pool(&self) -> bool`, `warm_pool_size(&self) -> usize`, `parked_worker_pids(&self) -> Vec<u32>`
- `has_multiplexed_vfs(&self) -> bool`
- `stats(&self) -> RuntimeStats`

### `Sandbox` Methods
- **Metadata:** `id()`, `policy()`, `vfs()`, `virtual_mount_path()`, `proxy_port()`, `proxy_url()`
- **State / CoW:** `fork()`, `snapshot(name)`, `restore(name)`, `diff()`, `commit_to_host(target_dir)`
- **In-Process VFS Tools:** `read_file(path)`, `read_lines(path, offset, limit)`, `write_file(path, content)`, `edit_file(path, old_text, new_text)`, `delete(path)`, `mkdir_p(path)`, `list_dir(path)`, `find_glob(pattern, max_results)`, `grep(regex_pattern, subpath, max_matches)`
- **Kernel-Confined Execution:** `bash(script)`, `exec(program, args, stdin)`

### Embedding the RPC Server
```rust
use verso_runtime::serve_jsonl_rpc;
// Accepts any `BufRead` + `Write + Send` (stdio, Unix sockets, in-memory Cursors for tests)
serve_jsonl_rpc(runtime, reader, writer)?;
```

### Managing `BlobStore` Garbage Collection
When dropping large numbers of sandboxes in a long-lived host process, collect live hashes from active sandboxes and invoke `BlobStore::gc`:
```rust
use std::collections::HashSet;
let mut live = HashSet::new();
for sb in &active_sandboxes {
    sb.vfs().read().unwrap().collect_live_blobs(&mut live);
}
let (reclaimed_blobs, reclaimed_bytes) = rt.blob_store().gc(&live);
```

---

## 4. `verso-net` Public API (`crates/verso-net/src/lib.rs`)

- `EgressBroker::start() -> Result<Arc<Self>, NetError>`
- `EgressBroker::start_with_unix_socket(unix_socket: Option<PathBuf>) -> Result<Arc<Self>, NetError>`
- `EgressBroker::register(&Arc<Self>, policy: NetworkPolicy) -> EgressLease`
- `EgressBroker::bus(&self) -> &Arc<MessageBus>`
- `EgressBroker::addr()`, `port()`, `unix_socket_path()`, `shutdown()`
- `EgressLease::proxy_port()`, `token()`, `proxy_url()`, `https_gateway_url()`, `bus_url()` (revokes automatically on `Drop`)
- `EgressProxy::start(policy: NetworkPolicy) -> Result<Self, NetError>` (single-policy convenience proxy)
- `MessageBus::publish(channel, from, body) -> Result<BusMessage, &'static str>`
- `MessageBus::recv(channel, after_seq, wait_ms) -> Vec<BusMessage>`
- `is_forbidden_ip(ip: IpAddr) -> bool`
- `resolve_and_validate(host: &str, port: u16, allow_private_ips: bool) -> Result<SocketAddr, String>`

---

## 5. `verso-sys` Public API (`crates/verso-sys/src/lib.rs`)

For plugging custom backends (e.g., Tier 2 MicroVM via Firecracker / `libkrun` / Apple `Virtualization.framework`, or Tier 3 Wasmtime):

```rust
pub trait IsolationBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn tier(&self) -> IsolationTier;
    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput>;
}
```

- `default_native_backend() -> Arc<dyn IsolationBackend>`
- `confine_current_process(workspace_root, tmp_dir, policy, extra_rw_paths) -> SysResult<()>`
- `process::wait_with_limits(child, timeout, max_output_bytes, strip_ansi, started) -> SysResult<ExecOutput>`
- `process::kill_process_tree(child)`
- Platform modules: `verso_sys::macos::MacOsSeatbeltBackend`, `verso_sys::linux::LinuxKernelBackend`, `verso_sys::windows::WindowsJobBackend`.

---

## 6. Optional Tier 2 MicroVM API (`verso-runtime` with `features = ["microvm"]`)

Enabling the optional `microvm` feature on `verso-runtime` activates `IsolationTier::MicroVm` with zero changes to the `Sandbox` API (see [docs/microvm.md](microvm.md)):

```rust
use std::time::Duration;
use verso_policy::{IsolationTier, SandboxPolicy};
use verso_runtime::{RuntimeConfig, VersoRuntime};

let rt = VersoRuntime::new(RuntimeConfig::default())?;
let policy = SandboxPolicy::strict()
    .with_tier(IsolationTier::MicroVm)
    .with_timeout(Duration::from_secs(30));

let mut sb = rt.create_from_dir("/path/to/repo", policy)?;
let out = sb.bash("uname -a && ls -la")?;
println!("guest output: {}", out.stdout_str());
```

Direct crate exports in `crates/verso-vm/src/lib.rs`:
- `MicroVmExecutor::new() -> Self` and `MicroVmExecutor::exec_with_workspace(&self, scratch_root: &Path, bundle: &WorkspaceBundle, spec: &VmExecSpec) -> VmResult<(ExecOutput, WorkspaceDelta)>`
- `assets::inspect_vm_status() -> VmStatus` and `assets::resolve_and_verify_assets() -> Result<ResolvedVmAssets, String>`
- `protocol::{WorkspaceBundle, WorkspaceDelta, MAX_PATH_DEPTH, MAX_SYNC_ENTRIES, MAX_SYNC_TOTAL_BYTES, MAX_VM_FILE_BYTES}`
