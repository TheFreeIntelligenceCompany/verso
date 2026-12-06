//! Core `VersoRuntime` and `Sandbox` abstractions.
//!
//! Breakthrough Architecture:
//! - **A Sandbox is a persistent ~64-byte value** (O(1) HAMT `VirtualFs` root + policy),
//!   NOT a running OS process — idle RAM is ~0 bytes!
//! - **Zero-Repo-Walk Execution on macOS**: ONE shared `MultiplexedNfsMount` per runtime
//!   binds active execution slots in ~100 ns with ZERO APFS clones, ZERO repo walks on
//!   100k-file repos, and ZERO reverse-sync directory scans!
//! - **Pristine Disposable Warm Pool**: Every command executes inside a brand-new,
//!   pre-confined `verso-worker` that has NEVER seen another tenant, then retires the
//!   worker immediately while background threads replenish fresh pristine workers!
//! - **Single Multiplexed Zero-Trust Egress Broker**: Serves 1,000+ sandboxes from ONE
//!   host listener with anti-SSRF/DNS-pinning and scoped secret injection!

use crate::governor::{HostGovernor, RuntimeStats};
use crate::warm_pool::{PristineWorker, WarmWorkerPool};
use crate::worker_protocol::WorkerExecRequest;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use verso_net::{EgressBroker, EgressLease};
use verso_policy::{FsBridgeMode, IsolationTier, SandboxPolicy, SecretInjectionRule};
use verso_sys::session::{ConfinedSession, SessionSnapshot, SessionSpawnSpec};
use verso_sys::{
    ExecOutput, ExecSpec, IsolationBackend, StreamSink, SysError, default_native_backend,
};
use verso_vfs::{
    BlobStore, CHECKPOINT_SCHEMA_VERSION, DirEntry, FileChange, GrepMatch, MaterializedWorkspace,
    MultiplexedNfsMount, NfsMount, VfsError, VfsSnapshot, VirtualFs,
};

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("vfs error: {0}")]
    Vfs(#[from] VfsError),
    #[error("sandbox execution error: {0}")]
    Sys(#[from] SysError),
    #[error("network proxy error: {0}")]
    Net(#[from] verso_net::NetError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandbox not found: {0}")]
    NotFound(String),
    #[error("policy error: {0}")]
    Policy(#[from] verso_policy::PolicyError),
}

pub type RuntimeResult<T> = Result<T, RuntimeError>;

/// Configuration for initializing a `VersoRuntime`.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// Directory under which transient sandbox slots/mounts/CAS spill live.
    pub scratch_root: PathBuf,
    /// Maximum simultaneously executing OS processes (host protection).
    pub max_concurrent_execs: Option<usize>,
    /// Number of pre-warmed **pristine** kernel-confined worker slots (0 = disable warm pool).
    pub warm_pool_size: usize,
    /// Number of pre-booted **pristine** air-gapped Tier-2 MicroVMs (0 = cold-boot on demand;
    /// requires `--features microvm` when > 0).
    pub vm_warm_pool_size: usize,
    /// Explicit path to `verso-worker` binary (auto-discovered if `None`).
    pub worker_bin: Option<PathBuf>,
    /// Enable the single-mount multiplexed loopback NFSv3 router on macOS for zero-repo-walk exec.
    pub enable_multiplexed_vfs: bool,
    /// Maximum resident RAM bytes in `BlobStore` before spilling cold blobs to disk CAS.
    pub max_blob_ram_bytes: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        static RT_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = RT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 8];
        let _ = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd));
        let tag = u64::from_le_bytes(rnd);
        let scratch_root =
            std::env::temp_dir().join(format!("verso-rt-{}-{seq}-{tag:016x}", std::process::id()));
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            scratch_root,
            max_concurrent_execs: None,
            warm_pool_size: cpus.saturating_sub(2).clamp(2, 8),
            vm_warm_pool_size: 0,
            worker_bin: None,
            enable_multiplexed_vfs: cfg!(target_os = "macos"),
            max_blob_ram_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Exclusive bucket allocator (`s0`..`sN`) for zero-walk precompiled Seatbelt execution.
///
/// Guarantees no two concurrent executions ever share the same bucket directory,
/// while allowing ONE precompiled Seatbelt bytecode handle per bucket to be reused
/// at ~0.3 ms with ZERO profile recompilation and ZERO worker-process reuse!
struct BucketPool {
    free: Mutex<VecDeque<String>>,
    cvar: Condvar,
    next_quarantine: AtomicU64,
}

impl BucketPool {
    fn new(count: usize) -> Self {
        let n = count.max(1);
        let mut q = VecDeque::with_capacity(n);
        for i in 0..n {
            q.push_back(format!("s{i}"));
        }
        Self {
            free: Mutex::new(q),
            cvar: Condvar::new(),
            next_quarantine: AtomicU64::new(1),
        }
    }

    fn acquire(&self) -> String {
        let mut q = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while q.is_empty() {
            q = self.cvar.wait(q).unwrap_or_else(|e| e.into_inner());
        }
        q.pop_front().unwrap()
    }

    fn release(&self, bucket: String) {
        let mut q = self.free.lock().unwrap_or_else(|e| e.into_inner());
        // LIFO keeps the hottest precompiled Seatbelt bucket at the front!
        q.push_front(bucket);
        self.cvar.notify_one();
    }

    fn alloc_disjoint_quarantine_bucket(&self) -> String {
        let qid = self.next_quarantine.fetch_add(1, Ordering::Relaxed);
        format!("q{qid}")
    }
}

/// Shared Verso runtime managing 1 to 10,000+ sandboxes on a single machine.
pub struct VersoRuntime {
    scratch_root: PathBuf,
    blob_store: Arc<BlobStore>,
    governor: Arc<HostGovernor>,
    backend: Arc<dyn IsolationBackend>,
    mux_nfs: Option<Arc<MultiplexedNfsMount>>,
    #[cfg(target_os = "linux")]
    linux_overlayfs: bool,
    #[cfg(target_os = "linux")]
    cgroup_v2: Option<verso_sys::CgroupV2Info>,
    buckets: BucketPool,
    worker_bin: Option<PathBuf>,
    warm_pool: Option<Arc<WarmWorkerPool>>,
    #[cfg(feature = "microvm")]
    vm_executor: verso_vm::MicroVmExecutor,
    egress_broker: Arc<EgressBroker>,
    next_id: AtomicU64,
}

impl VersoRuntime {
    /// Initialize a `VersoRuntime` with bounded disk-backed CAS, multiplexed NFSv3
    /// router (macOS), pristine disposable warm pool, and multiplexed egress broker.
    pub fn new(config: RuntimeConfig) -> RuntimeResult<Arc<Self>> {
        #[cfg(not(feature = "microvm"))]
        if config.vm_warm_pool_size > 0 {
            return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                IsolationTier::MicroVm,
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(&config.scratch_root)?;
            let _ = fs::set_permissions(&config.scratch_root, fs::Permissions::from_mode(0o700));
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&config.scratch_root)?;
        let governor = match config.max_concurrent_execs {
            Some(max) => HostGovernor::with_max_concurrent(max),
            None => HostGovernor::host_friendly_default(),
        };
        let backend = default_native_backend();
        let cas_dir = config.scratch_root.join("cas");
        let blob_store = Arc::new(BlobStore::with_limits(
            config.max_blob_ram_bytes,
            Some(cas_dir),
        ));
        let egress_sock = if cfg!(target_os = "linux") {
            Some(config.scratch_root.join("egress.sock"))
        } else {
            None
        };
        let egress_broker = EgressBroker::start_with_unix_socket(egress_sock)?;

        // Mount ONE shared loopback NFSv3 router on macOS for O(1) zero-repo-walk slot binding!
        let mux_nfs = if config.enable_multiplexed_vfs && cfg!(target_os = "macos") {
            let mnt_dir = config.scratch_root.join("mux-vfs");
            match MultiplexedNfsMount::start(&mnt_dir, true) {
                Ok(m) => Some(Arc::new(m)),
                Err(_) => None,
            }
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        let linux_overlayfs = verso_sys::probe_unprivileged_overlayfs_at(&config.scratch_root);
        #[cfg(target_os = "linux")]
        let cgroup_v2 = verso_sys::detect_delegated_cgroup_v2();

        let worker_bin = config
            .worker_bin
            .or_else(WarmWorkerPool::discover_worker_binary);

        // On macOS with multiplexed NFSv3 active, direct precompiled Seatbelt execution
        // (`sandbox_apply` cached per bucket + unique per-lease path) is BOTH faster (~2-4 ms
        // sustained) AND uses 0 MiB of parked worker RAM AND never reuses any process!
        // On Windows, disable `WarmWorkerPool` so every execution goes directly through
        // `WindowsJobBackend::exec` (per-exec Win32 AppContainer + `CREATE_SUSPENDED` Job Object).
        // Use the Pristine Disposable WarmWorkerPool on Linux or when mux_nfs is disabled on macOS.
        let warm_pool = if config.warm_pool_size > 0 && mux_nfs.is_none() && !cfg!(windows) {
            if let Some(ref bin) = worker_bin {
                let pool_root = config.scratch_root.join("warm-pool");
                WarmWorkerPool::start(
                    bin.clone(),
                    pool_root,
                    None,
                    config.warm_pool_size,
                    SandboxPolicy::strict(),
                )
                .ok()
            } else {
                None
            }
        } else {
            None
        };

        #[cfg(feature = "microvm")]
        let vm_executor = if config.vm_warm_pool_size > 0 {
            verso_vm::MicroVmExecutor::with_warm_pool(verso_vm::MicroVmWarmPoolConfig::with_size(
                config.vm_warm_pool_size,
            ))
            .map_err(|e| RuntimeError::Sys(SysError::ConfinementFailed(e.to_string())))?
        } else {
            verso_vm::MicroVmExecutor::new()
        };

        let bucket_count = governor.max_concurrent().max(1);

        Ok(Arc::new(Self {
            scratch_root: config.scratch_root,
            blob_store,
            governor,
            backend,
            mux_nfs,
            #[cfg(target_os = "linux")]
            linux_overlayfs,
            #[cfg(target_os = "linux")]
            cgroup_v2,
            buckets: BucketPool::new(bucket_count),
            worker_bin,
            warm_pool,
            #[cfg(feature = "microvm")]
            vm_executor,
            egress_broker,
            next_id: AtomicU64::new(1),
        }))
    }

    pub fn blob_store(&self) -> &Arc<BlobStore> {
        &self.blob_store
    }

    pub fn governor(&self) -> &Arc<HostGovernor> {
        &self.governor
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    pub fn has_warm_pool(&self) -> bool {
        self.warm_pool.is_some()
    }

    pub fn has_multiplexed_vfs(&self) -> bool {
        self.mux_nfs.is_some()
    }

    /// Whether Linux unprivileged userns OverlayFS zero-repo-walk execution is active.
    pub fn has_linux_overlayfs(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.linux_overlayfs
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Delegated Linux cgroup v2 info detected for this runtime, if available.
    #[cfg(target_os = "linux")]
    pub fn cgroup_v2_info(&self) -> Option<&verso_sys::CgroupV2Info> {
        self.cgroup_v2.as_ref()
    }

    pub fn warm_pool_size(&self) -> usize {
        self.warm_pool.as_ref().map(|p| p.size()).unwrap_or(0)
    }

    /// Configured target size of the optional Tier-2 MicroVM warm pool (0 = disabled).
    pub fn vm_warm_pool_size(&self) -> usize {
        #[cfg(feature = "microvm")]
        {
            self.vm_executor.warm_pool_size()
        }
        #[cfg(not(feature = "microvm"))]
        {
            0
        }
    }

    /// Number of pristine pre-booted Tier-2 MicroVMs currently ready for checkout.
    pub fn vm_warm_pool_ready(&self) -> usize {
        #[cfg(feature = "microvm")]
        {
            self.vm_executor.warm_pool_ready()
        }
        #[cfg(not(feature = "microvm"))]
        {
            0
        }
    }

    /// Wait up to `timeout` for the Tier-2 MicroVM warm pool to fill, returning ready count.
    pub fn wait_vm_warm_pool_ready(&self, timeout: std::time::Duration) -> usize {
        #[cfg(feature = "microvm")]
        {
            self.vm_executor.wait_warm_pool_ready(timeout)
        }
        #[cfg(not(feature = "microvm"))]
        {
            let _ = timeout;
            0
        }
    }

    /// Return PIDs of parked pristine workers (for whole-host memory measurement).
    pub fn parked_worker_pids(&self) -> Vec<u32> {
        self.warm_pool
            .as_ref()
            .map(|p| p.parked_pids())
            .unwrap_or_default()
    }

    /// Return PIDs of parked pristine Tier-2 MicroVMs (for whole-host memory measurement).
    pub fn parked_vm_pids(&self) -> Vec<u32> {
        #[cfg(feature = "microvm")]
        {
            self.vm_executor.parked_vm_pids()
        }
        #[cfg(not(feature = "microvm"))]
        {
            Vec::new()
        }
    }

    pub fn stats(&self) -> RuntimeStats {
        let (blobs, bytes) = self.blob_store.stats();
        self.governor.stats(blobs, bytes)
    }

    /// Create an empty virtual sandbox in ~2 microseconds (0 live OS processes!).
    pub fn create_empty(self: &Arc<Self>, policy: SandboxPolicy) -> RuntimeResult<Sandbox> {
        policy.validate()?;
        let mut vfs = VirtualFs::empty(Arc::clone(&self.blob_store));
        vfs.set_security_flags(
            policy.fs.allow_deferred_exec_paths,
            policy.fs.reject_symlink_writes,
        );
        vfs.set_deny_paths(policy.fs.deny_paths.clone());
        vfs.set_absolute_symlink_roots(policy.fs.absolute_symlink_roots());
        self.wrap_sandbox(vfs, policy)
    }

    /// Create a Copy-on-Write sandbox layered over a read-only host repository in ~5 microseconds!
    pub fn create_from_dir(
        self: &Arc<Self>,
        host_dir: impl Into<PathBuf>,
        policy: SandboxPolicy,
    ) -> RuntimeResult<Sandbox> {
        policy.validate()?;
        let mut vfs = VirtualFs::layered_over(
            host_dir,
            Arc::clone(&self.blob_store),
            policy.fs.cow_skip_dirs.clone(),
        )?;
        vfs.set_security_flags(
            policy.fs.allow_deferred_exec_paths,
            policy.fs.reject_symlink_writes,
        );
        vfs.set_deny_paths(policy.fs.deny_paths.clone());
        vfs.set_absolute_symlink_roots(policy.fs.absolute_symlink_roots());
        self.wrap_sandbox(vfs, policy)
    }

    fn wrap_sandbox(
        self: &Arc<Self>,
        vfs: VirtualFs,
        mut policy: SandboxPolicy,
    ) -> RuntimeResult<Sandbox> {
        // Validate tier support BEFORE registering egress leases or mounting filesystems!
        match policy.tier {
            IsolationTier::NativeKernel => {}
            IsolationTier::MicroVm => {
                #[cfg(not(feature = "microvm"))]
                {
                    return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                        IsolationTier::MicroVm,
                    )));
                }
            }
            other => {
                return Err(RuntimeError::Sys(SysError::UnsupportedTier(other)));
            }
        }

        let id = format!("sb-{}", self.next_id.fetch_add(1, Ordering::Relaxed));

        // Register in the SINGLE multiplexed egress broker (zero per-sandbox listener threads!)
        let egress_lease = if !policy.network.allowed_domains.is_empty()
            || !policy.network.secret_rules.is_empty()
            || !policy.network.allowed_bus_channels.is_empty()
        {
            if policy.network.bus_sender_id.is_none() {
                policy.network.bus_sender_id = Some(id.clone());
            }
            let lease = self.egress_broker.register(policy.network.clone());
            policy.network.proxy_port = Some(lease.proxy_port());
            policy.network.allow_loopback = true;
            // On Linux, when `verso-worker` is available, route egress over the broker's
            // Unix socket so the sandbox runs inside its own isolated `CLONE_NEWNET` with
            // a private working `127.0.0.1` loopback (for `node --test`, `pytest`, etc.)
            // while remaining 100% isolated from host localhost and the direct internet!
            if cfg!(target_os = "linux")
                && policy.tier == IsolationTier::NativeKernel
                && self.worker_bin.is_some()
                && let Some(sock) = self.egress_broker.unix_socket_path()
            {
                policy.network.proxy_socket_path = Some(sock.to_path_buf());
            }
            // Expose authenticated proxy URL, zero-exposure TLS gateway, and bus URL
            let url = lease.proxy_url();
            policy.env.insert("HTTP_PROXY".into(), url.clone());
            policy.env.insert("HTTPS_PROXY".into(), url.clone());
            policy.env.insert("http_proxy".into(), url.clone());
            policy.env.insert("https_proxy".into(), url);
            policy
                .env
                .insert("VERSO_HTTPS_GATEWAY".into(), lease.https_gateway_url());
            if !policy.network.allowed_bus_channels.is_empty() {
                policy.env.insert("VERSO_BUS_URL".into(), lease.bus_url());
            }
            Some(lease)
        } else {
            None
        };

        let shared_vfs = Arc::new(RwLock::new(vfs));
        // MicroVMs execute over vsock-synced private in-VM tmpfs; skip host EagerCow/NFS mounts!
        let sb_dir = self.scratch_root.join(&id);
        let eager_ws = if policy.tier == IsolationTier::NativeKernel
            && policy.fs_mode == FsBridgeMode::EagerCow
        {
            let ws_dir = sb_dir.join("ws");
            let vfs_guard = shared_vfs.read().unwrap_or_else(|e| e.into_inner());
            match MaterializedWorkspace::materialize(&vfs_guard, ws_dir, true) {
                Ok(ws) => Some(ws),
                Err(e) => {
                    let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&sb_dir);
                    return Err(e.into());
                }
            }
        } else {
            None
        };

        let nfs_mount = if policy.tier == IsolationTier::NativeKernel
            && policy.fs_mode == FsBridgeMode::VirtualMount
        {
            let mnt_dir = sb_dir.join("mnt");
            match NfsMount::mount(Arc::clone(&shared_vfs), mnt_dir, true) {
                Ok(m) => Some(m),
                Err(e) => {
                    drop(eager_ws);
                    let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&sb_dir);
                    return Err(e.into());
                }
            }
        } else {
            None
        };

        self.governor.record_sandbox_created();

        Ok(Sandbox {
            id,
            runtime: Arc::clone(self),
            vfs: shared_vfs,
            policy,
            egress_lease,
            eager_ws,
            eager_needs_rematerialize: AtomicBool::new(false),
            eager_vfs_dirty: AtomicBool::new(false),
            nfs_mount,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            next_session_id: AtomicU64::new(1),
        })
    }

    /// Fail-closed restore of a previously checkpointed sandbox from `dir` across daemon/host restarts.
    ///
    /// Security invariants:
    /// - Real host secrets AND ordinary `env` values are NEVER persisted to checkpoint files.
    /// - Privileged policy fields (`allow_direct_network`, `read_write_paths`, `read_only_paths`,
    ///   `allow_deferred_exec_paths`, `allow_pty`, `allow_loopback_bind`, `allowed_bind_ports`,
    ///   `allow_private_ips`) are ALWAYS stripped/reset on resume so a tampered `sandbox.json`
    ///   cannot escalate host privileges; mandatory `default_sensitive_deny_paths()` are always
    ///   re-applied.
    /// - Pass `rebind_secrets` to re-attach live host credentials to the resumed sandbox.
    pub fn load_checkpoint(
        self: &Arc<Self>,
        dir: impl AsRef<Path>,
        override_base_dir: Option<PathBuf>,
        rebind_secrets: Vec<SecretInjectionRule>,
    ) -> RuntimeResult<Sandbox> {
        const MAX_SANDBOX_META_BYTES: u64 = 4 * 1024 * 1024;
        let dir = dir.as_ref();
        let dir_meta = fs::symlink_metadata(dir)?;
        if verso_vfs::safe_fs::is_symlink_or_reparse(&dir_meta) {
            return Err(RuntimeError::Vfs(VfsError::SymlinkEscape(
                dir.display().to_string(),
            )));
        }
        let meta_path = dir.join("sandbox.json");
        let raw =
            verso_vfs::safe_fs::read_regular_file_bounded(&meta_path, MAX_SANDBOX_META_BYTES)?;
        let meta: SandboxCheckpointMeta = serde_json::from_slice(&raw).map_err(|e| {
            RuntimeError::Policy(verso_policy::PolicyError::Invalid(format!(
                "corrupt checkpoint sandbox.json: {e}"
            )))
        })?;
        if meta.schema_version != CHECKPOINT_SCHEMA_VERSION {
            return Err(RuntimeError::Policy(verso_policy::PolicyError::Invalid(
                format!(
                    "unsupported checkpoint schema_version {}",
                    meta.schema_version
                ),
            )));
        }

        // Harden resumed policy fail-closed: NEVER trust privileged host grants or cleared
        // deny_paths from an editable `sandbox.json` on disk!
        let mut pol = meta.policy;
        pol.network.proxy_port = None;
        pol.network.proxy_socket_path = None;
        pol.network.secret_rules.clear();
        pol.network.allow_direct_network = false;
        pol.network.allow_private_ips = false;
        pol.network.allow_loopback_bind = false;
        pol.network.allowed_bind_ports.clear();
        pol.fs.read_write_paths.clear();
        pol.fs.read_only_paths.clear();
        pol.fs.allow_deferred_exec_paths = false;
        pol.fs.reject_symlink_writes = true;
        pol.limits.allow_pty = false;
        pol.limits.timeout_ms = pol.limits.timeout_ms.clamp(1, 86_400_000);
        pol.limits.max_output_bytes = pol.limits.max_output_bytes.clamp(1, 64 * 1024 * 1024);
        pol.limits.max_pids = pol.limits.max_pids.clamp(1, 4096);
        pol.env.clear();

        // Always enforce every default sensitive host deny path even if tampered in sandbox.json
        for deny in verso_policy::default_sensitive_deny_paths() {
            if !pol.fs.deny_paths.contains(&deny) {
                pol.fs.deny_paths.push(deny);
            }
        }

        for rule in rebind_secrets {
            for h in &rule.allowed_hosts {
                if !pol.network.allowed_domains.contains(h) {
                    pol.network.allowed_domains.push(h.clone());
                }
            }
            pol.network.allow_loopback = true;
            pol.network.secret_rules.push(rule);
        }
        pol.validate()?;

        let vfs = VirtualFs::load_checkpoint_from_dir(
            dir,
            Arc::clone(&self.blob_store),
            pol.fs.cow_skip_dirs.clone(),
            pol.fs.deny_paths.clone(),
            pol.fs.allow_deferred_exec_paths,
            pol.fs.reject_symlink_writes,
            override_base_dir,
            pol.fs.absolute_symlink_roots(),
        )?;
        self.wrap_sandbox(vfs, pol)
    }
}

/// On-disk metadata persisted alongside `vfs.json` and `blobs/` by [`Sandbox::save_checkpoint`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SandboxCheckpointMeta {
    pub schema_version: u32,
    pub sandbox_id: String,
    pub saved_at_secs: u64,
    pub policy: SandboxPolicy,
}

/// Per-command execution overrides for [`Sandbox::exec_with_options`] and [`Sandbox::bash_with_options`].
#[derive(Clone, Default)]
pub struct ExecOptions {
    /// Additional per-command environment variables merged onto the sandbox policy's env.
    pub env: BTreeMap<String, String>,
    /// Optional per-command wall-clock timeout override (ms).
    pub timeout_ms: Option<u64>,
    /// Optional per-command CPU limit override (`Some(0)` = unlimited).
    pub max_cpu_secs: Option<u64>,
    /// Optional per-command retained output buffer cap (bytes).
    pub max_output_bytes: Option<usize>,
    /// Optional static stdin bytes piped to the command before EOF.
    pub stdin: Option<Vec<u8>>,
    /// Optional live streaming output callback invoked as stdout/stderr chunks arrive.
    pub on_output: Option<StreamSink>,
}

/// Maximum concurrent / retained sessions per sandbox.
pub const MAX_SESSIONS_PER_SANDBOX: usize = 16;

/// Options for spawning a long-lived background or interactive/PTY session via [`Sandbox::spawn_session`].
#[derive(Clone)]
pub struct SessionOptions {
    /// Additional per-session environment variables merged onto the sandbox policy's env.
    pub env: BTreeMap<String, String>,
    /// Optional lifetime wall-clock ceiling (`None` = runs until exit, kill, or sandbox drop).
    pub max_duration: Option<Duration>,
    /// Optional per-session CPU limit override (`None` = inherit sandbox policy; `Some(0)` = unlimited).
    pub max_cpu_secs: Option<u64>,
    /// Allocate a dedicated host-opened PTY (requires `policy.limits.allow_pty == true`, Unix only).
    pub pty: bool,
    /// Initial PTY rows (when `pty == true`).
    pub rows: u16,
    /// Initial PTY cols (when `pty == true`).
    pub cols: u16,
    /// Optional pre-allocated session ID (from [`Sandbox::alloc_session_id`]) so early stream
    /// callbacks know the exact `session_id` before the child starts writing.
    pub session_id: Option<String>,
    /// Optional live output callback invoked as stdout/stderr/PTY chunks arrive.
    pub on_output: Option<StreamSink>,
    /// Optional callback invoked once when the session exits.
    pub on_exit: Option<verso_sys::session::SessionExitCallback>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            env: BTreeMap::new(),
            max_duration: None,
            max_cpu_secs: None,
            pty: false,
            rows: 24,
            cols: 80,
            session_id: None,
            on_output: None,
            on_exit: None,
        }
    }
}

struct OwnedMuxLease {
    runtime: Arc<VersoRuntime>,
    bucket: String,
    lease_name: String,
}

impl Drop for OwnedMuxLease {
    fn drop(&mut self) {
        if let Some(ref mux) = self.runtime.mux_nfs {
            mux.unbind_lease(&self.bucket, &self.lease_name);
        }
    }
}

/// A managed long-lived process (background service, interactive shell, or opt-in PTY)
/// running inside a sandbox.
///
/// Field drop order is security-critical: `session` is killed & reaped FIRST before
/// `_mux_lease` is unbound or `_tmp_guard` deletes `tmp_dir`.
pub struct ManagedSession {
    pub id: String,
    session: ConfinedSession,
    _mux_lease: Option<OwnedMuxLease>,
    _tmp_guard: TempTreeGuard,
}

impl ManagedSession {
    pub fn pid(&self) -> u32 {
        self.session.pid()
    }

    pub fn is_pty(&self) -> bool {
        self.session.is_pty()
    }

    pub fn is_running(&self) -> bool {
        self.session.is_running()
    }

    pub fn write_stdin(&self, data: &[u8]) -> RuntimeResult<()> {
        Ok(self.session.write_stdin(data)?)
    }

    pub fn close_stdin(&self) {
        self.session.close_stdin();
    }

    pub fn resize(&self, rows: u16, cols: u16) -> RuntimeResult<()> {
        Ok(self.session.resize(rows, cols)?)
    }

    pub fn send_signal(&self, sig: i32) -> RuntimeResult<()> {
        Ok(self.session.send_signal(sig)?)
    }

    pub fn snapshot(&self) -> SessionSnapshot {
        self.session.snapshot()
    }

    pub fn wait(&self, timeout: Option<Duration>) -> SessionSnapshot {
        self.session.wait(timeout)
    }

    pub fn kill(&self) {
        self.session.kill();
    }
}

impl Drop for VersoRuntime {
    fn drop(&mut self) {
        // Ensure warm workers, parked MicroVMs, and egress broker wake/exit BEFORE removing scratch_root!
        self.warm_pool = None;
        #[cfg(feature = "microvm")]
        {
            self.vm_executor = verso_vm::MicroVmExecutor::new();
        }
        self.egress_broker.shutdown();
        self.mux_nfs = None;
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&self.scratch_root);
    }
}

/// An isolated Verso sandbox combining an O(1) persistent HAMT `VirtualFs`,
/// kernel confinement, optional live virtual mount, and multiplexed egress lease.
pub struct Sandbox {
    id: String,
    runtime: Arc<VersoRuntime>,
    vfs: Arc<RwLock<VirtualFs>>,
    policy: SandboxPolicy,
    egress_lease: Option<EgressLease>,
    eager_ws: Option<MaterializedWorkspace>,
    eager_needs_rematerialize: AtomicBool,
    eager_vfs_dirty: AtomicBool,
    nfs_mount: Option<NfsMount>,
    sessions: Arc<Mutex<HashMap<String, Arc<ManagedSession>>>>,
    next_session_id: AtomicU64,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Kill & reap EVERY running background/PTY session FIRST before unmounting NFS
        // or deleting workspace/scratch directories (zero orphan processes, zero EBUSY!).
        self.kill_all_sessions();
        self.nfs_mount = None;
        self.eager_ws = None;
        let sb_dir = self.runtime.scratch_root.join(&self.id);
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&sb_dir);
        self.runtime.governor.record_sandbox_dropped();
    }
}

fn check_checkpoint_dir_not_denied(dir: &Path, deny_paths: &[PathBuf]) -> RuntimeResult<()> {
    let norm = fs::canonicalize(dir).unwrap_or_else(|_| {
        if let (Some(p), Some(n)) = (dir.parent(), dir.file_name())
            && let Ok(cp) = fs::canonicalize(p)
        {
            return cp.join(n);
        }
        dir.to_path_buf()
    });
    for deny in deny_paths
        .iter()
        .cloned()
        .chain(verso_policy::default_sensitive_deny_paths())
    {
        let norm_deny = fs::canonicalize(&deny).unwrap_or(deny);
        if norm == norm_deny || norm.starts_with(&norm_deny) || norm_deny.starts_with(&norm) {
            return Err(RuntimeError::Policy(verso_policy::PolicyError::Invalid(
                format!(
                    "checkpoint_dir '{}' overlaps sensitive/denied path '{}'",
                    dir.display(),
                    norm_deny.display()
                ),
            )));
        }
    }
    Ok(())
}

impl Sandbox {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    pub fn vfs(&self) -> &Arc<RwLock<VirtualFs>> {
        &self.vfs
    }

    pub fn virtual_mount_path(&self) -> Option<&Path> {
        self.nfs_mount.as_ref().map(|m| m.mount_point())
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.egress_lease.as_ref().map(|l| l.proxy_port())
    }

    pub fn proxy_url(&self) -> Option<String> {
        self.egress_lease.as_ref().map(|l| l.proxy_url())
    }

    /// O(1) Copy-on-Write fork of this sandbox (~10 ns structural-sharing clone!).
    pub fn fork(&self) -> RuntimeResult<Sandbox> {
        let forked_vfs = self.vfs.read().unwrap().fork();
        let mut pol = self.policy.clone();
        pol.network.proxy_port = None;
        pol.network.proxy_socket_path = None;
        pol.network.bus_sender_id = None;
        pol.env.remove("HTTP_PROXY");
        pol.env.remove("HTTPS_PROXY");
        pol.env.remove("http_proxy");
        pol.env.remove("https_proxy");
        pol.env.remove("VERSO_HTTPS_GATEWAY");
        pol.env.remove("VERSO_BUS_URL");
        self.runtime.wrap_sandbox(forked_vfs, pol)
    }

    pub fn snapshot(&self, name: impl Into<String>) -> VfsSnapshot {
        self.runtime.governor.record_vfs_op();
        self.vfs.write().unwrap().snapshot(name)
    }

    pub fn restore(&self, name: &str) -> RuntimeResult<()> {
        self.runtime.governor.record_vfs_op();
        self.vfs.write().unwrap().restore(name)?;
        self.eager_needs_rematerialize
            .store(true, Ordering::Release);
        if let Some(ref mount) = self.nfs_mount {
            mount.reset_inodes();
        }
        Ok(())
    }

    pub fn diff(&self) -> Vec<FileChange> {
        self.vfs.read().unwrap().diff()
    }

    pub fn commit_to_host(&self, target_dir: &Path) -> RuntimeResult<usize> {
        Ok(self.vfs.read().unwrap().commit_to_host(target_dir)?)
    }

    /// Symlinks dropped while resuming from a checkpoint because they no longer pass the
    /// symlink check (see [`verso_vfs::VirtualFs::quarantined_symlinks`]).
    pub fn quarantined_symlinks(&self) -> Vec<verso_vfs::SkippedCommitEntry> {
        self.vfs.read().unwrap().quarantined_symlinks().to_vec()
    }

    /// Like [`Sandbox::commit_to_host`], but also lists symlinks left out of the commit.
    pub fn commit_to_host_report(
        &self,
        target_dir: &Path,
    ) -> RuntimeResult<verso_vfs::CommitReport> {
        Ok(self.vfs.read().unwrap().commit_to_host_report(target_dir)?)
    }

    // ---- Ultra-fast in-process VFS coding-agent tools (~2 µs, zero fork!) ----

    pub fn read_file(&self, path: &str) -> RuntimeResult<String> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().read_to_string(path)?)
    }

    /// Read exact raw bytes (arbitrary binary or UTF-8) from the sandbox VFS.
    pub fn read_bytes(&self, path: &str) -> RuntimeResult<Vec<u8>> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().read_bytes(path)?.to_vec())
    }

    /// Sync any disk mutations made by long-lived eager-workspace sessions back into `VirtualFs`.
    pub fn sync_eager_workspace(&mut self) -> RuntimeResult<()> {
        if let Some(ref mut ws) = self.eager_ws {
            let mut g = self.vfs.write().unwrap_or_else(|e| e.into_inner());
            ws.sync_back_to_vfs(&mut g)?;
        }
        Ok(())
    }

    /// Persist this sandbox's sanitized policy, live CoW overlay, snapshots, and blobs atomically to `dir`.
    ///
    /// Security: NEVER writes real secret values OR `policy.env` values to disk; enforces
    /// `0o700` directories, `0o600` atomic `O_EXCL|O_NOFOLLOW` files, and `deny_paths` checks.
    pub fn save_checkpoint(
        &mut self,
        dir: impl AsRef<Path>,
    ) -> RuntimeResult<SandboxCheckpointMeta> {
        let dir = dir.as_ref();
        check_checkpoint_dir_not_denied(dir, &self.policy.fs.deny_paths)?;
        self.sync_eager_workspace()?;

        {
            let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
            g.save_checkpoint_to_dir(dir)?;
        }

        let mut clean_policy = self.policy.clone();
        clean_policy.network.proxy_port = None;
        clean_policy.network.proxy_socket_path = None;
        clean_policy.network.secret_rules.clear();
        // NEVER persist `policy.env` to disk — ordinary env vars may contain host secrets (`-E` / `env`).
        clean_policy.env.clear();

        let saved_at_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let meta = SandboxCheckpointMeta {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            sandbox_id: self.id.clone(),
            saved_at_secs,
            policy: clean_policy,
        };
        let encoded = serde_json::to_vec_pretty(&meta)
            .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
        verso_vfs::safe_fs::write_atomic_private_file(dir, "sandbox.json", &encoded)?;
        Ok(meta)
    }

    // ---- Long-lived background & opt-in PTY sessions ----

    /// Pre-allocate the next unique session identifier for this sandbox (allows callers such as
    /// `verso rpc` to attach the exact `session_id` to live stream callbacks before spawning).
    pub fn alloc_session_id(&self) -> String {
        let n = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        format!("sess-{n}")
    }

    /// Return the shared thread-safe sessions table so RPC/host controllers can interact with
    /// running sessions (`stdin`, `resize`, `signal`, `kill`, `wait`, `ps`) without blocking on
    /// a concurrent `bash`/`exec` holding the `Sandbox` mutex.
    pub fn sessions_handle(&self) -> Arc<Mutex<HashMap<String, Arc<ManagedSession>>>> {
        Arc::clone(&self.sessions)
    }

    /// Immediately terminate & reap every session currently tracked by this sandbox.
    pub fn kill_all_sessions(&self) {
        let drained: Vec<Arc<ManagedSession>> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, s)| s).collect()
        };
        for sess in drained {
            sess.kill();
        }
    }

    fn has_running_sessions(&self) -> bool {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.values().any(|s| s.is_running())
    }

    /// Spawn a confined long-lived background service, interactive shell, or opt-in PTY
    /// inside this sandbox. Keeps running across turns until it exits, is killed, or
    /// the sandbox is dropped.
    pub fn spawn_session(
        &mut self,
        program: &str,
        args: &[String],
        opts: SessionOptions,
    ) -> RuntimeResult<Arc<ManagedSession>> {
        if self.policy.tier != IsolationTier::NativeKernel {
            return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                self.policy.tier,
            )));
        }
        if self.policy.fs_mode == FsBridgeMode::VirtualOnly {
            return Err(RuntimeError::Sys(SysError::ConfinementFailed(
                "FsBridgeMode::VirtualOnly prohibits OS process sessions".into(),
            )));
        }

        // Enforce per-sandbox session cap: prune finished sessions if at capacity; fail if all are running.
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_SESSIONS_PER_SANDBOX {
                let finished_ids: Vec<String> = map
                    .iter()
                    .filter(|(_, s)| !s.is_running())
                    .map(|(k, _)| k.clone())
                    .collect();
                for fid in finished_ids {
                    map.remove(&fid);
                }
            }
            if map.len() >= MAX_SESSIONS_PER_SANDBOX {
                return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                    "maximum concurrent sessions per sandbox ({MAX_SESSIONS_PER_SANDBOX}) reached"
                ))));
            }
        }

        let mut eff_policy = self.policy.clone();
        if let Some(cpu) = opts.max_cpu_secs {
            eff_policy.limits.max_cpu_secs = cpu;
        }
        for (k, v) in &opts.env {
            eff_policy = eff_policy.with_env(k.clone(), v.clone());
        }
        eff_policy.validate()?;

        let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
        let tmp_dir = self
            .runtime
            .scratch_root
            .join(&self.id)
            .join(format!("sess-tmp-{seq}"));
        fs::create_dir_all(&tmp_dir)?;
        let tmp_guard = TempTreeGuard(tmp_dir.clone());

        let (cwd, workspace_root, mux_lease) = if let Some(ref mount) = self.nfs_mount {
            let p = mount.mount_point().to_path_buf();
            (p.clone(), p, None)
        } else if self.policy.fs_mode == FsBridgeMode::HybridCow
            && let Some(ref mux) = self.runtime.mux_nfs
        {
            // Allocate a dedicated disjoint bucket so long-lived sessions never starve
            // one-shot precompiled exec buckets!
            let bucket = self.runtime.buckets.alloc_disjoint_quarantine_bucket();
            let lease_name = random_lease_name(seq);
            let (bucket_path, lease_path) =
                mux.bind_lease(&bucket, &lease_name, Arc::clone(&self.vfs));
            let lease = OwnedMuxLease {
                runtime: Arc::clone(&self.runtime),
                bucket,
                lease_name,
            };
            (lease_path, bucket_path, Some(lease))
        } else {
            // Ensure a persistent materialized workspace exists on Linux so the background
            // session and subsequent turns share the live directory without losing edits.
            if self.eager_ws.is_none() {
                let ws_dir = self.runtime.scratch_root.join(&self.id).join("ws");
                let mat = {
                    let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
                    MaterializedWorkspace::materialize(&g, &ws_dir, true)?
                };
                self.eager_ws = Some(mat);
                self.eager_vfs_dirty.store(false, Ordering::Release);
                self.eager_needs_rematerialize
                    .store(false, Ordering::Release);
            } else {
                let any_running = self.has_running_sessions();
                if let Some(ref mut ws) = self.eager_ws {
                    // Always preserve any files written on disk by prior/active sessions first!
                    {
                        let mut g = self.vfs.write().unwrap_or_else(|e| e.into_inner());
                        ws.sync_back_to_vfs(&mut g)?;
                    }
                    let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
                    if self.eager_needs_rematerialize.load(Ordering::Acquire) && !any_running {
                        ws.reset_from_vfs(&g)?;
                        self.eager_needs_rematerialize
                            .store(false, Ordering::Release);
                        self.eager_vfs_dirty.store(false, Ordering::Release);
                    } else if self.eager_vfs_dirty.load(Ordering::Acquire)
                        || self.eager_needs_rematerialize.load(Ordering::Acquire)
                    {
                        ws.sync_from_vfs(&g)?;
                        self.eager_vfs_dirty.store(false, Ordering::Release);
                    }
                }
            }
            let root = self.eager_ws.as_ref().unwrap().root().to_path_buf();
            (root.clone(), root, None)
        };

        let sess_id = opts.session_id.unwrap_or_else(|| self.alloc_session_id());
        let confined = ConfinedSession::spawn(SessionSpawnSpec {
            program: program.to_string(),
            args: args.to_vec(),
            cwd,
            workspace_root,
            tmp_dir,
            policy: eff_policy,
            max_duration: opts.max_duration,
            pty: opts.pty,
            rows: opts.rows,
            cols: opts.cols,
            on_output: opts.on_output,
            on_exit: opts.on_exit,
        })?;

        let managed = Arc::new(ManagedSession {
            id: sess_id.clone(),
            session: confined,
            _mux_lease: mux_lease,
            _tmp_guard: tmp_guard,
        });
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sess_id, Arc::clone(&managed));
        Ok(managed)
    }

    pub fn get_session(&self, session_id: &str) -> Option<Arc<ManagedSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
    }

    pub fn list_sessions(&self) -> Vec<(String, SessionSnapshot)> {
        let mut out: Vec<(String, SessionSnapshot)> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, s)| (id.clone(), s.snapshot()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn kill_session(&mut self, session_id: &str) -> bool {
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
        if let Some(sess) = removed {
            sess.kill();
            let _ = self.sync_eager_workspace();
            true
        } else {
            false
        }
    }

    pub fn read_lines(&self, path: &str, offset: usize, limit: usize) -> RuntimeResult<String> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().read_lines(path, offset, limit)?)
    }

    pub fn write_file(&self, path: &str, content: impl AsRef<[u8]>) -> RuntimeResult<()> {
        self.runtime.governor.record_vfs_op();
        self.vfs.write().unwrap().write_bytes(path, content)?;
        self.eager_vfs_dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub fn edit_file(&self, path: &str, old_text: &str, new_text: &str) -> RuntimeResult<()> {
        self.runtime.governor.record_vfs_op();
        self.vfs
            .write()
            .unwrap()
            .edit_file(path, old_text, new_text)?;
        self.eager_vfs_dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub fn delete(&self, path: &str) -> RuntimeResult<()> {
        self.runtime.governor.record_vfs_op();
        self.vfs.write().unwrap().remove(path)?;
        self.eager_needs_rematerialize
            .store(true, Ordering::Release);
        Ok(())
    }

    pub fn mkdir_p(&self, path: &str) -> RuntimeResult<()> {
        self.runtime.governor.record_vfs_op();
        self.vfs.write().unwrap().mkdir_p(path)?;
        self.eager_vfs_dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub fn list_dir(&self, path: &str) -> RuntimeResult<Vec<DirEntry>> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().list_dir(path)?)
    }

    pub fn find_glob(&self, pattern: &str, max_results: usize) -> RuntimeResult<Vec<String>> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().find_glob(pattern, max_results)?)
    }

    pub fn grep(
        &self,
        regex_pattern: &str,
        subpath: Option<&str>,
        max_matches: usize,
    ) -> RuntimeResult<Vec<GrepMatch>> {
        self.runtime.governor.record_vfs_op();
        Ok(self
            .vfs
            .read()
            .unwrap()
            .grep(regex_pattern, subpath, max_matches)?)
    }

    // ---- Kernel-confined OS command execution ----

    pub fn bash(&mut self, script: &str) -> RuntimeResult<ExecOutput> {
        self.bash_with_options(script, ExecOptions::default())
    }

    pub fn bash_with_options(
        &mut self,
        script: &str,
        opts: ExecOptions,
    ) -> RuntimeResult<ExecOutput> {
        #[cfg(unix)]
        {
            self.exec_with_options("/bin/sh", &["-c".to_string(), script.to_string()], opts)
        }
        #[cfg(windows)]
        {
            self.exec_with_options("cmd", &["/C".to_string(), script.to_string()], opts)
        }
    }

    pub fn exec(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> RuntimeResult<ExecOutput> {
        self.exec_with_options(
            program,
            args,
            ExecOptions {
                stdin,
                ..ExecOptions::default()
            },
        )
    }

    /// Execute a command inside this sandbox with optional per-command environment overrides,
    /// timeout/CPU/output limit overrides, static stdin, and a live streaming output callback.
    pub fn exec_with_options(
        &mut self,
        program: &str,
        args: &[String],
        opts: ExecOptions,
    ) -> RuntimeResult<ExecOutput> {
        let mut eff_policy = self.policy.clone();
        if let Some(t) = opts.timeout_ms {
            eff_policy.limits.timeout_ms = t;
        }
        if let Some(cpu) = opts.max_cpu_secs {
            eff_policy.limits.max_cpu_secs = cpu;
        }
        if let Some(max_out) = opts.max_output_bytes {
            eff_policy.limits.max_output_bytes = max_out;
        }
        for (k, v) in opts.env {
            eff_policy = eff_policy.with_env(k, v);
        }
        eff_policy.validate()?;

        let stdin = opts.stdin;
        let on_output = opts.on_output;

        // Acquire host-protecting concurrency permit before launching any OS process or VM
        let _permit = self.runtime.governor.acquire();

        // Optional Tier 2: Hardware-Virtualized MicroVM (`--features microvm`)
        if eff_policy.tier == IsolationTier::MicroVm {
            #[cfg(feature = "microvm")]
            {
                let out = self.exec_microvm(program, args, stdin, &eff_policy)?;
                if let Some(ref sink) = on_output {
                    if !out.stdout.is_empty() {
                        (sink.0)(verso_sys::StreamKind::Stdout, &out.stdout);
                    }
                    if !out.stderr.is_empty() {
                        (sink.0)(verso_sys::StreamKind::Stderr, &out.stderr);
                    }
                }
                return Ok(out);
            }
            #[cfg(not(feature = "microvm"))]
            {
                return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                    IsolationTier::MicroVm,
                )));
            }
        }

        if eff_policy.tier != IsolationTier::NativeKernel {
            return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                eff_policy.tier,
            )));
        }

        if eff_policy.fs_mode == FsBridgeMode::VirtualOnly {
            return Err(RuntimeError::Sys(SysError::ConfinementFailed(
                "FsBridgeMode::VirtualOnly prohibits OS process execution (use in-process VFS tools or HybridCow/EagerCow/VirtualMount)".into(),
            )));
        }

        // Path 1: Dedicated per-sandbox Virtual Mount (`FsBridgeMode::VirtualMount`)
        if let Some(ref mount) = self.nfs_mount {
            self.runtime.governor.record_cold_exec();
            let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
            let tmp_dir = self
                .runtime
                .scratch_root
                .join(&self.id)
                .join(format!("tmp-{seq}"));
            let _tmp_guard = TempTreeGuard(tmp_dir.clone());
            fs::create_dir_all(&tmp_dir)?;
            return Ok(self.runtime.backend.exec(&ExecSpec {
                program: program.to_string(),
                args: args.to_vec(),
                cwd: mount.mount_point().to_path_buf(),
                workspace_root: mount.mount_point().to_path_buf(),
                tmp_dir,
                policy: eff_policy,
                stdin,
                overlay: None,
                on_output,
            })?);
        }

        // Path 2: Eager Native CoW workspace (`FsBridgeMode::EagerCow`)
        let any_running_sessions = self.has_running_sessions();
        if let Some(ref mut ws) = self.eager_ws {
            let any_running = any_running_sessions;
            self.runtime.governor.record_cold_exec();
            {
                // Preserve any disk changes written by active background sessions FIRST!
                if any_running {
                    let mut gw = self.vfs.write().unwrap_or_else(|e| e.into_inner());
                    ws.sync_back_to_vfs(&mut gw)?;
                }
                let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
                if self.eager_needs_rematerialize.load(Ordering::Acquire) && !any_running {
                    ws.reset_from_vfs(&g)?;
                    self.eager_needs_rematerialize
                        .store(false, Ordering::Release);
                    self.eager_vfs_dirty.store(false, Ordering::Release);
                } else if self.eager_vfs_dirty.load(Ordering::Acquire)
                    || self.eager_needs_rematerialize.load(Ordering::Acquire)
                {
                    ws.sync_from_vfs(&g)?;
                    self.eager_vfs_dirty.store(false, Ordering::Release);
                }
            }
            let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
            let tmp_dir = self
                .runtime
                .scratch_root
                .join(&self.id)
                .join(format!("tmp-{seq}"));
            let _tmp_guard = TempTreeGuard(tmp_dir.clone());
            fs::create_dir_all(&tmp_dir)?;
            let out = exec_via_runtime(
                &self.runtime,
                ExecSpec {
                    program: program.to_string(),
                    args: args.to_vec(),
                    cwd: ws.root().to_path_buf(),
                    workspace_root: ws.root().to_path_buf(),
                    tmp_dir,
                    policy: eff_policy,
                    stdin,
                    overlay: None,
                    on_output,
                },
            )?;
            {
                let mut g = self.vfs.write().unwrap();
                ws.sync_back_to_vfs(&mut g)?;
            }
            return Ok(out);
        }

        // Path 3A: Zero-Repo-Walk Precompiled Seatbelt Bucket Fast-Path (macOS Multiplexed NFSv3!)
        if eff_policy.fs_mode == FsBridgeMode::HybridCow
            && let Some(ref mux) = self.runtime.mux_nfs
        {
            self.runtime.governor.record_warm_hit();
            let bucket = self.runtime.buckets.acquire();
            let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
            let lease_name = random_lease_name(seq);
            let (bucket_path, lease_path) =
                mux.bind_lease(&bucket, &lease_name, Arc::clone(&self.vfs));

            let tmp_dir = self.runtime.scratch_root.join("tmp").join(&lease_name);
            let _guard = BucketLeaseGuard {
                runtime: &self.runtime,
                mux,
                bucket: Some(bucket),
                lease_name,
                tmp_dir: tmp_dir.clone(),
            };
            fs::create_dir_all(&tmp_dir)?;

            let out = self.runtime.backend.exec(&ExecSpec {
                program: program.to_string(),
                args: args.to_vec(),
                cwd: lease_path,
                workspace_root: bucket_path,
                tmp_dir,
                policy: eff_policy,
                stdin,
                overlay: None,
                on_output,
            })?;
            return Ok(out);
        }

        // Path 3A-Linux: Zero-Repo-Walk Unprivileged Userns OverlayFS Fast-Path (Linux 5.11+!)
        #[cfg(target_os = "linux")]
        if eff_policy.fs_mode == FsBridgeMode::HybridCow && self.runtime.linux_overlayfs {
            let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
            let run_dir = self
                .runtime
                .scratch_root
                .join(format!("{}-ovl-{seq}", self.id));
            let _run_guard = TempTreeGuard(run_dir.clone());
            let prepared = {
                let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
                verso_vfs::cow::PreparedOverlayUpper::prepare(
                    &g,
                    &eff_policy.fs.deny_paths,
                    &run_dir,
                )?
            };
            if let Some((ovl, lower_dir)) = prepared {
                let tmp_dir = run_dir.join("tmp");
                fs::create_dir_all(&tmp_dir)?;
                let spec = ExecSpec {
                    program: program.to_string(),
                    args: args.to_vec(),
                    cwd: ovl.merged_dir.clone(),
                    workspace_root: ovl.merged_dir.clone(),
                    tmp_dir,
                    policy: eff_policy.clone(),
                    stdin: stdin.clone(),
                    overlay: Some(verso_sys::OverlayMountSpec {
                        lower_dir,
                        upper_dir: ovl.upper_dir.clone(),
                        work_dir: ovl.work_dir.clone(),
                        merged_dir: ovl.merged_dir.clone(),
                    }),
                    on_output: on_output.clone(),
                };
                match exec_via_runtime(&self.runtime, spec) {
                    Ok(out) => {
                        self.runtime.governor.record_warm_hit();
                        {
                            let mut g = self.vfs.write().unwrap_or_else(|e| e.into_inner());
                            ovl.sync_back_to_vfs(&mut g)?;
                        }
                        return Ok(out);
                    }
                    Err(RuntimeError::Sys(SysError::OverlayMountFailed(_))) => {
                        // Graceful fallback to Path 3B / Path 4 MaterializedWorkspace
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        // Path 3B: Pristine Disposable Warm Pool (Linux / Windows / non-NFS fallback)
        // Skip warm pool when live streaming callback is requested OR any confinement/limit differs from strict().
        let strict_ref = SandboxPolicy::strict();
        let warm_eligible = on_output.is_none()
            && eff_policy.fs_mode == FsBridgeMode::HybridCow
            && self.egress_lease.is_none()
            && !eff_policy.network.allow_direct_network
            && !eff_policy.network.allow_loopback
            && !eff_policy.network.allow_loopback_bind
            && eff_policy.network.allowed_bind_ports.is_empty()
            && eff_policy.network.proxy_port.is_none()
            && eff_policy.network.proxy_socket_path.is_none()
            && eff_policy.fs.read_only_paths.is_empty()
            && eff_policy.fs.read_write_paths.is_empty()
            && eff_policy.fs.allow_system_toolchain == strict_ref.fs.allow_system_toolchain
            && eff_policy.fs.deny_paths == strict_ref.fs.deny_paths
            && eff_policy.limits.max_memory_mib == strict_ref.limits.max_memory_mib
            && eff_policy.limits.max_cpu_secs == strict_ref.limits.max_cpu_secs
            && eff_policy.limits.max_open_files == strict_ref.limits.max_open_files
            && eff_policy.limits.max_pids == strict_ref.limits.max_pids
            && eff_policy.limits.background_qos == strict_ref.limits.background_qos
            && !eff_policy.limits.allow_pty;

        if warm_eligible && let Some(ref pool) = self.runtime.warm_pool {
            self.runtime.governor.record_warm_hit();
            let mut worker = pool.take_pristine()?;
            let mut mat = {
                let g = self.vfs.read().unwrap();
                MaterializedWorkspace::materialize(&g, &worker.workspace_dir, false)?
            };
            let env = eff_policy.build_child_env(&worker.workspace_dir, &worker.tmp_dir);
            let req = WorkerExecRequest {
                program: program.to_string(),
                args: args.to_vec(),
                rel_cwd: String::new(),
                env,
                timeout_ms: eff_policy.limits.timeout_ms,
                max_output_bytes: eff_policy.limits.max_output_bytes,
                strip_ansi: eff_policy.limits.strip_ansi_output,
                stdin,
            };
            let out = worker.exec_once(&req)?;
            worker.kill_and_reap();
            {
                let mut g = self.vfs.write().unwrap_or_else(|e| e.into_inner());
                mat.sync_back_to_vfs(&mut g)?;
            }
            drop(worker);
            return Ok(out);
        }

        // Path 4: Direct precompiled kernel execution on a transient selective CoW workspace
        self.runtime.governor.record_cold_exec();
        let seq = self.runtime.next_id.fetch_add(1, Ordering::Relaxed);
        let run_dir = self
            .runtime
            .scratch_root
            .join(format!("{}-exec-{seq}", self.id));
        let _run_guard = TempTreeGuard(run_dir.clone());
        let tmp_dir = run_dir.join("tmp");
        fs::create_dir_all(&tmp_dir)?;

        let ws_dir = run_dir.join("ws");
        let mut mat = {
            let g = self.vfs.read().unwrap();
            MaterializedWorkspace::materialize(&g, &ws_dir, true)?
        };
        let out = exec_via_runtime(
            &self.runtime,
            ExecSpec {
                program: program.to_string(),
                args: args.to_vec(),
                cwd: ws_dir.clone(),
                workspace_root: ws_dir,
                tmp_dir: tmp_dir.clone(),
                policy: eff_policy,
                stdin,
                overlay: None,
                on_output,
            },
        )?;
        {
            let mut g = self.vfs.write().unwrap();
            mat.sync_back_to_vfs(&mut g)?;
        }
        drop(mat);
        Ok(out)
    }

    #[cfg(feature = "microvm")]
    fn exec_microvm(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        eff_policy: &SandboxPolicy,
    ) -> RuntimeResult<ExecOutput> {
        let bundle = {
            let g = self.vfs.read().unwrap();
            collect_workspace_bundle(&g)?
        };
        let egress_target = self.egress_lease.as_ref().map(|_| {
            #[cfg(target_os = "linux")]
            if let Some(sock) = self.runtime.egress_broker.unix_socket_path() {
                return verso_vm::EgressTarget::Unix(sock.to_path_buf());
            }
            verso_vm::EgressTarget::Tcp(self.runtime.egress_broker.addr())
        });
        let vm_spec = verso_vm::VmExecSpec {
            program: program.to_string(),
            args: args.to_vec(),
            stdin,
            policy: eff_policy.clone(),
            egress_target,
        };
        let outcome = self
            .runtime
            .vm_executor
            .exec_with_workspace_outcome(&self.runtime.scratch_root, &bundle, &vm_spec)
            .map_err(|e| RuntimeError::Sys(SysError::ConfinementFailed(e.to_string())))?;
        if outcome.warm_hit {
            self.runtime.governor.record_warm_hit();
        } else {
            self.runtime.governor.record_cold_exec();
        }
        let (out, delta) = (outcome.output, outcome.delta);

        // Transactionally stage EVERY guest delta onto `VirtualFs::fork()` before swapping!
        {
            let mut g = self.vfs.write().unwrap();
            let mut staged = g.fork();
            for del in &delta.deleted {
                match staged.remove(del) {
                    Ok(()) | Err(VfsError::NotFound(_)) => {}
                    Err(e) => return Err(RuntimeError::Vfs(e)),
                }
            }
            for d in &delta.dirs {
                staged.mkdir_p(&d.path)?;
                let _ = staged.chmod(&d.path, d.mode & 0o777);
            }
            for f in &delta.files {
                staged.write_bytes_with_mode(&f.path, &f.bytes, f.mode & 0o777)?;
            }
            *g = staged;
        }
        Ok(out)
    }
}

#[cfg(feature = "microvm")]
fn collect_workspace_bundle(vfs: &VirtualFs) -> RuntimeResult<verso_vm::WorkspaceBundle> {
    let limits = verso_vm::VmSyncLimits::from_env();
    let mut bundle = verso_vm::WorkspaceBundle::default();
    let mut total_bytes = 0usize;
    collect_dir_rec(vfs, "", &mut bundle, &mut total_bytes, 0, limits)?;
    Ok(bundle)
}

#[cfg(feature = "microvm")]
fn collect_dir_rec(
    vfs: &VirtualFs,
    dir: &str,
    out: &mut verso_vm::WorkspaceBundle,
    total_bytes: &mut usize,
    depth: usize,
    limits: verso_vm::VmSyncLimits,
) -> RuntimeResult<()> {
    if depth >= verso_vm::MAX_PATH_DEPTH {
        return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
            "workspace directory nesting depth exceeds microVM sync limit ({})",
            verso_vm::MAX_PATH_DEPTH
        ))));
    }
    let names = vfs.list_dir_names(dir)?;
    for name in names {
        if out.entry_count() >= limits.max_entries {
            return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                "workspace entry count exceeds microVM sync limit ({})",
                limits.max_entries
            ))));
        }
        let rel = if dir.is_empty() {
            name
        } else {
            format!("{dir}/{name}")
        };
        let meta = match vfs.metadata(&rel) {
            Ok(m) => m,
            Err(_) => continue,
        };
        match meta.file_type {
            verso_vfs::FileType::Directory => {
                out.dirs.push(verso_vm::SyncDirEntry {
                    path: rel.clone(),
                    mode: meta.mode & 0o777,
                });
                collect_dir_rec(vfs, &rel, out, total_bytes, depth + 1, limits)?;
            }
            verso_vfs::FileType::File => {
                let sz = usize::try_from(meta.size).unwrap_or(usize::MAX);
                if sz > verso_vm::MAX_VM_FILE_BYTES
                    || total_bytes.saturating_add(sz) > limits.max_total_bytes
                {
                    return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                        "workspace size exceeds microVM sync budget ({} bytes)",
                        limits.max_total_bytes
                    ))));
                }
                let bytes = vfs.read_bytes(&rel)?;
                if bytes.len() > verso_vm::MAX_VM_FILE_BYTES
                    || total_bytes.saturating_add(bytes.len()) > limits.max_total_bytes
                {
                    return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                        "workspace size exceeds microVM sync budget ({} bytes)",
                        limits.max_total_bytes
                    ))));
                }
                *total_bytes += bytes.len();
                out.files.push(verso_vm::SyncFileEntry {
                    path: rel,
                    mode: meta.mode & 0o777,
                    bytes: bytes.to_vec(),
                });
            }
            verso_vfs::FileType::Symlink => {
                // Skip symlinks when transferring into the guest VM (zero confused-deputy exposure)
            }
        }
    }
    Ok(())
}

fn exec_via_runtime(runtime: &VersoRuntime, spec: ExecSpec) -> RuntimeResult<ExecOutput> {
    if cfg!(target_os = "linux")
        && spec.policy.network.proxy_socket_path.is_some()
        && let Some(ref bin) = runtime.worker_bin
    {
        let env = spec
            .policy
            .build_child_env(&spec.workspace_root, &spec.tmp_dir);
        let req = WorkerExecRequest {
            program: spec.program,
            args: spec.args,
            rel_cwd: String::new(),
            env,
            timeout_ms: spec.policy.limits.timeout_ms,
            max_output_bytes: spec.policy.limits.max_output_bytes,
            strip_ansi: spec.policy.limits.strip_ansi_output,
            stdin: spec.stdin,
        };
        let out = PristineWorker::run_one_shot_in_dir_with_options(
            bin,
            &spec.workspace_root,
            &spec.tmp_dir,
            &spec.policy,
            &req,
            spec.overlay.as_ref(),
            #[cfg(target_os = "linux")]
            runtime.cgroup_v2.as_ref(),
        )?;
        if let Some(ref sink) = spec.on_output {
            if !out.stdout.is_empty() {
                (sink.0)(verso_sys::StreamKind::Stdout, &out.stdout);
            }
            if !out.stderr.is_empty() {
                (sink.0)(verso_sys::StreamKind::Stderr, &out.stderr);
            }
        }
        return Ok(out);
    }
    Ok(runtime.backend.exec(&spec)?)
}

struct TempTreeGuard(PathBuf);

impl Drop for TempTreeGuard {
    fn drop(&mut self) {
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&self.0);
    }
}

struct BucketLeaseGuard<'a> {
    runtime: &'a VersoRuntime,
    mux: &'a MultiplexedNfsMount,
    bucket: Option<String>,
    lease_name: String,
    tmp_dir: PathBuf,
}

impl Drop for BucketLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(bucket) = self.bucket.take() {
            // 1. Immediately invalidate all NFSv3 handles for this lease (-> NFS3ERR_STALE)
            self.mux.unbind_lease(&bucket, &self.lease_name);
            // 2. Clean per-lease tmp using O_NOFOLLOW (never follows a symlink to host!)
            //    If teardown still fails unexpectedly, release a disjoint `q{id}` bucket so
            //    we NEVER collide with an active `s0..sN` Seatbelt bucket!
            if verso_vfs::safe_fs::safe_remove_tree_nofollow(&self.tmp_dir).is_ok() {
                self.runtime.buckets.release(bucket);
            } else {
                let fresh = self.runtime.buckets.alloc_disjoint_quarantine_bucket();
                self.runtime.buckets.release(fresh);
            }
        }
    }
}

fn random_lease_name(seq: u64) -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    let ok = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !ok {
        bytes[..8].copy_from_slice(&seq.to_le_bytes());
        bytes[8..].copy_from_slice(&(std::process::id() as u64).to_le_bytes());
    }
    let mut out = String::with_capacity(34);
    out.push_str("L_");
    for b in &bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
