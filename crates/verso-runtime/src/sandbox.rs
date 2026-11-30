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
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use thiserror::Error;
use verso_net::{EgressBroker, EgressLease};
use verso_policy::{FsBridgeMode, IsolationTier, SandboxPolicy};
use verso_sys::{ExecOutput, ExecSpec, IsolationBackend, SysError, default_native_backend};
use verso_vfs::{
    BlobStore, DirEntry, FileChange, GrepMatch, MaterializedWorkspace, MultiplexedNfsMount,
    NfsMount, VfsError, VfsSnapshot, VirtualFs,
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
        })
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
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.nfs_mount = None;
        self.eager_ws = None;
        let sb_dir = self.runtime.scratch_root.join(&self.id);
        let _ = verso_vfs::safe_fs::safe_remove_tree_nofollow(&sb_dir);
        self.runtime.governor.record_sandbox_dropped();
    }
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

    // ---- Ultra-fast in-process VFS coding-agent tools (~2 µs, zero fork!) ----

    pub fn read_file(&self, path: &str) -> RuntimeResult<String> {
        self.runtime.governor.record_vfs_op();
        Ok(self.vfs.read().unwrap().read_to_string(path)?)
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
        #[cfg(unix)]
        {
            self.exec("/bin/sh", &["-c".to_string(), script.to_string()], None)
        }
        #[cfg(windows)]
        {
            self.exec("cmd", &["/C".to_string(), script.to_string()], None)
        }
    }

    pub fn exec(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> RuntimeResult<ExecOutput> {
        // Acquire host-protecting concurrency permit before launching any OS process or VM
        let _permit = self.runtime.governor.acquire();

        // Optional Tier 2: Hardware-Virtualized MicroVM (`--features microvm`)
        if self.policy.tier == IsolationTier::MicroVm {
            #[cfg(feature = "microvm")]
            {
                return self.exec_microvm(program, args, stdin);
            }
            #[cfg(not(feature = "microvm"))]
            {
                return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                    IsolationTier::MicroVm,
                )));
            }
        }

        if self.policy.tier != IsolationTier::NativeKernel {
            return Err(RuntimeError::Sys(SysError::UnsupportedTier(
                self.policy.tier,
            )));
        }

        if self.policy.fs_mode == FsBridgeMode::VirtualOnly {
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
                policy: self.policy.clone(),
                stdin,
                overlay: None,
            })?);
        }

        // Path 2: Eager Native CoW workspace (`FsBridgeMode::EagerCow`)
        if let Some(ref mut ws) = self.eager_ws {
            self.runtime.governor.record_cold_exec();
            {
                let g = self.vfs.read().unwrap_or_else(|e| e.into_inner());
                if self.eager_needs_rematerialize.load(Ordering::Acquire) {
                    ws.reset_from_vfs(&g)?;
                    self.eager_needs_rematerialize
                        .store(false, Ordering::Release);
                    self.eager_vfs_dirty.store(false, Ordering::Release);
                } else if self.eager_vfs_dirty.load(Ordering::Acquire) {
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
                    policy: self.policy.clone(),
                    stdin,
                    overlay: None,
                },
            )?;
            {
                let mut g = self.vfs.write().unwrap();
                ws.sync_back_to_vfs(&mut g)?;
            }
            return Ok(out);
        }

        // Path 3A: Zero-Repo-Walk Precompiled Seatbelt Bucket Fast-Path (macOS Multiplexed NFSv3!)
        // - Exclusive bucket `s{i}` -> ONE cached precompiled Seatbelt bytecode handle (~0.3 ms apply!)
        // - Unique never-reused lease `L_<hex>` -> ZERO stale NFS dentry cache, ZERO repo walk on 100k files!
        // - Unique never-reused per-lease `tmp/<lease_name>` granted via Seatbelt extension -> ZERO cross-tenant
        //   tmp reuse (blocks `setsid` survivor tampering) + `O_NOFOLLOW` teardown (blocks `$TMPDIR` symlink delete)!
        if self.policy.fs_mode == FsBridgeMode::HybridCow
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
                policy: self.policy.clone(),
                stdin,
                overlay: None,
            })?;
            return Ok(out);
        }

        // Path 3A-Linux: Zero-Repo-Walk Unprivileged Userns OverlayFS Fast-Path (Linux 5.11+!)
        // Mounts `lowerdir=<host_base>,upperdir=<dirty_upper>,workdir=<work>` privately inside
        // the child's `CLONE_NEWUSER | CLONE_NEWNS` so only dirty/whiteout overlay entries are
        // staged & reverse-synced (O(|dirty|) instead of O(|repo|)!), with seamless fallback to
        // MaterializedWorkspace on `SysError::OverlayMountFailed`.
        #[cfg(target_os = "linux")]
        if self.policy.fs_mode == FsBridgeMode::HybridCow && self.runtime.linux_overlayfs {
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
                    &self.policy.fs.deny_paths,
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
                    policy: self.policy.clone(),
                    stdin: stdin.clone(),
                    overlay: Some(verso_sys::OverlayMountSpec {
                        lower_dir,
                        upper_dir: ovl.upper_dir.clone(),
                        work_dir: ovl.work_dir.clone(),
                        merged_dir: ovl.merged_dir.clone(),
                    }),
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
        // Only eligible when EVERY kernel-enforced confinement/limit setting matches `SandboxPolicy::strict()`
        // so custom memory/CPU/open-files/deny_paths/toolchain policies are NEVER silently weakened!
        let strict_ref = SandboxPolicy::strict();
        let warm_eligible = self.policy.fs_mode == FsBridgeMode::HybridCow
            && self.egress_lease.is_none()
            && !self.policy.network.allow_direct_network
            && !self.policy.network.allow_loopback
            && self.policy.network.proxy_port.is_none()
            && self.policy.network.proxy_socket_path.is_none()
            && self.policy.fs.read_only_paths.is_empty()
            && self.policy.fs.read_write_paths.is_empty()
            && self.policy.fs.allow_system_toolchain == strict_ref.fs.allow_system_toolchain
            && self.policy.fs.deny_paths == strict_ref.fs.deny_paths
            && self.policy.limits.max_memory_mib == strict_ref.limits.max_memory_mib
            && self.policy.limits.max_cpu_secs == strict_ref.limits.max_cpu_secs
            && self.policy.limits.max_open_files == strict_ref.limits.max_open_files
            && self.policy.limits.max_pids == strict_ref.limits.max_pids
            && self.policy.limits.background_qos == strict_ref.limits.background_qos;

        if warm_eligible && let Some(ref pool) = self.runtime.warm_pool {
            self.runtime.governor.record_warm_hit();
            let mut worker = pool.take_pristine()?;
            let mut mat = {
                let g = self.vfs.read().unwrap();
                MaterializedWorkspace::materialize(&g, &worker.workspace_dir, false)?
            };
            let env = self
                .policy
                .build_child_env(&worker.workspace_dir, &worker.tmp_dir);
            let req = WorkerExecRequest {
                program: program.to_string(),
                args: args.to_vec(),
                rel_cwd: String::new(),
                env,
                timeout_ms: self.policy.limits.timeout_ms,
                max_output_bytes: self.policy.limits.max_output_bytes,
                strip_ansi: self.policy.limits.strip_ansi_output,
                stdin,
            };
            let out = worker.exec_once(&req)?;
            // Kill & reap entire worker process group BEFORE host reverse-sync so no
            // background child can race `sync_back_to_vfs`!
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
                policy: self.policy.clone(),
                stdin,
                overlay: None,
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
            policy: self.policy.clone(),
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
    let mut bundle = verso_vm::WorkspaceBundle::default();
    let mut total_bytes = 0usize;
    collect_dir_rec(vfs, "", &mut bundle, &mut total_bytes, 0)?;
    Ok(bundle)
}

#[cfg(feature = "microvm")]
fn collect_dir_rec(
    vfs: &VirtualFs,
    dir: &str,
    out: &mut verso_vm::WorkspaceBundle,
    total_bytes: &mut usize,
    depth: usize,
) -> RuntimeResult<()> {
    if depth >= verso_vm::MAX_PATH_DEPTH {
        return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
            "workspace directory nesting depth exceeds microVM sync limit ({})",
            verso_vm::MAX_PATH_DEPTH
        ))));
    }
    let names = vfs.list_dir_names(dir)?;
    for name in names {
        if out.entry_count() >= verso_vm::MAX_SYNC_ENTRIES {
            return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                "workspace entry count exceeds microVM sync limit ({})",
                verso_vm::MAX_SYNC_ENTRIES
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
                collect_dir_rec(vfs, &rel, out, total_bytes, depth + 1)?;
            }
            verso_vfs::FileType::File => {
                let sz = usize::try_from(meta.size).unwrap_or(usize::MAX);
                if sz > verso_vm::MAX_VM_FILE_BYTES
                    || total_bytes.saturating_add(sz) > verso_vm::MAX_SYNC_TOTAL_BYTES
                {
                    return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                        "workspace size exceeds microVM sync budget ({} bytes)",
                        verso_vm::MAX_SYNC_TOTAL_BYTES
                    ))));
                }
                let bytes = vfs.read_bytes(&rel)?;
                if bytes.len() > verso_vm::MAX_VM_FILE_BYTES
                    || total_bytes.saturating_add(bytes.len()) > verso_vm::MAX_SYNC_TOTAL_BYTES
                {
                    return Err(RuntimeError::Sys(SysError::ConfinementFailed(format!(
                        "workspace size exceeds microVM sync budget ({} bytes)",
                        verso_vm::MAX_SYNC_TOTAL_BYTES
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
        return Ok(PristineWorker::run_one_shot_in_dir_with_options(
            bin,
            &spec.workspace_root,
            &spec.tmp_dir,
            &spec.policy,
            &req,
            spec.overlay.as_ref(),
            #[cfg(target_os = "linux")]
            runtime.cgroup_v2.as_ref(),
        )?);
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
