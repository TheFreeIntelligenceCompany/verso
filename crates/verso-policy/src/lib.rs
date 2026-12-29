//! Security policies, capability manifests, resource limits, deferred-exec
//! guards, ANSI sanitization, and secret injection rules for Verso sandboxes.

pub mod base64;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("invalid policy configuration: {0}")]
    Invalid(String),
}

/// Isolation backend tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    /// Tier 1 (Default): Native OS kernel enforcement (macOS precompiled Seatbelt,
    /// Linux Namespaces + Landlock v1–v6 + Seccomp-BPF, Windows Job Objects).
    /// Sub-ms to low-ms startup, high sandbox density.
    #[default]
    NativeKernel,
    /// Tier 2 (Pluggable): Hardware microVM isolation (Firecracker / libkrun /
    /// Apple Virtualization.framework / WHP) for hostile multi-tenant workloads.
    MicroVm,
    /// Tier 3 (Pluggable): WebAssembly / WASI compute sandbox.
    Wasm,
}

/// How the sandbox bridges its virtualized filesystem to real OS binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FsBridgeMode {
    /// Hybrid Zero-Walk (Default): Pure in-memory CoW VFS for file tools
    /// (`read`/`write`/`edit`/`grep`/`find`/`ls`), plus zero-repo-walk multiplexed
    /// loopback NFSv3 on macOS or selective native CoW (`FICLONE` / fallback) on
    /// Linux/Windows when a real OS binary (`bash`, `cargo`, `git`) executes.
    #[default]
    HybridCow,
    /// Live Virtual Mount: Mounts the in-memory CoW VFS directly as a real POSIX
    /// directory via pure-Rust loopback NFSv3 (macOS only; returns `Unsupported`
    /// on Linux/Windows). Zero host disk writes for workspace files and zero repo walks!
    VirtualMount,
    /// Pure In-Memory VirtualFS only (no OS process projection; microsecond speed).
    VirtualOnly,
    /// Direct Native CoW Workspace materialized eagerly on sandbox creation
    /// (APFS `clonefile` / Linux `FICLONE` / ReFS — 100% native NVMe disk I/O).
    EagerCow,
}

/// Filesystem access rules enforced by the kernel sandbox and host FS broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPolicy {
    /// Additional host paths readable inside the sandbox (read-only).
    pub read_only_paths: Vec<PathBuf>,
    /// Additional host paths writable inside the sandbox (use sparingly).
    pub read_write_paths: Vec<PathBuf>,
    /// Explicitly denied sensitive paths (always enforced on top of default-deny).
    pub deny_paths: Vec<PathBuf>,
    /// Directory names to skip/exclude during selective native CoW cloning
    /// (e.g. `target`, `node_modules`) to preserve sub-millisecond clone times.
    pub cow_skip_dirs: Vec<String>,
    /// Whether to allow reading standard system toolchain paths (`/usr`, `/bin`, `/System`, etc.).
    pub allow_system_toolchain: bool,
    /// Protect against deferred host execution (e.g. `.git/hooks`, `.git/config`,
    /// `.vscode/tasks.json`, shell rc files). Default `false` = blocked!
    pub allow_deferred_exec_paths: bool,
    /// Whether the VFS refuses symlinks whose target escapes the sandbox root (absolute
    /// targets are allowed only into read-only grants, see `absolute_symlink_roots`).
    /// `commit_to_host` always re-checks on the host and skips absolute or escaping links.
    pub reject_symlink_writes: bool,
}

/// Read-only system toolchain paths the macOS Seatbelt profile grants when
/// `allow_system_toolchain` is set.
pub const MACOS_SYSTEM_TOOLCHAIN_READ_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Frameworks",
    "/Library/Developer",
    "/Applications/Xcode.app",
    "/opt/homebrew",
    "/private/etc",
    "/private/var/db",
    "/dev/fd",
];

impl FsPolicy {
    /// Host paths an absolute symlink created inside the sandbox may point into: the
    /// read-only grants (system toolchain on macOS, plus `read_only_paths`). The sandboxed
    /// process could already read these; the link adds no access. Such links stay inside the
    /// sandbox: `commit_to_host` never writes absolute symlinks to the host.
    /// Only macOS exposes these links to processes (via the NFS mount); elsewhere this is empty.
    pub fn absolute_symlink_roots(&self) -> Vec<PathBuf> {
        if !cfg!(target_os = "macos") {
            return Vec::new();
        }
        let mut roots: Vec<PathBuf> = Vec::new();
        if self.allow_system_toolchain {
            roots.extend(MACOS_SYSTEM_TOOLCHAIN_READ_PATHS.iter().map(PathBuf::from));
        }
        roots.extend(self.read_only_paths.iter().cloned());
        roots
    }
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            deny_paths: default_sensitive_deny_paths(),
            cow_skip_dirs: vec![
                "target".to_string(),
                "node_modules".to_string(),
                ".venv".to_string(),
                "__pycache__".to_string(),
            ],
            allow_system_toolchain: true,
            allow_deferred_exec_paths: false,
            reject_symlink_writes: true,
        }
    }
}

/// Default sensitive host locations that no sandboxed agent may ever read or write.
pub fn default_sensitive_deny_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(home) = home {
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config/gcloud",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            ".cargo/credentials",
            ".cargo/credentials.toml",
            "Library/Keychains",
            "Library/Application Support/Google/Chrome",
            "Library/Cookies",
            "Documents",
            "Desktop",
            "Downloads",
        ] {
            paths.push(home.join(rel));
        }
    }
    paths
}

fn is_ignorable_security_char(ch: char) -> bool {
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
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Fold a virtual path into canonical ASCII-normalized lowercase for security checks
/// so case-insensitive / Unicode-case-folding filesystems (macOS APFS, Windows NTFS)
/// cannot bypass deferred-exec guards using Kelvin sign (`\u{212A}` → `k`),
/// long s (`\u{017F}` → `s`), fullwidth ASCII, invisible format characters,
/// backslashes, dot segments, or NTFS Alternate Data Streams (`::$DATA`).
fn fold_path_for_security_check(norm_vpath: &str) -> String {
    let mut folded = String::with_capacity(norm_vpath.len());
    for ch in norm_vpath.chars() {
        if is_ignorable_security_char(ch) {
            continue;
        }
        match ch {
            '\\' => folded.push('/'),
            // Explicit APFS / Unicode case-folding ASCII equivalents
            '\u{212A}' => folded.push('k'), // KELVIN SIGN -> k
            '\u{017F}' => folded.push('s'), // LATIN SMALL LETTER LONG S -> s
            // Fullwidth ASCII forms (！..～) -> ASCII
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    let c = ascii.to_ascii_lowercase();
                    folded.push(if c == '\\' { '/' } else { c });
                }
            }
            other => {
                for lc in other.to_lowercase() {
                    folded.push(lc);
                }
            }
        }
    }

    // Resolve slashes, dot segments, NTFS Alternate Data Streams (`:stream`), and
    // Windows trailing dots/spaces AFTER invisible-char stripping and case folding.
    let mut segs: Vec<&str> = Vec::new();
    for raw_seg in folded.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            segs.pop();
            continue;
        }
        let without_ads = raw_seg.split(':').next().unwrap_or(raw_seg);
        let cleaned = without_ads.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            segs.push(cleaned);
        }
    }
    segs.join("/")
}

/// Returns `true` if a normalized relative virtual path targets a deferred host-execution
/// trap (e.g. `.git` indirection files, `.git/hooks/*`, `.git/config*`, `.git/commondir`,
/// `.git/modules/**`, `.git/worktrees/**`, `.vscode/tasks.json`, shell init files)
/// that could execute arbitrary code unsandboxed on the host if later committed or opened.
/// `true` if `norm_vpath` is a deferred-exec path or a directory that would contain one
/// (e.g. `.vscode`, whose `tasks.json` is protected). A symlink at such a path would let
/// unprotected content appear at a protected pathname, so links there are refused.
pub fn is_deferred_exec_path_or_ancestor(norm_vpath: &str) -> bool {
    const PROTECTED_CHILDREN: &[&str] = &[
        "config",
        "config.worktree",
        "commondir",
        "hooks",
        "modules",
        "worktrees",
        "tasks.json",
        "settings.json",
        "launch.json",
    ];
    is_deferred_exec_path(norm_vpath)
        || PROTECTED_CHILDREN
            .iter()
            .any(|c| is_deferred_exec_path(&format!("{norm_vpath}/{c}")))
}

pub fn is_deferred_exec_path(norm_vpath: &str) -> bool {
    let lower = fold_path_for_security_check(norm_vpath);
    if lower.is_empty() {
        return false;
    }

    // Check path segments for root or nested git/vscode/direnv traps
    if lower == ".git"
        || lower.ends_with("/.git")
        || lower == ".git/config"
        || lower.ends_with("/.git/config")
        || lower == ".git/config.worktree"
        || lower.ends_with("/.git/config.worktree")
        || lower == ".git/commondir"
        || lower.ends_with("/.git/commondir")
        || lower == ".git/hooks"
        || lower.starts_with(".git/hooks/")
        || lower.ends_with("/.git/hooks")
        || lower.contains("/.git/hooks/")
        || lower == ".git/modules"
        || lower.starts_with(".git/modules/")
        || lower.ends_with("/.git/modules")
        || lower.contains("/.git/modules/")
        || lower == ".git/worktrees"
        || lower.starts_with(".git/worktrees/")
        || lower.ends_with("/.git/worktrees")
        || lower.contains("/.git/worktrees/")
        || lower == ".gitmodules"
        || lower.ends_with("/.gitmodules")
        || lower == ".vscode/tasks.json"
        || lower.ends_with("/.vscode/tasks.json")
        || lower == ".vscode/settings.json"
        || lower.ends_with("/.vscode/settings.json")
        || lower == ".vscode/launch.json"
        || lower.ends_with("/.vscode/launch.json")
        || lower == ".envrc"
        || lower.ends_with("/.envrc")
    {
        return true;
    }

    // Top-level shell init & git config files
    matches!(
        lower.as_str(),
        ".bashrc"
            | ".bash_profile"
            | ".zshrc"
            | ".zshenv"
            | ".zprofile"
            | ".profile"
            | ".gitconfig"
    )
}

/// Host-side secret injection rule: the sandbox only sees `placeholder`,
/// while Verso's egress broker swaps in `real_value` ONLY when forwarding
/// to an authorized upstream host + optional HTTP method & path prefix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretInjectionRule {
    /// Environment variable name exposed to the sandbox (e.g. `OPENAI_API_KEY`).
    pub env_var: String,
    /// Dummy placeholder token visible inside the sandbox.
    pub placeholder: String,
    /// Real secret held strictly on the host (never enters sandbox memory/env/argv).
    #[serde(default, skip_serializing)]
    pub real_value: String,
    /// Exact upstream hostnames authorized to receive the real secret.
    pub allowed_hosts: Vec<String>,
    /// Optional HTTP method allowlist (e.g. `["POST", "GET"]`; empty = any).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Optional URL path prefix allowlist (e.g. `["/v1/"]`; empty = any).
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
}

/// Network access control policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Default-deny: if false, direct outbound sockets are blocked by the kernel.
    pub allow_direct_network: bool,
    /// Allow outbound HTTP/HTTPS strictly through Verso's egress broker
    /// to these exact domain patterns (e.g. `api.openai.com`, `*.anthropic.com`).
    pub allowed_domains: Vec<String>,
    /// Allow loopback connections (required if using local mock LLM or loopback proxy).
    pub allow_loopback: bool,
    /// Block private/RFC1918/loopback/link-local/metadata IPs after DNS resolution
    /// (anti-SSRF & anti-DNS-rebinding). Default `false` = private IPs BLOCKED!
    pub allow_private_ips: bool,
    /// Optional explicit loopback port allowed for Verso's egress proxy.
    pub proxy_port: Option<u16>,
    /// Optional per-sandbox Unix domain socket path for authenticated egress broker IPC.
    pub proxy_socket_path: Option<PathBuf>,
    /// Zero-trust secret injection rules enforced by the egress broker.
    pub secret_rules: Vec<SecretInjectionRule>,
    /// Capability-scoped inter-sandbox message bus channels this sandbox may send/read on
    /// via `$VERSO_BUS_URL/<channel>` (default empty = cross-sandbox messaging denied!).
    #[serde(default)]
    pub allowed_bus_channels: Vec<String>,
    /// Authenticated sender identity stamped on messages published to the inter-sandbox bus.
    #[serde(default)]
    pub bus_sender_id: Option<String>,
    /// Opt-in: permit binding localhost TCP sockets inside the sandbox (e.g. dev/preview servers)
    /// without opening unrestricted outbound internet access. Default `false` (strictly blocked).
    #[serde(default)]
    pub allow_loopback_bind: bool,
    /// Opt-in: restrict inbound localhost TCP binds to these exact port numbers (e.g. `[3000, 5173]`).
    /// Non-empty automatically enables loopback bind for ONLY those ports.
    #[serde(default)]
    pub allowed_bind_ports: Vec<u16>,
}

/// Hard resource guardrails that keep the host responsive even with 1,000+ sandboxes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum wall-clock duration per command execution (ms).
    pub timeout_ms: u64,
    /// Maximum data/job/physical memory per sandboxed process tree in MiB (`RLIMIT_DATA` +
    /// cgroup v2 `memory.max` on Linux, `proc_pid_rusage` physical footprint watchdog on macOS,
    /// `JOB_OBJECT_LIMIT_JOB_MEMORY` on Windows). Set to `0` to disable memory enforcement.
    pub max_memory_mib: u64,
    /// Maximum CPU time in seconds per command (`RLIMIT_CPU` on Unix). Set to `0` for unlimited.
    pub max_cpu_secs: u64,
    /// Maximum open file descriptors per sandboxed process (`RLIMIT_NOFILE` on Unix).
    pub max_open_files: u64,
    /// Maximum processes/threads spawned by the sandbox (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`
    /// on Windows, cgroup v2 `pids.max` on Linux, `libproc` process-tree watchdog on macOS).
    pub max_pids: u64,
    /// Maximum bytes captured from stdout + stderr before truncation.
    pub max_output_bytes: usize,
    /// Run sandboxed children at background OS QoS (`QOS_CLASS_BACKGROUND` + `setiopolicy_np`
    /// on macOS, `cpu.weight`/`nice` on Linux, `BELOW_NORMAL` on Windows) so interactive
    /// host apps never stutter.
    pub background_qos: bool,
    /// Strip ANSI/OSC/CSI terminal escape sequences from stdout/stderr to prevent host TTY hijacking.
    pub strip_ansi_output: bool,
    /// Opt-in: allow a host-allocated dedicated slave PTY for interactive TUI/terminal sessions.
    /// Host `/dev/ttys*` remains strictly denied; only the session's own slave PTY is allowed.
    /// Default `false` (no controlling TTY, blocks TIOCSTI).
    #[serde(default)]
    pub allow_pty: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            max_memory_mib: 512,
            max_cpu_secs: 60,
            max_open_files: 256,
            max_pids: 64,
            max_output_bytes: 2 * 1024 * 1024, // 2 MiB
            background_qos: true,
            strip_ansi_output: false,
            allow_pty: false,
        }
    }
}

/// Complete policy governing a Verso sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub tier: IsolationTier,
    pub fs_mode: FsBridgeMode,
    pub fs: FsPolicy,
    pub network: NetworkPolicy,
    pub limits: ResourceLimits,
    /// Explicit environment variables passed into the sandbox (clean-room by default).
    pub env: BTreeMap<String, String>,
    /// Inherit a minimal safe PATH (`/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`).
    pub safe_default_path: bool,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            tier: IsolationTier::NativeKernel,
            fs_mode: FsBridgeMode::HybridCow,
            fs: FsPolicy::default(),
            network: NetworkPolicy::default(),
            limits: ResourceLimits::default(),
            env: BTreeMap::new(),
            safe_default_path: true,
        }
    }
}

impl SandboxPolicy {
    /// Air-gapped strict default policy (no network, default-deny FS, background QoS, deferred-exec blocked).
    pub fn strict() -> Self {
        Self::default()
    }

    pub fn with_tier(mut self, tier: IsolationTier) -> Self {
        self.tier = tier;
        self
    }

    pub fn with_fs_mode(mut self, mode: FsBridgeMode) -> Self {
        self.fs_mode = mode;
        self
    }

    pub fn with_timeout(mut self, dur: Duration) -> Self {
        self.limits.timeout_ms = dur.as_millis().clamp(1, u64::MAX as u128) as u64;
        self
    }

    pub fn with_strip_ansi(mut self, strip: bool) -> Self {
        self.limits.strip_ansi_output = strip;
        self
    }

    pub fn allow_read_only(mut self, path: impl Into<PathBuf>) -> Self {
        self.fs.read_only_paths.push(path.into());
        self
    }

    pub fn allow_domain(mut self, domain: impl Into<String>) -> Self {
        self.network.allowed_domains.push(domain.into());
        self.network.allow_loopback = true;
        self
    }

    pub fn allow_private_ips(mut self, allow: bool) -> Self {
        self.network.allow_private_ips = allow;
        self
    }

    /// Grant capability to send & receive async messages on a named inter-sandbox bus channel.
    pub fn allow_bus_channel(mut self, channel: impl Into<String>) -> Self {
        let ch = channel.into();
        if !self.network.allowed_bus_channels.contains(&ch) {
            self.network.allowed_bus_channels.push(ch);
        }
        self.network.allow_loopback = true;
        self
    }

    pub fn with_bus_sender_id(mut self, sender: impl Into<String>) -> Self {
        self.network.bus_sender_id = Some(sender.into());
        self
    }

    pub fn inject_secret(
        self,
        env_var: impl Into<String>,
        placeholder: impl Into<String>,
        real_value: impl Into<String>,
        allowed_hosts: Vec<String>,
    ) -> Self {
        self.inject_secret_scoped(
            env_var,
            placeholder,
            real_value,
            allowed_hosts,
            Vec::new(),
            Vec::new(),
        )
    }

    pub fn inject_secret_scoped(
        mut self,
        env_var: impl Into<String>,
        placeholder: impl Into<String>,
        real_value: impl Into<String>,
        allowed_hosts: Vec<String>,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Self {
        for h in &allowed_hosts {
            if !self.network.allowed_domains.contains(h) {
                self.network.allowed_domains.push(h.clone());
            }
        }
        self.network.allow_loopback = true;
        self.network.secret_rules.push(SecretInjectionRule {
            env_var: env_var.into(),
            placeholder: placeholder.into(),
            real_value: real_value.into(),
            allowed_hosts,
            allowed_methods,
            allowed_path_prefixes,
        });
        self
    }

    pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.insert(k.into(), v.into());
        self
    }

    pub fn with_max_cpu_secs(mut self, secs: u64) -> Self {
        self.limits.max_cpu_secs = secs;
        self
    }

    pub fn with_max_memory_mib(mut self, mib: u64) -> Self {
        self.limits.max_memory_mib = mib;
        self
    }

    pub fn with_max_pids(mut self, pids: u64) -> Self {
        self.limits.max_pids = pids;
        self
    }

    pub fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.limits.max_output_bytes = bytes;
        self
    }

    pub fn allow_deferred_exec_paths(mut self, allow: bool) -> Self {
        self.fs.allow_deferred_exec_paths = allow;
        self
    }

    pub fn allow_pty(mut self, allow: bool) -> Self {
        self.limits.allow_pty = allow;
        self
    }

    pub fn allow_loopback_bind(mut self, allow: bool) -> Self {
        self.network.allow_loopback_bind = allow;
        self
    }

    pub fn allow_bind_port(mut self, port: u16) -> Self {
        if !self.network.allowed_bind_ports.contains(&port) {
            self.network.allowed_bind_ports.push(port);
        }
        self.network.allow_loopback_bind = true;
        self
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.limits.timeout_ms == 0 {
            return Err(PolicyError::Invalid("timeout_ms must be > 0".into()));
        }
        if self.limits.max_open_files < 16 {
            return Err(PolicyError::Invalid("max_open_files must be >= 16".into()));
        }
        if self.limits.max_pids == 0 {
            return Err(PolicyError::Invalid("max_pids must be > 0".into()));
        }
        for (k, v) in &self.env {
            if k.is_empty() || k.contains('=') || k.contains('\0') {
                return Err(PolicyError::Invalid(format!("invalid env key: {k:?}")));
            }
            if v.contains('\0') {
                return Err(PolicyError::Invalid(format!(
                    "env value for {k} must not contain NUL bytes"
                )));
            }
        }
        for domain in &self.network.allowed_domains {
            if !is_valid_domain_pattern(domain) {
                return Err(PolicyError::Invalid(format!(
                    "invalid allowed_domains pattern: {domain:?}"
                )));
            }
        }
        for rule in &self.network.secret_rules {
            if rule.env_var.is_empty() || rule.env_var.contains('=') || rule.env_var.contains('\0')
            {
                return Err(PolicyError::Invalid(format!(
                    "invalid secret env_var: {:?}",
                    rule.env_var
                )));
            }
            if rule.placeholder.is_empty()
                || rule
                    .placeholder
                    .bytes()
                    .any(|b| b == 0 || b == b'\r' || b == b'\n')
            {
                return Err(PolicyError::Invalid(format!(
                    "secret placeholder for {} must be non-empty and free of CR/LF/NUL",
                    rule.env_var
                )));
            }
            if rule
                .real_value
                .bytes()
                .any(|b| b == 0 || b == b'\r' || b == b'\n')
            {
                return Err(PolicyError::Invalid(format!(
                    "secret real_value for {} must not contain CR/LF/NUL",
                    rule.env_var
                )));
            }
            if rule.allowed_hosts.is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "secret rule for {} must specify at least one allowed host",
                    rule.env_var
                )));
            }
            for host in &rule.allowed_hosts {
                let trimmed = host.trim();
                if trimmed == "*" || !is_valid_domain_pattern(trimmed) {
                    return Err(PolicyError::Invalid(format!(
                        "invalid secret allowed_host {host:?} for {} (bare '*' is forbidden)",
                        rule.env_var
                    )));
                }
            }
        }
        for &port in &self.network.allowed_bind_ports {
            if port == 0 {
                return Err(PolicyError::Invalid(
                    "allowed_bind_ports entries must be between 1 and 65535 (use allow_loopback_bind=true for ephemeral ports)".into(),
                ));
            }
        }
        if self.tier == IsolationTier::MicroVm {
            if !self.fs.read_only_paths.is_empty() || !self.fs.read_write_paths.is_empty() {
                return Err(PolicyError::Invalid(
                    "host read_only_paths / read_write_paths (--allow-ro / --allow-rw / --profile) are not supported on IsolationTier::MicroVm".into(),
                ));
            }
            if self.network.allow_direct_network {
                return Err(PolicyError::Invalid(
                    "allow_direct_network is not supported on IsolationTier::MicroVm; use allow_domain() through EgressBroker instead".into(),
                ));
            }
            if self.limits.allow_pty {
                return Err(PolicyError::Invalid(
                    "allow_pty is not supported on IsolationTier::MicroVm".into(),
                ));
            }
            if self.network.allow_loopback_bind || !self.network.allowed_bind_ports.is_empty() {
                return Err(PolicyError::Invalid(
                    "allow_loopback_bind / allowed_bind_ports are not supported on IsolationTier::MicroVm".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn build_child_env(
        &self,
        workspace_root: &std::path::Path,
        tmp_dir: &std::path::Path,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        if self.safe_default_path {
            #[cfg(target_os = "macos")]
            {
                env.insert(
                    "PATH".into(),
                    "/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
                );
                // Set SDKROOT automatically so `rustc`, `cc`, and `clang` find MacOSX.sdk
                // without spawning slow `xcrun` / `xcodebuild` shims!
                for sdk in [
                    "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
                    "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk",
                ] {
                    if std::path::Path::new(sdk).exists() {
                        env.insert("SDKROOT".into(), sdk.into());
                        break;
                    }
                }
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            env.insert(
                "PATH".into(),
                "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
            );
            #[cfg(windows)]
            env.insert(
                "PATH".into(),
                std::env::var("PATH").unwrap_or_else(|_| r"C:\Windows\System32;C:\Windows".into()),
            );
        }
        env.insert("HOME".into(), workspace_root.display().to_string());
        env.insert("TMPDIR".into(), tmp_dir.display().to_string());
        env.insert("TEMP".into(), tmp_dir.display().to_string());
        env.insert("TMP".into(), tmp_dir.display().to_string());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert(
            "TERM".into(),
            if self.limits.allow_pty {
                "xterm-256color".into()
            } else {
                "dumb".into()
            },
        );

        for (k, v) in &self.env {
            env.insert(k.clone(), v.clone());
        }

        // Always enforce VERSO_SANDBOX=1 (cannot be spoofed via user env).
        env.insert("VERSO_SANDBOX".into(), "1".into());

        // Expose ONLY secret placeholders inside the sandbox (NEVER real secrets!)
        for rule in &self.network.secret_rules {
            env.insert(rule.env_var.clone(), rule.placeholder.clone());
        }

        if let Some(port) = self.network.proxy_port {
            let url = format!("http://127.0.0.1:{port}");
            env.entry("HTTP_PROXY".into())
                .or_insert_with(|| url.clone());
            env.entry("HTTPS_PROXY".into())
                .or_insert_with(|| url.clone());
            env.entry("http_proxy".into())
                .or_insert_with(|| url.clone());
            env.entry("https_proxy".into()).or_insert(url);
        }
        if let Some(ref sock) = self.network.proxy_socket_path {
            env.insert("VERSO_EGRESS_SOCKET".into(), sock.display().to_string());
        }

        env
    }
}

fn normalize_valid_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    // Strip at most ONE trailing FQDN dot.
    let s = raw.strip_suffix('.').unwrap_or(raw);
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    // Allow valid IPv4/IPv6 literals (with or without brackets).
    let ip_candidate = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s);
    if ip_candidate.parse::<std::net::IpAddr>().is_ok() {
        return Some(ip_candidate.to_ascii_lowercase());
    }
    // Otherwise require strict ASCII DNS label syntax (rejecting @, /, :, ?, #, .., leading dot).
    let lower = s.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(lower)
}

/// Validate a domain allowlist pattern (`*`, `*.example.com`, `api.openai.com`, or IP literal).
pub fn is_valid_domain_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Require a real DNS hostname suffix after `*.` (not empty, not `.`, not IP literal).
        normalize_valid_host(suffix).is_some() && suffix.parse::<std::net::IpAddr>().is_err()
    } else {
        normalize_valid_host(pattern).is_some()
    }
}

/// Match a hostname against an allowlist pattern (`api.openai.com`, `*.openai.com`, or `*`).
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let Some(h) = normalize_valid_host(host) else {
        return false;
    };
    if pattern == "*" {
        return true;
    }
    if let Some(raw_suffix) = pattern.strip_prefix("*.") {
        let Some(suffix) = normalize_valid_host(raw_suffix) else {
            return false;
        };
        if raw_suffix.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        let Some(p) = normalize_valid_host(pattern) else {
            return false;
        };
        h == p
    }
}

/// Strip ANSI CSI (`\x1b[...`), OSC (`\x1b]...(\x07|\x1b\\)`), DCS/APC/PM/SOS,
/// UTF-8 C1 controls (`U+0080..=U+009F`), DEL (`0x7F`), invalid UTF-8 bytes
/// (preventing strip-then-coalesce UTF-8 C1 synthesis), and dangerous C0 control
/// characters (preserving `\n`, `\r`, `\t`) so sandbox output can never inject
/// terminal escape sequences into the host TTY.
pub fn strip_ansi_escapes(input: &[u8]) -> Vec<u8> {
    // Sanitize to valid UTF-8 first so stray `0xC2` or raw `0x80..=0x9F` bytes
    // can NEVER coalesce across stripped bytes into a live C1 control sequence.
    let mut clean = String::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        clean.push_str(chunk.valid());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    fn consume_st_terminated(bytes: &[u8], mut i: usize) -> usize {
        while i < bytes.len() {
            match bytes[i] {
                0x07 | 0x18 | 0x1A => {
                    // BEL / CAN / SUB terminates string control sequence
                    return i + 1;
                }
                0x1b if i + 1 < bytes.len() && bytes[i + 1] == b'\\' => {
                    // 7-bit ST (ESC \)
                    return i + 2;
                }
                0xC2 if i + 1 < bytes.len() && bytes[i + 1] == 0x9C => {
                    // UTF-8 C1 ST (U+009C)
                    return i + 2;
                }
                _ => i += 1,
            }
        }
        i
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    // CSI: ESC [ params/intermediates until final byte (0x40..=0x7E) or CAN/SUB
                    i += 1;
                    while i < bytes.len() {
                        let c = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&c) || c == 0x18 || c == 0x1A {
                            break;
                        }
                    }
                }
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    // OSC / DCS / APC / PM / SOS
                    i = consume_st_terminated(bytes, i + 1);
                }
                0x20..=0x2F => {
                    // nF ESC sequence: intermediate bytes (0x20..=0x2F) followed by one final char
                    while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                        while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
                            i += 1;
                        }
                    }
                }
                _ => {
                    // 2-byte ESC sequence (consume full UTF-8 scalar so we never split a char)
                    i += 1;
                    while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
                        i += 1;
                    }
                }
            }
        } else if b == 0xC2 && i + 1 < bytes.len() && (0x80..=0x9F).contains(&bytes[i + 1]) {
            // UTF-8 encoded C1 control characters (U+0080..=U+009F)
            let c1 = bytes[i + 1];
            i += 2;
            match c1 {
                0x9B => {
                    // C1 CSI (U+009B)
                    while i < bytes.len() {
                        let c = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&c) || c == 0x18 || c == 0x1A {
                            break;
                        }
                    }
                }
                0x9D | 0x90 | 0x98 | 0x9E | 0x9F => {
                    // C1 OSC / DCS / SOS / PM / APC
                    i = consume_st_terminated(bytes, i);
                }
                _ => {}
            }
        } else if (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7F {
            // Drop raw C0 control chars and DEL (0x7F)
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_airgapped_and_valid() {
        let p = SandboxPolicy::strict();
        assert!(p.validate().is_ok());
        assert!(!p.network.allow_direct_network);
        assert!(!p.network.allow_loopback);
        assert!(!p.network.allow_private_ips);
        assert!(!p.fs.allow_deferred_exec_paths);
    }

    #[test]
    fn deferred_exec_paths_detected() {
        assert!(is_deferred_exec_path(".git"));
        assert!(is_deferred_exec_path("sub/.git"));
        assert!(is_deferred_exec_path(".git/hooks/pre-commit"));
        assert!(is_deferred_exec_path("sub/.git/hooks/post-checkout"));
        assert!(is_deferred_exec_path(".git/config"));
        assert!(is_deferred_exec_path(".git/config.worktree"));
        assert!(is_deferred_exec_path(".git/commondir"));
        assert!(is_deferred_exec_path(".git/modules/sub/config"));
        assert!(is_deferred_exec_path(".git/worktrees/wt1/gitdir"));
        // APFS / Unicode case-folding & invisible format character bypasses
        assert!(is_deferred_exec_path(".git/hoo\u{212A}s/pre-commit"));
        assert!(is_deferred_exec_path(".v\u{017F}code/tasks.json"));
        assert!(is_deferred_exec_path(".git/\u{200B}config"));
        assert!(is_deferred_exec_path(".vscode/tasks.json"));
        assert!(is_deferred_exec_path(".bashrc"));
        assert!(is_deferred_exec_path(".envrc"));
        // Normal git working paths inside an existing repo remain allowed
        assert!(!is_deferred_exec_path(".git/index"));
        assert!(!is_deferred_exec_path(".git/HEAD"));
        assert!(!is_deferred_exec_path("src/main.rs"));
        assert!(!is_deferred_exec_path("README.md"));
    }

    #[test]
    fn ansi_escape_stripper_removes_csi_and_osc_payloads() {
        let malicious = b"ok \x1b[31mred\x1b[0m \x1b]52;c;ZWF2aWw=\x07done\n";
        assert_eq!(strip_ansi_escapes(malicious), b"ok red done\n");
        // UTF-8 `ś` (C5 9B) MUST be preserved while UTF-8 C1 CSI (C2 9B) and OSC (C2 9D..C2 9C) are stripped!
        let utf8_and_c1 = "cześć \u{009B}31mred\u{009B}0m \u{009D}52;c;bad\u{009C}ok".as_bytes();
        assert_eq!(
            String::from_utf8(strip_ansi_escapes(utf8_and_c1)).unwrap(),
            "cześć red ok"
        );
    }

    #[test]
    fn secret_injection_exposes_only_placeholder() {
        let p = SandboxPolicy::strict().inject_secret(
            "OPENAI_API_KEY",
            "verso-dummy-key",
            "sk-real-super-secret",
            vec!["api.openai.com".into()],
        );
        let env = p.build_child_env(std::path::Path::new("/ws"), std::path::Path::new("/tmp"));
        assert_eq!(
            env.get("OPENAI_API_KEY").map(String::as_str),
            Some("verso-dummy-key")
        );
        assert!(!env.values().any(|v| v.contains("sk-real-super-secret")));
    }

    #[test]
    fn domain_matching_handles_wildcards_and_trailing_dot() {
        assert!(domain_matches("api.openai.com", "api.openai.com."));
        assert!(!domain_matches("api.openai.com", "evil-api.openai.com"));
        assert!(domain_matches("*.openai.com", "api.openai.com"));
        assert!(domain_matches("*.openai.com", "openai.com"));
        assert!(!domain_matches("*.openai.com", "notopenai.com"));
    }

    #[test]
    fn fuzz_strip_ansi_never_leaves_esc_c0_c1_or_del() {
        // Explicit strip-then-coalesce UTF-8 C1 synthesis attacks
        let coalesce_osc = b"ok\xC2\x00\x9D52;c;ZWF2aWw=\x07done";
        assert_eq!(strip_ansi_escapes(coalesce_osc), b"ok52;c;ZWF2aWw=done");
        let coalesce_csi = b"ok\xC2\x01\x9B31mred";
        assert_eq!(strip_ansi_escapes(coalesce_csi), b"ok31mred");
        // nF ESC sequence (ESC ( B), CAN terminator, and DEL (0x7F)
        assert_eq!(
            strip_ansi_escapes(b"a\x1b(Bb\x7fc\x1b]0;title\x18d"),
            b"abcd"
        );

        // Deterministic PRNG fuzz across 1,000 adversarial random payloads
        let mut seed: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u8 = || -> u8 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 56) as u8
        };
        let alphabet: &[u8] = &[
            0x00, 0x07, 0x08, 0x09, 0x0A, 0x0D, 0x18, 0x1A, 0x1B, 0x20, 0x28, 0x30, 0x5B, 0x5C,
            0x5D, 0x61, 0x6D, 0x7F, 0x80, 0x9B, 0x9C, 0x9D, 0xC2, 0xC5, 0xFF,
        ];
        for case in 0..1_000 {
            let len = (next_u8() as usize) % 96;
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                input.push(alphabet[(next_u8() as usize) % alphabet.len()]);
            }
            let out = strip_ansi_escapes(&input);
            let s = std::str::from_utf8(&out)
                .unwrap_or_else(|e| panic!("case {case}: non-UTF-8 output {out:?}: {e}"));
            for ch in s.chars() {
                let code = ch as u32;
                assert!(
                    !((code < 0x20 && !matches!(ch, '\n' | '\r' | '\t'))
                        || code == 0x7F
                        || (0x80..=0x9F).contains(&code)),
                    "case {case}: escaped control char U+{code:04X} in output {s:?} (input={input:?})"
                );
            }
        }
    }

    #[test]
    fn fuzz_deferred_exec_path_blocks_unicode_backslash_dots_and_ads() {
        for bypass in [
            ".git/hooks/pre-commit:Zone.Identifier",
            ".git\\hooks\\post-checkout",
            "src/../.git/config",
            "src/./.git/hooks/pre-push",
            ".git/\u{034F}config",
            ".git/\u{180E}hooks/pre-commit",
            ".git/\u{E0001}config",
            ".vs\u{200C}code/tasks.json",
            "sub\\..\\.envrc:$DATA",
        ] {
            assert!(
                is_deferred_exec_path(bypass),
                "deferred-exec check MUST block {bypass:?}"
            );
        }
        assert!(!is_deferred_exec_path("src/app.rs"));
        assert!(!is_deferred_exec_path("docs/readme.md"));
    }

    #[test]
    fn fuzz_domain_matches_and_policy_validate_reject_malformed_inputs() {
        for bad in [
            "",
            "*.",
            "*..",
            "api..openai.com",
            "api.openai.com..",
            "user@api.openai.com",
            "api.openai.com:443",
            "api.openai.com/v1",
            "api.openai.com?x=1",
            "api.openai.com#frag",
            "api openai.com",
            "api.openai.com\r\n",
            "-bad.example.com",
            "bad-.example.com",
        ] {
            assert!(
                !is_valid_domain_pattern(bad),
                "is_valid_domain_pattern MUST reject {bad:?}"
            );
            assert!(
                !domain_matches(bad, "api.openai.com"),
                "domain_matches MUST NOT match malformed pattern {bad:?}"
            );
        }
        assert!(is_valid_domain_pattern("api.openai.com"));
        assert!(is_valid_domain_pattern("*.openai.com"));
        assert!(is_valid_domain_pattern("*"));
        assert!(is_valid_domain_pattern("127.0.0.1"));
        assert!(is_valid_domain_pattern("::1"));

        // SandboxPolicy::validate rejects bare "*" secret host, CRLF secrets, empty placeholders, NUL env
        let p_wild = SandboxPolicy::strict().inject_secret("K", "PH", "real", vec!["*".into()]);
        assert!(p_wild.validate().is_err());

        let p_crlf = SandboxPolicy::strict().inject_secret(
            "K",
            "PH",
            "real\r\nX-Evil: 1",
            vec!["api.openai.com".into()],
        );
        assert!(p_crlf.validate().is_err());

        let p_empty_ph =
            SandboxPolicy::strict().inject_secret("K", "", "real", vec!["api.openai.com".into()]);
        assert!(p_empty_ph.validate().is_err());

        let p_nul_env = SandboxPolicy::strict().with_env("BAD\0KEY", "v");
        assert!(p_nul_env.validate().is_err());

        let p_bad_dom = SandboxPolicy::strict().allow_domain("https://api.openai.com");
        assert!(p_bad_dom.validate().is_err());
    }
}
