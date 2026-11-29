//! Security policies, capability manifests, resource limits, deferred-exec
//! guards, ANSI sanitization, and secret injection rules for Verso sandboxes.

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
    /// Whether host-side `commit_to_host` / sync rejects symlinks planted by the sandbox.
    pub reject_symlink_writes: bool,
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
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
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

/// Fold a virtual path into canonical ASCII-normalized lowercase for security checks
/// so case-insensitive / Unicode-case-folding filesystems (macOS APFS, Windows NTFS)
/// cannot bypass deferred-exec guards using Kelvin sign (`\u{212A}` → `k`),
/// long s (`\u{017F}` → `s`), fullwidth ASCII, or invisible format characters.
fn fold_path_for_security_check(norm_vpath: &str) -> String {
    let mut out = String::with_capacity(norm_vpath.len());
    for ch in norm_vpath.trim_start_matches('/').chars() {
        // Strip Unicode zero-width / soft-hyphen / BOM / format / variation selectors
        if matches!(
            ch,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
        ) {
            continue;
        }
        match ch {
            // Explicit APFS / Unicode case-folding ASCII equivalents
            '\u{212A}' => out.push('k'), // KELVIN SIGN -> k
            '\u{017F}' => out.push('s'), // LATIN SMALL LETTER LONG S -> s
            // Fullwidth ASCII forms (！..～) -> ASCII
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(ch as u32 - 0xFEE0) {
                    out.push(ascii.to_ascii_lowercase());
                }
            }
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    // Also normalize Windows-style trailing dots/spaces on each segment
    out.split('/')
        .map(|seg| seg.trim_end_matches(['.', ' ']))
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns `true` if a normalized relative virtual path targets a deferred host-execution
/// trap (e.g. `.git` indirection files, `.git/hooks/*`, `.git/config*`, `.git/commondir`,
/// `.git/modules/**`, `.git/worktrees/**`, `.vscode/tasks.json`, shell init files)
/// that could execute arbitrary code unsandboxed on the host if later committed or opened.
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allow_direct_network: false,
            allowed_domains: Vec::new(),
            allow_loopback: false,
            allow_private_ips: false,
            proxy_port: None,
            proxy_socket_path: None,
            secret_rules: Vec::new(),
            allowed_bus_channels: Vec::new(),
            bus_sender_id: None,
        }
    }
}

/// Hard resource guardrails that keep the host responsive even with 1,000+ sandboxes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum wall-clock duration per command execution (ms).
    pub timeout_ms: u64,
    /// Maximum data/job memory per sandboxed process in MiB (`RLIMIT_DATA` on Linux,
    /// `JOB_OBJECT_LIMIT_JOB_MEMORY` on Windows; not enforced via rlimit on macOS).
    pub max_memory_mib: u64,
    /// Maximum CPU time in seconds per command (`RLIMIT_CPU` on Unix).
    pub max_cpu_secs: u64,
    /// Maximum open file descriptors per sandboxed process (`RLIMIT_NOFILE` on Unix).
    pub max_open_files: u64,
    /// Maximum processes/threads spawned by the sandbox (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`
    /// on Windows; on Linux/macOS per-sandbox process trees are bounded by timeout, host
    /// watchdog, and `killpg` rather than per-UID `RLIMIT_NPROC`).
    pub max_pids: u64,
    /// Maximum bytes captured from stdout + stderr before truncation.
    pub max_output_bytes: usize,
    /// Run sandboxed children at background OS QoS (`QOS_CLASS_BACKGROUND` + `setiopolicy_np`
    /// on macOS, `cpu.weight`/`nice` on Linux, `BELOW_NORMAL` on Windows) so interactive
    /// host apps never stutter.
    pub background_qos: bool,
    /// Strip ANSI/OSC/CSI terminal escape sequences from stdout/stderr to prevent host TTY hijacking.
    pub strip_ansi_output: bool,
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
        self.limits.timeout_ms = dur.as_millis().max(1) as u64;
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
        if self.tier == IsolationTier::MicroVm {
            if !self.fs.read_only_paths.is_empty() || !self.fs.read_write_paths.is_empty() {
                return Err(PolicyError::Invalid(
                    "host read_only_paths / read_write_paths (--allow-ro / --profile) are not supported on IsolationTier::MicroVm".into(),
                ));
            }
            if self.network.allow_direct_network {
                return Err(PolicyError::Invalid(
                    "allow_direct_network is not supported on IsolationTier::MicroVm; use allow_domain() through EgressBroker instead".into(),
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
            env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into());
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
        env.insert("TERM".into(), "dumb".into());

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
            env.entry("HTTP_PROXY".into()).or_insert_with(|| url.clone());
            env.entry("HTTPS_PROXY".into()).or_insert_with(|| url.clone());
            env.entry("http_proxy".into()).or_insert_with(|| url.clone());
            env.entry("https_proxy".into()).or_insert(url);
        }
        if let Some(ref sock) = self.network.proxy_socket_path {
            env.insert("VERSO_EGRESS_SOCKET".into(), sock.display().to_string());
        }

        env
    }
}

/// Match a hostname against an allowlist pattern (`api.openai.com` or `*.openai.com`).
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

/// Strip ANSI CSI (`\x1b[...`), OSC (`\x1b]...(\x07|\x1b\\)`), DCS/APC/PM, and
/// dangerous C0 control characters (preserving `\n`, `\r`, `\t`) so sandbox output
/// can never inject terminal escape sequences into the host TTY.
pub fn strip_ansi_escapes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == 0x1b {
            i += 1;
            if i >= input.len() {
                break;
            }
            match input[i] {
                b'[' => {
                    // CSI: ESC [ params intermediate final (0x40..=0x7E)
                    i += 1;
                    while i < input.len() {
                        let c = input[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&c) {
                            break;
                        }
                    }
                }
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    // OSC / DCS / APC / PM / SOS: terminated by BEL (0x07) or ST (ESC \)
                    i += 1;
                    while i < input.len() {
                        if input[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if input[i] == 0x1b && i + 1 < input.len() && input[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    // 2-byte ESC sequence
                    i += 1;
                }
            }
        } else if b == 0xC2 && i + 1 < input.len() && (0x80..=0x9F).contains(&input[i + 1]) {
            // UTF-8 encoded C1 control characters (U+0080..=U+009F) without corrupting
            // multi-byte UTF-8 letters whose continuation byte happens to be 0x9B (e.g. `ś` = C5 9B).
            let c1 = input[i + 1];
            i += 2;
            match c1 {
                0x9B => {
                    // C1 CSI (U+009B): consume params/intermediates until final byte 0x40..=0x7E
                    while i < input.len() {
                        let c = input[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&c) {
                            break;
                        }
                    }
                }
                0x9D | 0x90 | 0x98 | 0x9E | 0x9F => {
                    // C1 OSC / DCS / SOS / PM / APC: terminated by BEL, ESC \, or C1 ST (C2 9C)
                    while i < input.len() {
                        if input[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if input[i] == 0x1b && i + 1 < input.len() && input[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        if input[i] == 0xC2 && i + 1 < input.len() && input[i + 1] == 0x9C {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    // Drop other C1 control characters
                }
            }
        } else if b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t') {
            // Drop raw C0 control chars like BEL, BS, etc.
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
}
