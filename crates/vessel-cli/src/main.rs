//! `vessel`: Ultra-fast, high-density Rust sandbox CLI, RPC server, and whole-host benchmark suite.
//!
//! Completely standalone and decoupled from any specific coding harness — works
//! cleanly with Typo (`typo --mode rpc` / `typo -p`), Claude Code, Codex, `bash`,
//! `cargo`, `git`, `python`, or any native binary.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use vessel_policy::{FsBridgeMode, SandboxPolicy};
use vessel_runtime::{RuntimeConfig, VesselRuntime, serve_jsonl_rpc};

fn print_usage() {
    eprintln!(
        r#"vessel - Ultra-fast, high-density Rust sandbox engine for AI coding agents

USAGE:
  vessel info
  vessel profiles
  vessel run [OPTIONS] -- <COMMAND> [ARGS...]
  vessel rpc [--warm-pool <N>] [--max-concurrent <N>]
  vessel bench [OPTIONS]

RUN OPTIONS:
  --dir <PATH>              Layer sandbox CoW filesystem over host directory
  --mode <MODE>             hybrid (default) | virtual-mount | cow
  --profile <NAME>          Apply built-in toolchain/egress preset (repeatable or comma-separated):
                            rust | node | python | dev | llm | typo
  --secret <SPEC>           Zero-exposure secret injection (repeatable):
                            ENV_VAR@DOMAIN[/PATH]  (reads secret from host $ENV_VAR)
                            ENV_VAR=VAL@DOMAIN[/PATH]
                            Sandbox only sees a placeholder; Vessel injects the real secret
                            via HTTP proxy or $VESSEL_HTTPS_GATEWAY/<DOMAIN>/... (TLS 1.3).
  --allow-ro <PATH>         Grant read-only access to an extra host path (repeatable)
  --allow-domain <HOST>     Allow outbound domain via zero-trust egress proxy (repeatable)
  --allow-private-ips       Allow egress broker to connect to localhost/private IPs (e.g. Ollama)
  --env <KEY=VAL>           Pass an explicit environment variable into the sandbox (repeatable)
  --env-pass <KEY>          Forward an existing host environment variable by name (repeatable)
  --timeout <MS>            Command timeout in milliseconds (default 30000)
  --memory <MIB>            Max sandbox virtual/RSS memory in MiB (default 512)
  --max-pids <N>            Max sandbox processes/threads (default 64)
  --strip-ansi              Strip ANSI/OSC terminal escape sequences from output
  --diff                    Print structured filesystem diff after execution
  --commit                  Commit sandbox file changes back to --dir on exit code 0

BENCH OPTIONS:
  --sandboxes <N>           Number of simultaneous live sandboxes (default 1000)
  --execs <N>               Number of parallel governed executions (default 100)
  --dir <PATH>              Real repository directory for CoW + git status benchmark
  --torture-100k            Run the 100,000-file repo × 1,000-branch zero-walk torture test

EXAMPLES:
  vessel run --dir . --profile rust -- cargo test --offline
  vessel run --dir . --profile rust,typo --secret MORPH_API_KEY@api.morphllm.com/v1 --diff -- typo -p "fix tests"
"#
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let res = match args[1].as_str() {
        "info" => cmd_info(),
        "profiles" => cmd_profiles(),
        "run" => cmd_run(&args[2..]),
        "rpc" => cmd_rpc(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_usage();
            std::process::exit(1);
        }
    };

    if let Err(e) = res {
        eprintln!("vessel error: {e}");
        std::process::exit(1);
    }
}

struct SecretSpec {
    env_var: String,
    real_value: String,
    host: String,
    path_prefix: Option<String>,
}

fn parse_secret_spec(raw: &str) -> Result<SecretSpec, String> {
    let (left, right) = raw.split_once('@').ok_or_else(|| {
        format!("--secret expects ENV_VAR@DOMAIN[/PATH] or ENV_VAR=VAL@DOMAIN[/PATH], got '{raw}'")
    })?;
    if left.is_empty() || right.is_empty() {
        return Err(format!("invalid --secret spec '{raw}'"));
    }

    let (env_var, real_value) = if let Some((k, v)) = left.split_once('=') {
        if k.is_empty() || v.is_empty() {
            return Err(format!("invalid KEY=VAL in --secret '{raw}'"));
        }
        (k.to_string(), v.to_string())
    } else {
        let val = std::env::var(left).map_err(|_| {
            format!("--secret '{left}@...' requires host environment variable '{left}' to be set")
        })?;
        if val.is_empty() {
            return Err(format!("host environment variable '{left}' is empty"));
        }
        (left.to_string(), val)
    };

    let (host, path_prefix) = match right.find('/') {
        Some(idx) => {
            let h = &right[..idx];
            let p = &right[idx..];
            (h.to_string(), Some(p.to_string()))
        }
        None => (right.to_string(), None),
    };
    if host.is_empty() {
        return Err(format!("missing domain in --secret '{raw}'"));
    }

    Ok(SecretSpec {
        env_var,
        real_value,
        host,
        path_prefix,
    })
}

fn generate_placeholder(env_var: &str, idx: usize) -> String {
    let mut rnd = [0u8; 8];
    let got = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rnd))
        .is_ok();
    if !got {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ (idx as u64);
        rnd = nanos.to_le_bytes();
    }
    let mut hex = String::with_capacity(16);
    for b in &rnd {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("VESSEL_SECRET_{env_var}_{hex}")
}

fn find_on_host_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn discover_typo_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TYPO_BIN").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    if let Some(p) = find_on_host_path("typo") {
        return Some(p);
    }
    None
}

fn apply_profile(
    name: &str,
    policy: &mut SandboxPolicy,
    extra_path_dirs: &mut Vec<String>,
) -> Result<(), String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match name {
        "rust" => {
            let rustup = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".rustup")));
            let cargo = std::env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".cargo")));
            if let Some(r) = rustup
                && r.exists()
            {
                policy.env.insert("RUSTUP_HOME".into(), r.display().to_string());
                policy.fs.read_only_paths.push(r);
            }
            if let Some(c) = cargo
                && c.exists()
            {
                let bin = c.join("bin");
                if bin.exists() {
                    extra_path_dirs.push(bin.display().to_string());
                }
                policy.env.insert("CARGO_HOME".into(), c.display().to_string());
                policy.fs.read_only_paths.push(c);
            }
        }
        "node" => {
            if let Some(h) = &home {
                for rel in [".nvm", ".fnm", ".volta", ".nodenv"] {
                    let p = h.join(rel);
                    if p.exists() {
                        policy.fs.read_only_paths.push(p);
                    }
                }
            }
            if let Some(node_bin) = find_on_host_path("node")
                && let Some(parent) = node_bin.parent()
            {
                extra_path_dirs.push(parent.display().to_string());
                policy.fs.read_only_paths.push(parent.to_path_buf());
            }
        }
        "python" => {
            if let Some(h) = &home {
                for rel in [".pyenv", ".local/share/uv"] {
                    let p = h.join(rel);
                    if p.exists() {
                        policy.fs.read_only_paths.push(p);
                    }
                }
            }
            if let Some(py_bin) = find_on_host_path("python3")
                && let Some(parent) = py_bin.parent()
            {
                extra_path_dirs.push(parent.display().to_string());
                policy.fs.read_only_paths.push(parent.to_path_buf());
            }
        }
        "dev" => {
            apply_profile("rust", policy, extra_path_dirs)?;
            apply_profile("node", policy, extra_path_dirs)?;
            apply_profile("python", policy, extra_path_dirs)?;
        }
        "llm" => {
            for domain in [
                "api.openai.com",
                "api.anthropic.com",
                "generativelanguage.googleapis.com",
                "api.morphllm.com",
                "openrouter.ai",
            ] {
                if !policy.network.allowed_domains.iter().any(|d| d == domain) {
                    policy.network.allowed_domains.push(domain.to_string());
                }
            }
            policy.network.allow_loopback = true;
        }
        "typo" => {
            if let Some(bin) = discover_typo_binary()
                && let Some(parent) = bin.parent()
            {
                extra_path_dirs.push(parent.display().to_string());
                policy.fs.read_only_paths.push(parent.to_path_buf());
            } else {
                return Err(
                    "profile 'typo' could not find `typo` on PATH (set TYPO_BIN=/path/to/typo)"
                        .into(),
                );
            }
        }
        other => {
            return Err(format!(
                "unknown --profile '{other}' (expected: rust, node, python, dev, llm, typo)"
            ));
        }
    }
    Ok(())
}

fn cmd_profiles() -> Result<(), Box<dyn std::error::Error>> {
    println!("Built-in Vessel profiles (composable via --profile rust,llm):");
    for name in ["rust", "node", "python", "dev", "llm", "typo"] {
        let mut pol = SandboxPolicy::strict();
        let mut paths = Vec::new();
        match apply_profile(name, &mut pol, &mut paths) {
            Ok(()) => {
                println!("  {name:<8} ro_paths={} domains={}", pol.fs.read_only_paths.len(), pol.network.allowed_domains.len());
                for p in &pol.fs.read_only_paths {
                    println!("             ro: {}", p.display());
                }
                for d in &pol.network.allowed_domains {
                    println!("             domain: {d}");
                }
            }
            Err(e) => {
                println!("  {name:<8} (unavailable: {e})");
            }
        }
    }
    Ok(())
}

fn cmd_info() -> Result<(), Box<dyn std::error::Error>> {
    let rt = VesselRuntime::new(RuntimeConfig::default())?;
    let cpus = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    println!("Vessel v{}", env!("CARGO_PKG_VERSION"));
    println!("  OS / Arch:           {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("  Logical CPUs:        {cpus}");
    println!("  Kernel Backend:      {}", rt.backend_name());
    println!("  Governor Max Execs:  {}", rt.governor().max_concurrent());
    println!(
        "  Multiplexed VFS:     {}",
        if rt.has_multiplexed_vfs() {
            "active (single-mount loopback NFSv3, zero kext/root, zero repo walk)"
        } else {
            "inactive"
        }
    );
    println!(
        "  Pristine Warm Pool:  {} ({} slots)",
        if rt.has_warm_pool() { "active" } else { "not needed (direct precompiled fast-path)" },
        rt.warm_pool_size()
    );
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut dir: Option<PathBuf> = None;
    let mut mode = FsBridgeMode::HybridCow;
    let mut profiles: Vec<String> = Vec::new();
    let mut secrets: Vec<SecretSpec> = Vec::new();
    let mut allow_ro: Vec<PathBuf> = Vec::new();
    let mut allow_domains: Vec<String> = Vec::new();
    let mut allow_private_ips = false;
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let mut timeout_ms: u64 = 30_000;
    let mut max_memory_mib: Option<u64> = None;
    let mut max_pids: Option<u64> = None;
    let mut strip_ansi = false;
    let mut show_diff = false;
    let mut commit = false;
    let mut cmd_start: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "--dir" if i + 1 < args.len() => {
                dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = match args[i + 1].as_str() {
                    "hybrid" => FsBridgeMode::HybridCow,
                    "virtual-mount" => FsBridgeMode::VirtualMount,
                    "cow" => FsBridgeMode::EagerCow,
                    "virtual" => FsBridgeMode::VirtualOnly,
                    other => return Err(format!("unknown --mode '{other}'").into()),
                };
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                for p in args[i + 1].split(',') {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() {
                        profiles.push(trimmed.to_string());
                    }
                }
                i += 2;
            }
            "--secret" if i + 1 < args.len() => {
                secrets.push(parse_secret_spec(&args[i + 1])?);
                i += 2;
            }
            "--allow-ro" if i + 1 < args.len() => {
                allow_ro.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--allow-domain" if i + 1 < args.len() => {
                allow_domains.push(args[i + 1].clone());
                i += 2;
            }
            "--allow-private-ips" => {
                allow_private_ips = true;
                i += 1;
            }
            "--env" if i + 1 < args.len() => {
                let kv = &args[i + 1];
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| format!("--env expects KEY=VAL, got '{kv}'"))?;
                extra_env.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "--env-pass" if i + 1 < args.len() => {
                let k = &args[i + 1];
                let v = std::env::var(k).map_err(|_| {
                    format!("--env-pass '{k}': host environment variable '{k}' is not set")
                })?;
                extra_env.push((k.to_string(), v));
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse()?;
                i += 2;
            }
            "--memory" if i + 1 < args.len() => {
                max_memory_mib = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--max-pids" if i + 1 < args.len() => {
                max_pids = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--strip-ansi" => {
                strip_ansi = true;
                i += 1;
            }
            "--diff" => {
                show_diff = true;
                i += 1;
            }
            "--commit" => {
                commit = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option '{other}' (run `vessel run --help`, or pass `--` before commands starting with `-`)"
                )
                .into());
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
    }

    let start = cmd_start.ok_or("missing command to run (pass -- <cmd> ...)")?;
    if start >= args.len() {
        return Err("missing command after --".into());
    }
    let program = &args[start];
    let prog_args = args[start + 1..].to_vec();

    let mut cfg = RuntimeConfig::default();
    cfg.warm_pool_size = 0;
    let rt = VesselRuntime::new(cfg)?;

    let mut policy = SandboxPolicy::strict()
        .with_fs_mode(mode)
        .with_timeout(Duration::from_millis(timeout_ms))
        .with_strip_ansi(strip_ansi)
        .allow_private_ips(allow_private_ips);
    if let Some(mem) = max_memory_mib {
        policy.limits.max_memory_mib = mem;
    }
    if let Some(pids) = max_pids {
        policy.limits.max_pids = pids;
    }

    let mut extra_path_dirs: Vec<String> = Vec::new();
    for p in &profiles {
        apply_profile(p, &mut policy, &mut extra_path_dirs)?;
    }

    for (idx, sec) in secrets.into_iter().enumerate() {
        let placeholder = generate_placeholder(&sec.env_var, idx);
        let paths = sec.path_prefix.into_iter().collect();
        policy = policy.inject_secret_scoped(
            sec.env_var,
            placeholder,
            sec.real_value,
            vec![sec.host],
            Vec::new(),
            paths,
        );
    }

    for ro in allow_ro {
        policy = policy.allow_read_only(ro);
    }
    for d in allow_domains {
        policy = policy.allow_domain(d);
    }

    let has_explicit_path = extra_env.iter().any(|(k, _)| k == "PATH");
    if !has_explicit_path && !extra_path_dirs.is_empty() {
        #[cfg(target_os = "macos")]
        let base_path = "/opt/homebrew/bin:/Library/Developer/CommandLineTools/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        #[cfg(all(unix, not(target_os = "macos")))]
        let base_path = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
        #[cfg(windows)]
        let base_path = r"C:\Windows\System32;C:\Windows";

        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut merged = extra_path_dirs;
        merged.push(base_path.to_string());
        policy.env.insert("PATH".into(), merged.join(sep));
    }

    for (k, v) in extra_env {
        policy = policy.with_env(k, v);
    }

    let mut sb = match &dir {
        Some(d) => rt.create_from_dir(d, policy)?,
        None => rt.create_empty(policy)?,
    };

    let out = sb.exec(program, &prog_args, None)?;
    io::stdout().write_all(&out.stdout)?;
    io::stderr().write_all(&out.stderr)?;

    if show_diff {
        let changes = sb.diff();
        eprintln!("\n[vessel diff: {} changes]", changes.len());
        for c in &changes {
            eprintln!("  {:?} {} ({} bytes)", c.kind, c.path, c.size);
        }
    }

    if commit
        && out.success()
        && let Some(ref target) = dir
    {
        let n = sb.commit_to_host(target)?;
        eprintln!("[vessel committed {n} changes to {}]", target.display());
    }

    std::process::exit(out.exit_code);
}

fn cmd_rpc(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = RuntimeConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--warm-pool" if i + 1 < args.len() => {
                cfg.warm_pool_size = args[i + 1].parse()?;
                i += 2;
            }
            "--max-concurrent" if i + 1 < args.len() => {
                cfg.max_concurrent_execs = Some(args[i + 1].parse()?);
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown rpc option '{other}'").into());
            }
            _ => i += 1,
        }
    }
    let rt = VesselRuntime::new(cfg)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_jsonl_rpc(rt, stdin.lock(), stdout.lock())?;
    Ok(())
}

/// Measure LIVE whole-process-tree RSS (current engine + all parked workers/children) in MiB
/// via `ps -o rss=` — honest whole-host accounting rather than `RUSAGE_SELF` alone!
fn whole_tree_rss_mib(extra_pids: &[u32]) -> f64 {
    #[cfg(unix)]
    {
        let mut pids = vec![std::process::id()];
        pids.extend_from_slice(extra_pids);
        let pid_arg = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        if let Ok(out) = Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &pid_arg])
            .output()
            && out.status.success()
        {
            let kb: u64 = String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok())
                .sum();
            return (kb as f64) / 1024.0;
        }
    }
    0.0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn cmd_bench(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut num_sandboxes: usize = 1_000;
    let mut num_execs: usize = 100;
    let mut base_dir: Option<PathBuf> = None;
    let mut torture_100k = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--sandboxes" if i + 1 < args.len() => {
                num_sandboxes = args[i + 1].parse()?;
                i += 2;
            }
            "--execs" if i + 1 < args.len() => {
                num_execs = args[i + 1].parse()?;
                i += 2;
            }
            "--dir" if i + 1 < args.len() => {
                base_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--torture-100k" => {
                torture_100k = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown bench option '{other}'").into());
            }
            _ => i += 1,
        }
    }

    let baseline_rss = whole_tree_rss_mib(&[]);
    let boot_t0 = Instant::now();
    let rt = VesselRuntime::new(RuntimeConfig::default())?;
    let boot_ms = boot_t0.elapsed().as_secs_f64() * 1000.0;

    println!("=========================================================================");
    println!("  VESSEL WHOLE-HOST BENCHMARK SUITE");
    println!(
        "  OS: {} / {} | Backend: {} | Mux VFS: {} | Governor: {} max execs",
        std::env::consts::OS,
        std::env::consts::ARCH,
        rt.backend_name(),
        rt.has_multiplexed_vfs(),
        rt.governor().max_concurrent()
    );
    println!(
        "  Runtime Boot: {:.2} ms | Baseline Live Tree RSS: {:.2} MiB",
        boot_ms, baseline_rss
    );
    println!("=========================================================================\n");

    // ------------------------------------------------------------------
    // [1] High-Density Sandbox Fleet (1,000 Simultaneous Live Sandboxes)
    // ------------------------------------------------------------------
    let root = match &base_dir {
        Some(d) => rt.create_from_dir(d, SandboxPolicy::strict())?,
        None => {
            let sb = rt.create_empty(SandboxPolicy::strict())?;
            sb.write_file("src/main.rs", b"fn main() { println!(\"hello vessel\"); }\n")?;
            sb.write_file("README.md", b"# Vessel Demo Repo\n")?;
            sb
        }
    };

    let mut fork_us = Vec::with_capacity(num_sandboxes);
    let mut sandboxes = Vec::with_capacity(num_sandboxes);
    let t_fleet = Instant::now();
    for idx in 0..num_sandboxes {
        let tf = Instant::now();
        let sb = root.fork()?;
        sb.snapshot("init");
        sb.write_file("branch.txt", format!("sandbox-{idx}\n"))?;
        fork_us.push(tf.elapsed().as_secs_f64() * 1_000_000.0);
        sandboxes.push(sb);
    }
    let fleet_ms = t_fleet.elapsed().as_secs_f64() * 1000.0;
    fork_us.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let t_vfs = Instant::now();
    for (idx, sb) in sandboxes.iter().enumerate() {
        let _ = sb.read_file("branch.txt")?;
        sb.edit_file("branch.txt", &format!("sandbox-{idx}"), &format!("edited-{idx}"))?;
        let hits = sb.grep("edited-", Some("branch.txt"), 10)?;
        assert_eq!(hits.len(), 1);
        sb.restore("init")?;
    }
    let vfs_ms = t_vfs.elapsed().as_secs_f64() * 1000.0;
    let stats_1k = rt.stats();
    let rss_1k = whole_tree_rss_mib(&rt.parked_worker_pids());

    println!("[1] High-Density Sandbox Fleet ({num_sandboxes} simultaneous live sandboxes)");
    println!(
        "    Fork+Snapshot+Write Total:  {:.2} ms | p50 {:.1} µs | p95 {:.1} µs | p99 {:.1} µs",
        fleet_ms,
        percentile(&fork_us, 0.50),
        percentile(&fork_us, 0.95),
        percentile(&fork_us, 0.99)
    );
    println!(
        "    4x VFS Ops/Sandbox ({} ops): {:.2} ms ({:.2} µs/op)",
        num_sandboxes * 4,
        vfs_ms,
        (vfs_ms * 1000.0) / ((num_sandboxes * 4) as f64)
    );
    println!(
        "    Active Sandboxes: {} | Live Whole-Tree RSS: {:.2} MiB (+{:.2} MiB delta)\n",
        stats_1k.active_sandboxes,
        rss_1k,
        (rss_1k - baseline_rss).max(0.0)
    );

    // ------------------------------------------------------------------
    // [2] Kernel-Confined Exec Latency (p50/p95/p99) + Foreground Host Responsiveness Probe
    // ------------------------------------------------------------------
    let mut sb_hot = rt.create_empty(SandboxPolicy::strict())?;
    sb_hot.write_file("hello.txt", b"vessel-fast\n")?;
    // Warm the LIFO bucket's precompiled Seatbelt cache once
    let warm_out = sb_hot.exec("/bin/cat", &["hello.txt".into()], None)?;
    assert!(warm_out.success(), "stderr={}", warm_out.stderr_str());

    let mut exec_ms = Vec::with_capacity(30);
    for _ in 0..30 {
        let t = Instant::now();
        let out = sb_hot.exec("/bin/cat", &["hello.txt".into()], None)?;
        assert!(out.success(), "stderr={}", out.stderr_str());
        exec_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    exec_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());

    // Start foreground host responsiveness probe (measures scheduler jitter on normal priority!)
    let stop_probe = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_probe);
    let probe_handle = thread::spawn(move || {
        let mut jitters_ms = Vec::new();
        let target = Duration::from_millis(2);
        while !stop_bg.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            thread::sleep(target);
            let actual = t0.elapsed();
            let jitter = actual.saturating_sub(target).as_secs_f64() * 1000.0;
            jitters_ms.push(jitter);
        }
        jitters_ms
    });

    // Launch N parallel governed kernel-confined sandboxes!
    let t_burst = Instant::now();
    let burst_handles: Vec<_> = (0..num_execs)
        .map(|idx| {
            let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();
            sb.write_file("id.txt", format!("worker-{idx}\n")).unwrap();
            thread::spawn(move || {
                let out = sb
                    .bash("cat id.txt && echo ok > result.txt")
                    .expect("sandbox bash failed");
                assert!(out.success(), "stderr={}", out.stderr_str());
                assert_eq!(sb.read_file("result.txt").unwrap().trim(), "ok");
            })
        })
        .collect();
    for h in burst_handles {
        h.join().unwrap();
    }
    let burst_ms = t_burst.elapsed().as_secs_f64() * 1000.0;

    stop_probe.store(true, Ordering::Relaxed);
    let mut fg_jitters = probe_handle.join().unwrap();
    fg_jitters.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let exec_stats = rt.stats();

    println!("[2] Kernel-Confined Execution ({}) + Foreground Host Responsiveness", rt.backend_name());
    println!(
        "    Hot `/bin/cat` Latency (30 runs): p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms | min {:.2} ms",
        percentile(&exec_ms, 0.50),
        percentile(&exec_ms, 0.95),
        percentile(&exec_ms, 0.99),
        exec_ms[0]
    );
    println!(
        "    {num_execs} Parallel Governed Burst:   {:.2} ms total ({:.1} execs/sec, peak active = {})",
        burst_ms,
        (num_execs as f64) / (burst_ms / 1000.0),
        exec_stats.peak_active_execs
    );
    println!(
        "    Foreground Host Wakeup Jitter:   p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms ({} samples)\n",
        percentile(&fg_jitters, 0.50),
        percentile(&fg_jitters, 0.95),
        percentile(&fg_jitters, 0.99),
        fg_jitters.len()
    );

    // ------------------------------------------------------------------
    // [3] Real `git status` Inside Confined Sandbox (when --dir is a git repo)
    // ------------------------------------------------------------------
    if let Some(ref repo) = base_dir
        && repo.join(".git").exists()
    {
        let mut sb_git = rt.create_from_dir(repo, SandboxPolicy::strict())?;
        sb_git.write_file("vessel_probe.txt", b"hello git\n")?;
        let t_git = Instant::now();
        let git_out = sb_git.bash("git status --short")?;
        let git_ms = t_git.elapsed().as_secs_f64() * 1000.0;
        println!("[3] Real `git status --short` Inside Confined Zero-Walk Sandbox ({})", repo.display());
        println!(
            "    Exit: {} | Elapsed: {:.2} ms | Saw untracked probe: {}\n",
            git_out.exit_code,
            git_ms,
            git_out.stdout_str().contains("vessel_probe.txt")
        );
    }

    // ------------------------------------------------------------------
    // [4] 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test
    // ------------------------------------------------------------------
    if torture_100k {
        run_100k_torture_test(&rt)?;
    }

    drop(sandboxes);
    let final_rss = whole_tree_rss_mib(&rt.parked_worker_pids());
    println!(
        "Final Active Sandboxes: {} | Final Whole-Tree RSS: {:.2} MiB (clean teardown)",
        rt.stats().active_sandboxes,
        final_rss
    );
    Ok(())
}

/// Pin a synthetic 100,000-file repository, fork 1,000 branches, write 1 divergent
/// file per branch, and run a confined native `/bin/cat` reader in ALL 1,000 branches
/// with ZERO repository walks on the warm path!
fn run_100k_torture_test(rt: &Arc<VesselRuntime>) -> Result<(), Box<dyn std::error::Error>> {
    let repo_dir = std::env::temp_dir().join(format!("vessel-100k-repo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&repo_dir);

    println!("[4] 100,000-File Repository × 1,000-Branch Zero-Walk Torture Test");
    let t_gen = Instant::now();
    // 100 directories × 1,000 files = 100,000 real files on disk
    let gen_handles: Vec<_> = (0..10usize)
        .map(|chunk| {
            let base = repo_dir.clone();
            thread::spawn(move || {
                for d in (chunk * 10)..((chunk + 1) * 10) {
                    let dir = base.join(format!("pkg_{d:03}"));
                    fs::create_dir_all(&dir).unwrap();
                    for f in 0..1000usize {
                        let p = dir.join(format!("mod_{f:04}.txt"));
                        fs::write(p, b"base-repo-content\n").unwrap();
                    }
                }
            })
        })
        .collect();
    for h in gen_handles {
        h.join().unwrap();
    }
    let gen_ms = t_gen.elapsed().as_secs_f64() * 1000.0;
    println!("    Generated 100,000-file base tree on disk in {:.1} ms", gen_ms);

    // 1. Pin base tree in O(1) (ZERO files scanned!)
    let t_pin = Instant::now();
    let pinned = rt.create_from_dir(&repo_dir, SandboxPolicy::strict())?;
    let pin_us = t_pin.elapsed().as_secs_f64() * 1_000_000.0;

    // 2. Fork 1,000 branches and write 1 unique divergent file per branch!
    let t_fork = Instant::now();
    let mut branches = Vec::with_capacity(1000);
    for idx in 0..1000usize {
        let sb = pinned.fork()?;
        sb.write_file("divergent.txt", format!("branch-{idx:04}\n"))?;
        branches.push(sb);
    }
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

    // 3. Run confined native `/bin/cat divergent.txt pkg_050/mod_0500.txt` across ALL 1,000 branches!
    let t_exec = Instant::now();
    let mut per_branch_ms = Vec::with_capacity(1000);
    let per_branch_shared = Arc::new(std::sync::Mutex::new(Vec::with_capacity(1000)));
    let queue = Arc::new(std::sync::Mutex::new(
        branches.into_iter().enumerate().collect::<Vec<_>>(),
    ));
    let worker_count = rt.governor().max_concurrent();
    let exec_handles: Vec<_> = (0..worker_count)
        .map(|_| {
            let q = Arc::clone(&queue);
            let lats = Arc::clone(&per_branch_shared);
            thread::spawn(move || {
                loop {
                    let item = { q.lock().unwrap().pop() };
                    let Some((idx, mut sb)) = item else {
                        break;
                    };
                    let t0 = Instant::now();
                    let out = sb
                        .exec(
                            "/bin/cat",
                            &["divergent.txt".into(), "pkg_050/mod_0500.txt".into()],
                            None,
                        )
                        .expect("100k branch exec failed");
                    let dt = t0.elapsed().as_secs_f64() * 1000.0;
                    assert!(out.success(), "branch {idx} failed: {}", out.stderr_str());
                    let expected = format!("branch-{idx:04}\nbase-repo-content\n");
                    assert_eq!(out.stdout_str(), expected, "branch {idx} mismatch");
                    lats.lock().unwrap().push(dt);
                }
            })
        })
        .collect();
    for h in exec_handles {
        h.join().unwrap();
    }
    let total_exec_ms = t_exec.elapsed().as_secs_f64() * 1000.0;
    per_branch_ms.extend(per_branch_shared.lock().unwrap().iter().copied());
    per_branch_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let rss_after = whole_tree_rss_mib(&rt.parked_worker_pids());
    println!(
        "    Pin 100k-file base: {:.1} µs | Fork 1,000 branches + write: {:.2} ms",
        pin_us, fork_ms
    );
    println!(
        "    1,000 Confined Native Reads on 100k-file tree: {:.2} ms total ({:.1} branches/sec)",
        total_exec_ms,
        1000.0 / (total_exec_ms / 1000.0)
    );
    println!(
        "    Per-Branch Confined Exec: p50 {:.2} ms | p95 {:.2} ms | p99 {:.2} ms | Whole-Tree RSS: {:.2} MiB\n",
        percentile(&per_branch_ms, 0.50),
        percentile(&per_branch_ms, 0.95),
        percentile(&per_branch_ms, 0.99),
        rss_after
    );

    let _ = fs::remove_dir_all(&repo_dir);
    Ok(())
}
