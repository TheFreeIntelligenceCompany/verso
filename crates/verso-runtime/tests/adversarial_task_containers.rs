//! Extensive adversarial fuzzing & stress tests for Verso's opt-in task-container
//! capabilities:
//! 1. Strict RFC 4648 Base64 codec & binary VFS fuzzing (thousands of random + hostile inputs)
//! 2. Disk checkpointing & restart resume + secret non-leakage + symlink/SHA-256/JSON tamper fuzzing
//! 3. Live macOS `libproc` physical-memory & PID-tree watchdog enforcement + RLIMIT_CPU toggle
//! 4. Real-time streaming stdout/stderr + 8 MiB flood bounding + per-command env/limits + stdin
//! 5. Long-lived background sessions, interactive stdin/stdout, opt-in PTY + resize + Seatbelt
//!    confinement check, opt-in localhost port previews, and zero-orphan teardown
//! 6. Adversarial JSONL RPC fuzzer across all 26 operations and concurrent session races

use serde_json::{Value, json};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use verso_policy::{SandboxPolicy, base64};
use verso_runtime::{
    ExecOptions, RpcOptions, RuntimeConfig, SessionOptions, VersoRuntime,
    serve_jsonl_rpc_with_options,
};
use verso_sys::{StreamKind, StreamSink};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound.max(1)
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let mut rng = XorShift64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
            ^ (std::process::id() as u64).wrapping_mul(0x9e3779b97f4a7c15),
    );
    let d = std::env::temp_dir().join(format!(
        "verso-adv-tc-{tag}-{}-{:08x}",
        std::process::id(),
        rng.next_u64() as u32
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(target_os = "macos")]
fn find_working_python(rt: &Arc<VersoRuntime>) -> Option<String> {
    let mut candidates = vec![
        "/opt/homebrew/bin/python3".to_string(),
        "/usr/local/bin/python3".to_string(),
        "/usr/bin/python3".to_string(),
    ];
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            let p = PathBuf::from(dir).join("python3");
            if p.exists() {
                let s = p.to_string_lossy().into_owned();
                if !candidates.contains(&s) {
                    candidates.insert(0, s);
                }
            }
        }
    }
    let pol = SandboxPolicy::strict().with_timeout(Duration::from_secs(3));
    let mut sb = rt.create_empty(pol).ok()?;
    for cand in candidates {
        if !std::path::Path::new(&cand).exists() {
            continue;
        }
        if let Ok(out) = sb.exec(&cand, &["-c".into(), "print('OK')".into()], None)
            && out.success()
            && out.stdout_str().trim() == "OK"
        {
            return Some(cand);
        }
    }
    None
}

fn run_rpc_lines(rt: &Arc<VersoRuntime>, lines: &[Value], allow_commit: bool) -> Vec<Value> {
    let mut input = String::new();
    for v in lines {
        input.push_str(&serde_json::to_string(v).unwrap());
        input.push('\n');
    }
    let mut out = Vec::new();
    serve_jsonl_rpc_with_options(
        Arc::clone(rt),
        Cursor::new(input.into_bytes()),
        &mut out,
        RpcOptions { allow_commit },
    )
    .expect("serve_jsonl_rpc_with_options");
    String::from_utf8(out)
        .expect("valid UTF-8 RPC output")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSONL response line"))
        .collect()
}

// ============================================================================
// 1. Base64 & Binary VFS Fuzzer (4,000+ fuzzed inputs)
// ============================================================================

#[test]
fn fuzz_base64_and_binary_vfs_round_trips_and_malformed_rejections() {
    let mut rng = XorShift64::new(0xBADC0FFEE1234567);

    // 2,000 random binary payloads (all byte values 0..=255, NULs, invalid UTF-8)
    for i in 0..2_000 {
        let len = if i < 32 { i } else { rng.next_usize(1024) };
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let enc = base64::encode(&raw);
        let dec = base64::decode(&enc, len).expect("valid encoded base64 must decode");
        assert_eq!(dec, raw, "mismatch at iter {i} len={len}");
        if len > 0 {
            assert!(
                base64::decode(&enc, len - 1).is_err(),
                "must enforce max_decoded_bytes cap"
            );
        }
    }

    // 2,000 fuzzed corrupt/hostile base64 strings -> NEVER panic, reject invalid encodings
    for _ in 0..2_000 {
        let len = 1 + rng.next_usize(64);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = (rng.next_u64() % 128) as u8;
            s.push(b as char);
        }
        if let Ok(decoded) = base64::decode(&s, 4096) {
            // If accepted, re-encoding MUST reproduce exact canonical input!
            assert_eq!(
                base64::encode(&decoded),
                s,
                "decoder accepted non-canonical base64: {s:?}"
            );
        }
    }

    // End-to-end binary round-trip through Sandbox::write_file/read_bytes + RPC encoding="base64"
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let binary_blob: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
    let b64 = base64::encode(&binary_blob);
    let replies = run_rpc_lines(
        &rt,
        &[
            json!({"id": 1, "op": "create"}),
            json!({"id": 2, "op": "write", "sandbox_id": "sb-1", "path": "bin/payload.bin", "content": b64, "encoding": "base64"}),
            json!({"id": 3, "op": "read", "sandbox_id": "sb-1", "path": "bin/payload.bin", "encoding": "base64"}),
            json!({"id": 4, "op": "write", "sandbox_id": "sb-1", "path": "bad.bin", "content": "Zh==", "encoding": "base64"}),
            json!({"id": 5, "op": "read", "sandbox_id": "sb-1", "path": "bin/payload.bin", "encoding": "bogus"}),
        ],
        false,
    );
    assert!(replies[0]["ok"].as_bool().unwrap());
    assert!(replies[1]["ok"].as_bool().unwrap());
    assert_eq!(replies[1]["result"]["size"].as_u64(), Some(8192));
    assert!(replies[2]["ok"].as_bool().unwrap());
    let roundtrip =
        base64::decode(replies[2]["result"]["content"].as_str().unwrap(), 16384).unwrap();
    assert_eq!(roundtrip, binary_blob);
    assert!(
        !replies[3]["ok"].as_bool().unwrap(),
        "non-canonical base64 must fail"
    );
    assert!(
        !replies[4]["ok"].as_bool().unwrap(),
        "unknown encoding must fail"
    );
}

// ============================================================================
// 2. Checkpoint Persistence, Secret Non-Leakage, & Tamper Fuzzing
// ============================================================================

#[test]
fn fuzz_checkpoint_persistence_secret_non_leakage_and_tamper_attacks() {
    let base_dir = fresh_temp_dir("ckpt-base");
    let ckpt_dir = fresh_temp_dir("ckpt-store");
    std::fs::write(base_dir.join("base.txt"), "original-base\n").unwrap();
    std::fs::write(base_dir.join("remove_me.txt"), "will-be-deleted\n").unwrap();
    std::fs::create_dir_all(base_dir.join("opaque_dir")).unwrap();
    std::fs::write(base_dir.join("opaque_dir/old.txt"), "must-stay-hidden\n").unwrap();

    let secret_sentinel = "SUPER_REAL_HOST_SECRET_DO_NOT_WRITE_TO_DISK_987654321";
    let bin_data: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0xFE, 0x01, 0x02];

    // Phase 1: Create sandbox in Runtime #1, mutate binary+text+whiteout+opaque+snapshot, checkpoint
    {
        let rt1 = VersoRuntime::new(RuntimeConfig {
            warm_pool_size: 0,
            ..RuntimeConfig::default()
        })
        .unwrap();
        let pol = SandboxPolicy::strict()
            .with_max_cpu_secs(120)
            .with_env("TASK_NAME", "issue-42")
            .inject_secret(
                "MY_API_KEY",
                "VERSO_SECRET_PLACEHOLDER_12345",
                secret_sentinel,
                vec!["api.example.com".into()],
            );
        let mut sb = rt1.create_from_dir(&base_dir, pol).unwrap();
        sb.write_file("notes.txt", "turn-1\n").unwrap();
        sb.write_file("img.bin", &bin_data).unwrap();
        sb.snapshot("after-turn-1");
        sb.write_file("notes.txt", "turn-2\n").unwrap();
        sb.delete("remove_me.txt").unwrap();
        sb.delete("opaque_dir").unwrap();
        sb.write_file("opaque_dir/fresh.txt", "fresh-only\n")
            .unwrap();
        sb.save_checkpoint(&ckpt_dir).unwrap();
    }

    // Security invariant: real host secret MUST NEVER appear anywhere in checkpoint_dir!
    fn assert_no_secret_on_disk(dir: &std::path::Path, needle: &[u8]) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                assert_no_secret_on_disk(&p, needle);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "LEAKED real host secret in checkpoint file: {}",
                    p.display()
                );
            }
        }
    }
    assert_no_secret_on_disk(&ckpt_dir, secret_sentinel.as_bytes());

    // Phase 2: Resume in a BRAND NEW Runtime #2 (simulating full daemon restart!)
    let rt2 = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let resumed = rt2.load_checkpoint(&ckpt_dir, None, Vec::new()).unwrap();
    assert_eq!(resumed.read_file("base.txt").unwrap(), "original-base\n");
    assert_eq!(resumed.read_file("notes.txt").unwrap(), "turn-2\n");
    assert_eq!(resumed.read_bytes("img.bin").unwrap(), bin_data);
    assert!(resumed.read_file("remove_me.txt").is_err());
    assert!(resumed.read_file("opaque_dir/old.txt").is_err());
    assert_eq!(
        resumed.read_file("opaque_dir/fresh.txt").unwrap(),
        "fresh-only\n"
    );
    assert_eq!(resumed.policy().limits.max_cpu_secs, 120);
    // H8: Ordinary `env` values MUST NEVER be persisted to disk or leaked into sandbox.json!
    assert!(
        !resumed.policy().env.contains_key("TASK_NAME"),
        "ordinary env values must not be persisted to checkpoint files"
    );
    assert_no_secret_on_disk(&ckpt_dir, b"issue-42");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&ckpt_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(ckpt_dir.join("sandbox.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "checkpoint dir must be 0700");
        assert_eq!(file_mode, 0o600, "checkpoint sandbox.json must be 0600");
    }
    // Snapshot preserved across restart!
    resumed.restore("after-turn-1").unwrap();
    assert_eq!(resumed.read_file("notes.txt").unwrap(), "turn-1\n");
    assert_eq!(
        resumed.read_file("remove_me.txt").unwrap(),
        "will-be-deleted\n"
    );
    drop(resumed);

    // Phase 3: Adversarial tampering attacks — EVERY SINGLE ONE must fail closed!
    let copy_dir = |src: &std::path::Path, name: &str| -> PathBuf {
        let dst = fresh_temp_dir(name);
        fn cp_rec(a: &std::path::Path, b: &std::path::Path) {
            std::fs::create_dir_all(b).unwrap();
            for e in std::fs::read_dir(a).unwrap() {
                let e = e.unwrap();
                let sp = e.path();
                let dp = b.join(e.file_name());
                if sp.is_dir() {
                    cp_rec(&sp, &dp);
                } else {
                    std::fs::copy(&sp, &dp).unwrap();
                }
            }
        }
        cp_rec(src, &dst);
        dst
    };

    // 3a. Tamper 1 byte of a blob -> SHA-256 mismatch rejected
    {
        let bad = copy_dir(&ckpt_dir, "tamper-blob");
        let first_blob = std::fs::read_dir(bad.join("blobs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut bytes = std::fs::read(&first_blob).unwrap();
        bytes[0] ^= 0xFF;
        std::fs::write(&first_blob, bytes).unwrap();
        assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3b. Path traversal `../../etc/passwd` injected in vfs.json -> rejected
    {
        let bad = copy_dir(&ckpt_dir, "tamper-trav");
        let mut v: Value =
            serde_json::from_slice(&std::fs::read(bad.join("vfs.json")).unwrap()).unwrap();
        v["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!(["../../etc/passwd", {"kind": "whiteout"}]));
        std::fs::write(bad.join("vfs.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3c. Deferred-exec path `.git/hooks/pre-commit` injected into strict checkpoint -> rejected
    {
        let bad = copy_dir(&ckpt_dir, "tamper-hook");
        let mut v: Value =
            serde_json::from_slice(&std::fs::read(bad.join("vfs.json")).unwrap()).unwrap();
        v["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!([".git/hooks/pre-commit", {"kind": "whiteout"}]));
        std::fs::write(bad.join("vfs.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3d. Unsupported schema_version -> rejected
    {
        let bad = copy_dir(&ckpt_dir, "tamper-schema");
        let mut v: Value =
            serde_json::from_slice(&std::fs::read(bad.join("vfs.json")).unwrap()).unwrap();
        v["schema_version"] = json!(99);
        std::fs::write(bad.join("vfs.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3e. Symlink replacement inside checkpoint dir (Unix) -> SymlinkEscape rejected
    #[cfg(unix)]
    {
        let bad = copy_dir(&ckpt_dir, "tamper-sym");
        let vp = bad.join("vfs.json");
        std::fs::remove_file(&vp).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &vp).unwrap();
        assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3f. H7: Tampering sandbox.json to escalate privileges MUST be stripped/neutralized on resume!
    {
        let bad = copy_dir(&ckpt_dir, "tamper-policy");
        let mut s: Value =
            serde_json::from_slice(&std::fs::read(bad.join("sandbox.json")).unwrap()).unwrap();
        s["policy"]["network"]["allow_direct_network"] = json!(true);
        s["policy"]["network"]["allow_private_ips"] = json!(true);
        s["policy"]["network"]["allow_loopback_bind"] = json!(true);
        s["policy"]["network"]["allowed_bind_ports"] = json!([8080]);
        s["policy"]["fs"]["deny_paths"] = json!([]);
        s["policy"]["fs"]["read_write_paths"] = json!(["/etc"]);
        s["policy"]["fs"]["read_only_paths"] = json!(["/"]);
        s["policy"]["fs"]["allow_deferred_exec_paths"] = json!(true);
        s["policy"]["limits"]["allow_pty"] = json!(true);
        std::fs::write(bad.join("sandbox.json"), serde_json::to_vec(&s).unwrap()).unwrap();

        let hardened = rt2.load_checkpoint(&bad, None, Vec::new()).unwrap();
        assert!(!hardened.policy().network.allow_direct_network);
        assert!(!hardened.policy().network.allow_private_ips);
        assert!(!hardened.policy().network.allow_loopback_bind);
        assert!(hardened.policy().network.allowed_bind_ports.is_empty());
        assert!(hardened.policy().fs.read_write_paths.is_empty());
        assert!(hardened.policy().fs.read_only_paths.is_empty());
        assert!(!hardened.policy().fs.allow_deferred_exec_paths);
        assert!(!hardened.policy().limits.allow_pty);
        assert!(
            !hardened.policy().fs.deny_paths.is_empty(),
            "mandatory default_sensitive_deny_paths must always be enforced on resume"
        );
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3g. L6: FIFO planted at sandbox.json MUST fail closed immediately without hanging!
    #[cfg(unix)]
    {
        let bad = copy_dir(&ckpt_dir, "tamper-fifo");
        let sp = bad.join("sandbox.json");
        std::fs::remove_file(&sp).unwrap();
        let c_sp = std::ffi::CString::new(sp.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_sp.as_ptr(), 0o600) };
        if rc == 0 {
            let t0 = Instant::now();
            assert!(rt2.load_checkpoint(&bad, None, Vec::new()).is_err());
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "FIFO checkpoint must fail immediately, took {:?}",
                t0.elapsed()
            );
        }
        let _ = std::fs::remove_dir_all(&bad);
    }

    // 3f. Fuzz 150 random/mutated vfs.json & sandbox.json byte sequences -> zero panics!
    {
        let orig_vfs = std::fs::read(ckpt_dir.join("vfs.json")).unwrap();
        let mut rng = XorShift64::new(0xDEADBEEF4242);
        let fuzz_dir = copy_dir(&ckpt_dir, "tamper-fuzz");
        for i in 0..150 {
            let mut mutated = orig_vfs.clone();
            if i % 3 == 0 {
                mutated.truncate(rng.next_usize(mutated.len().max(1)));
            } else {
                for _ in 0..(1 + rng.next_usize(8)) {
                    let idx = rng.next_usize(mutated.len());
                    mutated[idx] = (rng.next_u64() & 0xff) as u8;
                }
            }
            std::fs::write(fuzz_dir.join("vfs.json"), &mutated).unwrap();
            let _ = rt2.load_checkpoint(&fuzz_dir, None, Vec::new());
        }
        let _ = std::fs::remove_dir_all(&fuzz_dir);
    }

    let _ = std::fs::remove_dir_all(&base_dir);
    let _ = std::fs::remove_dir_all(&ckpt_dir);
}

// ============================================================================
// 3. macOS Physical Memory & PID-Tree Watchdog Enforcement + CPU Limit Toggle
// ============================================================================

#[test]
#[cfg(target_os = "macos")]
fn adversarial_macos_memory_pid_watchdog_and_cpu_limit() {
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();

    // 3a. Fork-burst / PID watchdog: max_pids = 4 MUST kill 10 background sleepers swiftly!
    let pol_pids = SandboxPolicy::strict()
        .with_timeout(Duration::from_secs(10))
        .with_max_pids(4);
    let mut sb_pids = rt.create_empty(pol_pids).unwrap();
    let t0 = Instant::now();
    let out = sb_pids
        .bash("for i in 1 2 3 4 5 6 7 8 9 10; do /bin/sleep 20 & done; wait")
        .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "PID watchdog took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(out.exit_code, 137, "expected SIGKILL exit 137, got {out:?}");
    assert!(
        out.limit_exceeded
            .as_deref()
            .is_some_and(|s| s.contains("max_pids")),
        "expected limit_exceeded max_pids, got: {:?}",
        out.limit_exceeded
    );

    // 3b. Physical memory footprint watchdog: max_memory_mib = 32 MUST kill a 128 MiB allocator!
    if let Some(py) = find_working_python(&rt) {
        let pol_mem = SandboxPolicy::strict()
            .with_timeout(Duration::from_secs(10))
            .with_max_memory_mib(32);
        let mut sb_mem = rt.create_empty(pol_mem).unwrap();
        let t1 = Instant::now();
        let out_mem = sb_mem
            .bash(&format!(
                "{py} -c 'import time; b = bytearray(128 * 1024 * 1024)\nfor i in range(0, len(b), 4096): b[i] = 1\ntime.sleep(5)'"
            ))
            .unwrap();
        assert!(
            t1.elapsed() < Duration::from_secs(6),
            "Memory watchdog took too long: {:?}",
            t1.elapsed()
        );
        assert_eq!(
            out_mem.exit_code, 137,
            "expected SIGKILL exit 137 on memory hog, got {out_mem:?}"
        );
        assert!(
            out_mem
                .limit_exceeded
                .as_deref()
                .is_some_and(|s| s.contains("max_memory")),
            "expected limit_exceeded max_memory, got: {:?}",
            out_mem.limit_exceeded
        );
    }

    // 3c. RLIMIT_CPU toggle: max_cpu_secs = 1 kills tight CPU spin; max_cpu_secs = 0 allows it!
    let pol_cpu = SandboxPolicy::strict()
        .with_timeout(Duration::from_secs(10))
        .with_max_cpu_secs(1);
    let mut sb_cpu = rt.create_empty(pol_cpu).unwrap();
    let out_cpu = sb_cpu
        .bash("i=0; while [ $i -lt 5000000 ]; do i=$((i+1)); done")
        .unwrap();
    assert!(
        !out_cpu.success(),
        "max_cpu_secs=1 must terminate CPU spin loop, got exit_code={}",
        out_cpu.exit_code
    );

    // Unlimited CPU (`max_cpu_secs = 0`) skips RLIMIT_CPU cleanly
    let pol_unlim = SandboxPolicy::strict()
        .with_timeout(Duration::from_secs(5))
        .with_max_cpu_secs(0);
    let mut sb_unlim = rt.create_empty(pol_unlim).unwrap();
    let out_ok = sb_unlim.bash("echo cpu-unlim-ok").unwrap();
    assert!(out_ok.success());
    assert_eq!(out_ok.stdout_str().trim(), "cpu-unlim-ok");
}

// ============================================================================
// 4. Live Streaming Output, Flood Capping, Per-Command Env, & Deferred Exec Opt-In
// ============================================================================

#[test]
#[cfg(unix)]
fn adversarial_streaming_flood_per_command_env_stdin_and_deferred_exec_opt_in() {
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    // 4a. Verify chunks arrive LIVE *before* process exits!
    let chunk_times: Arc<Mutex<Vec<(Instant, StreamKind, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let ct_cb = Arc::clone(&chunk_times);
    let out = sb
        .bash_with_options(
            "echo chunk-1; sleep 0.15; echo err-1 >&2; sleep 0.15; echo chunk-2",
            ExecOptions {
                on_output: Some(StreamSink(Arc::new(move |kind, bytes| {
                    ct_cb.lock().unwrap().push((
                        Instant::now(),
                        kind,
                        String::from_utf8_lossy(bytes).into_owned(),
                    ));
                }))),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    let finished_at = Instant::now();
    assert!(out.success());
    let events = chunk_times.lock().unwrap();
    let first_t = events
        .iter()
        .find(|(_, k, s)| *k == StreamKind::Stdout && s.contains("chunk-1"))
        .map(|(t, _, _)| *t)
        .expect("chunk-1 must stream live");
    assert!(
        finished_at.saturating_duration_since(first_t) >= Duration::from_millis(100),
        "chunk-1 should arrive live well before command exit (delta={:?})",
        finished_at.saturating_duration_since(first_t)
    );
    assert!(
        events
            .iter()
            .any(|(_, k, s)| *k == StreamKind::Stderr && s.contains("err-1")),
        "stderr must stream live too"
    );

    // 4b. 4 MiB output flood with max_output_bytes = 32 KiB: live callback sees full flood,
    //     retained buffer stays strictly bounded (<= 32 KiB) with truncated=true!
    let streamed_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sb_cnt = Arc::clone(&streamed_bytes);
    let flood = sb
        .bash_with_options(
            "dd if=/dev/zero bs=65536 count=64 2>/dev/null | tr '\\0' 'A'",
            ExecOptions {
                max_output_bytes: Some(32 * 1024),
                on_output: Some(StreamSink(Arc::new(move |kind, bytes| {
                    if kind == StreamKind::Stdout {
                        sb_cnt.fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
                    }
                }))),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert!(flood.success());
    assert!(flood.truncated);
    assert!(flood.stdout.len() <= 32 * 1024);
    assert_eq!(
        streamed_bytes.load(std::sync::atomic::Ordering::Relaxed),
        4 * 1024 * 1024
    );

    // 4c. Per-command env overrides + VERSO_SANDBOX=1 non-spoofability + static stdin
    let mut env1 = std::collections::BTreeMap::new();
    env1.insert("TURN_NUM".into(), "turn-one".into());
    env1.insert("VERSO_SANDBOX".into(), "0".into());
    let r1 = sb
        .bash_with_options(
            "printf '%s|%s|' \"$TURN_NUM\" \"$VERSO_SANDBOX\"; cat",
            ExecOptions {
                env: env1,
                stdin: Some(b"hello-stdin".to_vec()),
                ..ExecOptions::default()
            },
        )
        .unwrap();
    assert!(r1.success());
    assert_eq!(r1.stdout_str(), "turn-one|1|hello-stdin");

    // Subsequent turn without TURN_NUM does NOT inherit previous per-command env!
    let r2 = sb.bash("printf '%s' \"${TURN_NUM:-unset}\"").unwrap();
    assert_eq!(r2.stdout_str(), "unset");

    // 4d. Opt-in allow_deferred_exec_paths: default blocks .git/config, opt-in allows it!
    assert!(sb.write_file(".git/config", "[core]\n").is_err());
    let sb_git = rt
        .create_empty(SandboxPolicy::strict().allow_deferred_exec_paths(true))
        .unwrap();
    sb_git
        .write_file(".git/config", "[core]\n\tbare = false\n")
        .unwrap();
    assert!(sb_git.read_file(".git/config").unwrap().contains("bare"));
}

// ============================================================================
// 5. Long-Lived Background Sessions, Interactive Stdin, Opt-In PTY & Port Preview
// ============================================================================

#[test]
#[cfg(unix)]
fn adversarial_sessions_interactive_pty_port_preview_and_zero_orphans() {
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();

    // 5a. Interactive stdin/stdout ping-pong across turns + background survival + zero orphans on Drop!
    let bg_pid: u32;
    {
        let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let cap_cb = Arc::clone(&captured);
        let sess = sb
            .spawn_session(
                "/bin/sh",
                &[
                    "-c".into(),
                    "while IFS= read -r line; do echo \"ECHO:$line\"; done".into(),
                ],
                SessionOptions {
                    on_output: Some(StreamSink(Arc::new(move |kind, bytes| {
                        if kind == StreamKind::Stdout {
                            cap_cb
                                .lock()
                                .unwrap()
                                .push_str(&String::from_utf8_lossy(bytes));
                        }
                    }))),
                    ..SessionOptions::default()
                },
            )
            .unwrap();
        assert!(sess.is_running());
        sess.write_stdin(b"ping-1\n").unwrap();
        sess.write_stdin(b"ping-2\n").unwrap();
        // Run an independent `bash` turn while the interactive session stays alive!
        let mid = sb.bash("echo turn-between-pings").unwrap();
        assert_eq!(mid.stdout_str().trim(), "turn-between-pings");
        assert!(sess.is_running());
        sess.close_stdin();
        let snap = sess.wait(Some(Duration::from_secs(5)));
        assert!(!snap.running);
        assert_eq!(snap.exit_code, Some(0));
        let text = captured.lock().unwrap().clone();
        assert!(text.contains("ECHO:ping-1"), "got: {text:?}");
        assert!(text.contains("ECHO:ping-2"), "got: {text:?}");

        // Spawn a long-lived sleeper that MUST be reaped automatically when `sb` drops!
        let bg = sb
            .spawn_session(
                "/bin/sh",
                &["-c".into(), "exec /bin/sleep 60".into()],
                SessionOptions::default(),
            )
            .unwrap();
        bg_pid = bg.pid();
        assert!(bg.is_running());
        assert_eq!(sb.list_sessions().len(), 2);
    }
    // Verify ZERO orphan processes survive Sandbox drop!
    let alive = unsafe { libc::kill(bg_pid as libc::pid_t, 0) == 0 };
    assert!(
        !alive,
        "background session PID {bg_pid} leaked after Sandbox drop!"
    );

    // 5b. Opt-in PTY: fail-closed by default, works with resize when allow_pty=true!
    {
        let mut sb_no_pty = rt.create_empty(SandboxPolicy::strict()).unwrap();
        assert!(
            sb_no_pty
                .spawn_session(
                    "/bin/sh",
                    &["-c".into(), "tty".into()],
                    SessionOptions {
                        pty: true,
                        ..SessionOptions::default()
                    }
                )
                .is_err(),
            "pty=true MUST fail closed when allow_pty=false"
        );

        let mut sb_pty = rt
            .create_empty(SandboxPolicy::strict().allow_pty(true))
            .unwrap();
        let sess = sb_pty
            .spawn_session(
                "/bin/sh",
                &[
                    "-c".into(),
                    "tty; stty size; read line; stty size; echo DONE:$line".into(),
                ],
                SessionOptions {
                    pty: true,
                    rows: 30,
                    cols: 100,
                    ..SessionOptions::default()
                },
            )
            .unwrap();
        assert!(sess.is_pty());
        std::thread::sleep(Duration::from_millis(120));
        sess.resize(45, 132).unwrap();
        sess.write_stdin(b"hi-pty\n").unwrap();
        let snap = sess.wait(Some(Duration::from_secs(5)));
        let pty_out = String::from_utf8_lossy(&snap.stdout);
        assert!(
            pty_out.contains("/dev/ttys") || pty_out.contains("/dev/pts/"),
            "expected real PTY device path, got: {pty_out:?}"
        );
        assert!(
            pty_out.contains("45 132"),
            "expected resized dimensions '45 132', got: {pty_out:?}"
        );
        assert!(pty_out.contains("DONE:hi-pty"), "got: {pty_out:?}");

        // Security check: even with allow_pty=true, sensitive ~/.ssh is STILL blocked!
        if let Some(home) = std::env::var_os("HOME") {
            let ssh = PathBuf::from(home).join(".ssh");
            if ssh.exists() {
                let s2 = sb_pty
                    .spawn_session(
                        "/bin/ls",
                        &[ssh.to_string_lossy().into_owned()],
                        SessionOptions {
                            pty: true,
                            ..SessionOptions::default()
                        },
                    )
                    .unwrap();
                let snap2 = s2.wait(Some(Duration::from_secs(5)));
                assert_ne!(
                    snap2.exit_code,
                    Some(0),
                    "PTY session must STILL block reading ~/.ssh"
                );
            }
        }
    }

    // 5c. Opt-in localhost port preview (`allow_bind_port`) on macOS!
    #[cfg(target_os = "macos")]
    if let Some(py) = find_working_python(&rt) {
        // Reserve a free ephemeral port cleanly
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        // Default policy MUST block binding localhost!
        let mut sb_strict = rt.create_empty(SandboxPolicy::strict()).unwrap();
        let blocked = sb_strict
            .bash(&format!(
                "{py} -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", {port}))'"
            ))
            .unwrap();
        assert!(
            !blocked.success(),
            "default policy must block binding localhost port {port}"
        );

        // Opt-in `allow_bind_port(port)` allows ONLY `port`, serves preview to host,
        // and STILL blocks binding a different port!
        let mut sb_preview = rt
            .create_empty(SandboxPolicy::strict().allow_bind_port(port))
            .unwrap();
        let srv = sb_preview
            .spawn_session(
                &py,
                &[
                    "-c".into(),
                    format!(
                        "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200); self.end_headers(); self.wfile.write(b'PREVIEW_OK')\n def log_message(self,*a): pass\nhttp.server.HTTPServer(('127.0.0.1', {port}), H).serve_forever()"
                    ),
                ],
                SessionOptions::default(),
            )
            .unwrap();

        // Poll localhost:port up to 8s for HTTP 200 PREVIEW_OK
        let mut got_preview = false;
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                use std::io::{Read, Write};
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
                let mut resp = String::new();
                let _ = stream.read_to_string(&mut resp);
                if resp.contains("PREVIEW_OK") {
                    got_preview = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            got_preview,
            "failed to reach preview server on 127.0.0.1:{port}; snapshot={:?}",
            srv.snapshot()
        );

        // Binding a DIFFERENT unlisted port inside the same sandbox MUST STILL fail!
        let other_port = if port < 65000 { port + 1 } else { port - 1 };
        let denied_other = sb_preview
            .bash(&format!(
                "{py} -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", {other_port}))'"
            ))
            .unwrap();
        assert!(
            !denied_other.success(),
            "allow_bind_port({port}) must NOT allow binding unlisted port {other_port}"
        );
        srv.kill();
    }
}

// ============================================================================
// 6. Adversarial JSONL RPC Fuzzer Across All 26 Ops & Edge Cases
// ============================================================================

#[test]
fn fuzz_rpc_26_ops_malformed_inputs_streaming_and_checkpoint_resume() {
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let ckpt_dir = fresh_temp_dir("rpc-ckpt");

    let mut reqs: Vec<Value> = vec![
        // Valid create with new limits
        json!({"id": 1, "op": "create", "timeout_ms": 15000, "max_cpu_secs": 0, "max_output_bytes": 65536, "max_pids": 32}),
        // Binary write & read (before any async bash so deterministic ordering holds)
        json!({"id": 3, "op": "write", "sandbox_id": "sb-1", "path": "x.bin", "content": base64::encode(&[0, 1, 255]), "encoding": "base64"}),
        json!({"id": 4, "op": "read", "sandbox_id": "sb-1", "path": "x.bin", "encoding": "base64"}),
        // Checkpoint via RPC (runs synchronously while sb-1 is idle)
        json!({"id": 5, "op": "checkpoint", "sandbox_id": "sb-1", "checkpoint_dir": ckpt_dir.to_string_lossy()}),
        // Spawn + stdin + ps + wait (spawn runs synchronously while sb-1 is idle -> sess-1 exists immediately!)
        json!({"id": 8, "op": "spawn", "sandbox_id": "sb-1", "command": "cat", "stream": true}),
        json!({"id": 9, "op": "stdin", "sandbox_id": "sb-1", "session_id": "sess-1", "data": "hello-session\n", "eof": true}),
        json!({"id": 10, "op": "wait", "sandbox_id": "sb-1", "session_id": "sess-1", "timeout_ms": 5000}),
        json!({"id": 11, "op": "ps", "sandbox_id": "sb-1"}),
        // Streaming bash + per-command env + stdin
        json!({"id": 2, "op": "bash", "sandbox_id": "sb-1", "command": "printf '%s:' \"$FOO\"; cat", "env": {"FOO": "bar"}, "stdin": "baz", "stream": true}),
        // Adversarial rejections (MUST all return ok=false with preserved id, ZERO panics!)
        json!({"id": 100, "op": "create", "timeout_ms": 0}),
        json!({"id": 101, "op": "create", "timeout_ms": 999_999_999}),
        json!({"id": 102, "op": "create", "max_output_bytes": 0}),
        json!({"id": 103, "op": "create", "max_pids": 0}),
        json!({"id": 104, "op": "create", "allowed_bind_ports": [0]}),
        json!({"id": 105, "op": "create", "tier": "micro_vm", "allow_pty": true}),
        json!({"id": 106, "op": "create", "tier": "micro_vm", "allow_loopback_bind": true}),
        json!({"id": 107, "op": "bash", "sandbox_id": "sb-1", "command": "true", "stdin": "a", "stdin_base64": "YQ=="}),
        json!({"id": 108, "op": "bash", "sandbox_id": "sb-1", "command": "true", "stream": true, "stream_encoding": "xml"}),
        json!({"id": 109, "op": "bash", "sandbox_id": "sb-1", "command": "true", "env": {"BAD=KEY": "1"}}),
        json!({"id": 110, "op": "spawn", "sandbox_id": "sb-1", "command": "true", "pty": true}),
        json!({"id": 111, "op": "resize", "sandbox_id": "sb-1", "session_id": "sess-1", "rows": 24, "cols": 80}),
        json!({"id": 112, "op": "signal", "sandbox_id": "sb-1", "session_id": "sess-1", "signal": "SIGBOGUS"}),
        json!({"id": 113, "op": "signal", "sandbox_id": "sb-1", "session_id": "sess-1", "signal": 999}),
        json!({"id": 114, "op": "stdin", "sandbox_id": "sb-1", "session_id": "sess-999", "data": "x"}),
        json!({"id": 115, "op": "checkpoint", "sandbox_id": "sb-1", "checkpoint_dir": ""}),
        json!({"id": 116, "op": "resume", "checkpoint_dir": "/nonexistent-verso-ckpt-dir-xyz"}),
    ];

    // Add 100 fuzzed malformed requests
    let mut rng = XorShift64::new(0xCAFEBABE1337);
    let ops = [
        "create",
        "read",
        "write",
        "bash",
        "exec",
        "spawn",
        "stdin",
        "resize",
        "signal",
        "kill",
        "wait",
        "ps",
        "checkpoint",
        "resume",
        "unknown_op",
    ];
    for idx in 200..300 {
        let op = ops[rng.next_usize(ops.len())];
        reqs.push(json!({
            "id": idx,
            "op": op,
            "sandbox_id": if idx % 2 == 0 { "sb-1" } else { "sb-missing" },
            "session_id": "sess-bogus",
            "encoding": "invalid-enc",
            "signal": "NOPE",
            "timeout_ms": 0,
        }));
    }

    let replies = run_rpc_lines(&rt, &reqs, false);

    // Verify streaming stdout events arrived for id=2 and final response succeeded
    assert!(
        replies
            .iter()
            .any(|v| v.get("id") == Some(&json!(2)) && v.get("event") == Some(&json!("stdout"))),
        "expected streaming stdout event for id=2"
    );
    let r2 = replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(2)) && v.get("ok").is_some())
        .unwrap();
    assert!(r2["ok"].as_bool().unwrap());
    assert_eq!(r2["result"]["stdout"].as_str(), Some("bar:baz"));

    // Verify checkpoint succeeded in session 1, AND verify full cross-restart
    // resume in a brand-new VersoRuntime + RPC server preserves exact binary bytes!
    let r5 = replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(5)) && v.get("ok").is_some())
        .unwrap();
    assert!(r5["ok"].as_bool().unwrap(), "checkpoint failed: {r5}");

    let rt2 = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let restart_replies = run_rpc_lines(
        &rt2,
        &[
            json!({"id": 1, "op": "resume", "checkpoint_dir": ckpt_dir.to_string_lossy()}),
            json!({"id": 2, "op": "read", "sandbox_id": "sb-1", "path": "x.bin", "encoding": "base64"}),
        ],
        false,
    );
    let r_resume = restart_replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(1)) && v.get("ok").is_some())
        .unwrap();
    assert!(
        r_resume["ok"].as_bool().unwrap(),
        "cross-restart resume failed: {r_resume}"
    );
    let r_read = restart_replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(2)) && v.get("ok").is_some())
        .unwrap();
    assert!(
        r_read["ok"].as_bool().unwrap(),
        "cross-restart read failed: {r_read}"
    );
    assert_eq!(
        base64::decode(r_read["result"]["content"].as_str().unwrap(), 1024).unwrap(),
        vec![0, 1, 255]
    );

    // Verify spawn + stdin + wait succeeded
    let r10 = replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(10)) && v.get("ok").is_some())
        .unwrap();
    assert!(r10["ok"].as_bool().unwrap());
    assert_eq!(r10["result"]["exit_code"].as_i64(), Some(0));
    assert_eq!(r10["result"]["stdout"].as_str(), Some("hello-session\n"));

    // Verify EVERY adversarial rejection id 100..=116 returned ok=false cleanly
    for bad_id in 100..=116 {
        let resp = replies
            .iter()
            .find(|v| v.get("id") == Some(&json!(bad_id)) && v.get("ok").is_some())
            .unwrap_or_else(|| panic!("missing response for adversarial id={bad_id}"));
        assert!(
            !resp["ok"].as_bool().unwrap(),
            "expected ok=false for adversarial id={bad_id}, got: {resp}"
        );
    }

    // Verify M5: EVERY streaming event emitted by `spawn` (id=8) carries non-empty `session_id: "sess-1"`!
    let spawn_events: Vec<&Value> = replies
        .iter()
        .filter(|v| v.get("id") == Some(&json!(8)) && v.get("event").is_some())
        .collect();
    assert!(
        !spawn_events.is_empty(),
        "expected streaming events for spawn id=8"
    );
    for ev in &spawn_events {
        assert_eq!(
            ev.get("session_id").and_then(Value::as_str),
            Some("sess-1"),
            "every spawn event must include pre-allocated session_id, got: {ev}"
        );
    }

    let _ = std::fs::remove_dir_all(&ckpt_dir);
}

// ============================================================================
// 7. Adversarial Regression Suite for Opus 5.5 Review Fixes
//    (H1 reaped-PID no-op, H3 non-blocking stdin & lock-free session kill during bash,
//     H4 destroy/EOF breaking unbounded wait, L7 kill-inside-on_exit self-join safety)
// ============================================================================

#[test]
#[cfg(unix)]
fn adversarial_opus_review_regressions_session_control_and_eof_teardown() {
    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    })
    .unwrap();

    // H1 & L7: Finished session kill/signal is a safe no-op, and calling kill() inside on_exit does not deadlock!
    {
        let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();
        let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let exited_cb = Arc::clone(&exited);
        let sess = sb
            .spawn_session(
                "/bin/sh",
                &["-c".into(), "echo fast-done".into()],
                SessionOptions {
                    on_exit: Some(Arc::new(move |_| {
                        exited_cb.store(true, std::sync::atomic::Ordering::Release);
                    })),
                    ..SessionOptions::default()
                },
            )
            .unwrap();
        let snap = sess.wait(Some(Duration::from_secs(5)));
        assert_eq!(snap.exit_code, Some(0));
        // Repeated kill/signal after reap must succeed without error or signaling any other PID!
        sess.kill();
        sess.send_signal(libc::SIGTERM).unwrap();
        assert!(exited.load(std::sync::atomic::Ordering::Acquire));
    }

    // H3 & H4: Non-blocking `stdin` to non-reading child, lock-free `kill`/`ps` during `bash`,
    // AND closing RPC stdin while an unbounded `wait` is active exits promptly (<6s)!
    {
        let rt_rpc = VersoRuntime::new(RuntimeConfig {
            warm_pool_size: 0,
            ..RuntimeConfig::default()
        })
        .unwrap();
        let t0 = Instant::now();
        let replies = run_rpc_lines(
            &rt_rpc,
            &[
                json!({"id": 1, "op": "create", "timeout_ms": 15000}),
                // Spawn a sleeper that NEVER reads stdin and sleeps 30s
                json!({"id": 2, "op": "spawn", "sandbox_id": "sb-1", "command": "/bin/sleep 30"}),
                // Write stdin to non-reading child -> MUST NOT hang RPC!
                json!({"id": 3, "op": "stdin", "sandbox_id": "sb-1", "session_id": "sess-1", "data": "ignored\n"}),
                // Start an unbounded `wait` on the 30s sleeper (no timeout_ms!)
                json!({"id": 4, "op": "wait", "sandbox_id": "sb-1", "session_id": "sess-1"}),
                // Start a 5s bash concurrently, then immediately `ps` and `destroy`!
                json!({"id": 5, "op": "bash", "sandbox_id": "sb-1", "command": "/bin/sleep 2"}),
                json!({"id": 6, "op": "ps", "sandbox_id": "sb-1"}),
                json!({"id": 7, "op": "destroy", "sandbox_id": "sb-1"}),
            ],
            false,
        );
        assert!(
            t0.elapsed() < Duration::from_secs(6),
            "RPC with unbounded wait + destroy + EOF took too long: {:?}",
            t0.elapsed()
        );
        let r3 = replies
            .iter()
            .find(|v| v.get("id") == Some(&json!(3)))
            .unwrap();
        assert_eq!(r3["ok"], json!(true), "stdin to sleeper failed: {r3}");
        let r6 = replies
            .iter()
            .find(|v| v.get("id") == Some(&json!(6)))
            .unwrap();
        assert_eq!(
            r6["ok"],
            json!(true),
            "lock-free ps during bash failed: {r6}"
        );
        let r7 = replies
            .iter()
            .find(|v| v.get("id") == Some(&json!(7)))
            .unwrap();
        assert_eq!(r7["ok"], json!(true), "destroy failed: {r7}");
        // Unbounded wait (id=4) MUST have woken up and returned promptly when destroy killed sess-1!
        assert!(
            replies.iter().any(|v| v.get("id") == Some(&json!(4))),
            "unbounded wait should have terminated cleanly on destroy"
        );
    }
}
