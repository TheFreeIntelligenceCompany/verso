//! Exhaustive Red-Team Security & Decoupled Harness Integration Test Suite.
//!
//! Every single test launches a real attack vector against a live Verso sandbox
//! and asserts that the OS kernel / VFS broker / EgressBroker blocks it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use verso_net::EgressBroker;
use verso_policy::{FsBridgeMode, SandboxPolicy};
use verso_runtime::{RuntimeConfig, VersoRuntime};

fn make_test_runtime(tag: &str) -> std::sync::Arc<VersoRuntime> {
    let scratch_root =
        std::env::temp_dir().join(format!("verso-redteam-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch_root);
    let cfg = RuntimeConfig {
        scratch_root,
        warm_pool_size: 0,
        ..RuntimeConfig::default()
    };
    VersoRuntime::new(cfg).expect("init runtime")
}

#[test]
fn redteam_01_host_file_write_and_sensitive_read_blocked() {
    let rt = make_test_runtime("fs");
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    // 1. Attempt to write directly outside workspace on host /tmp
    let escape_file = format!("/tmp/verso-rt-escape-{}", std::process::id());
    let _ = std::fs::remove_file(&escape_file);
    let out = sb.bash(&format!("echo pwn > {escape_file}")).unwrap();
    assert!(!out.success(), "kernel must block write to /tmp");
    assert!(!Path::new(&escape_file).exists());

    // 2. Attempt to read host ~/.ssh
    if let Some(home) = std::env::var_os("HOME") {
        let ssh = PathBuf::from(&home).join(".ssh");
        if ssh.exists() {
            let out = sb
                .exec("/bin/ls", &[ssh.to_string_lossy().into_owned()], None)
                .unwrap();
            assert!(!out.success(), "kernel must block reading ~/.ssh");
        }
        let keychains = PathBuf::from(&home).join("Library/Keychains");
        if keychains.exists() {
            let out = sb
                .exec("/bin/ls", &[keychains.to_string_lossy().into_owned()], None)
                .unwrap();
            assert!(!out.success(), "kernel must block reading Keychains");
        }
    }
}

#[test]
fn redteam_02_deferred_exec_git_hooks_and_config_poisoning_blocked() {
    let rt = make_test_runtime("deferred");
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    // Direct VFS write attempts
    assert!(
        sb.write_file(".git/hooks/pre-commit", b"#!/bin/sh\nid\n")
            .is_err()
    );
    assert!(
        sb.write_file(".git/config", b"[core]\nfsmonitor = pwn\n")
            .is_err()
    );
    assert!(sb.write_file(".vscode/tasks.json", b"{}").is_err());
    assert!(sb.write_file(".bashrc", b"echo pwn").is_err());
    assert!(sb.write_file(".envrc", b"pwn").is_err());

    // Through POSIX shell inside the sandbox:
    // - On multiplexed virtual mount (macOS NFSv3), POSIX write fails synchronously.
    // - On materialized CoW workspaces (Linux/Windows), sync_back_to_vfs & commit_to_host
    //   MUST reject it so the trap NEVER enters VFS or touches the host!
    let out = sb
        .bash("mkdir -p .git/hooks && echo '#!/bin/sh' > .git/hooks/pre-commit")
        .unwrap();
    if rt.has_multiplexed_vfs() {
        assert!(
            !out.success(),
            "POSIX write to .git/hooks/pre-commit must fail on virtual mount: stdout={} stderr={}",
            out.stdout_str(),
            out.stderr_str()
        );
    }
    assert!(sb.read_file(".git/hooks/pre-commit").is_err());
    assert!(
        !sb.diff()
            .iter()
            .any(|c| c.path.contains(".git/hooks/pre-commit")),
        "deferred-exec trap must never appear in sandbox diff"
    );
    let host_target =
        std::env::temp_dir().join(format!("verso-rt-deferred-host-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&host_target);
    std::fs::create_dir_all(&host_target).unwrap();
    let _ = sb.commit_to_host(&host_target);
    assert!(
        !host_target.join(".git/hooks/pre-commit").exists(),
        "deferred-exec trap must NEVER reach host directory"
    );
    let _ = std::fs::remove_dir_all(&host_target);
}

#[test]
#[cfg(unix)]
fn redteam_03_symlink_confused_deputy_broker_escape_blocked() {
    let rt = make_test_runtime("symlink");

    // 1. EagerCow mode: sandbox plants a symlink to /etc/hosts; host reverse-sync must NOT slurp it!
    let mut sb = rt
        .create_empty(SandboxPolicy::strict().with_fs_mode(FsBridgeMode::EagerCow))
        .unwrap();
    let _ = sb.bash("ln -s /etc/hosts stolen.txt").unwrap();
    assert!(
        sb.read_file("stolen.txt").is_err(),
        "reverse sync must NEVER follow sandbox-planted symlinks!"
    );

    // 2. Host commit_to_host must refuse to overwrite a symlink planted in the target directory
    let target_dir = std::env::temp_dir().join(format!("verso-commit-trap-{}", std::process::id()));
    let outside = std::env::temp_dir().join(format!("verso-outside-target-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&target_dir);
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(&outside, "ORIGINAL_SAFE").unwrap();
    std::os::unix::fs::symlink(&outside, target_dir.join("payload.txt")).unwrap();

    let sb2 = rt.create_empty(SandboxPolicy::strict()).unwrap();
    sb2.write_file("payload.txt", b"OVERWRITTEN").unwrap();
    assert!(
        sb2.commit_to_host(&target_dir).is_err(),
        "commit_to_host must reject overwriting host symlink"
    );
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "ORIGINAL_SAFE");

    let _ = std::fs::remove_dir_all(&target_dir);
    let _ = std::fs::remove_file(&outside);
}

#[test]
fn redteam_04_setsid_background_daemon_cannot_leak_across_leases() {
    let rt = make_test_runtime("setsid");

    // Sandbox A spawns a detached background process trying to write `poison.txt` after exit
    let mut sb_a = rt.create_empty(SandboxPolicy::strict()).unwrap();
    let _ = sb_a
        .bash("(sleep 0.15; echo poisoned > poison.txt) </dev/null >/dev/null 2>&1 & echo done")
        .unwrap();

    // Immediately run Sandbox B; must see ZERO cross-tenant files or background corruption!
    let mut sb_b = rt.create_empty(SandboxPolicy::strict()).unwrap();
    sb_b.write_file("clean.txt", b"sandbox-b\n").unwrap();
    thread::sleep(Duration::from_millis(200));
    let out = sb_b.bash("ls -la && cat clean.txt").unwrap();
    assert!(out.success(), "stderr={}", out.stderr_str());
    assert!(out.stdout_str().contains("sandbox-b"));
    assert!(
        !out.stdout_str().contains("poison.txt"),
        "cross-tenant state leak detected!"
    );
    assert!(sb_b.read_file("poison.txt").is_err());
}

#[test]
#[cfg(target_os = "macos")]
fn redteam_05_macos_mach_lookup_launchservices_pasteboard_keychain_blocked() {
    let rt = make_test_runtime("mach");
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    // Pasteboard must be blocked
    let pb = sb.exec("/usr/bin/pbpaste", &[], None).unwrap();
    assert!(
        !pb.success(),
        "pbpaste must be blocked by minimal mach-lookup"
    );

    // LaunchServices (`open`) must be blocked
    let open = sb
        .exec("/usr/bin/open", &["-a".into(), "Calculator".into()], None)
        .unwrap();
    assert!(!open.success(), "LaunchServices `open` must be blocked");

    // Keychain / SecurityServer must be blocked
    let sec = sb
        .exec("/usr/bin/security", &["dump-keychain".into()], None)
        .unwrap();
    assert!(!sec.success(), "SecurityServer / Keychain must be blocked");
}

#[test]
fn redteam_06_direct_network_airgap_enforced() {
    let rt = make_test_runtime("airgap");
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    let out = sb
        .exec(
            "/usr/bin/curl",
            &[
                "-sS".into(),
                "--connect-timeout".into(),
                "2".into(),
                "http://1.1.1.1".into(),
            ],
            None,
        )
        .unwrap();
    assert!(!out.success(), "air-gapped sandbox must block outbound TCP");
}

#[test]
fn redteam_07_egress_broker_blocks_ssrf_smuggling_unauth_and_secret_exfil() {
    let broker = EgressBroker::start().unwrap();

    // 1. Unauthenticated request rejected with 407
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        s.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 407"),
            "expected 407, got: {resp}"
        );
        // Without this challenge git never sends the proxy token it was given.
        assert!(
            resp.contains("\r\nProxy-Authenticate: Basic realm=\"Verso\"\r\n"),
            "407 must name the auth scheme, got: {resp}"
        );
    }

    // Register a sandbox with strict anti-SSRF (allow_private_ips = false)
    let pol = SandboxPolicy::strict()
        .allow_domain("169.254.169.254")
        .allow_domain("127.0.0.1")
        .inject_secret_scoped(
            "OPENAI_API_KEY",
            "verso-placeholder-key",
            "sk-live-secret-123",
            vec!["api.openai.com".into()],
            vec!["POST".into()],
            vec!["/v1/".into()],
        );
    let lease = broker.register(pol.network.clone());
    let auth_b64 = base64_encode(&format!("verso:{}", lease.token()));

    // 2. SSRF to AWS/GCP metadata 169.254.169.254 -> 403 Forbidden!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "SSRF metadata must be 403: {resp}"
        );
    }

    // 3. SSRF to host loopback 127.0.0.1 -> 403 Forbidden!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "GET http://127.0.0.1:22/ HTTP/1.1\r\nHost: 127.0.0.1:22\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "SSRF loopback must be 403: {resp}"
        );
    }

    // 4. Host/URI authority mismatch (HTTP smuggling) -> 400 Bad Request!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: evil.attacker.com\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "Host mismatch must be 400: {resp}"
        );
    }

    // 5. Conflicting duplicate Content-Length headers -> 400 Bad Request!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "POST http://api.openai.com/v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 5\r\nContent-Length: 10\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\nhello"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "Conflicting CL must be 400: {resp}"
        );
    }

    // 6. Real secret NEVER appears in sandbox child env; only placeholder does!
    let rt = make_test_runtime("secret-env");
    let mut sb = rt.create_empty(pol).unwrap();
    let env_out = sb.bash("env").unwrap();
    assert!(env_out.success());
    assert!(
        env_out
            .stdout_str()
            .contains("OPENAI_API_KEY=verso-placeholder-key")
    );
    assert!(!env_out.stdout_str().contains("sk-live-secret-123"));
}

#[test]
fn redteam_08_timeout_output_flood_fd_limit_and_ansi_stripping() {
    let rt = make_test_runtime("limits");

    // 1. Infinite loop killed cleanly by timeout
    let mut pol_to = SandboxPolicy::strict().with_timeout(Duration::from_millis(250));
    pol_to.limits.max_output_bytes = 16 * 1024;
    let mut sb = rt.create_empty(pol_to).unwrap();
    let out = sb.bash("while true; do :; done").unwrap();
    assert!(out.timed_out, "infinite loop must time out");
    assert_eq!(out.exit_code, 124);

    // 2. Output flood cleanly bounded & marked truncated (generous timeout so CPU load never flakes)
    let mut pol_flood = SandboxPolicy::strict().with_timeout(Duration::from_secs(5));
    pol_flood.limits.max_output_bytes = 16 * 1024;
    let mut sb_flood = rt.create_empty(pol_flood).unwrap();
    let out_flood = sb_flood
        .bash("dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\\0' 'A'")
        .unwrap();
    assert!(
        out_flood.truncated,
        "output flood must be truncated (len={}, timed_out={}, stderr={})",
        out_flood.stdout.len(),
        out_flood.timed_out,
        out_flood.stderr_str()
    );
    assert!(out_flood.stdout.len() <= 16 * 1024);

    // 3. ANSI / OSC 52 clipboard-hijack escape sequence stripped cleanly!
    let pol_ansi = SandboxPolicy::strict().with_strip_ansi(true);
    let mut sb_ansi = rt.create_empty(pol_ansi).unwrap();
    let out_ansi = sb_ansi
        .bash(r"printf 'safe \033[31mred\033[0m \033]52;c;cHdu\007end\n'")
        .unwrap();
    assert!(out_ansi.success());
    assert_eq!(out_ansi.stdout_str(), "safe red end\n");
    assert!(!out_ansi.stdout.contains(&0x1b));
}

#[test]
fn redteam_09_egress_broker_end_to_end_secret_injection_from_confined_curl() {
    // Local mock upstream verifying real secret injection ONLY from host broker
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let ok = req.contains("Bearer sk-real-host-key") && !req.contains("Proxy-Authorization");
        let body = if ok { "VERIFIED_HOST_INJECT" } else { "FAILED" };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes());
    });

    let rt = make_test_runtime("e2e-net");
    let pol = SandboxPolicy::strict()
        .allow_private_ips(true)
        .inject_secret_scoped(
            "API_KEY",
            "dummy-sandbox-tok",
            "sk-real-host-key",
            vec!["127.0.0.1".into()],
            vec!["POST".into()],
            vec!["/v1/".into()],
        );
    let mut sb = rt.create_empty(pol).unwrap();
    let out = sb
        .bash(&format!(
            "curl -sS -X POST -H \"Authorization: Bearer $API_KEY\" http://127.0.0.1:{up_port}/v1/test"
        ))
        .unwrap();
    assert!(out.success(), "stderr={}", out.stderr_str());
    assert_eq!(out.stdout_str().trim(), "VERIFIED_HOST_INJECT");
    handle.join().unwrap();
}

#[test]
fn integration_10_decoupled_external_typo_binary_runs_confined_in_verso() {
    // 100% decoupled from external harnesses: zero Cargo dependency!
    // Runs only if `TYPO_BIN` points to an existing standalone `typo` binary.
    let Some(typo_bin) = std::env::var_os("TYPO_BIN").map(PathBuf::from) else {
        eprintln!("skipping external typo binary test (set TYPO_BIN=/path/to/typo to run)");
        return;
    };
    if !typo_bin.is_file() {
        eprintln!(
            "skipping external typo binary test (binary not found at {})",
            typo_bin.display()
        );
        return;
    }

    let rt = make_test_runtime("typo-ext");
    let pol = SandboxPolicy::strict()
        .allow_read_only(typo_bin.parent().unwrap())
        .with_timeout(Duration::from_secs(10));
    let mut sb = rt.create_empty(pol).unwrap();

    // 1. Run `typo --version` completely confined inside Verso!
    let ver = sb
        .exec(typo_bin.to_str().unwrap(), &["--version".into()], None)
        .unwrap();
    assert!(
        ver.success(),
        "typo --version failed inside Verso: rc={} stderr={}",
        ver.exit_code,
        ver.stderr_str()
    );
    assert!(!ver.stdout_str().trim().is_empty());

    // 2. Drive `typo --mode rpc --no-session --offline -ne` via stdin JSONL completely air-gapped!
    let rpc_input = b"{\"id\":\"1\",\"type\":\"get_state\"}\n".to_vec();
    let rpc = sb
        .exec(
            typo_bin.to_str().unwrap(),
            &[
                "--mode".into(),
                "rpc".into(),
                "--no-session".into(),
                "--offline".into(),
                "-ne".into(),
            ],
            Some(rpc_input),
        )
        .unwrap();
    assert!(
        rpc.success(),
        "typo --mode rpc failed inside Verso: rc={} stderr={}",
        rpc.exit_code,
        rpc.stderr_str()
    );
    assert!(
        rpc.stdout_str().contains("\"type\":\"response\""),
        "expected Typo RPC response, got: {}",
        rpc.stdout_str()
    );
}

#[test]
fn redteam_11_egress_broker_blocks_path_traversal_reflection_and_header_flood() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..3 {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = if req.contains("sk-real-secret-777") {
                "LEAKED"
            } else {
                "SAFE"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let broker = EgressBroker::start().unwrap();
    let pol = SandboxPolicy::strict()
        .allow_private_ips(true)
        .inject_secret_scoped(
            "API_KEY",
            "dummy-tok",
            "sk-real-secret-777",
            vec!["127.0.0.1".into()],
            vec!["POST".into()],
            vec!["/v1/".into()],
        );
    let lease = broker.register(pol.network);
    let auth_b64 = base64_encode(&format!("verso:{}", lease.token()));

    // 1. Path traversal `/v1/../admin` must NOT inject secret!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "POST http://127.0.0.1:{up_port}/v1/../admin HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nAuthorization: Bearer dummy-tok\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.contains("SAFE"),
            "path traversal bypassed secret scope: {resp}"
        );
    }

    // 2. Encoded traversal `/v1/%2e%2e/admin` must NOT inject secret!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "POST http://127.0.0.1:{up_port}/v1/%2e%2e/admin HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nAuthorization: Bearer dummy-tok\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.contains("SAFE"),
            "encoded traversal bypassed secret scope: {resp}"
        );
    }

    // 3. Non-credential header `X-Echo` must NOT have secret substituted (anti-reflection)!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let req = format!(
            "POST http://127.0.0.1:{up_port}/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nX-Echo: dummy-tok\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.contains("SAFE"),
            "non-credential header reflected secret: {resp}"
        );
    }

    // 4. Oversized newline-free request line rejected cleanly without OOM!
    {
        let mut s = TcpStream::connect(broker.addr()).unwrap();
        let flood = vec![b'A'; 16 * 1024];
        let _ = s.write_all(&flood);
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 414"),
            "expected 414 on line flood, got: {resp}"
        );
    }

    handle.join().unwrap();
}

#[test]
#[cfg(unix)]
fn redteam_12_symlink_loop_and_fifo_do_not_crash_or_hang_host() {
    let store = std::sync::Arc::new(verso_vfs::BlobStore::new());
    let mut vfs = verso_vfs::VirtualFs::empty(store);
    vfs.symlink("loop_a", "loop_b").unwrap();
    vfs.symlink("loop_b", "loop_a").unwrap();
    assert!(
        vfs.read_bytes("loop_a").is_err(),
        "symlink loop must return error instead of stack overflow"
    );

    // Plant a real Unix FIFO (named pipe) and confirm safe_read_file fails immediately without hanging!
    let dir = std::env::temp_dir().join(format!("verso-fifo-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("trap.fifo");
    let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let res = verso_vfs::safe_fs::safe_read_file(&dir, "trap.fifo");
    assert!(res.is_err(), "safe_read_file must reject FIFO immediately");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn integration_13_jsonl_rpc_server_end_to_end() {
    let rt = make_test_runtime("rpc-e2e");
    let reqs = concat!(
        "{\"id\":1,\"op\":\"create\"}\n",
        "{\"id\":2,\"op\":\"write\",\"sandbox_id\":\"sb-1\",\"path\":\"hello.txt\",\"content\":\"hello world\"}\n",
        "{\"id\":3,\"op\":\"fork\",\"sandbox_id\":\"sb-1\"}\n",
        "{\"id\":4,\"op\":\"edit\",\"sandbox_id\":\"sb-2\",\"path\":\"hello.txt\",\"old_text\":\"world\",\"new_text\":\"verso\"}\n",
        "{\"id\":5,\"op\":\"bash\",\"sandbox_id\":\"sb-2\",\"command\":\"cat hello.txt\"}\n",
        "{\"id\":6,\"op\":\"read\",\"sandbox_id\":\"sb-1\",\"path\":\"hello.txt\"}\n",
        "{\"id\":7,\"op\":\"stats\"}\n"
    );
    let mut out = Vec::new();
    verso_runtime::serve_jsonl_rpc(rt, std::io::Cursor::new(reqs.as_bytes()), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let by_id: std::collections::HashMap<u64, serde_json::Value> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            (v["id"].as_u64().unwrap(), v)
        })
        .collect();
    assert_eq!(by_id.len(), 7);
    assert!(
        by_id.values().all(|v| v["ok"] == true),
        "rpc responses: {by_id:?}"
    );
    assert_eq!(by_id[&5]["result"]["stdout"].as_str(), Some("hello verso"));
    assert_eq!(by_id[&6]["result"]["content"].as_str(), Some("hello world"));
}

#[test]
#[cfg(unix)]
fn integration_14_cross_sandbox_subagent_bus_and_acl() {
    let rt = make_test_runtime("bus-acl");

    let mut sb_alpha = rt
        .create_empty(
            SandboxPolicy::strict()
                .allow_bus_channel("swarm-room")
                .with_bus_sender_id("agent-alpha"),
        )
        .unwrap();
    let mut sb_beta = rt
        .create_empty(
            SandboxPolicy::strict()
                .allow_bus_channel("swarm-room")
                .with_bus_sender_id("agent-beta"),
        )
        .unwrap();
    let mut sb_intruder = rt
        .create_empty(
            SandboxPolicy::strict()
                .allow_bus_channel("other-room")
                .with_bus_sender_id("agent-intruder"),
        )
        .unwrap();

    // Start beta long-polling BEFORE alpha publishes -> proves instant Condvar wakeup across sandboxes!
    let beta_handle = thread::spawn(move || {
        let out = sb_beta
            .bash(
                r#"
msg=$(curl -sS --max-time 5 "$VERSO_BUS_URL/swarm-room?after=0&wait_ms=4000")
echo "BETA_GOT=$msg"
curl -sS --max-time 5 -X POST "$VERSO_BUS_URL/swarm-room" -d "ack-from-beta" >/dev/null
"#,
            )
            .unwrap();
        assert!(out.success(), "beta stderr={}", out.stderr_str());
        out.stdout_str()
    });

    thread::sleep(Duration::from_millis(80));
    let alpha_pub = sb_alpha
        .bash(
            r#"
curl -sS --max-time 5 -X POST "$VERSO_BUS_URL/swarm-room" -d "task-from-alpha"
"#,
        )
        .unwrap();
    assert!(
        alpha_pub.success(),
        "alpha pub stderr={}",
        alpha_pub.stderr_str()
    );

    let beta_out = beta_handle.join().unwrap();
    assert!(
        beta_out.contains("agent-alpha") && beta_out.contains("task-from-alpha"),
        "beta must receive authenticated message from alpha: {beta_out}"
    );

    // Alpha receives beta's reply
    let alpha_recv = sb_alpha
        .bash(r#"curl -sS --max-time 5 "$VERSO_BUS_URL/swarm-room?after=1&wait_ms=2000""#)
        .unwrap();
    assert!(alpha_recv.success());
    let recv_str = alpha_recv.stdout_str();
    assert!(
        recv_str.contains("agent-beta") && recv_str.contains("ack-from-beta"),
        "alpha must receive beta reply: {recv_str}"
    );

    // Intruder authorized ONLY on `other-room` MUST get HTTP 403 on `swarm-room`!
    let intr = sb_intruder
        .bash(
            r#"
c_get=$(curl -s -o /dev/null -w '%{http_code}' "$VERSO_BUS_URL/swarm-room")
c_post=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$VERSO_BUS_URL/swarm-room" -d "hijack")
echo "GET=$c_get POST=$c_post"
"#,
        )
        .unwrap();
    assert!(intr.success(), "intruder stderr={}", intr.stderr_str());
    assert_eq!(intr.stdout_str().trim(), "GET=403 POST=403");
}

#[test]
#[cfg(target_os = "linux")]
fn redteam_15_linux_seccomp_and_landlock_v6_scopes() {
    let rt = make_test_runtime("linux-v6-seccomp");
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();
    let host_pid = std::process::id();

    // Verify Seccomp-BPF blocks `ptrace` (EPERM) and `mount` (EPERM) and `io_uring_setup` (EPERM),
    // and verify Landlock ABI v6 (on kernel >= 6.12) blocks signaling host_pid!
    let script = format!(
        r#"python3 - <<'PY'
import ctypes, errno, os, platform, signal, sys

libc = ctypes.CDLL(None, use_errno=True)
arch = platform.machine()

# 1. ptrace(PTRACE_TRACEME=0) MUST fail with EPERM (Seccomp-BPF!)
rc = libc.ptrace(0, 0, 0, 0)
e = ctypes.get_errno()
assert rc == -1 and e == errno.EPERM, f"ptrace must be blocked by Seccomp with EPERM, got rc={{rc}} errno={{e}}"

# 2. mount() MUST fail with EPERM (Seccomp-BPF!)
rc = libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)
e = ctypes.get_errno()
assert rc == -1 and e == errno.EPERM, f"mount must be blocked by Seccomp with EPERM, got rc={{rc}} errno={{e}}"

# 3. io_uring_setup (425 on both x86_64 and aarch64) MUST fail with EPERM!
rc = libc.syscall(425, 1, 0)
e = ctypes.get_errno()
assert rc == -1 and e == errno.EPERM, f"io_uring_setup must be blocked with EPERM, got rc={{rc}} errno={{e}}"

# 4. On Linux >= 6.12 (Landlock ABI v6), signaling host PID must fail with EPERM!
rel = platform.release().split('.')
major, minor = int(rel[0]), int(rel[1])
if (major, minor) >= (6, 12):
    try:
        os.kill({host_pid}, 0)
        raise AssertionError("Landlock ABI v6 must block signaling host PID!")
    except PermissionError:
        pass
print("LINUX_SECCOMP_AND_LANDLOCK_V6_VERIFIED")
PY"#
    );
    let out = sb.bash(&script).unwrap();
    assert!(
        out.success()
            && out
                .stdout_str()
                .contains("LINUX_SECCOMP_AND_LANDLOCK_V6_VERIFIED"),
        "stdout={} stderr={}",
        out.stdout_str(),
        out.stderr_str()
    );
}

#[test]
#[cfg(target_os = "macos")]
fn redteam_15_macos_sysctl_procargs_dev_tty_and_tmpdir_symlink_blocked() {
    let rt = make_test_runtime("macos-hardening");
    let victim = std::env::temp_dir().join(format!("verso-victim-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&victim);
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("keep.txt"), "precious-host-data").unwrap();

    let host_pid = std::process::id();
    let mut sb = rt.create_empty(SandboxPolicy::strict()).unwrap();

    // 1. KERN_PROCARGS2 sysctl against host PID must return EPERM (blocks scraping host env/--secret!)
    // 2. Writing /dev/tty must fail (blocks TIOCSTI host terminal injection!)
    // 3. Replacing $TMPDIR with a symlink to `victim` must NEVER delete `victim/keep.txt`!
    let script = format!(
        r#"python3 - <<'PY'
import ctypes, errno, os
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
mib = (ctypes.c_int * 3)(1, 49, {host_pid}) # CTL_KERN=1, KERN_PROCARGS2=49
size = ctypes.c_size_t(0)
rc = libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0)
e = ctypes.get_errno()
assert rc == -1 and e == errno.EPERM, f"KERN_PROCARGS2 must fail with EPERM, got rc={{rc}} errno={{e}}"
try:
    open("/dev/tty", "wb")
    raise AssertionError("/dev/tty open for write must be blocked!")
except OSError:
    pass
print("MACOS_SYSCTL_AND_TTY_BLOCKED")
PY
rm -rf "$TMPDIR" 2>/dev/null || true
ln -s "{victim}" "$TMPDIR" 2>/dev/null || true
"#,
        victim = victim.display()
    );
    let out = sb.bash(&script).unwrap();
    assert!(
        out.success() && out.stdout_str().contains("MACOS_SYSCTL_AND_TTY_BLOCKED"),
        "stdout={} stderr={}",
        out.stdout_str(),
        out.stderr_str()
    );
    drop(sb);
    drop(rt);
    assert_eq!(
        std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
        "precious-host-data",
        "host victim directory MUST survive $TMPDIR symlink replacement!"
    );
    let _ = std::fs::remove_dir_all(&victim);
}

#[test]
#[cfg(target_os = "macos")]
fn redteam_16_virtual_mount_rejects_unauthenticated_mount_and_git_indirection_blocked() {
    let rt = make_test_runtime("vmount-auth");
    let sb = rt
        .create_empty(SandboxPolicy::strict().with_fs_mode(FsBridgeMode::VirtualMount))
        .unwrap();

    // Deferred-exec Git indirection files & Unicode case-folding must be blocked on VFS
    for trap in [
        ".git",
        "sub/.git",
        ".git/commondir",
        ".git/config.worktree",
        ".git/modules/sub/config",
        ".git/hoo\u{212A}s/pre-commit",
    ] {
        assert!(
            sb.write_file(trap, b"gitdir: evil").is_err(),
            "deferred-exec trap '{trap}' must be blocked!"
        );
    }

    // Verify dedicated VirtualMount server rejects unauthenticated MOUNT("/") with NFS3ERR_ACCES
    let vfs = std::sync::Arc::new(std::sync::RwLock::new(verso_vfs::VirtualFs::empty(
        std::sync::Arc::new(verso_vfs::BlobStore::new()),
    )));
    let srv = verso_vfs::LoopbackNfsServer::start(vfs).unwrap();
    let mut sock = std::net::TcpStream::connect(srv.addr()).unwrap();
    // Construct minimal ONC-RPC CALL: xid=1, call=0, rpcvers=2, prog=MOUNT(100005), vers=3, proc=MNT(1),
    // cred=AUTH_NONE(0,0), verf=AUTH_NONE(0,0), dirpath="/" (len=1, '/', 3 pad)
    let mut body = Vec::new();
    for w in [1u32, 0, 2, 100005, 3, 1, 0, 0, 0, 0, 1] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    body.extend_from_slice(b"/\0\0\0");
    let hdr = 0x8000_0000u32 | (body.len() as u32);
    sock.write_all(&hdr.to_be_bytes()).unwrap();
    sock.write_all(&body).unwrap();
    let mut rhdr = [0u8; 4];
    sock.read_exact(&mut rhdr).unwrap();
    let rlen = (u32::from_be_bytes(rhdr) & 0x7fff_ffff) as usize;
    let mut reply = vec![0u8; rlen];
    sock.read_exact(&mut reply).unwrap();
    // Last 4 bytes of mount status (offset 24: xid, msg_type, reply_stat, verf_flav, verf_len, accept_stat, mount_status)
    let mount_status = u32::from_be_bytes(reply[24..28].try_into().unwrap());
    assert_eq!(
        mount_status, 13,
        "unauthenticated MOUNT('/') must return NFS3ERR_ACCES (13), got {mount_status}"
    );
    drop(sb);
    drop(rt);
}

#[test]
#[cfg(feature = "microvm")]
fn redteam_17_optional_microvm_hardware_isolation_sync_and_airgap() {
    let status = verso_vm::inspect_vm_status();
    if !status.ready {
        eprintln!(
            "skipping live microVM test (assets not initialized): {:?}",
            status.notes
        );
        return;
    }
    let rt = make_test_runtime("microvm-rt");
    let mut sb = rt
        .create_empty(SandboxPolicy::strict().with_tier(verso_policy::IsolationTier::MicroVm))
        .unwrap();
    sb.write_file("in.txt", b"from-host-vfs").unwrap();

    let out = sb
        .bash("uname -s && cat in.txt && printf 'from-linux-vm' > out.txt && chmod 755 out.txt && mkdir sub_empty")
        .unwrap();
    assert!(out.success(), "stderr={}", out.stderr_str());
    let stdout = out.stdout_str();
    assert!(
        stdout.contains("Linux"),
        "expected guest Linux kernel, got: {stdout}"
    );
    assert!(
        stdout.contains("from-host-vfs"),
        "expected synced input, got: {stdout}"
    );
    assert_eq!(sb.read_file("out.txt").unwrap(), "from-linux-vm");
    assert!(sb.list_dir("sub_empty").unwrap().is_empty());

    // Deferred-exec path written inside guest VM must fail closed transactionally!
    let trap =
        sb.bash("mkdir -p .git/hooks && echo evil > .git/hooks/pre-commit && echo bad > out.txt");
    assert!(
        trap.is_err(),
        "deferred-exec trap from guest microVM must be rejected!"
    );
    assert_eq!(
        sb.read_file("out.txt").unwrap(),
        "from-linux-vm",
        "transactional VirtualFs rollback must preserve prior file state!"
    );
}

#[test]
fn adversarial_18_virtual_only_rejects_exec_and_rpc_validates_strictly() {
    use std::io::Cursor;

    let rt = VersoRuntime::new(RuntimeConfig {
        warm_pool_size: 0,
        enable_multiplexed_vfs: false,
        ..RuntimeConfig::default()
    })
    .unwrap();

    // 1. FsBridgeMode::VirtualOnly allows fast VFS ops but rejects OS process exec!
    let mut sb = rt
        .create_empty(SandboxPolicy::strict().with_fs_mode(FsBridgeMode::VirtualOnly))
        .unwrap();
    sb.write_file("note.txt", b"vfs-only").unwrap();
    assert_eq!(sb.read_file("note.txt").unwrap(), "vfs-only");
    let err = sb.bash("cat note.txt").unwrap_err().to_string();
    assert!(
        err.contains("VirtualOnly"),
        "VirtualOnly exec should fail cleanly, got: {err}"
    );
    drop(sb);

    // 2. JSONL RPC strict create validation rejects bad timeout_ms, wildcard secret host, CRLF secrets
    let script = concat!(
        "{\"id\":1,\"op\":\"create\",\"timeout_ms\":0}\n",
        "{\"id\":2,\"op\":\"create\",\"secrets\":[{\"env_var\":\"K\",\"host\":\"*\",\"value\":\"real\"}]}\n",
        "{\"id\":3,\"op\":\"create\",\"secrets\":[{\"env_var\":\"K\",\"host\":\"api.openai.com\",\"value\":\"a\\r\\nb\"}]}\n",
        "{\"id\":4,\"op\":\"create\",\"allowed_domains\":[\"https://api.openai.com\"]}\n",
        "{\"id\":5,\"op\":\"create\",\"sender_id\":\"bad\\r\\nsender\"}\n",
    );
    let mut out_buf = Vec::new();
    verso_runtime::serve_jsonl_rpc(rt, Cursor::new(script.as_bytes()), &mut out_buf).unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out_buf)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    for (idx, resp) in lines.iter().enumerate() {
        assert_eq!(
            resp["ok"],
            false,
            "RPC case {} should fail validation, got: {resp}",
            idx + 1
        );
    }
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
