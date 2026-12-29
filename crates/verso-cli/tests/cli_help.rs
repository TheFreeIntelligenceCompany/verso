use std::process::Command;

fn verso_bin() -> &'static str {
    env!("CARGO_BIN_EXE_verso")
}

fn worker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_verso-worker")
}

#[test]
fn global_and_per_subcommand_help_write_to_stdout_and_exit_zero() {
    let cases: &[(&[&str], &[&str])] = &[
        (
            &["--help"],
            &[
                "COMMANDS:",
                "verso help <COMMAND>",
                "--version",
                "23 default tools",
            ],
        ),
        (
            &["-h"],
            &["COMMANDS:", "info", "profiles", "run", "rpc", "bench"],
        ),
        (&["help"], &["COMMANDS:", "version"]),
        (
            &["help", "run"],
            &[
                "verso run -",
                "--secret",
                "--mode",
                "VERSO_HTTPS_GATEWAY",
                "--cpu-secs",
                "--max-output",
                "--stream",
                "--allow-deferred-exec",
                "--allow-loopback-bind",
                "--allow-port",
                "137",
                "limit_exceeded",
            ],
        ),
        (
            &["run", "--help"],
            &["verso run -", "--dir", "virtual", "EXIT CODES:"],
        ),
        (
            &["help", "rpc"],
            &[
                "verso rpc -",
                "OPERATIONS (26) & RESULT SHAPES:",
                "Stream Event:",
                "--allow-commit",
                "--vm-warm-pool",
                "bus_channels",
                "VERSO_BUS_URL",
                "1..=4096",
                "[Lock-free]",
            ],
        ),
        (
            &["rpc", "--help"],
            &[
                "verso rpc -",
                "--warm-pool",
                "--max-concurrent",
                "--allow-commit",
                "snapshot",
            ],
        ),
        (
            &["help", "mcp"],
            &[
                "verso mcp -",
                "--allow-commit",
                "sandbox_create",
                "sandbox_checkpoint",
                "sandbox_resume",
                "sandbox_spawn",
                "sandbox_wait",
                "sandbox_ps",
            ],
        ),
        (
            &["mcp", "--help"],
            &["verso mcp -", "--dir", "sandbox_bash", "23 default"],
        ),
        (
            &["help", "vm"],
            &[
                "verso vm -",
                "VERSO_VM_MAX_SYNC_BYTES",
                "VERSO_VM_MAX_SYNC_ENTRIES",
                "build-vm-dev-rootfs.sh",
            ],
        ),
        (
            &["help", "bench"],
            &[
                "verso bench -",
                "--prove-scale",
                "--torture-100k",
                "--concurrent-procs",
            ],
        ),
        (
            &["bench", "--help"],
            &["verso bench -", "--payload-bytes", "--with-egress"],
        ),
        (&["help", "info"], &["verso info -", "IsolationBackend"]),
        (&["info", "--help"], &["verso info -", "HostGovernor"]),
        (
            &["help", "profiles"],
            &[
                "verso profiles -",
                "rust",
                "node",
                "python",
                "go",
                "dev",
                "llm",
                "typo",
            ],
        ),
        (
            &["profiles", "--help"],
            &["verso profiles -", "--profile rust,typo"],
        ),
        (&["help", "help"], &["verso help [COMMAND]"]),
    ];

    for (args, expected) in cases {
        let out = Command::new(verso_bin())
            .args(*args)
            .output()
            .expect("spawn verso");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "args={args:?} failed rc={:?} stderr={stderr}",
            out.status.code()
        );
        assert!(
            stderr.is_empty(),
            "args={args:?} should print help to stdout, not stderr: {stderr}"
        );
        for needle in *expected {
            assert!(
                stdout.contains(needle),
                "args={args:?} missing '{needle}' in stdout:\n{stdout}"
            );
        }
    }
}

#[test]
fn version_flags_and_subcommand_work() {
    for args in [&["--version"][..], &["-V"][..], &["version"][..]] {
        let out = Command::new(verso_bin())
            .args(args)
            .output()
            .expect("spawn verso");
        assert!(out.status.success(), "args={args:?} failed");
        assert!(out.stderr.is_empty());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("verso "),
            "args={args:?} unexpected stdout: {stdout}"
        );
    }
}

#[test]
fn missing_option_values_and_unknown_flags_report_actionable_errors() {
    let dangling = Command::new(verso_bin())
        .args(["run", "--dir"])
        .output()
        .expect("spawn verso");
    assert!(!dangling.status.success());
    let stderr = String::from_utf8_lossy(&dangling.stderr);
    assert!(
        stderr.contains("requires a value") && stderr.contains("verso run --help"),
        "expected missing-value error, got: {stderr}"
    );

    let bad_info = Command::new(verso_bin())
        .args(["info", "--bogus"])
        .output()
        .expect("spawn verso");
    assert!(!bad_info.status.success());
    assert!(String::from_utf8_lossy(&bad_info.stderr).contains("verso info --help"));

    let bad_help = Command::new(verso_bin())
        .args(["help", "nonexistent"])
        .output()
        .expect("spawn verso");
    assert!(!bad_help.status.success());
    assert!(String::from_utf8_lossy(&bad_help.stderr).contains("unknown help topic"));

    // Blind tester regression checks: zero-value & non-numeric bench args never panic and name the flag!
    let zero_scale = Command::new(verso_bin())
        .args(["bench", "--prove-scale", "0"])
        .output()
        .expect("spawn verso");
    assert_eq!(zero_scale.status.code(), Some(1));
    let zero_err = String::from_utf8_lossy(&zero_scale.stderr);
    assert!(
        zero_err.contains("--prove-scale")
            && zero_err.contains("out of range")
            && !zero_err.contains("panicked"),
        "expected clean range error for --prove-scale 0, got: {zero_err}"
    );

    let bad_num = Command::new(verso_bin())
        .args(["bench", "--prove-scale", "abc"])
        .output()
        .expect("spawn verso");
    assert_eq!(bad_num.status.code(), Some(1));
    let bad_num_err = String::from_utf8_lossy(&bad_num.stderr);
    assert!(
        bad_num_err.contains("--prove-scale") && bad_num_err.contains("abc"),
        "expected flag+value in parse error, got: {bad_num_err}"
    );

    let greedy = Command::new(verso_bin())
        .args(["bench", "--prove-scale", "--concurrent-procs", "8"])
        .output()
        .expect("spawn verso");
    assert_eq!(greedy.status.code(), Some(1));
    let greedy_err = String::from_utf8_lossy(&greedy.stderr);
    assert!(
        greedy_err.contains("--prove-scale") && greedy_err.contains("requires a numeric value"),
        "expected flag-instead-of-value error, got: {greedy_err}"
    );
}

#[test]
fn adversarial_cli_bounds_and_validation_never_panic() {
    let huge = "18446744073709551615";
    let must_fail_cleanly: &[(&[&str], &str)] = &[
        (
            &["bench", "--prove-scale", "1", "--payload-bytes", huge],
            "out of range",
        ),
        (
            &["bench", "--sandboxes", huge, "--execs", "1"],
            "out of range",
        ),
        (&["bench", "--prove-scale", huge], "out of range"),
        (&["bench", "--concurrent-procs", huge], "out of range"),
        (
            &["bench", "--sandboxes", "1", "--execs", huge],
            "out of range",
        ),
        (&["rpc", "--max-concurrent", huge], "out of range"),
        (
            &["run", "--timeout", "-5", "--", "/bin/true"],
            "invalid value '-5'",
        ),
        (
            &[
                "run",
                "--allow-domain",
                "https://api.github.com",
                "--",
                "/bin/true",
            ],
            "bare hostname",
        ),
        (
            &[
                "run",
                "--secret",
                "A=val@https://api.openai.com/v1",
                "--",
                "/bin/true",
            ],
            "not a URL",
        ),
        (
            &["run", "--allow-domain", "--diff", "--", "/bin/true"],
            "got flag '--diff'",
        ),
        (
            &["run", "--dir", "--diff", "--", "/bin/true"],
            "got flag '--diff'",
        ),
        (
            &["run", "--env", "=val", "--", "/bin/true"],
            "non-empty KEY",
        ),
        (
            &["run", "--commit", "--", "/bin/true"],
            "--commit requires --dir",
        ),
        (
            &["run", "--profile", "", "--", "/bin/true"],
            "must not be empty",
        ),
        (&["version", "--bogus"], "unknown version option"),
        (&["help", "run", "extra"], "unexpected extra argument"),
    ];

    for (args, expected) in must_fail_cleanly {
        let out = Command::new(verso_bin())
            .args(*args)
            .output()
            .expect("spawn verso");
        assert_eq!(
            out.status.code(),
            Some(1),
            "args={args:?} should exit 1 (not panic!), got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked") && stderr.contains(expected),
            "args={args:?} expected '{expected}' without panic, got: {stderr}"
        );
    }
}

#[test]
fn adversarial_rpc_preserves_id_handles_non_utf8_and_prevents_vfs_split_brain() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(verso_bin())
        .arg("rpc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verso rpc");

    {
        let mut stdin = child.stdin.take().unwrap();
        // 1. Missing `op` with id=101 -> MUST echo id=101!
        stdin.write_all(b"{\"id\":101}\n").unwrap();
        // 2. Bad `fs_mode` with id="bad-mode" -> MUST echo id="bad-mode"!
        stdin
            .write_all(b"{\"id\":\"bad-mode\",\"op\":\"create\",\"fs_mode\":\"bogus\"}\n")
            .unwrap();
        // 3. Invalid UTF-8 line -> MUST emit error and KEEP SERVING subsequent requests!
        stdin.write_all(b"\xff\xfe\xfd\n").unwrap();
        // 4. Valid create + write dir1/sub.txt + write over dir1 -> MUST fail with is a directory!
        stdin
            .write_all(b"{\"id\":200,\"op\":\"create\"}\n")
            .unwrap();
        stdin
            .write_all(b"{\"id\":201,\"op\":\"write\",\"sandbox_id\":\"sb-1\",\"path\":\"dir1/sub.txt\",\"content\":\"ok\"}\n")
            .unwrap();
        stdin
            .write_all(b"{\"id\":202,\"op\":\"write\",\"sandbox_id\":\"sb-1\",\"path\":\"dir1\",\"content\":\"overwrite\"}\n")
            .unwrap();
        // 5. Edit with empty old_text -> MUST fail!
        stdin
            .write_all(b"{\"id\":203,\"op\":\"edit\",\"sandbox_id\":\"sb-1\",\"path\":\"dir1/sub.txt\",\"old_text\":\"\",\"new_text\":\"x\"}\n")
            .unwrap();
        // 6. Invalid bus channel on create -> MUST fail!
        stdin
            .write_all(b"{\"id\":204,\"op\":\"create\",\"bus_channels\":[\"../escape\"]}\n")
            .unwrap();
        // 7. Invalid glob in find -> MUST say invalid glob pattern (not escapes sandbox root)!
        stdin
            .write_all(
                b"{\"id\":205,\"op\":\"find\",\"sandbox_id\":\"sb-1\",\"pattern\":\"[unclosed\"}\n",
            )
            .unwrap();
    }

    let out = child.wait_with_output().expect("wait rpc");
    assert!(
        out.status.success(),
        "rpc exited {:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every stdout line must be valid JSON"))
        .collect();
    assert_eq!(lines.len(), 9, "expected 9 responses, got {lines:?}");

    assert_eq!(lines[0]["id"], 101);
    assert_eq!(lines[0]["ok"], false);
    assert_eq!(lines[1]["id"], "bad-mode");
    assert_eq!(lines[1]["ok"], false);
    assert_eq!(lines[2]["ok"], false);
    assert!(lines[2]["error"].as_str().unwrap().contains("UTF-8"));
    assert_eq!(lines[3]["id"], 200);
    assert_eq!(lines[3]["ok"], true);
    assert_eq!(lines[4]["id"], 201);
    assert_eq!(lines[4]["ok"], true);
    assert_eq!(lines[5]["id"], 202);
    assert_eq!(lines[5]["ok"], false);
    assert!(
        lines[5]["error"]
            .as_str()
            .unwrap()
            .contains("is a directory")
    );
    assert_eq!(lines[6]["id"], 203);
    assert_eq!(lines[6]["ok"], false);
    assert!(
        lines[6]["error"]
            .as_str()
            .unwrap()
            .contains("must not be empty")
    );
    assert_eq!(lines[7]["id"], 204);
    assert_eq!(lines[7]["ok"], false);
    assert_eq!(lines[8]["id"], 205);
    assert_eq!(lines[8]["ok"], false);
    assert!(lines[8]["error"].as_str().unwrap().contains("invalid glob"));
}

#[test]
fn verso_worker_help_version_and_missing_args_never_panic() {
    let help = Command::new(worker_bin())
        .arg("--help")
        .output()
        .expect("spawn verso-worker");
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(String::from_utf8_lossy(&help.stdout).contains("verso-worker"));

    let ver = Command::new(worker_bin())
        .arg("--version")
        .output()
        .expect("spawn verso-worker");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("verso-worker "));

    let missing = Command::new(worker_bin())
        .output()
        .expect("spawn verso-worker");
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("missing required --workspace") && !stderr.contains("panicked"),
        "worker should exit cleanly without panicking: {stderr}"
    );
}

#[test]
fn microvm_tier_flag_vm_subcommand_and_fail_closed_policy_validation() {
    // 1. `verso vm --help`, bare `verso vm`, `verso vm -j`, and `verso vm status --json` work cleanly
    let vm_help = Command::new(verso_bin())
        .args(["vm", "--help"])
        .output()
        .unwrap();
    assert!(vm_help.status.success());
    assert!(String::from_utf8_lossy(&vm_help.stdout).contains("verso vm [status]"));

    let vm_bare = Command::new(verso_bin()).args(["vm"]).output().unwrap();
    assert!(
        vm_bare.status.success(),
        "bare `verso vm` should default to status"
    );

    let vm_short_json = Command::new(verso_bin())
        .args(["vm", "-j"])
        .output()
        .unwrap();
    assert!(vm_short_json.status.success());
    let short_val: serde_json::Value =
        serde_json::from_slice(&vm_short_json.stdout).expect("valid JSON from verso vm -j");
    assert!(short_val.is_object());

    let vm_status = Command::new(verso_bin())
        .args(["vm", "status", "--json"])
        .output()
        .unwrap();
    assert!(vm_status.status.success());
    let status_val: serde_json::Value =
        serde_json::from_slice(&vm_status.stdout).expect("valid JSON from verso vm status --json");
    assert!(status_val.is_object());

    // Unknown flags on `vm status` must fail cleanly
    let vm_bad = Command::new(verso_bin())
        .args(["vm", "status", "--bogus"])
        .output()
        .unwrap();
    assert!(!vm_bad.status.success());

    // 2. Host `--allow-ro` with `--tier microvm` must ALWAYS fail closed at policy validation!
    let bad_ro = Command::new(verso_bin())
        .args([
            "run",
            "--tier",
            "microvm",
            "--allow-ro",
            "/tmp",
            "--",
            "/bin/sh",
            "-c",
            "echo hi",
        ])
        .output()
        .unwrap();
    assert!(!bad_ro.status.success());
    let bad_ro_err = String::from_utf8_lossy(&bad_ro.stderr);
    assert!(
        bad_ro_err.contains("not supported on IsolationTier::MicroVm"),
        "expected policy rejection, got: {bad_ro_err}"
    );

    // 3. In default builds (without `--features microvm`), `--tier microvm` & RPC `tier: micro_vm` fail closed!
    #[cfg(not(feature = "microvm"))]
    {
        let unavail = Command::new(verso_bin())
            .args(["run", "--tier", "microvm", "--", "/bin/sh", "-c", "echo hi"])
            .output()
            .unwrap();
        assert!(!unavail.status.success());
        let err = String::from_utf8_lossy(&unavail.stderr);
        assert!(
            err.contains("unsupported isolation tier") || err.contains("MicroVm"),
            "expected UnsupportedTier in default build, got: {err}"
        );
    }
}

#[test]
fn short_flags_equals_syntax_duration_suffixes_and_json_output_work() {
    let tmp = std::env::temp_dir().join(format!("verso-cli-short-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("hello.txt"), "world\n").unwrap();

    // `verso info -j` & `verso profiles -j` & `verso profiles rust`
    let info_j = Command::new(verso_bin())
        .args(["info", "-j"])
        .output()
        .unwrap();
    assert!(info_j.status.success());
    let info_val: serde_json::Value = serde_json::from_slice(&info_j.stdout).unwrap();
    assert_eq!(info_val["status"], "pre-1.0-unaudited");

    let prof_j = Command::new(verso_bin())
        .args(["profiles", "rust", "-j"])
        .output()
        .unwrap();
    assert!(prof_j.status.success());
    let prof_val: serde_json::Value = serde_json::from_slice(&prof_j.stdout).unwrap();
    assert_eq!(prof_val.as_array().unwrap().len(), 1);
    assert_eq!(prof_val[0]["name"], "rust");

    // `verso run` with short flags, `--flag=value`, duration suffix `-t 15s`, `-D`, `-j`, `-v`
    let run_j = Command::new(verso_bin())
        .args([
            "run",
            &format!("--dir={}", tmp.display()),
            "-t",
            "15s",
            "-e",
            "GREETING=hi",
            "-D",
            "-j",
            "-v",
            "--",
            "/bin/sh",
            "-c",
            "cat hello.txt && echo $GREETING > created.txt",
        ])
        .output()
        .unwrap();
    assert!(
        run_j.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run_j.stderr)
    );
    let run_val: serde_json::Value = serde_json::from_slice(&run_j.stdout).unwrap();
    assert_eq!(run_val["exit_code"], 0);
    assert_eq!(run_val["stdout"], "world\n");
    assert_eq!(run_val["diff"].as_array().unwrap().len(), 1);
    assert_eq!(run_val["diff"][0]["path"], "created.txt");
    assert!(String::from_utf8_lossy(&run_j.stderr).contains("[verso] tier="));

    // `--commit` on non-zero exit must NOT mutate host and must inform the user!
    let skip_commit = Command::new(verso_bin())
        .args([
            "run",
            "-d",
            &tmp.display().to_string(),
            "-c",
            "--",
            "/bin/sh",
            "-c",
            "echo nope > bad.txt && exit 7",
        ])
        .output()
        .unwrap();
    assert_eq!(skip_commit.status.code(), Some(7));
    assert!(!tmp.join("bad.txt").exists());
    assert!(String::from_utf8_lossy(&skip_commit.stderr).contains("skipped --commit"));

    // `verso-worker` rejects mutually exclusive --policy-stdin and --policy-json
    let bad_worker = Command::new(worker_bin())
        .args([
            "--workspace=/tmp",
            "--tmp=/tmp",
            "--policy-stdin",
            "--policy-json={}",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_worker.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_worker.stderr).contains("mutually exclusive"));

    // `verso-worker` rejects partial --overlay-* flags
    let bad_ovl = Command::new(worker_bin())
        .args(["--workspace=/tmp", "--tmp=/tmp", "--overlay-lower=/tmp"])
        .output()
        .unwrap();
    assert_eq!(bad_ovl.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_ovl.stderr)
            .contains("--overlay-lower, --overlay-upper, and --overlay-work")
    );

    // `verso vm init --version` requires `--download`, and rejects malformed tags
    let bad_ver = Command::new(verso_bin())
        .args(["vm", "init", "--version", "v0.1.0"])
        .output()
        .unwrap();
    assert!(!bad_ver.status.success());
    assert!(String::from_utf8_lossy(&bad_ver.stderr).contains("requires `--download`"));

    let bad_tag = Command::new(verso_bin())
        .args(["vm", "init", "--download", "--version", "../evil"])
        .output()
        .unwrap();
    assert!(!bad_tag.status.success());
    assert!(String::from_utf8_lossy(&bad_tag.stderr).contains("invalid release tag"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rpc_delete_commit_gating_and_mcp_stdio_round_trip() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = std::env::temp_dir().join(format!("verso-cli-rpc-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Default `verso rpc` (without `--allow-commit`) supports `delete` and rejects `commit`!
    let mut rpc_default = Command::new(verso_bin())
        .args(["rpc", "-w", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = rpc_default.stdin.take().unwrap();
        writeln!(stdin, r#"{{"id":1,"op":"create"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"id":2,"op":"write","sandbox_id":"sb-1","path":"a.txt","content":"hi"}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"id":3,"op":"delete","sandbox_id":"sb-1","path":"a.txt"}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"id":4,"op":"commit","sandbox_id":"sb-1","target_dir":"{}"}}"#,
            tmp.display().to_string().replace('\\', "\\\\")
        )
        .unwrap();
    }
    let out1 = rpc_default.wait_with_output().unwrap();
    assert!(out1.status.success());
    let lines1: Vec<serde_json::Value> = String::from_utf8(out1.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines1.len(), 4);
    assert_eq!(lines1[2]["ok"], true);
    assert_eq!(lines1[2]["result"]["deleted"], true);
    assert_eq!(lines1[3]["ok"], false);
    assert!(
        lines1[3]["error"]
            .as_str()
            .unwrap()
            .contains("--allow-commit")
    );

    // 2. `verso rpc --allow-commit` commits changes cleanly to host target_dir
    let mut rpc_commit = Command::new(verso_bin())
        .args(["rpc", "-w", "0", "--allow-commit"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = rpc_commit.stdin.take().unwrap();
        writeln!(stdin, r#"{{"id":1,"op":"create"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"id":2,"op":"write","sandbox_id":"sb-1","path":"committed.txt","content":"hello-commit\n"}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"id":3,"op":"commit","sandbox_id":"sb-1","target_dir":"{}"}}"#,
            tmp.display().to_string().replace('\\', "\\\\")
        )
        .unwrap();
    }
    let out2 = rpc_commit.wait_with_output().unwrap();
    assert!(out2.status.success());
    let lines2: Vec<serde_json::Value> = String::from_utf8(out2.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines2[2]["ok"], true);
    assert_eq!(lines2[2]["result"]["committed"], 1);
    assert_eq!(
        std::fs::read_to_string(tmp.join("committed.txt")).unwrap(),
        "hello-commit\n"
    );

    // 3. `verso mcp` stdio JSON-RPC 2.0 round-trip
    let mut mcp_proc = Command::new(verso_bin())
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp_proc.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"test","version":"1"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"sandbox_create","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"sandbox_write","arguments":{{"sandbox_id":"sb-1","path":"mcp.txt","content":"from-mcp"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"sandbox_read","arguments":{{"sandbox_id":"sb-1","path":"mcp.txt"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"sandbox_destroy","arguments":{{"sandbox_id":"sb-1"}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp_proc.wait_with_output().unwrap();
    assert!(
        mcp_out.status.success(),
        "mcp stderr={}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_lines: Vec<serde_json::Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 6);
    assert_eq!(mcp_lines[0]["id"], 1);
    assert!(mcp_lines[0]["result"]["serverInfo"]["name"] == "verso");
    let tools = mcp_lines[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 23);
    assert!(tools.iter().any(|t| t["name"] == "sandbox_create"));
    assert!(tools.iter().any(|t| t["name"] == "sandbox_checkpoint"));
    assert!(tools.iter().any(|t| t["name"] == "sandbox_spawn"));
    assert!(tools.iter().any(|t| t["name"] == "sandbox_wait"));
    assert!(tools.iter().any(|t| t["name"] == "sandbox_ps"));
    assert!(!tools.iter().any(|t| t["name"] == "sandbox_commit"));
    assert!(!mcp_lines[4]["result"]["isError"].as_bool().unwrap_or(false));
    assert!(
        mcp_lines[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("from-mcp")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
#[cfg(unix)]
fn cli_task_container_flags_stream_limits_and_validation() {
    // 1. Streaming + unlimited CPU + custom max-output
    let out = Command::new(verso_bin())
        .args([
            "run",
            "--cpu-secs",
            "0",
            "--max-output",
            "65536",
            "--stream",
            "--",
            "/bin/sh",
            "-c",
            "printf 'STREAM_ONE\\n'; printf 'STREAM_TWO\\n'",
        ])
        .output()
        .expect("spawn verso run --stream");
    assert!(
        out.status.success(),
        "verso run --stream failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("STREAM_ONE") && stdout.contains("STREAM_TWO"),
        "expected streamed output, got: {stdout}"
    );

    // 2. Opt-in --allow-deferred-exec allows writing .git/config when committing
    let tmp = std::env::temp_dir().join(format!("verso-cli-deferred-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".git")).unwrap();
    std::fs::write(tmp.join(".git/config"), "[core]\n").unwrap();

    // Without --allow-deferred-exec, commit skips .git/config and leaves host file untouched!
    let blocked = Command::new(verso_bin())
        .args([
            "run",
            "-d",
            tmp.to_str().unwrap(),
            "--commit",
            "--",
            "/bin/sh",
            "-c",
            "printf '[user]\\nname=x\\n' >> .git/config",
        ])
        .output()
        .expect("spawn verso blocked commit");
    assert!(
        !std::fs::read_to_string(tmp.join(".git/config"))
            .unwrap()
            .contains("name=x"),
        "default commit must NOT write .git/config on host; stderr={}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    // With --allow-deferred-exec, committing .git/config succeeds!
    let allowed = Command::new(verso_bin())
        .args([
            "run",
            "-d",
            tmp.to_str().unwrap(),
            "--commit",
            "--allow-deferred-exec",
            "--",
            "/bin/sh",
            "-c",
            "printf '[user]\\nname=ok\\n' >> .git/config",
        ])
        .output()
        .expect("spawn verso allowed commit");
    assert!(
        allowed.status.success(),
        "--allow-deferred-exec commit failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(
        std::fs::read_to_string(tmp.join(".git/config"))
            .unwrap()
            .contains("name=ok")
    );
    let _ = std::fs::remove_dir_all(&tmp);

    // 3. Adversarial flag validation: --max-output 0 and --allow-port 0 MUST fail cleanly
    for bad_args in [
        &["run", "--max-output", "0", "--", "/bin/true"][..],
        &["run", "--allow-port", "0", "--", "/bin/true"][..],
        &["run", "--allow-port", "99999", "--", "/bin/true"][..],
    ] {
        let bad = Command::new(verso_bin())
            .args(bad_args)
            .output()
            .expect("spawn verso bad flag");
        assert!(!bad.status.success(), "expected failure for {bad_args:?}");
    }
}

#[test]
#[cfg(unix)]
fn stream_shows_output_while_the_command_runs_and_does_not_cut_it() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("verso-stream-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // `--allow-domain` selects the worker path on Linux, which used to hold everything back.
    let mut child = Command::new(verso_bin())
        .args(["run", "--stream", "--allow-domain", "example.com"])
        .arg("--allow-rw")
        .arg(&dir)
        .arg("-e")
        .arg(format!("GO={}", dir.join("go").display()))
        .args(["--", "/bin/sh", "-c"])
        .arg("echo first; while [ ! -f \"$GO\" ]; do sleep 0.1; done; head -c 5000000 /dev/zero; exit 7")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut first = [0u8; 6];
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        out.read_exact(&mut first).unwrap();
        tx.send(first).unwrap();
        let mut rest = Vec::new();
        out.read_to_end(&mut rest).unwrap();
        rest.len()
    });
    let early = rx.recv_timeout(std::time::Duration::from_secs(20));
    std::fs::write(dir.join("go"), "").unwrap();
    assert_eq!(early.as_ref().ok(), Some(b"first\n"));
    assert_eq!(reader.join().unwrap(), 5_000_000);
    assert_eq!(child.wait().unwrap().code(), Some(7));

    // A command that cannot start still says why.
    let out = Command::new(verso_bin())
        .args(["run", "--stream", "--allow-domain", "example.com"])
        .args(["--", "/no/such/program"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!out.stderr.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn allow_rw_writes_in_place_and_nowhere_else() {
    let root = std::env::temp_dir().join(format!("verso-allow-rw-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (mine, other) = (root.join("mine"), root.join("other"));
    std::fs::create_dir_all(&mine).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("secret"), "x").unwrap();
    let run = |script: &str| {
        Command::new(verso_bin())
            .arg("run")
            .arg("--allow-rw")
            .arg(&mine)
            .arg("-e")
            .arg(format!("HOME={}", mine.display()))
            .args(["--", "/bin/sh", "-c", script])
            .output()
            .unwrap()
    };
    // Kept after a failing run, and seen by the next one.
    assert_eq!(
        run("echo one > \"$HOME/a\" && exit 3").status.code(),
        Some(3)
    );
    assert_eq!(run("cat \"$HOME/a\"").stdout, b"one\n");
    // The folder next to it can be neither read nor written.
    assert!(!run("cat \"$HOME/../other/secret\"").status.success());
    assert!(!run("echo two > \"$HOME/../other/b\"").status.success());
    assert!(!other.join("b").exists());

    for bad in ["/", "/no/such/dir"] {
        let out = Command::new(verso_bin())
            .args(["run", "--allow-rw", bad, "--", "/bin/sh", "-c", "true"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("existing directory"));
    }
    for (base, rw) in [(&root, &mine), (&mine, &root)] {
        let out = Command::new(verso_bin())
            .arg("run")
            .arg("--dir")
            .arg(base)
            .arg("--allow-rw")
            .arg(rw)
            .args(["--", "/bin/sh", "-c", "true"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("overlaps"));
    }
    std::fs::remove_dir_all(&root).unwrap();
}
