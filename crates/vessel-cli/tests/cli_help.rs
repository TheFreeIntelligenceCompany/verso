use std::process::Command;

fn vessel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vessel")
}

fn worker_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vessel-worker")
}

#[test]
fn global_and_per_subcommand_help_write_to_stdout_and_exit_zero() {
    let cases: &[(&[&str], &[&str])] = &[
        (&["--help"], &["COMMANDS:", "vessel help <COMMAND>", "--version"]),
        (&["-h"], &["COMMANDS:", "info", "profiles", "run", "rpc", "bench"]),
        (&["help"], &["COMMANDS:", "version"]),
        (&["help", "run"], &["vessel run -", "--secret", "--mode", "VESSEL_HTTPS_GATEWAY"]),
        (&["run", "--help"], &["vessel run -", "--dir", "virtual", "EXIT CODES:"]),
        (&["help", "rpc"], &["vessel rpc -", "OPERATIONS (15) & RESULT SHAPES:", "bus_channels", "VESSEL_BUS_URL"]),
        (&["rpc", "--help"], &["vessel rpc -", "--warm-pool", "--max-concurrent", "snapshot"]),
        (&["help", "bench"], &["vessel bench -", "--prove-scale", "--torture-100k", "--concurrent-procs"]),
        (&["bench", "--help"], &["vessel bench -", "--payload-bytes", "--with-egress"]),
        (&["help", "info"], &["vessel info -", "IsolationBackend"]),
        (&["info", "--help"], &["vessel info -", "HostGovernor"]),
        (&["help", "profiles"], &["vessel profiles -", "rust", "node", "python", "go", "dev", "llm", "typo"]),
        (&["profiles", "--help"], &["vessel profiles -", "--profile rust,typo"]),
        (&["help", "help"], &["vessel help [COMMAND]"]),
    ];

    for (args, expected) in cases {
        let out = Command::new(vessel_bin())
            .args(*args)
            .output()
            .expect("spawn vessel");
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
        let out = Command::new(vessel_bin())
            .args(args)
            .output()
            .expect("spawn vessel");
        assert!(out.status.success(), "args={args:?} failed");
        assert!(out.stderr.is_empty());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("vessel "),
            "args={args:?} unexpected stdout: {stdout}"
        );
    }
}

#[test]
fn missing_option_values_and_unknown_flags_report_actionable_errors() {
    let dangling = Command::new(vessel_bin())
        .args(["run", "--dir"])
        .output()
        .expect("spawn vessel");
    assert!(!dangling.status.success());
    let stderr = String::from_utf8_lossy(&dangling.stderr);
    assert!(
        stderr.contains("requires a value") && stderr.contains("vessel run --help"),
        "expected missing-value error, got: {stderr}"
    );

    let bad_info = Command::new(vessel_bin())
        .args(["info", "--bogus"])
        .output()
        .expect("spawn vessel");
    assert!(!bad_info.status.success());
    assert!(String::from_utf8_lossy(&bad_info.stderr).contains("vessel info --help"));

    let bad_help = Command::new(vessel_bin())
        .args(["help", "nonexistent"])
        .output()
        .expect("spawn vessel");
    assert!(!bad_help.status.success());
    assert!(String::from_utf8_lossy(&bad_help.stderr).contains("unknown help topic"));

    // Blind tester regression checks: zero-value & non-numeric bench args never panic and name the flag!
    let zero_scale = Command::new(vessel_bin())
        .args(["bench", "--prove-scale", "0"])
        .output()
        .expect("spawn vessel");
    assert_eq!(zero_scale.status.code(), Some(1));
    let zero_err = String::from_utf8_lossy(&zero_scale.stderr);
    assert!(
        zero_err.contains("--prove-scale") && zero_err.contains(">= 1") && !zero_err.contains("panicked"),
        "expected clean range error for --prove-scale 0, got: {zero_err}"
    );

    let bad_num = Command::new(vessel_bin())
        .args(["bench", "--prove-scale", "abc"])
        .output()
        .expect("spawn vessel");
    assert_eq!(bad_num.status.code(), Some(1));
    let bad_num_err = String::from_utf8_lossy(&bad_num.stderr);
    assert!(
        bad_num_err.contains("--prove-scale") && bad_num_err.contains("abc"),
        "expected flag+value in parse error, got: {bad_num_err}"
    );

    let greedy = Command::new(vessel_bin())
        .args(["bench", "--prove-scale", "--concurrent-procs", "8"])
        .output()
        .expect("spawn vessel");
    assert_eq!(greedy.status.code(), Some(1));
    let greedy_err = String::from_utf8_lossy(&greedy.stderr);
    assert!(
        greedy_err.contains("--prove-scale") && greedy_err.contains("requires a numeric value"),
        "expected flag-instead-of-value error, got: {greedy_err}"
    );
}

#[test]
fn vessel_worker_help_version_and_missing_args_never_panic() {
    let help = Command::new(worker_bin())
        .arg("--help")
        .output()
        .expect("spawn vessel-worker");
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(String::from_utf8_lossy(&help.stdout).contains("vessel-worker"));

    let ver = Command::new(worker_bin())
        .arg("--version")
        .output()
        .expect("spawn vessel-worker");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("vessel-worker "));

    let missing = Command::new(worker_bin())
        .output()
        .expect("spawn vessel-worker");
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("missing required --workspace") && !stderr.contains("panicked"),
        "worker should exit cleanly without panicking: {stderr}"
    );
}
