//! Live Apple Silicon (`Virtualization.framework`) / Linux KVM (`Firecracker`)
//! integration tests & cold-vs-warm latency benchmarks for [`MicroVmWarmPool`].
//!
//! Run explicitly on a host with cached VM assets (`verso vm status` reports ready):
//! ```bash
//! cargo test -p verso-vm --test warm_pool_live -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use verso_policy::{IsolationTier, SandboxPolicy};
use verso_vm::{MicroVmExecutor, MicroVmWarmPoolConfig, VmExecSpec, WorkspaceBundle};

fn sh_spec(script: &str, max_memory_mib: u64) -> VmExecSpec {
    let mut policy = SandboxPolicy::strict().with_tier(IsolationTier::MicroVm);
    policy.limits.max_memory_mib = max_memory_mib;
    VmExecSpec {
        program: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), script.to_string()],
        stdin: None,
        policy,
        egress_target: None,
    }
}

fn wait_for_at_least(exec: &MicroVmExecutor, want: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while exec.warm_pool_ready() < want && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn is_pid_still_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn is_pid_still_alive(_pid: u32) -> bool {
    false
}

fn stats_ms(samples: &[Duration]) -> (f64, f64, f64, f64) {
    let mut ms: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    ms.sort_by(|a, b| a.total_cmp(b));
    let min = ms[0];
    let p50 = ms[ms.len() / 2];
    let p95_idx = ((ms.len() as f64) * 0.95).ceil() as usize;
    let p95 = ms[p95_idx.saturating_sub(1).min(ms.len() - 1)];
    let mean = ms.iter().sum::<f64>() / (ms.len() as f64);
    (min, p50, p95, mean)
}

#[test]
#[ignore]
fn warm_pool_live_isolation_fallback_and_zero_orphan_teardown() {
    let scratch = std::env::temp_dir();
    let executor = MicroVmExecutor::with_warm_pool(MicroVmWarmPoolConfig::with_size(2))
        .expect("failed to start MicroVmWarmPool (ensure `verso vm status` is ready)");

    let ready = executor.wait_warm_pool_ready(Duration::from_secs(20));
    assert_eq!(ready, 2, "expected 2 warm VMs ready, got {ready}");

    // 1. Exec #1 plants canaries in /tmp and /workspace
    let out1 = executor
        .exec_with_workspace_outcome(
            &scratch,
            &WorkspaceBundle::default(),
            &sh_spec(
                "echo secret > /tmp/canary && echo ws > /workspace/canary && echo planted",
                512,
            ),
        )
        .expect("exec #1 failed");
    assert!(out1.warm_hit, "exec #1 should be a warm hit");
    assert_eq!(out1.output.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out1.output.stdout).trim(),
        "planted"
    );
    assert!(
        out1.delta.files.iter().any(|f| f.path == "canary"),
        "expected workspace delta to contain `canary`"
    );

    // 2. Exec #2 MUST run inside a brand-new pristine VM with ZERO state from exec #1!
    let out2 = executor
        .exec_with_workspace_outcome(
            &scratch,
            &WorkspaceBundle::default(),
            &sh_spec(
                "test ! -e /tmp/canary && test ! -e /workspace/canary && echo pristine",
                512,
            ),
        )
        .expect("exec #2 failed");
    assert!(out2.warm_hit, "exec #2 should be a warm hit");
    assert_eq!(out2.output.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out2.output.stdout).trim(),
        "pristine"
    );

    // 3. Oversized memory (1024 MiB > 512 MiB pool ceiling) MUST seamlessly fall back to cold boot!
    let out_big = executor
        .exec_with_workspace_outcome(
            &scratch,
            &WorkspaceBundle::default(),
            &sh_spec("awk '/MemTotal/ { print $2 }' /proc/meminfo", 1024),
        )
        .expect("oversized memory fallback failed");
    assert!(
        !out_big.warm_hit,
        "1024 MiB request must fall back to cold boot on 512 MiB pool"
    );
    assert_eq!(out_big.output.exit_code, 0);
    let mem_kib: u64 = String::from_utf8_lossy(&out_big.output.stdout)
        .trim()
        .parse()
        .expect("expected numeric MemTotal KiB");
    assert!(
        mem_kib > 700_000,
        "expected ~1024 MiB guest RAM on cold fallback, got {mem_kib} KiB"
    );

    // 4. Wait for replenishment, verify burst concurrency (size=1, 2 concurrent commands)
    let burst_exec = Arc::new(
        MicroVmExecutor::with_warm_pool(MicroVmWarmPoolConfig::with_size(1))
            .expect("failed to start burst pool"),
    );
    assert_eq!(burst_exec.wait_warm_pool_ready(Duration::from_secs(20)), 1);
    let e1 = Arc::clone(&burst_exec);
    let e2 = Arc::clone(&burst_exec);
    let s1 = scratch.clone();
    let s2 = scratch.clone();
    let t1 = thread::spawn(move || {
        e1.exec_with_workspace_outcome(
            &s1,
            &WorkspaceBundle::default(),
            &sh_spec("sleep 0.1 && echo b1", 512),
        )
        .unwrap()
    });
    let t2 = thread::spawn(move || {
        e2.exec_with_workspace_outcome(
            &s2,
            &WorkspaceBundle::default(),
            &sh_spec("sleep 0.1 && echo b2", 512),
        )
        .unwrap()
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(r1.output.exit_code, 0);
    assert_eq!(r2.output.exit_code, 0);
    assert!(
        r1.warm_hit || r2.warm_hit,
        "at least one concurrent burst request should hit the warm pool"
    );
    drop(burst_exec);

    // 5. Wait for main pool replenishment, record parked PIDs, drop, and verify ZERO orphans!
    assert_eq!(executor.wait_warm_pool_ready(Duration::from_secs(20)), 2);
    let pids = executor.parked_vm_pids();
    assert_eq!(pids.len(), 2, "expected 2 parked VM PIDs, got {pids:?}");
    drop(executor);

    for pid in pids {
        assert!(
            !is_pid_still_alive(pid),
            "parked VM PID {pid} was NOT reaped on pool drop!"
        );
    }
}

#[test]
#[ignore]
fn warm_pool_live_cold_vs_warm_latency_benchmark() {
    const N: usize = 5;
    let scratch = std::env::temp_dir();
    let script = "echo ok && uname -r";

    // 1. Cold baseline (warm_pool = None)
    let cold_exec = MicroVmExecutor::new();
    let mut cold_times = Vec::with_capacity(N);
    for i in 0..N {
        let t0 = Instant::now();
        let outcome = cold_exec
            .exec_with_workspace_outcome(
                &scratch,
                &WorkspaceBundle::default(),
                &sh_spec(script, 512),
            )
            .unwrap_or_else(|e| panic!("cold exec #{i} failed: {e}"));
        let dt = t0.elapsed();
        assert!(!outcome.warm_hit);
        assert_eq!(outcome.output.exit_code, 0);
        cold_times.push(dt);
    }

    // 2. Warm pool (size = 2)
    let warm_exec = MicroVmExecutor::with_warm_pool(MicroVmWarmPoolConfig::with_size(2))
        .expect("failed to start warm pool");
    assert_eq!(warm_exec.wait_warm_pool_ready(Duration::from_secs(20)), 2);

    let mut warm_times = Vec::with_capacity(N);
    for i in 0..N {
        wait_for_at_least(&warm_exec, 1, Duration::from_secs(15));
        let t0 = Instant::now();
        let outcome = warm_exec
            .exec_with_workspace_outcome(
                &scratch,
                &WorkspaceBundle::default(),
                &sh_spec(script, 512),
            )
            .unwrap_or_else(|e| panic!("warm exec #{i} failed: {e}"));
        let dt = t0.elapsed();
        assert!(outcome.warm_hit, "warm exec #{i} unexpectedly missed pool");
        assert_eq!(outcome.output.exit_code, 0);
        warm_times.push(dt);
    }
    drop(warm_exec);

    let (c_min, c_p50, c_p95, c_mean) = stats_ms(&cold_times);
    let (w_min, w_p50, w_p95, w_mean) = stats_ms(&warm_times);
    let speedup = c_p50 / w_p50.max(0.01);

    eprintln!(
        "\n=== Verso MicroVM Cold vs. Warm Pool Latency (N={N}) ===\n\
         Cold: min={c_min:.1}ms  p50={c_p50:.1}ms  p95={c_p95:.1}ms  mean={c_mean:.1}ms\n\
         Warm: min={w_min:.1}ms  p50={w_p50:.1}ms  p95={w_p95:.1}ms  mean={w_mean:.1}ms\n\
         Speedup (p50): {speedup:.1}x\n"
    );

    assert!(
        w_p50 < 250.0,
        "expected warm checkout p50 < 250 ms, got {w_p50:.1} ms (cold p50={c_p50:.1} ms)"
    );
    assert!(
        w_p50 < c_p50,
        "expected warm p50 ({w_p50:.1} ms) to beat cold p50 ({c_p50:.1} ms)"
    );
}
