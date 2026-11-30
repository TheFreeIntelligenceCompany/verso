//! Experimental Windows Job Object Backend (Resource & Process-Tree Limits Only):
//! - Win32 Job Object limits (`CreateJobObjectW`,
//!   `JOB_OBJECT_LIMIT_KILL_ON_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | ACTIVE_PROCESS | JOB_MEMORY`,
//!   `AssignProcessToJobObject`, `TerminateJobObject` on drop).
//! - Background scheduling priority (`BELOW_NORMAL_PRIORITY_CLASS`).
//! - **Security caveat:** Does NOT yet enforce AppContainer filesystem/network/UI ACLs or
//!   `CREATE_SUSPENDED` assignment. Do not rely on Windows alone as a hostile security boundary.

use crate::process::wait_with_limits;
use crate::{ExecOutput, ExecSpec, IsolationBackend, SysError, SysResult};
use std::fs;
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use verso_policy::{IsolationTier, SandboxPolicy};

type HANDLE = *mut std::ffi::c_void;

const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_KILL_ON_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut std::ffi::c_void, lp_name: *const u16) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: u32,
        lp_job_object_information: *const std::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: HANDLE) -> i32;
    fn GetCurrentProcess() -> HANDLE;
}

struct OwnedJob(HANDLE);

impl OwnedJob {
    fn create_for_policy(policy: &SandboxPolicy) -> SysResult<Self> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if handle.is_null() {
            return Err(SysError::ConfinementFailed(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut info = JobObjectExtendedLimitInformation::default();
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic_limit_information.active_process_limit =
            policy.limits.max_pids.min(u32::MAX as u64) as u32;
        if policy.limits.max_memory_mib > 0 {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            let bytes = policy.limits.max_memory_mib.saturating_mul(1024 * 1024);
            info.job_memory_limit = usize::try_from(bytes).unwrap_or(usize::MAX);
        }
        info.basic_limit_information.limit_flags = flags;

        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(SysError::ConfinementFailed(format!(
                "SetInformationJobObject failed: {err}"
            )));
        }
        Ok(Self(handle))
    }

    fn assign(&self, process_handle: HANDLE) -> SysResult<()> {
        let ok = unsafe { AssignProcessToJobObject(self.0, process_handle) };
        if ok == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }
}

impl Drop for OwnedJob {
    fn drop(&mut self) {
        unsafe {
            let _ = TerminateJobObject(self.0, 1);
            let _ = CloseHandle(self.0);
        }
    }
}

/// Fail-closed confinement of the current process on Windows inside a strict Job Object.
pub fn confine_current_process(
    _workspace_root: &Path,
    _tmp_dir: &Path,
    policy: &SandboxPolicy,
    _extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    let job = OwnedJob::create_for_policy(policy)?;
    job.assign(unsafe { GetCurrentProcess() })?;
    // Intentionally leak the handle so the Job remains active for the lifetime of this worker!
    std::mem::forget(job);
    Ok(())
}

#[derive(Debug, Default)]
pub struct WindowsJobBackend;

impl IsolationBackend for WindowsJobBackend {
    fn name(&self) -> &'static str {
        "windows-job-sandbox"
    }

    fn tier(&self) -> IsolationTier {
        IsolationTier::NativeKernel
    }

    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput> {
        let started = Instant::now();
        spec.policy
            .validate()
            .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

        fs::create_dir_all(&spec.workspace_root)?;
        fs::create_dir_all(&spec.tmp_dir)?;

        let job = OwnedJob::create_for_policy(&spec.policy)?;
        let env = spec
            .policy
            .build_child_env(&spec.workspace_root, &spec.tmp_dir);

        let mut flags = CREATE_NO_WINDOW;
        if spec.policy.limits.background_qos {
            flags |= BELOW_NORMAL_PRIORITY_CLASS;
        }

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&env)
            .creation_flags(flags)
            .stdin(if spec.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        if let Err(e) = job.assign(child.as_raw_handle() as HANDLE) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }

        let stdin_writer = if let Some(ref input) = spec.stdin
            && let Some(mut stdin_pipe) = child.stdin.take()
        {
            let data = input.clone();
            Some(std::thread::spawn(move || {
                let _ = stdin_pipe.write_all(&data);
                drop(stdin_pipe);
            }))
        } else {
            None
        };

        let res = wait_with_limits(
            child,
            Duration::from_millis(spec.policy.limits.timeout_ms),
            spec.policy.limits.max_output_bytes,
            spec.policy.limits.strip_ansi_output,
            started,
        );
        // Drop `job` BEFORE joining `stdin_writer` so TerminateJobObject closes any
        // grandchild holding stdin open and prevents permanent join deadlock!
        drop(job);
        if let Some(t) = stdin_writer {
            let _ = t.join();
        }
        res
    }
}
