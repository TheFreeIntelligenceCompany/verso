//! Production Win32 AppContainer + Job Object Kernel Sandbox Backend:
//! - Per-execution Win32 AppContainer confinement (`CreateAppContainerProfile` /
//!   `DeriveAppContainerSidFromAppContainerName`, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`,
//!   zero capabilities in strict air-gapped mode, `WinCapabilityInternetClientSid` only when
//!   network is enabled).
//! - Explicit per-path NTFS DACL grants (`GetNamedSecurityInfoW` / `SetEntriesInAclW` /
//!   `SetNamedSecurityInfoW`) for `workspace_root`, `tmp_dir`, `read_write_paths`, and
//!   `read_only_paths`, with fail-closed `deny_paths` overlap and symlink/reparse-point checks,
//!   and guaranteed ACE revocation + profile deletion + `FreeSid` on `Drop`.
//! - Race-free `CREATE_SUSPENDED` process creation via `CreateProcessW` + `STARTUPINFOEXW` +
//!   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (zero handle leaks across host threads), assigning the
//!   suspended process to a hardened Job Object (`KILL_ON_JOB_CLOSE`,
//!   `DIE_ON_UNHANDLED_EXCEPTION`, `ACTIVE_PROCESS`, optional `JOB_MEMORY`, and full
//!   `JOBOBJECT_BASIC_UI_RESTRICTIONS`) **before** `ResumeThread`, with automatic
//!   `TerminateProcess` cleanup on any pre-resume error.
//! - Deadlock-free bounded pipe capture, timeout enforcement, process-tree reaping, and ANSI
//!   escape stripping matching `crate::process`.

use crate::process::is_interrupted;
use crate::{ExecOutput, ExecSpec, IsolationBackend, StreamKind, StreamSink, SysError, SysResult};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use verso_policy::{IsolationTier, SandboxPolicy, strip_ansi_escapes};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_READ, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE,
    SetHandleInformation, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE,
    REVOKE_ACCESS, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, FreeSid, GetTokenInformation,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_QUERY, TokenIsAppContainer,
    WinCapabilityInternetClientSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

/// Group/capability enabled flag (`SE_GROUP_ENABLED`) defined locally to avoid pulling
/// the full `Win32_System_SystemServices` feature.
const SE_GROUP_ENABLED: u32 = 0x0000_0004;

/// NTFS reparse-point attribute bit (catches directory junctions, mount points, and symlinks).
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Least-privilege read/write/execute/delete access mask for AppContainer directory grants
/// (explicitly excludes `WRITE_DAC` and `WRITE_OWNER` so the sandbox cannot alter NTFS ACLs).
const APPCONTAINER_RW_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;

/// Maximum Win32 `WaitForSingleObject` poll slice so timeouts and interrupts respond promptly.
const WAIT_SLICE_MS: u32 = 25;

/// Grace period for stdout/stderr pipe reader threads after process/job termination.
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(150);

static APP_CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// RAII Win32 Resource Guards
// ---------------------------------------------------------------------------

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(mut self) -> HANDLE {
        std::mem::replace(&mut self.0, ptr::null_mut())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct OwnedLocalAlloc(HLOCAL);

impl OwnedLocalAlloc {
    fn new(ptr: HLOCAL) -> Self {
        Self(ptr)
    }
}

impl Drop for OwnedLocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

struct OwnedJob(HANDLE);

impl OwnedJob {
    fn create_for_policy(policy: &SandboxPolicy) -> SysResult<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(SysError::ConfinementFailed(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let job = Self(handle);

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit =
            policy.limits.max_pids.min(u32::MAX as u64) as u32;
        if policy.limits.max_memory_mib > 0 {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            let bytes = policy.limits.max_memory_mib.saturating_mul(1024 * 1024);
            info.JobMemoryLimit = usize::try_from(bytes).unwrap_or(usize::MAX);
        }
        info.BasicLimitInformation.LimitFlags = flags;

        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "SetInformationJobObject(JobObjectExtendedLimitInformation) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let ui_restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectBasicUIRestrictions,
                (&raw const ui_restrictions).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ok == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "SetInformationJobObject(JobObjectBasicUIRestrictions) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(job)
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

    fn terminate(&self, exit_code: u32) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateJobObject(self.0, exit_code);
            }
        }
    }
}

impl Drop for OwnedJob {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct SuspendedProcess {
    h_process: HANDLE,
    h_thread: HANDLE,
    resumed: bool,
}

impl SuspendedProcess {
    fn new(h_process: HANDLE, h_thread: HANDLE) -> Self {
        Self {
            h_process,
            h_thread,
            resumed: false,
        }
    }

    fn assign_and_resume(mut self, job: &OwnedJob) -> SysResult<OwnedHandle> {
        // Assign the process to the Job Object BEFORE resuming its main thread so
        // no child instruction can run or fork outside the job.
        job.assign(self.h_process)?;

        let prev_suspend = unsafe { ResumeThread(self.h_thread) };
        if prev_suspend == u32::MAX {
            let err = std::io::Error::last_os_error();
            return Err(SysError::ConfinementFailed(format!(
                "ResumeThread failed: {err}"
            )));
        }

        self.resumed = true;
        let h_thread = std::mem::replace(&mut self.h_thread, ptr::null_mut());
        if !h_thread.is_null() && h_thread != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(h_thread);
            }
        }
        let h_process = std::mem::replace(&mut self.h_process, ptr::null_mut());
        Ok(OwnedHandle::new(h_process))
    }
}

impl Drop for SuspendedProcess {
    fn drop(&mut self) {
        if !self.resumed && !self.h_process.is_null() && self.h_process != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateProcess(self.h_process, 1);
                let _ = WaitForSingleObject(self.h_process, 500);
            }
        }
        if !self.h_thread.is_null() && self.h_thread != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.h_thread);
            }
        }
        if !self.h_process.is_null() && self.h_process != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.h_process);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UTF-16 Encoding, Command-Line Quoting, Environment Block & Path Validation
// ---------------------------------------------------------------------------

fn encode_wide_nul(s: &str, label: &str) -> SysResult<Vec<u16>> {
    if s.contains('\0') {
        return Err(SysError::ConfinementFailed(format!(
            "{label} must not contain embedded NUL characters"
        )));
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

fn encode_path_wide_nul(path: &Path, label: &str) -> SysResult<Vec<u16>> {
    let mut wide = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "{label} path must not contain embedded NUL characters"
            )));
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

fn append_windows_quoted_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| b == b' ' || b == b'\t' || b == b'"' || b == b'\r' || b == b'\n');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Format a Windows `CreateProcessW` mutable UTF-16 command line (`program` + `args`)
/// following Microsoft C runtime / `CommandLineToArgvW` quoting rules and rejecting
/// empty program names or embedded NUL characters.
fn format_windows_command_line(program: &str, args: &[String]) -> SysResult<Vec<u16>> {
    if program.is_empty() {
        return Err(SysError::ConfinementFailed(
            "program name must not be empty".into(),
        ));
    }
    if program.contains('\0') {
        return Err(SysError::ConfinementFailed(
            "program name must not contain embedded NUL characters".into(),
        ));
    }

    let mut cmd = String::new();
    append_windows_quoted_arg(&mut cmd, program);
    for arg in args {
        if arg.contains('\0') {
            return Err(SysError::ConfinementFailed(
                "command argument must not contain embedded NUL characters".into(),
            ));
        }
        cmd.push(' ');
        append_windows_quoted_arg(&mut cmd, arg);
    }

    let mut wide: Vec<u16> = cmd.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Build a case-insensitively sorted, deduplicated UTF-16 environment block (`K=V\0...\0\0`)
/// suitable for `CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...)`.
///
/// When `preserve_system_vars` is true, preserves `SystemRoot`, `SystemDrive`, and `ComSpec`
/// (unless explicitly provided in `env`) so DLL loading, `cmd.exe`, and Winsock initialize
/// reliably inside an AppContainer.
fn build_unicode_env_block(
    env: &BTreeMap<String, String>,
    preserve_system_vars: bool,
) -> SysResult<Vec<u16>> {
    let mut entries: BTreeMap<Vec<u16>, (String, String)> = BTreeMap::new();

    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(SysError::ConfinementFailed(format!(
                "invalid environment variable key: {k:?}"
            )));
        }
        if v.contains('\0') {
            return Err(SysError::ConfinementFailed(format!(
                "environment variable value for {k} must not contain NUL characters"
            )));
        }
        let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
        entries.insert(sort_key, (k.clone(), v.clone()));
    }

    if preserve_system_vars {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let com_spec =
            std::env::var("ComSpec").unwrap_or_else(|_| format!(r"{system_root}\System32\cmd.exe"));

        for (k, v) in [
            ("SystemRoot", system_root),
            ("SystemDrive", system_drive),
            ("ComSpec", com_spec),
        ] {
            if v.contains('\0') {
                continue;
            }
            let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
            entries
                .entry(sort_key)
                .or_insert_with(|| (k.to_string(), v));
        }
    }

    let mut block = Vec::new();
    for (_, (k, v)) in entries {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn normalize_windows_path_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        rest.to_string()
    } else {
        raw
    };

    let (prefix, rest) = if let Some(unc) = stripped.strip_prefix(r"\\") {
        (r"\\".to_string(), unc)
    } else {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let drive = format!("{}:\\", (bytes[0] as char).to_ascii_lowercase());
            let tail = stripped[2..].trim_start_matches('\\');
            (drive, tail)
        } else if let Some(tail) = stripped.strip_prefix('\\') {
            (r"\".to_string(), tail)
        } else {
            (String::new(), stripped.as_str())
        }
    };

    let mut segs: Vec<String> = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
            continue;
        }
        segs.push(seg.to_lowercase());
    }

    if prefix.is_empty() {
        segs.join("\\")
    } else if segs.is_empty() {
        prefix
    } else if prefix.ends_with('\\') {
        format!("{prefix}{}", segs.join("\\"))
    } else {
        format!("{prefix}\\{}", segs.join("\\"))
    }
}

fn is_ancestor_prefix(parent: &str, child: &str) -> bool {
    let Some(rest) = child.strip_prefix(parent) else {
        return false;
    };
    parent.ends_with('\\') || rest.starts_with('\\')
}

fn normalized_paths_overlap(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || is_ancestor_prefix(a, b) || is_ancestor_prefix(b, a)
}

/// Fail closed if `path` equals, is inside, or is an ancestor of any entry in `deny_paths`
/// (case-insensitive normalized Windows prefix comparison, stripping `\\?\` prefixes).
fn validate_path_not_denied(path: &Path, deny_paths: &[PathBuf]) -> SysResult<()> {
    let norm_path = normalize_windows_path_for_compare(path);
    for deny in deny_paths {
        let norm_deny = normalize_windows_path_for_compare(deny);
        if normalized_paths_overlap(&norm_path, &norm_deny) {
            return Err(SysError::ConfinementFailed(format!(
                "path {} overlaps denied path {}",
                path.display(),
                deny.display()
            )));
        }
    }
    Ok(())
}

/// Strip `\\?\` from standard drive paths so `advapi32.dll` security APIs receive
/// clean Win32 paths while preserving `\\?\` for long (>240 char) or UNC paths.
fn strip_verbatim_for_security_api(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && rest.len() < 240
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn check_path_against_canon_deny_paths(
    resolved: &Path,
    original: &Path,
    deny_paths: &[PathBuf],
    label: &str,
) -> SysResult<()> {
    validate_path_not_denied(resolved, deny_paths)?;
    let norm_resolved = normalize_windows_path_for_compare(resolved);
    for deny in deny_paths {
        if let Ok(canon_deny) = fs::canonicalize(deny) {
            let norm_deny = normalize_windows_path_for_compare(&canon_deny);
            if normalized_paths_overlap(&norm_resolved, &norm_deny) {
                return Err(SysError::ConfinementFailed(format!(
                    "{label} {} resolves to {} which overlaps denied path {}",
                    original.display(),
                    resolved.display(),
                    deny.display()
                )));
            }
        }
    }
    Ok(())
}

/// Validate `path` against `deny_paths` and symlinks/NTFS reparse points BEFORE
/// creating any missing directories on disk.
fn ensure_safe_dir_not_denied(path: &Path, deny_paths: &[PathBuf], label: &str) -> SysResult<()> {
    validate_path_not_denied(path, deny_paths)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(SysError::ConfinementFailed(format!(
                    "{label} {} must not be a symlink or reparse point",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SysError::ConfinementFailed(format!(
                    "{label} {} exists and is not a directory",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut tail = Vec::new();
            let mut cur = path;
            while let Some(parent) = cur.parent() {
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                if parent.as_os_str().is_empty() {
                    break;
                }
                match fs::symlink_metadata(parent) {
                    Ok(pmeta) => {
                        if pmeta.file_type().is_symlink()
                            || (pmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                        {
                            return Err(SysError::ConfinementFailed(format!(
                                "{label} ancestor {} must not be a symlink or reparse point",
                                parent.display()
                            )));
                        }
                        if let Ok(mut canon) = fs::canonicalize(parent) {
                            for seg in tail.into_iter().rev() {
                                canon.push(seg);
                            }
                            check_path_against_canon_deny_paths(&canon, path, deny_paths, label)?;
                        }
                        break;
                    }
                    Err(pe) if pe.kind() == std::io::ErrorKind::NotFound => {
                        cur = parent;
                    }
                    Err(pe) => return Err(SysError::Io(pe)),
                }
            }
            fs::create_dir_all(path)?;
            Ok(())
        }
        Err(e) => Err(SysError::Io(e)),
    }
}

/// Validate a host path before exposing it to the AppContainer:
/// 1. Check raw path against `deny_paths` (even if non-existent).
/// 2. If `must_exist` is false and the path does not exist, return `Ok(None)`.
/// 3. Reject symlinks and NTFS reparse points (`SetNamedSecurityInfoW` follows them).
/// 4. Canonicalize and re-check against both raw and canonicalized `deny_paths`.
fn validate_and_resolve_grant_path(
    path: &Path,
    deny_paths: &[PathBuf],
    must_exist: bool,
    label: &str,
) -> SysResult<Option<PathBuf>> {
    validate_path_not_denied(path, deny_paths)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if !must_exist && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SysError::ConfinementFailed(format!(
                "failed to inspect {label} {}: {e}",
                path.display()
            )));
        }
    };

    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(SysError::ConfinementFailed(format!(
            "{label} {} must not be a symlink or reparse point",
            path.display()
        )));
    }

    let canon = fs::canonicalize(path).map_err(|e| {
        SysError::ConfinementFailed(format!(
            "failed to canonicalize {label} {}: {e}",
            path.display()
        ))
    })?;
    check_path_against_canon_deny_paths(&canon, path, deny_paths, label)?;

    Ok(Some(strip_verbatim_for_security_api(&canon)))
}

// ---------------------------------------------------------------------------
// AppContainer Profile, Token Probe & Explicit NTFS DACL Management
// ---------------------------------------------------------------------------

fn make_app_container_name(pid: u32, seq: u64) -> String {
    format!("verso.sbx.{pid}.{seq}")
}

fn is_current_process_in_app_container() -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let _token_guard = OwnedHandle::new(token);
        let mut is_ac: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&raw mut is_ac).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        ok != 0 && is_ac != 0
    }
}

fn set_dacl_entry(
    path_w: &[u16],
    sid: PSID,
    access_mask: u32,
    access_mode: ACCESS_MODE,
    is_dir: bool,
) -> Result<(), u32> {
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sec_desc: PSECURITY_DESCRIPTOR = ptr::null_mut();

    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sec_desc,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(err);
    }
    // `old_dacl` aliases inside `sec_desc`; free ONLY `sec_desc` via LocalFree.
    let _sd_guard = OwnedLocalAlloc::new(sec_desc);

    let inheritance = if access_mode == REVOKE_ACCESS || !is_dir {
        0
    } else {
        SUB_CONTAINERS_AND_OBJECTS_INHERIT
    };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: access_mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast::<u16>(),
        },
    };

    let mut new_dacl: *mut ACL = ptr::null_mut();
    let err = unsafe { SetEntriesInAclW(1, &ea, old_dacl.cast_const(), &mut new_dacl) };
    if err != ERROR_SUCCESS {
        return Err(err);
    }
    let _acl_guard = OwnedLocalAlloc::new(new_dacl.cast());

    let err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl.cast_const(),
            ptr::null(),
        )
    };
    if err != ERROR_SUCCESS {
        return Err(err);
    }
    Ok(())
}

struct AclGrant {
    path_w: Vec<u16>,
}

struct AppContainerGuard {
    name_w: Vec<u16>,
    sid: PSID,
    created_profile: bool,
    grants: Vec<AclGrant>,
    granted_keys: HashSet<String>,
}

impl AppContainerGuard {
    fn create_for_exec(
        ws_path: &Path,
        tmp_path: &Path,
        rw_paths: &[PathBuf],
        ro_paths: &[PathBuf],
    ) -> SysResult<Self> {
        if is_current_process_in_app_container() {
            return Err(SysError::ConfinementFailed(
                "current host process is already inside a Windows AppContainer; \
                 Windows does not permit nested AppContainers"
                    .into(),
            ));
        }

        let seq = APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = make_app_container_name(std::process::id(), seq);
        let name_w = encode_wide_nul(&name, "appcontainer name")?;
        let display_w = encode_wide_nul("Verso Sandbox", "appcontainer display")?;
        let desc_w = encode_wide_nul(
            "Verso ephemeral kernel AppContainer sandbox",
            "appcontainer description",
        )?;

        let mut sid: PSID = ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };

        let created_profile = if hr >= 0 && !sid.is_null() {
            true
        } else {
            // Fall back to DeriveAppContainerSidFromAppContainerName when the profile already
            // exists (0x800700B7) or when running in a service/CI session without a loaded
            // user profile hive. Still produces a genuine kernel AppContainer SID.
            let hr_derive =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
            if hr_derive < 0 || sid.is_null() {
                return Err(SysError::ConfinementFailed(format!(
                    "CreateAppContainerProfile failed (HRESULT=0x{:08X}) and \
                     DeriveAppContainerSidFromAppContainerName failed (HRESULT=0x{:08X})",
                    hr as u32, hr_derive as u32
                )));
            }
            false
        };

        let mut guard = Self {
            name_w,
            sid,
            created_profile,
            grants: Vec::new(),
            granted_keys: HashSet::new(),
        };

        // Grant least-privilege read/write/execute/delete access (excluding WRITE_DAC/WRITE_OWNER)
        // to workspace_root, tmp_dir, and explicit read_write_paths.
        guard.grant_path(ws_path, APPCONTAINER_RW_ACCESS)?;
        guard.grant_path(tmp_path, APPCONTAINER_RW_ACCESS)?;
        for p in rw_paths {
            guard.grant_path(p, APPCONTAINER_RW_ACCESS)?;
        }

        // Grant read-only + execute access to explicit read_only_paths (skipping paths already
        // granted full rw access above).
        let ro_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        for p in ro_paths {
            guard.grant_path(p, ro_mask)?;
        }

        Ok(guard)
    }

    fn grant_path(&mut self, path: &Path, access_mask: u32) -> SysResult<()> {
        let key = normalize_windows_path_for_compare(path);
        if !self.granted_keys.insert(key) {
            return Ok(());
        }
        let is_dir = fs::symlink_metadata(path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let path_w = encode_path_wide_nul(path, "dacl grant")?;
        set_dacl_entry(&path_w, self.sid, access_mask, GRANT_ACCESS, is_dir).map_err(|code| {
            SysError::ConfinementFailed(format!(
                "failed to grant AppContainer DACL on {} (Win32 error {code})",
                path.display()
            ))
        })?;
        self.grants.push(AclGrant { path_w });
        Ok(())
    }

    fn sid(&self) -> PSID {
        self.sid
    }
}

impl Drop for AppContainerGuard {
    fn drop(&mut self) {
        // 1. Best-effort revoke all temporary AppContainer ACEs in reverse order.
        for grant in self.grants.iter().rev() {
            let _ = set_dacl_entry(&grant.path_w, self.sid, 0, REVOKE_ACCESS, false);
        }
        // 2. Delete the ephemeral AppContainer profile if we created it.
        if self.created_profile {
            unsafe {
                let _ = DeleteAppContainerProfile(self.name_w.as_ptr());
            }
        }
        // 3. SIDs from CreateAppContainerProfile / DeriveAppContainerSidFromAppContainerName
        //    MUST be freed with FreeSid (never LocalFree).
        if !self.sid.is_null() {
            unsafe {
                let _ = FreeSid(self.sid);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PROC_THREAD_ATTRIBUTE_LIST Owner (Handle List + Security Capabilities)
// ---------------------------------------------------------------------------

struct ProcThreadAttributeList {
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    _storage: Box<[usize]>,
}

impl ProcThreadAttributeList {
    fn new(attr_count: u32) -> SysResult<Self> {
        let mut size: usize = 0;
        let ok =
            unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), attr_count, 0, &mut size) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return Err(SysError::ConfinementFailed(format!(
                    "InitializeProcThreadAttributeList(size query) failed (Win32 error {err})"
                )));
            }
        }
        if size == 0 {
            return Err(SysError::ConfinementFailed(
                "InitializeProcThreadAttributeList returned zero buffer size".into(),
            ));
        }

        let words = size.div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; words].into_boxed_slice();
        let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();

        let ok = unsafe { InitializeProcThreadAttributeList(list_ptr, attr_count, 0, &mut size) };
        if ok == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "InitializeProcThreadAttributeList failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(Self {
            ptr: list_ptr,
            _storage: storage,
        })
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }
}

struct SpawnAttributes {
    // Field declaration order is critical: `attr_list` MUST drop first so
    // `DeleteProcThreadAttributeList` runs before any backing buffer is freed.
    attr_list: ProcThreadAttributeList,
    _inherit_handles: Box<[HANDLE]>,
    _sec_caps: Option<Box<SECURITY_CAPABILITIES>>,
    _cap_attrs: Option<Box<[SID_AND_ATTRIBUTES]>>,
    _cap_sid_bufs: Option<Box<[[u64; 9]]>>,
}

impl SpawnAttributes {
    fn new(
        raw_inherit_handles: Vec<HANDLE>,
        app_container_sid: Option<PSID>,
        allow_network: bool,
    ) -> SysResult<Self> {
        // Deduplicate handles and filter invalid values; Win32 rejects duplicates in
        // PROC_THREAD_ATTRIBUTE_HANDLE_LIST with ERROR_INVALID_PARAMETER.
        let mut deduped: Vec<HANDLE> = Vec::with_capacity(raw_inherit_handles.len());
        for h in raw_inherit_handles {
            if !h.is_null() && h != INVALID_HANDLE_VALUE && !deduped.contains(&h) {
                deduped.push(h);
            }
        }
        if deduped.is_empty() {
            return Err(SysError::ConfinementFailed(
                "PROC_THREAD_ATTRIBUTE_HANDLE_LIST requires at least one valid stdio handle".into(),
            ));
        }

        let attr_count = if app_container_sid.is_some() { 2 } else { 1 };
        let attr_list = ProcThreadAttributeList::new(attr_count)?;

        let inherit_handles = deduped.into_boxed_slice();
        let ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list.ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                inherit_handles.as_ptr().cast(),
                inherit_handles.len() * std::mem::size_of::<HANDLE>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(SysError::ConfinementFailed(format!(
                "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut sec_caps_opt: Option<Box<SECURITY_CAPABILITIES>> = None;
        let mut cap_attrs_opt: Option<Box<[SID_AND_ATTRIBUTES]>> = None;
        let mut cap_sid_bufs_opt: Option<Box<[[u64; 9]]>> = None;

        if let Some(ac_sid) = app_container_sid {
            let sec_caps = if allow_network {
                // 72-byte 8-byte-aligned storage (>= SECURITY_MAX_SID_SIZE == 68).
                let mut sid_bufs = vec![[0u64; 9]; 1].into_boxed_slice();
                let mut cb_sid = SECURITY_MAX_SID_SIZE;
                let ok = unsafe {
                    CreateWellKnownSid(
                        WinCapabilityInternetClientSid,
                        ptr::null_mut(),
                        sid_bufs[0].as_mut_ptr().cast(),
                        &mut cb_sid,
                    )
                };
                if ok == 0 {
                    return Err(SysError::ConfinementFailed(format!(
                        "CreateWellKnownSid(WinCapabilityInternetClientSid) failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }

                let mut cap_attrs = vec![SID_AND_ATTRIBUTES {
                    Sid: sid_bufs[0].as_mut_ptr().cast(),
                    Attributes: SE_GROUP_ENABLED,
                }]
                .into_boxed_slice();

                let caps = Box::new(SECURITY_CAPABILITIES {
                    AppContainerSid: ac_sid,
                    Capabilities: cap_attrs.as_mut_ptr(),
                    CapabilityCount: cap_attrs.len() as u32,
                    Reserved: 0,
                });
                cap_sid_bufs_opt = Some(sid_bufs);
                cap_attrs_opt = Some(cap_attrs);
                caps
            } else {
                // Air-gapped default: 0 capabilities -> kernel WFP blocks all sockets.
                Box::new(SECURITY_CAPABILITIES {
                    AppContainerSid: ac_sid,
                    Capabilities: ptr::null_mut(),
                    CapabilityCount: 0,
                    Reserved: 0,
                })
            };

            let ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    (&raw const *sec_caps).cast(),
                    std::mem::size_of::<SECURITY_CAPABILITIES>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(SysError::ConfinementFailed(format!(
                    "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            sec_caps_opt = Some(sec_caps);
        }

        Ok(Self {
            attr_list,
            _inherit_handles: inherit_handles,
            _sec_caps: sec_caps_opt,
            _cap_attrs: cap_attrs_opt,
            _cap_sid_bufs: cap_sid_bufs_opt,
        })
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.attr_list.ptr
    }
}

// ---------------------------------------------------------------------------
// Stdio Pipes & Bounded Pipe Capture (Matching crate::process)
// ---------------------------------------------------------------------------

fn create_inheritable_pipe() -> SysResult<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
    if ok == 0 {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }
    Ok((OwnedHandle::new(read_h), OwnedHandle::new(write_h)))
}

fn set_handle_not_inheritable(handle: &OwnedHandle) -> SysResult<()> {
    let ok = unsafe { SetHandleInformation(handle.raw(), HANDLE_FLAG_INHERIT, 0) };
    if ok == 0 {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn open_nul_stdin() -> SysResult<OwnedHandle> {
    let nul_w = encode_wide_nul(r"\\.\NUL", "nul device")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let h = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(SysError::Io(std::io::Error::last_os_error()));
    }
    Ok(OwnedHandle::new(h))
}

fn read_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
    stream_kind: StreamKind,
    sink: Option<StreamSink>,
    strip_ansi_live: bool,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if detached.load(Ordering::Acquire) {
                    continue;
                }
                if let Some(ref cb) = sink {
                    if strip_ansi_live {
                        let clean = strip_ansi_escapes(&buf[..n]);
                        if !clean.is_empty() {
                            (cb.0)(stream_kind, &clean);
                        }
                    } else {
                        (cb.0)(stream_kind, &buf[..n]);
                    }
                }
                if let Ok(mut guard) = shared.lock() {
                    if detached.load(Ordering::Acquire) {
                        continue;
                    }
                    let (ref mut out, ref mut truncated) = *guard;
                    if out.len() < max_bytes {
                        let remaining = max_bytes - out.len();
                        let take = n.min(remaining);
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            *truncated = true;
                        }
                    } else {
                        *truncated = true;
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn join_with_timeout(
    handle: thread::JoinHandle<()>,
    shared: Arc<Mutex<(Vec<u8>, bool)>>,
    detached: Arc<AtomicBool>,
    grace: Duration,
) -> (Vec<u8>, bool) {
    let deadline = Instant::now() + grace;
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            detached.store(true, Ordering::Release);
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            let out = std::mem::take(&mut guard.0);
            return (out, true);
        }
        thread::sleep(Duration::from_millis(1));
    }
    let _ = handle.join();
    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
    let out = std::mem::take(&mut guard.0);
    (out, guard.1)
}

struct PipeCapture {
    out_handle: thread::JoinHandle<()>,
    err_handle: thread::JoinHandle<()>,
    out_buf: Arc<Mutex<(Vec<u8>, bool)>>,
    err_buf: Arc<Mutex<(Vec<u8>, bool)>>,
    out_detached: Arc<AtomicBool>,
    err_detached: Arc<AtomicBool>,
}

impl PipeCapture {
    fn spawn<R1, R2>(
        stdout: Option<R1>,
        stderr: Option<R2>,
        max_output_bytes: usize,
        on_output: Option<StreamSink>,
        strip_ansi: bool,
    ) -> Self
    where
        R1: Read + Send + 'static,
        R2: Read + Send + 'static,
    {
        let stdout_cap = if max_output_bytes == 1 {
            1
        } else {
            max_output_bytes / 2
        };
        let stderr_cap = max_output_bytes.saturating_sub(stdout_cap);

        let out_buf = Arc::new(Mutex::new((Vec::new(), false)));
        let err_buf = Arc::new(Mutex::new((Vec::new(), false)));
        let out_detached = Arc::new(AtomicBool::new(false));
        let err_detached = Arc::new(AtomicBool::new(false));

        let out_shared = Arc::clone(&out_buf);
        let err_shared = Arc::clone(&err_buf);
        let out_det = Arc::clone(&out_detached);
        let err_det = Arc::clone(&err_detached);
        let out_sink = on_output.clone();
        let err_sink = on_output;

        let out_handle = thread::spawn(move || {
            if let Some(r) = stdout {
                read_bounded(
                    r,
                    stdout_cap,
                    out_shared,
                    out_det,
                    StreamKind::Stdout,
                    out_sink,
                    strip_ansi,
                );
            }
        });
        let err_handle = thread::spawn(move || {
            if let Some(r) = stderr {
                read_bounded(
                    r,
                    stderr_cap,
                    err_shared,
                    err_det,
                    StreamKind::Stderr,
                    err_sink,
                    strip_ansi,
                );
            }
        });

        Self {
            out_handle,
            err_handle,
            out_buf,
            err_buf,
            out_detached,
            err_detached,
        }
    }

    fn finish(self, grace: Duration, strip_ansi: bool) -> (Vec<u8>, Vec<u8>, bool) {
        let (raw_stdout, out_trunc) =
            join_with_timeout(self.out_handle, self.out_buf, self.out_detached, grace);
        let (raw_stderr, err_trunc) =
            join_with_timeout(self.err_handle, self.err_buf, self.err_detached, grace);

        let stdout = if strip_ansi {
            strip_ansi_escapes(&raw_stdout)
        } else {
            raw_stdout
        };
        let stderr = if strip_ansi {
            strip_ansi_escapes(&raw_stderr)
        } else {
            raw_stderr
        };

        (stdout, stderr, out_trunc || err_trunc)
    }
}

// ---------------------------------------------------------------------------
// Public Backend API
// ---------------------------------------------------------------------------

fn allow_windows_job_only() -> bool {
    std::env::var("VERSO_WINDOWS_ALLOW_JOB_ONLY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Confine the CURRENT process on Windows inside a hardened Job Object
/// (extended limits + basic UI restrictions).
///
/// Note: Windows cannot retroactively apply an AppContainer token to an already-running
/// process; full AppContainer + Job Object confinement is enforced at process creation
/// time inside [`WindowsJobBackend::exec`]. Fails closed unless `VERSO_WINDOWS_ALLOW_JOB_ONLY`
/// is explicitly set to `1`/`true`.
pub fn confine_current_process(
    _workspace_root: &Path,
    _tmp_dir: &Path,
    policy: &SandboxPolicy,
    _extra_rw_paths: &[PathBuf],
) -> SysResult<()> {
    policy
        .validate()
        .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;
    if !allow_windows_job_only() {
        return Err(SysError::ConfinementFailed(
            "Windows cannot retroactively apply AppContainer isolation to an already-running \
             process; use WindowsJobBackend::exec or set VERSO_WINDOWS_ALLOW_JOB_ONLY=1 to \
             explicitly opt into Job-Object-only confinement"
                .into(),
        ));
    }
    let job = OwnedJob::create_for_policy(policy)?;
    job.assign(unsafe { GetCurrentProcess() })?;
    // Intentionally leak the handle so the Job remains active for the lifetime of this worker.
    std::mem::forget(job);
    Ok(())
}

/// Windows native kernel sandbox backend enforcing Win32 AppContainer + Job Object isolation.
#[derive(Debug, Default)]
pub struct WindowsJobBackend;

/// Type alias highlighting AppContainer + Job Object kernel confinement on Windows.
pub type WindowsAppContainerBackend = WindowsJobBackend;

impl IsolationBackend for WindowsJobBackend {
    fn name(&self) -> &'static str {
        "windows-appcontainer-job-sandbox"
    }

    fn tier(&self) -> IsolationTier {
        IsolationTier::NativeKernel
    }

    fn exec(&self, spec: &ExecSpec) -> SysResult<ExecOutput> {
        let started = Instant::now();
        spec.policy
            .validate()
            .map_err(|e| SysError::ConfinementFailed(e.to_string()))?;

        // Fail-closed validation against `deny_paths` and symlinks/reparse points BEFORE
        // creating directories, granting any DACL, or spawning any process.
        let deny_paths = &spec.policy.fs.deny_paths;
        ensure_safe_dir_not_denied(&spec.workspace_root, deny_paths, "workspace_root")?;
        ensure_safe_dir_not_denied(&spec.tmp_dir, deny_paths, "tmp_dir")?;

        let ws_resolved = validate_and_resolve_grant_path(
            &spec.workspace_root,
            deny_paths,
            true,
            "workspace_root",
        )?
        .ok_or_else(|| {
            SysError::ConfinementFailed("workspace_root could not be resolved".into())
        })?;
        let tmp_resolved =
            validate_and_resolve_grant_path(&spec.tmp_dir, deny_paths, true, "tmp_dir")?
                .ok_or_else(|| {
                    SysError::ConfinementFailed("tmp_dir could not be resolved".into())
                })?;
        let cwd_resolved = validate_and_resolve_grant_path(&spec.cwd, deny_paths, true, "cwd")?
            .ok_or_else(|| SysError::ConfinementFailed("cwd could not be resolved".into()))?;

        let mut rw_resolved = Vec::new();
        for p in &spec.policy.fs.read_write_paths {
            if let Some(resolved) =
                validate_and_resolve_grant_path(p, deny_paths, false, "read_write_path")?
            {
                rw_resolved.push(resolved);
            }
        }
        let mut ro_resolved = Vec::new();
        for p in &spec.policy.fs.read_only_paths {
            if let Some(resolved) =
                validate_and_resolve_grant_path(p, deny_paths, false, "read_only_path")?
            {
                ro_resolved.push(resolved);
            }
        }

        // Fail-closed AppContainer by default; only explicit opt-in allows Job-only mode.
        let allow_job_only = allow_windows_job_only();

        // Never silently widen loopback/proxy-only network policies into unrestricted direct
        // internet (`WinCapabilityInternetClientSid`) inside a Windows AppContainer.
        if !allow_job_only
            && !spec.policy.network.allow_direct_network
            && (spec.policy.network.proxy_port.is_some() || spec.policy.network.allow_loopback)
        {
            return Err(SysError::ConfinementFailed(
                "loopback/proxy egress confinement is not yet supported inside Windows \
                 AppContainer; refusing to widen to unrestricted direct internet \
                 (WinCapabilityInternetClientSid)"
                    .into(),
            ));
        }

        // Declared FIRST so on any early return or panic, AppContainerGuard drops LAST
        // (after OwnedJob terminates the process tree and all process handles close).
        let app_container = if allow_job_only {
            None
        } else {
            Some(AppContainerGuard::create_for_exec(
                &ws_resolved,
                &tmp_resolved,
                &rw_resolved,
                &ro_resolved,
            )?)
        };

        let job = OwnedJob::create_for_policy(&spec.policy)?;

        let mut child_env = spec.policy.build_child_env(&ws_resolved, &tmp_resolved);
        // Windows `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
        // (AppContainer) queries `LOCALAPPDATA`, `USERPROFILE`, `TEMP`, `TMP`, and `windir`
        // inside `lpEnvironment` during lowbox initialization; omitting them fails with
        // `ERROR_ENVVAR_NOT_FOUND` (os error 203). Point profile/temp vars at the confined
        // sandbox directories so zero host user-profile paths are exposed.
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ws_str = ws_resolved.to_string_lossy().into_owned();
        let tmp_str = tmp_resolved.to_string_lossy().into_owned();
        for (k, v) in [
            ("USERPROFILE", ws_str),
            ("LOCALAPPDATA", tmp_str.clone()),
            ("APPDATA", tmp_str.clone()),
            ("TEMP", tmp_str.clone()),
            ("TMP", tmp_str),
            ("windir", system_root),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD".to_string()),
        ] {
            if !child_env.keys().any(|ek| ek.eq_ignore_ascii_case(k)) {
                child_env.insert(k.to_string(), v);
            }
        }
        let env_block = build_unicode_env_block(&child_env, spec.policy.safe_default_path)?;
        let mut cmd_line = format_windows_command_line(&spec.program, &spec.args)?;
        let cwd_w = encode_path_wide_nul(&cwd_resolved, "cwd")?;

        // Explicit stdio pipes with HANDLE_FLAG_INHERIT cleared on all parent ends.
        let (stdout_read, stdout_write) = create_inheritable_pipe()?;
        set_handle_not_inheritable(&stdout_read)?;

        let (stderr_read, stderr_write) = create_inheritable_pipe()?;
        set_handle_not_inheritable(&stderr_read)?;

        let (stdin_read, stdin_write) = if spec.stdin.is_some() {
            let (r, w) = create_inheritable_pipe()?;
            set_handle_not_inheritable(&w)?;
            (r, Some(w))
        } else {
            (open_nul_stdin()?, None)
        };

        let allow_network = spec.policy.network.allow_direct_network;

        let spawn_attrs = SpawnAttributes::new(
            vec![stdin_read.raw(), stdout_write.raw(), stderr_write.raw()],
            app_container.as_ref().map(AppContainerGuard::sid),
            allow_network,
        )?;

        let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si_ex.StartupInfo.hStdInput = stdin_read.raw();
        si_ex.StartupInfo.hStdOutput = stdout_write.raw();
        si_ex.StartupInfo.hStdError = stderr_write.raw();
        si_ex.lpAttributeList = spawn_attrs.as_ptr();

        let mut creation_flags = CREATE_SUSPENDED
            | CREATE_NO_WINDOW
            | EXTENDED_STARTUPINFO_PRESENT
            | CREATE_UNICODE_ENVIRONMENT;
        if spec.policy.limits.background_qos {
            creation_flags |= BELOW_NORMAL_PRIORITY_CLASS;
        }

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                ptr::null(),
                cmd_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                TRUE,
                creation_flags,
                env_block.as_ptr().cast(),
                cwd_w.as_ptr(),
                &raw const si_ex.StartupInfo,
                &mut pi,
            )
        };

        // Close parent copies of child-inherited stdio handles and attribute list right away
        // so stdout/stderr EOF is never blocked by our own handle table.
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write);
        drop(spawn_attrs);

        if created == 0 {
            let err = std::io::Error::last_os_error();
            let profile_created = app_container.as_ref().map(|g| g.created_profile);
            return Err(SysError::ConfinementFailed(format!(
                "CreateProcessW failed for {:?} (appcontainer_profile_created={profile_created:?}): {err}",
                spec.program
            )));
        }

        // Immediately guard the suspended process so any error terminates & closes both handles.
        let suspended = SuspendedProcess::new(pi.hProcess, pi.hThread);
        let process_handle = suspended.assign_and_resume(&job)?;

        // Spawn bounded pipe readers and optional stdin writer ONLY after ResumeThread succeeds.
        let stdout_file = unsafe { File::from_raw_handle(stdout_read.into_raw()) };
        let stderr_file = unsafe { File::from_raw_handle(stderr_read.into_raw()) };
        let pipes = PipeCapture::spawn(
            Some(stdout_file),
            Some(stderr_file),
            spec.policy.limits.max_output_bytes,
            spec.on_output.clone(),
            spec.policy.limits.strip_ansi_output,
        );

        let stdin_writer = if let Some(ref input) = spec.stdin
            && let Some(stdin_w_handle) = stdin_write
        {
            let data = input.clone();
            let mut stdin_file = unsafe { File::from_raw_handle(stdin_w_handle.into_raw()) };
            Some(thread::spawn(move || {
                let _ = stdin_file.write_all(&data);
                drop(stdin_file);
            }))
        } else {
            drop(stdin_write);
            None
        };

        let timeout = Duration::from_millis(spec.policy.limits.timeout_ms);
        let mut timed_out = false;
        let mut interrupted = false;
        let mut exited = false;

        loop {
            if is_interrupted() {
                interrupted = true;
                job.terminate(130);
                unsafe {
                    let _ = WaitForSingleObject(process_handle.raw(), 500);
                }
                break;
            }
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                timed_out = true;
                job.terminate(124);
                unsafe {
                    let _ = WaitForSingleObject(process_handle.raw(), 500);
                }
                break;
            }
            let remaining_ms = timeout
                .saturating_sub(elapsed)
                .as_millis()
                .min(WAIT_SLICE_MS as u128) as u32;
            let wait_res =
                unsafe { WaitForSingleObject(process_handle.raw(), remaining_ms.max(1)) };
            if wait_res == WAIT_OBJECT_0 {
                exited = true;
                break;
            } else if wait_res == WAIT_TIMEOUT {
                continue;
            } else {
                let err = std::io::Error::last_os_error();
                job.terminate(1);
                unsafe {
                    let _ = WaitForSingleObject(process_handle.raw(), 500);
                }
                drop(job);
                drop(process_handle);
                let _ = pipes.finish(Duration::from_millis(50), false);
                if let Some(t) = stdin_writer {
                    let _ = t.join();
                }
                drop(app_container);
                return Err(SysError::Io(err));
            }
        }

        let exit_code = if interrupted {
            130
        } else if timed_out {
            124
        } else if exited {
            let mut raw_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(process_handle.raw(), &mut raw_code) };
            if ok != 0 && raw_code != STILL_ACTIVE as u32 {
                raw_code as i32
            } else {
                -1
            }
        } else {
            -1
        };

        // Strict teardown order:
        // 1. Drop/terminate Job Object BEFORE draining pipes and joining stdin_writer so
        //    no grandchild can hold pipe handles open and cause a join deadlock.
        drop(job);
        // 2. Close the primary process handle.
        drop(process_handle);
        // 3. Drain bounded stdout/stderr pipes with 150ms grace and optional ANSI stripping.
        let (stdout, stderr, truncated) =
            pipes.finish(PIPE_DRAIN_GRACE, spec.policy.limits.strip_ansi_output);
        // 4. Join stdin_writer cleanly.
        if let Some(t) = stdin_writer {
            let _ = t.join();
        }
        // 5. Revoke DACL ACEs, delete AppContainer profile, and FreeSid ONLY AFTER
        //    the job and process have fully exited.
        drop(app_container);

        Ok(ExecOutput {
            exit_code,
            timed_out,
            stdout,
            stderr,
            duration_us: started.elapsed().as_micros() as u64,
            truncated,
            limit_exceeded: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_wide_nul(wide: &[u16]) -> String {
        assert_eq!(wide.last(), Some(&0), "must be NUL-terminated");
        String::from_utf16(&wide[..wide.len() - 1]).expect("valid UTF-16")
    }

    fn make_spec(
        program: &str,
        args: Vec<&str>,
        ws: &Path,
        tmp: &Path,
        policy: SandboxPolicy,
        stdin: Option<Vec<u8>>,
    ) -> ExecSpec {
        ExecSpec {
            program: program.to_string(),
            args: args.into_iter().map(String::from).collect(),
            cwd: ws.to_path_buf(),
            workspace_root: ws.to_path_buf(),
            tmp_dir: tmp.to_path_buf(),
            policy,
            stdin,
            overlay: None,
            on_output: None,
        }
    }

    #[test]
    fn command_line_quoting_handles_spaces_quotes_backslashes_and_empty_args() {
        let wide = format_windows_command_line(
            r"C:\Program Files\My App\tool.exe",
            &[
                "simple".into(),
                "".into(),
                "hello world".into(),
                r#"a"b"#.into(),
                r#"a\"b"#.into(),
                r"C:\Dir With Space\".into(),
                r"a\\b".into(),
                r"a\\ b".into(),
            ],
        )
        .unwrap();
        let rendered = decode_wide_nul(&wide);
        assert_eq!(
            rendered,
            r#""C:\Program Files\My App\tool.exe" simple "" "hello world" "a\"b" "a\\\"b" "C:\Dir With Space\\" a\\b "a\\ b""#
        );
    }

    #[test]
    fn command_line_quoting_rejects_empty_program_and_nul_bytes() {
        assert!(format_windows_command_line("", &[]).is_err());
        assert!(format_windows_command_line("cmd\0.exe", &[]).is_err());
        assert!(format_windows_command_line("cmd", &["ok".into(), "bad\0arg".into()]).is_err());
    }

    #[test]
    fn unicode_env_block_sorts_case_insensitively_deduplicates_and_preserves_system_vars() {
        let mut env = BTreeMap::new();
        env.insert("zebra".into(), "1".into());
        env.insert("ALPHA".into(), "2".into());
        env.insert("PATH".into(), r"C:\Default".into());
        env.insert("Path".into(), r"C:\Override".into());

        let block = build_unicode_env_block(&env, true).unwrap();
        assert!(block.len() >= 2);
        assert_eq!(&block[block.len() - 2..], &[0, 0]);

        // Split NUL-separated UTF-16 entries before the final terminating NUL.
        let mut entries: Vec<String> = Vec::new();
        for slice in block[..block.len() - 1].split(|&u| u == 0) {
            if !slice.is_empty() {
                entries.push(String::from_utf16(slice).unwrap());
            }
        }

        // Verify strictly sorted in case-insensitive uppercase order.
        let keys_upper: Vec<String> = entries
            .iter()
            .map(|e| e.split_once('=').unwrap().0.to_uppercase())
            .collect();
        let mut sorted = keys_upper.clone();
        sorted.sort();
        assert_eq!(keys_upper, sorted);

        // Verify Path/PATH deduplicated to a single entry and SystemRoot/SystemDrive/ComSpec exist.
        assert_eq!(
            keys_upper.iter().filter(|k| k.as_str() == "PATH").count(),
            1
        );
        assert!(entries.iter().any(|e| e == r"Path=C:\Override"));
        assert!(keys_upper.iter().any(|k| k == "SYSTEMROOT"));
        assert!(keys_upper.iter().any(|k| k == "SYSTEMDRIVE"));
        assert!(keys_upper.iter().any(|k| k == "COMSPEC"));

        // Empty block with preserve_system_vars=false is double-NUL terminated.
        let empty = build_unicode_env_block(&BTreeMap::new(), false).unwrap();
        assert_eq!(empty, vec![0, 0]);
    }

    #[test]
    fn unicode_env_block_rejects_invalid_keys_and_nul_bytes() {
        let mut bad_key = BTreeMap::new();
        bad_key.insert("A=B".into(), "1".into());
        assert!(build_unicode_env_block(&bad_key, false).is_err());

        let mut empty_key = BTreeMap::new();
        empty_key.insert(String::new(), "1".into());
        assert!(build_unicode_env_block(&empty_key, false).is_err());

        let mut nul_val = BTreeMap::new();
        nul_val.insert("OK".into(), "bad\0val".into());
        assert!(build_unicode_env_block(&nul_val, false).is_err());
    }

    #[test]
    fn deny_paths_overlap_handles_case_insensitivity_prefixes_and_boundaries() {
        let deny = [PathBuf::from(r"C:\Users\Alice\.ssh")];

        // Exact match (different case & slash style) -> denied.
        assert!(validate_path_not_denied(Path::new(r"c:/users/alice/.SSH"), &deny).is_err());
        // Extended verbatim prefix -> denied.
        assert!(
            validate_path_not_denied(Path::new(r"\\?\C:\Users\Alice\.ssh\id_rsa"), &deny).is_err()
        );
        // Ancestor of denied path -> denied (cannot grant parent directory containing denied subtree).
        assert!(validate_path_not_denied(Path::new(r"C:\Users\Alice"), &deny).is_err());
        assert!(validate_path_not_denied(Path::new(r"C:\"), &deny).is_err());
        // Traversal resolving into denied path -> denied.
        assert!(
            validate_path_not_denied(Path::new(r"C:\Users\Alice\work\..\.ssh"), &deny).is_err()
        );

        // Sibling with shared string prefix must NOT false-positive.
        assert!(validate_path_not_denied(Path::new(r"C:\Users\Alice\.ssh2"), &deny).is_ok());
        assert!(validate_path_not_denied(Path::new(r"C:\Users\Alice\workspace"), &deny).is_ok());
    }

    #[test]
    fn app_container_profile_name_within_win32_limits() {
        let name = make_app_container_name(u32::MAX, u64::MAX);
        assert!(
            name.len() <= 64,
            "AppContainer name exceeds 64 chars: {name}"
        );
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.'),
            "unexpected charset in AppContainer name: {name}"
        );
    }

    #[test]
    fn appcontainer_exec_allows_workspace_tmp_and_stdin() {
        let backend = WindowsJobBackend;
        assert_eq!(backend.name(), "windows-appcontainer-job-sandbox");
        assert_eq!(backend.tier(), IsolationTier::NativeKernel);

        let base = std::env::temp_dir().join(format!(
            "verso-win-ac-ok-{}",
            APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();

        let policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(10));

        // 1. Workspace and tmp_dir writes succeed inside AppContainer.
        let out = backend
            .exec(&make_spec(
                "cmd",
                vec![
                    "/C",
                    "echo",
                    "hello-verso",
                    ">",
                    "out.txt",
                    "&&",
                    "type",
                    "out.txt",
                ],
                &ws,
                &tmp,
                policy.clone(),
                None,
            ))
            .unwrap();
        assert!(out.success(), "stderr={}", out.stderr_str());
        assert_eq!(out.stdout_str().trim(), "hello-verso");
        assert!(ws.join("out.txt").exists());

        let tmp_file = tmp.join("t.txt");
        let tmp_file_str = tmp_file.display().to_string();
        let tmp_out = backend
            .exec(&make_spec(
                "cmd",
                vec!["/C", "echo", "tmp-ok", ">", &tmp_file_str],
                &ws,
                &tmp,
                policy.clone(),
                None,
            ))
            .unwrap();
        assert!(tmp_out.success(), "stderr={}", tmp_out.stderr_str());
        assert!(tmp_file.exists());

        // 2. Stdin piping delivers bytes cleanly and reaches EOF.
        let stdin_out = backend
            .exec(&make_spec(
                "findstr",
                vec!["^"],
                &ws,
                &tmp,
                policy,
                Some(b"stdin-line-1\r\nstdin-line-2\r\n".to_vec()),
            ))
            .unwrap();
        assert!(stdin_out.success(), "stderr={}", stdin_out.stderr_str());
        assert!(stdin_out.stdout_str().contains("stdin-line-1"));
        assert!(stdin_out.stdout_str().contains("stdin-line-2"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn appcontainer_blocks_host_escape_writes_and_private_reads() {
        let backend = WindowsJobBackend;
        let base = std::env::temp_dir().join(format!(
            "verso-win-ac-escape-{}",
            APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let host_secret_dir = base.join("host-secret");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(&host_secret_dir).unwrap();

        let secret_file = host_secret_dir.join("secret.txt");
        fs::write(&secret_file, "TOP_SECRET_VERSO_TOKEN").unwrap();
        let escape_target = base.join("escape.txt");

        let policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(10));

        // 1. Writing outside workspace/tmp is blocked by AppContainer kernel ACLs.
        let escape_target_str = escape_target.display().to_string();
        let blocked_write = backend
            .exec(&make_spec(
                "cmd",
                vec!["/C", "echo", "pwn", ">", &escape_target_str],
                &ws,
                &tmp,
                policy.clone(),
                None,
            ))
            .unwrap();
        assert!(
            !blocked_write.success(),
            "AppContainer must block writes outside workspace/tmp"
        );
        assert!(
            !escape_target.exists(),
            "escape target file must not be created"
        );

        // 2. Reading an ungranted host secret file is blocked by AppContainer kernel ACLs.
        let secret_file_str = secret_file.display().to_string();
        let blocked_read = backend
            .exec(&make_spec(
                "cmd",
                vec!["/C", "type", &secret_file_str],
                &ws,
                &tmp,
                policy,
                None,
            ))
            .unwrap();
        assert!(
            !blocked_read.success(),
            "AppContainer must block reading ungranted host files"
        );
        assert!(
            !blocked_read.stdout_str().contains("TOP_SECRET_VERSO_TOKEN"),
            "host secret leaked into sandbox stdout"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn appcontainer_strict_mode_blocks_outbound_network() {
        let backend = WindowsJobBackend;
        let base = std::env::temp_dir().join(format!(
            "verso-win-ac-net-{}",
            APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();

        let policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(10));
        let blocked_net = backend
            .exec(&make_spec(
                "curl.exe",
                vec!["-sS", "--connect-timeout", "2", "http://1.1.1.1"],
                &ws,
                &tmp,
                policy,
                None,
            ))
            .unwrap();
        assert!(
            !blocked_net.success(),
            "air-gapped AppContainer must block outbound network"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn job_object_enforces_timeout_reaps_process_tree_and_strips_ansi() {
        let backend = WindowsJobBackend;
        let base = std::env::temp_dir().join(format!(
            "verso-win-job-{}",
            APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();

        // 1. Timeout terminates the entire Job Object process tree promptly without hanging pipes.
        let t0 = Instant::now();
        let timeout_policy = SandboxPolicy::strict().with_timeout(Duration::from_millis(400));
        let res = backend
            .exec(&make_spec(
                "cmd",
                vec![
                    "/C", "cmd", "/C", "for", "/L", "%i", "in", "(1,0,2)", "do", "@rem",
                ],
                &ws,
                &tmp,
                timeout_policy,
                None,
            ))
            .unwrap();
        assert!(res.timed_out, "expected command to time out");
        assert_eq!(res.exit_code, 124);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "Job Object tree reap took too long: {:?}",
            t0.elapsed()
        );

        // 2. Output truncation and ANSI stripping work cleanly.
        let mut ansi_policy = SandboxPolicy::strict()
            .with_timeout(Duration::from_secs(10))
            .with_strip_ansi(true);
        ansi_policy.limits.max_output_bytes = 32;
        let out = backend
            .exec(&make_spec(
                "cmd",
                vec!["/C", "echo", "0123456789012345678901234567890123456789"],
                &ws,
                &tmp,
                ansi_policy,
                None,
            ))
            .unwrap();
        assert!(out.success());
        assert!(out.truncated, "expected stdout to be truncated at cap");
        assert!(out.stdout.len() <= 16);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deny_paths_overlap_fails_closed_before_spawn() {
        let backend = WindowsJobBackend;
        let base = std::env::temp_dir().join(format!(
            "verso-win-deny-{}",
            APP_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        let denied_dir = base.join("denied");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(&denied_dir).unwrap();

        let mut policy = SandboxPolicy::strict().with_timeout(Duration::from_secs(5));
        policy.fs.deny_paths.push(denied_dir.clone());
        policy.fs.read_only_paths.push(denied_dir.join("nested"));

        let err = backend
            .exec(&make_spec(
                "cmd",
                vec!["/C", "echo should-not-run"],
                &ws,
                &tmp,
                policy,
                None,
            ))
            .unwrap_err();
        assert!(
            matches!(err, SysError::ConfinementFailed(_)),
            "expected ConfinementFailed, got {err:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
