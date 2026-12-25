//! Hardened local-only Windows Named Pipe IPC protocol and transport.
//!
//! Security properties (hardened against security-analyst findings C-1..H-5):
//! - `PIPE_REJECT_REMOTE_CLIENTS` prevents SMB/network access.
//! - Persistent anchor handle with `FILE_FLAG_FIRST_PIPE_INSTANCE` blocks pipe
//!   squatting for the entire service lifetime (C-2).
//! - Explicit protected SDDL DACL + Medium IL SACL omitting `FILE_APPEND_DATA`
//!   (`0x0004` / `FILE_CREATE_PIPE_INSTANCE`) for `INTERACTIVE` users (C-1).
//! - Client connects using `0x0000_0183` (`FILE_READ_DATA | FILE_WRITE_DATA |
//!   FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES`), never requesting
//!   `FILE_CREATE_PIPE_INSTANCE`.
//! - RAII `ImpersonateNamedPipeClient` -> `OpenThreadToken` -> abort-on-failure
//!   `RevertToSelf`, verifies `TokenImpersonationLevel >= SecurityIdentification`,
//!   rejects `S-1-5-7` (Anonymous), checks `BUILTIN\Administrators` / `SYSTEM`
//!   membership via `CheckTokenMembership` (H-3), and verifies `ProcessIdToSessionId`
//!   (H-4).
//! - Unprivileged clients transmit bounded `.conf` text (<= 16 KiB) rather than
//!   arbitrary filesystem paths for `LocalSystem` to open (C-3).
//! - Length-prefixed frames hard-capped at 64 KiB before allocation.

use crate::receipts::{DecisionReceipt, RulePreview};
use crate::rehearsal::{ProposedRuleChange, RehearsalReport};
use crate::rules::{DnsFilterMode, SplitMode};
use crate::state::{OverrideMode, ServiceState};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::PathBuf;

pub const PIPE_NAME: &str = r"\\.\pipe\splitvpn-ctl-v1";
pub const PROTO_MIN: u16 = 1;
pub const PROTO_MAX: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_TEXT_BYTES: usize = 16 * 1024;
pub const MAX_APPS_COUNT: usize = 64;
pub const MAX_PIPE_INSTANCES: u32 = 16;

/// Production SDDL (C-1 fix):
/// - Protected DACL (`D:P`)
/// - `SY` (LocalSystem) & `BA` (Administrators): full (`GA`)
/// - `IU` (local Interactive users): `0x0012019b` (explicitly omits bit `0x0004`
///   `FILE_CREATE_PIPE_INSTANCE`, blocking post-startup pipe squatting!)
/// - Explicit Medium Integrity mandatory label (`S:(ML;;NWNR;;;ME)`).
pub const SERVICE_PIPE_SDDL: &str =
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)S:(ML;;NWNR;;;ME)";

/// Interactive-safe client access mask (omits `FILE_APPEND_DATA` / `0x0004`).
const CLIENT_PIPE_ACCESS: u32 = 0x0000_0183; // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Hello {
        min_proto: u16,
        max_proto: u16,
        client_version: String,
    },
    GetState,
    SetOverride {
        mode: OverrideMode,
    },
    SetAutoConnect {
        enabled: bool,
    },
    SetApps {
        apps: Vec<PathBuf>,
    },
    /// Transmits user-read WireGuard `.conf` text (<= 16 KiB) rather than a
    /// path for `LocalSystem` to read, eliminating arbitrary SYSTEM file reads,
    /// NTLM coercion, and `\\.\pipe\evil` impersonation (C-3).
    SetConfig {
        use_own_config: bool,
        config_name: Option<String>,
        config_text: Option<String>,
        tunnel_dns: bool,
        warp_tos_accepted: bool,
    },
    ReconnectNow,
    GetReceipts,
    PreviewRule {
        path: PathBuf,
    },
    RehearseChange {
        change: ProposedRuleChange,
    },
    StartTrial {
        change: ProposedRuleChange,
        duration_secs: u64,
    },
    UndoTrial,
    CommitTrial,
    SetLineagePolicy {
        enabled: bool,
    },
    SetVoicePriority {
        app_name: String,
        enabled: bool,
    },
    SetAvoidHomeCountry {
        enabled: bool,
    },
    SetShowIndividualProcesses {
        enabled: bool,
    },
    SetStartupOptions {
        run_on_startup: bool,
        start_minimized: bool,
    },
    SetNetworkOptions {
        per_app_dns: bool,
        bypass_lan: bool,
        instant_socket_handoff: bool,
    },
    SetSplitMode {
        mode: SplitMode,
    },
    SetAppPaused {
        path: PathBuf,
        paused: bool,
    },
    SetAppExit {
        path: PathBuf,
        profile_name: Option<String>,
    },
    SetDnsFilter {
        mode: DnsFilterMode,
    },
    SetBypassDomains {
        domains: Vec<String>,
    },
    ImportProfilePack {
        profiles: Vec<(String, String)>,
    },
    SelectSavedProfile {
        name: String,
    },
    DeleteSavedProfile {
        name: String,
    },
    ExportRedactedSupport,
    ShutdownService,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Welcome {
        negotiated_proto: u16,
        service_version: String,
        capabilities: Vec<String>,
    },
    State {
        state: Box<ServiceState>,
    },
    Receipts {
        receipts: Vec<DecisionReceipt>,
    },
    RulePreview {
        preview: RulePreview,
    },
    Rehearsal {
        report: RehearsalReport,
    },
    SupportBundle {
        redacted_json: String,
    },
    Ok,
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    IncompatibleProtocol,
    AccessDenied,
    InvalidRequest,
    Internal,
}

/// Negotiate the highest common protocol version in `[PROTO_MIN, PROTO_MAX]`.
pub fn negotiate_protocol(client_min: u16, client_max: u16) -> Option<u16> {
    if client_min > client_max {
        return None;
    }
    let lo = client_min.max(PROTO_MIN);
    let hi = client_max.min(PROTO_MAX);
    (lo <= hi).then_some(hi)
}

/// Verified Windows caller identity extracted from a connected named-pipe handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerIdentity {
    pub pid: u32,
    pub session_id: u32,
    pub user_sid: String,
    /// True ONLY when token is a member of `BUILTIN\Administrators` (`S-1-5-32-544`)
    /// or `NT AUTHORITY\SYSTEM` (`S-1-5-18`), NOT mere `TokenIsElevated` (H-3).
    pub is_admin: bool,
}

/// Returns true for real interactive Windows user SIDs (`S-1-5-21-...`,
/// `S-1-12-1-...` Entra ID) or `S-1-5-18` (SYSTEM), explicitly rejecting
/// `S-1-5-7` (`ANONYMOUS LOGON`) and any path traversal characters.
pub fn sanitize_sid_dirname(sid: &str) -> Result<String> {
    if sid.eq_ignore_ascii_case("S-1-5-7") {
        bail!("anonymous logon SID (S-1-5-7) is forbidden");
    }
    let valid_prefix = sid.starts_with("S-1-5-21-")
        || sid.starts_with("S-1-12-1-")
        || sid == "S-1-5-18";
    if !valid_prefix
        || sid.len() > 128
        || !sid.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        bail!("invalid or disallowed Windows SID format: {sid}");
    }
    Ok(sid.to_string())
}

/// Per-user rule ownership and least-privilege authorization policy.
pub fn authorize_request(
    caller: &CallerIdentity,
    active_owner_sid: Option<&str>,
    req: &IpcRequest,
) -> std::result::Result<(), (ErrorCode, String)> {
    if caller.user_sid.eq_ignore_ascii_case("S-1-5-7") {
        return Err((ErrorCode::AccessDenied, "Anonymous IPC clients are rejected.".into()));
    }
    match req {
        IpcRequest::Hello { .. } => Ok(()),
        IpcRequest::ShutdownService => {
            if caller.is_admin {
                Ok(())
            } else {
                Err((
                    ErrorCode::AccessDenied,
                    "Only an elevated administrator may stop the SplitVPN service.".into(),
                ))
            }
        }
        IpcRequest::GetState
        | IpcRequest::GetReceipts
        | IpcRequest::PreviewRule { .. }
        | IpcRequest::RehearseChange { .. }
        | IpcRequest::StartTrial { .. }
        | IpcRequest::UndoTrial
        | IpcRequest::CommitTrial
        | IpcRequest::SetLineagePolicy { .. }
        | IpcRequest::SetVoicePriority { .. }
        | IpcRequest::SetAvoidHomeCountry { .. }
        | IpcRequest::SetShowIndividualProcesses { .. }
        | IpcRequest::SetStartupOptions { .. }
        | IpcRequest::SetNetworkOptions { .. }
        | IpcRequest::SetSplitMode { .. }
        | IpcRequest::SetAppPaused { .. }
        | IpcRequest::SetAppExit { .. }
        | IpcRequest::SetDnsFilter { .. }
        | IpcRequest::SetBypassDomains { .. }
        | IpcRequest::ImportProfilePack { .. }
        | IpcRequest::SelectSavedProfile { .. }
        | IpcRequest::DeleteSavedProfile { .. }
        | IpcRequest::ExportRedactedSupport
        | IpcRequest::SetOverride { .. }
        | IpcRequest::SetAutoConnect { .. }
        | IpcRequest::SetApps { .. }
        | IpcRequest::SetConfig { .. }
        | IpcRequest::ReconnectNow => {
            if caller.is_admin {
                return Ok(());
            }
            if caller.session_id == 0 {
                return Err((
                    ErrorCode::AccessDenied,
                    "Non-admin Session 0 callers cannot mutate SplitVPN rules.".into(),
                ));
            }
            match active_owner_sid {
                None => Ok(()),
                Some(owner) if owner.eq_ignore_ascii_case(&caller.user_sid) => Ok(()),
                Some(_) => Err((
                    ErrorCode::AccessDenied,
                    "Another Windows user currently owns this SplitVPN session.".into(),
                )),
            }
        }
    }
}

/// Write a length-prefixed JSON frame, rejecting oversized payloads before sending.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        bail!("IPC frame size {} out of bounds (1..={MAX_FRAME_BYTES})", bytes.len());
    }
    let len = (bytes.len() as u32).to_le_bytes();
    w.write_all(&len)?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

/// Read a length-prefixed JSON frame, rejecting `0` or `> MAX_FRAME_BYTES` before allocating.
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(r: &mut R) -> Result<T> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        bail!("IPC frame size {len} exceeds limit {MAX_FRAME_BYTES}");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).context("decode IPC JSON frame")
}

// ------------------------------------------------ Windows Named Pipe FFI

const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const ERROR_PIPE_CONNECTED: i32 = 535;
const SDDL_REVISION_1: u32 = 1;
const OPEN_EXISTING: u32 = 3;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_IMPERSONATION_LEVEL_CLASS: u32 = 9;
const SECURITY_IMPERSONATION_IDENTIFICATION: u32 = 1; // SecurityAnonymous=0, SecurityIdentification=1, SecurityImpersonation=2
const WIN_LOCAL_SYSTEM_SID: u32 = 22;
const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buf_size: u32,
        in_buf_size: u32,
        default_timeout: u32,
        sa: *const SecurityAttributes,
    ) -> *mut c_void;
    fn ConnectNamedPipe(h: *mut c_void, overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h: *mut c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        desired_access: u32,
        share_mode: u32,
        sa: *const c_void,
        creation_disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
    fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
    fn GetCurrentThread() -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn LocalFree(h: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        rev: u32,
        sd: *mut *mut c_void,
        sd_size: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    fn ImpersonateNamedPipeClient(pipe: *mut c_void) -> i32;
    fn RevertToSelf() -> i32;
    fn OpenThreadToken(thread: *mut c_void, access: u32, open_as_self: i32, token: *mut *mut c_void) -> i32;
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn DuplicateToken(existing: *mut c_void, imp_level: u32, out: *mut *mut c_void) -> i32;
    fn CreateWellKnownSid(well_known: u32, domain: *mut c_void, sid: *mut c_void, size: *mut u32) -> i32;
    fn CheckTokenMembership(token: *mut c_void, sid: *mut c_void, is_member: *mut i32) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct LocalAllocGuard(*mut c_void);
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Fail-closed RAII impersonation guard (H-3 fix: abort if `RevertToSelf` fails).
struct ImpersonationGuard;
impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

fn token_is_well_known_member(impersonation_token: *mut c_void, well_known: u32) -> bool {
    let mut sid_buf = [0u8; 68];
    let mut sz = sid_buf.len() as u32;
    if unsafe { CreateWellKnownSid(well_known, std::ptr::null_mut(), sid_buf.as_mut_ptr().cast(), &mut sz) } == 0 {
        return false;
    }
    let mut is_member = 0i32;
    unsafe { CheckTokenMembership(impersonation_token, sid_buf.as_mut_ptr().cast(), &mut is_member) != 0 && is_member != 0 }
}

fn token_sid_and_admin(token: *mut c_void, is_impersonation_token: bool) -> Result<(String, bool)> {
    // Verify impersonation level >= SecurityIdentification when reading a client pipe token.
    if is_impersonation_token {
        let mut level = 0u32;
        let mut ret = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_IMPERSONATION_LEVEL_CLASS,
                (&mut level as *mut u32).cast(),
                4,
                &mut ret,
            )
        };
        if ok == 0 || level < SECURITY_IMPERSONATION_IDENTIFICATION {
            bail!("caller token impersonation level too low (level={level})");
        }
    }

    let mut need = 0u32;
    unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut need);
    }
    if need == 0 {
        bail!("GetTokenInformation(TokenUser) returned 0 length");
    }
    let mut buf = vec![0u8; need as usize];
    let ok = unsafe {
        GetTokenInformation(token, TOKEN_USER_CLASS, buf.as_mut_ptr().cast(), need, &mut need)
    };
    if ok == 0 {
        bail!("GetTokenInformation(TokenUser) failed: {}", std::io::Error::last_os_error());
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TokenUser) };
    let mut sid_ptr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(tu.user.sid, &mut sid_ptr) };
    if ok == 0 || sid_ptr.is_null() {
        bail!("ConvertSidToStringSidW failed: {}", std::io::Error::last_os_error());
    }
    let _guard = LocalAllocGuard(sid_ptr.cast());
    let sid = unsafe {
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len))
    };

    if sid.eq_ignore_ascii_case("S-1-5-7") {
        bail!("rejected anonymous logon caller (S-1-5-7)");
    }

    // CheckTokenMembership requires an impersonation token.
    let is_admin = if is_impersonation_token {
        token_is_well_known_member(token, WIN_BUILTIN_ADMINISTRATORS_SID)
            || token_is_well_known_member(token, WIN_LOCAL_SYSTEM_SID)
    } else {
        let mut imp: *mut c_void = std::ptr::null_mut();
        if unsafe { DuplicateToken(token, SECURITY_IMPERSONATION_IDENTIFICATION, &mut imp) } != 0 && !imp.is_null() {
            let member = token_is_well_known_member(imp, WIN_BUILTIN_ADMINISTRATORS_SID)
                || token_is_well_known_member(imp, WIN_LOCAL_SYSTEM_SID);
            unsafe { CloseHandle(imp) };
            member
        } else {
            false
        }
    };
    Ok((sid, is_admin))
}

/// Return verified identity for the current process token.
pub fn current_process_identity() -> Result<CallerIdentity> {
    let mut token: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) };
    if ok == 0 || token.is_null() {
        bail!("OpenProcessToken failed: {}", std::io::Error::last_os_error());
    }
    let res = token_sid_and_admin(token, false);
    unsafe { CloseHandle(token) };
    let (user_sid, is_admin) = res?;
    let pid = std::process::id();
    let mut session_id = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 {
        bail!("ProcessIdToSessionId failed: {}", std::io::Error::last_os_error());
    }
    Ok(CallerIdentity { pid, session_id, user_sid, is_admin })
}

/// Extract verified caller identity from a connected named-pipe handle.
fn pipe_caller_identity(pipe: *mut c_void) -> Result<CallerIdentity> {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        bail!("GetNamedPipeClientProcessId failed: {}", std::io::Error::last_os_error());
    }
    let mut session_id = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 {
        bail!("ProcessIdToSessionId({pid}) failed: {}", std::io::Error::last_os_error());
    }

    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        bail!("ImpersonateNamedPipeClient failed: {}", std::io::Error::last_os_error());
    }
    let _revert = ImpersonationGuard;
    let mut token: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    if ok == 0 || token.is_null() {
        bail!("OpenThreadToken failed: {}", std::io::Error::last_os_error());
    }
    let res = token_sid_and_admin(token, true);
    unsafe { CloseHandle(token) };
    let (user_sid, is_admin) = res?;
    Ok(CallerIdentity { pid, session_id, user_sid, is_admin })
}

/// Create one hardened named-pipe server instance. Hold the `first_instance = true`
/// anchor handle open for the entire service lifetime so the kernel never drops
/// the pipe refcount to zero (C-2 fix).
pub fn create_pipe_instance(pipe_name: &str, sddl: &str, first_instance: bool) -> Result<PipeServerHandle> {
    let w_name = wide_z(pipe_name);
    let w_sddl = wide_z(sddl);
    let mut sd: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        bail!("bad pipe SDDL '{sddl}': {}", std::io::Error::last_os_error());
    }
    let _sd_guard = LocalAllocGuard(sd);
    let sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let open_mode = PIPE_ACCESS_DUPLEX | if first_instance { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let h = unsafe {
        CreateNamedPipeW(
            w_name.as_ptr(),
            open_mode,
            pipe_mode,
            MAX_PIPE_INSTANCES,
            MAX_FRAME_BYTES as u32,
            MAX_FRAME_BYTES as u32,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        bail!("CreateNamedPipeW({pipe_name}) failed: {}", std::io::Error::last_os_error());
    }
    Ok(PipeServerHandle { raw: h })
}

/// Owns a server-side Windows Named Pipe handle.
pub struct PipeServerHandle {
    raw: *mut c_void,
}

unsafe impl Send for PipeServerHandle {}

impl PipeServerHandle {
    /// Block until a local client connects, then return its verified identity
    /// and a `std::fs::File` wrapping the handle for framed I/O.
    pub fn accept(self) -> Result<(CallerIdentity, std::fs::File)> {
        let ok = unsafe { ConnectNamedPipe(self.raw, std::ptr::null_mut()) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED) {
                return Err(err).context("ConnectNamedPipe");
            }
        }
        let caller = pipe_caller_identity(self.raw)?;
        let raw = self.raw;
        std::mem::forget(self); // ownership transferred to File
        let file = unsafe { std::fs::File::from_raw_handle(raw as RawHandle) };
        Ok((caller, file))
    }
}

impl Drop for PipeServerHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE {
            unsafe {
                DisconnectNamedPipe(self.raw);
                CloseHandle(self.raw);
            }
        }
    }
}

/// Standard-user named-pipe IPC client.
pub struct IpcClient {
    file: std::fs::File,
}

impl IpcClient {
    /// Connect to `pipe_name` using `CLIENT_PIPE_ACCESS` (omitting
    /// `FILE_CREATE_PIPE_INSTANCE`) and `SECURITY_IDENTIFICATION` QoS.
    pub fn connect(pipe_name: &str) -> Result<Self> {
        let w = wide_z(pipe_name);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                CLIENT_PIPE_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(anyhow!("cannot connect to SplitVPN service ({pipe_name}): {err}"));
        }
        let file = unsafe { std::fs::File::from_raw_handle(h as RawHandle) };
        Ok(Self { file })
    }

    pub fn call(&mut self, req: &IpcRequest) -> Result<IpcResponse> {
        write_frame(&mut self.file, req)?;
        read_frame(&mut self.file)
    }

    /// Connect, negotiate protocol via `Hello`, send `req`, and return the reply.
    pub fn request_once(pipe_name: &str, client_version: &str, req: &IpcRequest) -> Result<IpcResponse> {
        let mut c = Self::connect(pipe_name)?;
        match c.call(&IpcRequest::Hello {
            min_proto: PROTO_MIN,
            max_proto: PROTO_MAX,
            client_version: client_version.to_string(),
        })? {
            IpcResponse::Welcome { .. } => c.call(req),
            IpcResponse::Error { code, message } => bail!("IPC handshake rejected ({code:?}): {message}"),
            other => bail!("unexpected IPC handshake response: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn protocol_negotiation_and_frame_cap() {
        assert_eq!(negotiate_protocol(1, 1), Some(1));
        assert_eq!(negotiate_protocol(1, 3), Some(1));
        assert_eq!(negotiate_protocol(2, 3), None);
        assert_eq!(negotiate_protocol(3, 1), None);

        let mut huge = Vec::new();
        huge.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
        assert!(read_frame::<_, IpcRequest>(&mut Cursor::new(huge)).is_err());

        let mut zero = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(read_frame::<_, IpcRequest>(&mut zero).is_err());

        let mut buf = Vec::new();
        let req = IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn };
        write_frame(&mut buf, &req).unwrap();
        assert_eq!(read_frame::<_, IpcRequest>(&mut Cursor::new(buf)).unwrap(), req);
    }

    #[test]
    fn authorization_enforces_owner_sid_session_anon_and_admin() {
        let alice = CallerIdentity {
            pid: 100,
            session_id: 1,
            user_sid: "S-1-5-21-1000-1001".into(),
            is_admin: false,
        };
        let bob = CallerIdentity {
            pid: 200,
            session_id: 2,
            user_sid: "S-1-5-21-1000-1002".into(),
            is_admin: false,
        };
        let anon = CallerIdentity {
            pid: 250,
            session_id: 1,
            user_sid: "S-1-5-7".into(),
            is_admin: false,
        };
        let sess0_non_admin = CallerIdentity {
            pid: 260,
            session_id: 0,
            user_sid: "S-1-5-21-1000-1001".into(),
            is_admin: false,
        };
        let admin = CallerIdentity {
            pid: 300,
            session_id: 1,
            user_sid: "S-1-5-21-1000-500".into(),
            is_admin: true,
        };

        assert!(authorize_request(&alice, Some(&alice.user_sid), &IpcRequest::GetState).is_ok());
        assert!(authorize_request(&bob, Some(&alice.user_sid), &IpcRequest::GetState).is_err());
        assert!(authorize_request(&anon, None, &IpcRequest::GetState).is_err());
        assert!(authorize_request(&sess0_non_admin, Some(&alice.user_sid), &IpcRequest::ReconnectNow).is_err());
        assert!(authorize_request(&alice, Some(&alice.user_sid), &IpcRequest::ShutdownService).is_err());
        assert!(authorize_request(&admin, Some(&alice.user_sid), &IpcRequest::ShutdownService).is_ok());
    }

    #[test]
    fn sid_sanitizer_blocks_traversal_and_anonymous() {
        assert!(sanitize_sid_dirname("S-1-5-21-123456-7890-1001").is_ok());
        assert!(sanitize_sid_dirname("S-1-12-1-123456-7890").is_ok());
        assert!(sanitize_sid_dirname("S-1-5-7").is_err(), "anonymous SID must be rejected");
        assert!(sanitize_sid_dirname(r"S-1-5-21-1\..\..\evil").is_err());
        assert!(sanitize_sid_dirname("../root").is_err());
    }

    #[test]
    fn hardened_service_sddl_parses_in_windows_and_live_pipe_works() {
        // Verify SERVICE_PIPE_SDDL itself is accepted by Windows SDDL parser.
        let w = wide_z(SERVICE_PIPE_SDDL);
        let mut sd: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "SERVICE_PIPE_SDDL must parse cleanly");
        let _g = LocalAllocGuard(sd);

        // Live round-trip with pre-create-next pattern (keeps refcount >= 1
        // without an unserviced anchor handle stealing client connections).
        let me = current_process_identity().expect("current process SID");
        let sddl = format!("D:P(A;;GA;;;{})", me.user_sid);
        let pipe = format!(r"\\.\pipe\splitvpn-test-{}", std::process::id());

        let srv = create_pipe_instance(&pipe, &sddl, true).expect("first instance");
        assert!(create_pipe_instance(&pipe, &sddl, true).is_err(), "anti-squatting must reject 2nd first_instance");

        let pipe_c = pipe.clone();
        let sddl_c = sddl.clone();
        let expected_sid = me.user_sid.clone();
        let handle = std::thread::spawn(move || {
            let (caller, mut stream) = srv.accept().expect("accept client");
            // Pre-create next listening instance while `stream` is still open
            // so kernel pipe refcount stays >= 1 (1 -> 2 -> 1).
            let _next_listener = create_pipe_instance(&pipe_c, &sddl_c, false).expect("pre-created next instance");
            assert_eq!(caller.pid, std::process::id());
            assert_eq!(caller.user_sid, expected_sid);
            let hello: IpcRequest = read_frame(&mut stream).unwrap();
            assert!(matches!(hello, IpcRequest::Hello { .. }));
            write_frame(
                &mut stream,
                &IpcResponse::Welcome {
                    negotiated_proto: 1,
                    service_version: "0.2.0-test".into(),
                    capabilities: vec!["state_v1".into()],
                },
            )
            .unwrap();
            let req: IpcRequest = read_frame(&mut stream).unwrap();
            assert_eq!(req, IpcRequest::GetState);
            write_frame(&mut stream, &IpcResponse::State { state: Box::default() }).unwrap();
        });

        let resp = IpcClient::request_once(&pipe, "0.2.0-test", &IpcRequest::GetState).unwrap();
        assert!(matches!(resp, IpcResponse::State { .. }));
        handle.join().unwrap();
    }
}
