//! Windows Service Control Manager (SCM) FFI for `splitvpn-svc` (hardened).

use anyhow::{bail, Result};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const SERVICE_NAME: &str = "SplitVPNSvc";
pub const DISPLAY_NAME: &str = "SplitVPN Split-Tunnel Service";

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

// Minimal SCM / Service access masks (L-2).
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const DELETE: u32 = 0x0001_0000;

const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;

const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const SERVICE_ACCEPT_POWEREVENT: u32 = 0x0000_0040;
const SERVICE_ACCEPT_SESSIONCHANGE: u32 = 0x0000_0080;
const SERVICE_ACCEPT_PRESHUTDOWN: u32 = 0x0000_0100;

const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
const SERVICE_CONTROL_POWEREVENT: u32 = 0x0000_000D;
const SERVICE_CONTROL_SESSIONCHANGE: u32 = 0x0000_000E;
const SERVICE_CONTROL_PRESHUTDOWN: u32 = 0x0000_000F;
const PBT_APMRESUMESUSPEND: u32 = 0x07;
const PBT_APMRESUMEAUTOMATIC: u32 = 0x12;
const WTS_SESSION_LOGOFF: u32 = 0x6;
const WTS_CONSOLE_DISCONNECT: u32 = 0x2;

const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
const SC_ACTION_RESTART: u32 = 1;

#[repr(C)]
struct ServiceTableEntryW {
    service_name: *mut u16,
    service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct ScAction {
    r#type: u32,
    delay: u32,
}

#[repr(C)]
struct ServiceFailureActionsW {
    reset_period: u32,
    reboot_msg: *mut u16,
    command: *mut u16,
    actions_count: u32,
    actions: *mut ScAction,
}

#[repr(C)]
struct ServiceDescriptionW {
    description: *mut u16,
}

const ERROR_SERVICE_EXISTS: i32 = 1073;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
        context: *mut c_void,
    ) -> *mut c_void;
    fn SetServiceStatus(handle: *mut c_void, status: *const ServiceStatus) -> i32;
    fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> *mut c_void;
    fn CreateServiceW(
        sc: *mut c_void,
        name: *const u16,
        display_name: *const u16,
        access: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order: *const u16,
        tag_id: *mut u32,
        deps: *const u16,
        start_name: *const u16,
        password: *const u16,
    ) -> *mut c_void;
    fn OpenServiceW(sc: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
    fn ChangeServiceConfigW(
        svc: *mut c_void,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order: *const u16,
        tag_id: *mut u32,
        deps: *const u16,
        start_name: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn StartServiceW(svc: *mut c_void, num_args: u32, args: *const *const u16) -> i32;
    fn QueryServiceStatus(svc: *mut c_void, status: *mut ServiceStatus) -> i32;
    fn ControlService(svc: *mut c_void, control: u32, status: *mut ServiceStatus) -> i32;
    fn DeleteService(svc: *mut c_void) -> i32;
    fn ChangeServiceConfig2W(svc: *mut c_void, info_level: u32, info: *const c_void) -> i32;
    fn CloseServiceHandle(h: *mut c_void) -> i32;
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

type RunFn = fn(&AtomicBool, &AtomicBool, &AtomicBool);
static SERVICE_RUNNER: OnceLock<RunFn> = OnceLock::new();
static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static SESSION_RESET_FLAG: AtomicBool = AtomicBool::new(false);
static POWER_RESUME_FLAG: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn report_status(state: u32, exit_code: u32, wait_hint: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void;
    if h.is_null() {
        return;
    }
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP
            | SERVICE_ACCEPT_SHUTDOWN
            | SERVICE_ACCEPT_PRESHUTDOWN
            | SERVICE_ACCEPT_SESSIONCHANGE
            | SERVICE_ACCEPT_POWEREVENT
    } else {
        0
    };
    let status = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        win32_exit_code: exit_code,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint,
    };
    unsafe {
        SetServiceStatus(h, &status);
    }
}

unsafe extern "system" fn ctrl_handler(
    control: u32,
    event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            report_status(SERVICE_STOP_PENDING, 0, 5000);
            STOP_FLAG.store(true, Ordering::SeqCst);
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            if event_type == WTS_SESSION_LOGOFF || event_type == WTS_CONSOLE_DISCONNECT {
                SESSION_RESET_FLAG.store(true, Ordering::SeqCst);
            }
            0
        }
        SERVICE_CONTROL_POWEREVENT => {
            if event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND {
                POWER_RESUME_FLAG.store(true, Ordering::SeqCst);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide_z(SERVICE_NAME);
    let h = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), ctrl_handler, std::ptr::null_mut()) };
    if h.is_null() {
        return;
    }
    STATUS_HANDLE.store(h as usize, Ordering::SeqCst);
    report_status(SERVICE_START_PENDING, 0, 3000);
    STOP_FLAG.store(false, Ordering::SeqCst);
    SESSION_RESET_FLAG.store(false, Ordering::SeqCst);
    POWER_RESUME_FLAG.store(false, Ordering::SeqCst);
    report_status(SERVICE_RUNNING, 0, 0);

    if let Some(runner) = SERVICE_RUNNER.get() {
        runner(&STOP_FLAG, &SESSION_RESET_FLAG, &POWER_RESUME_FLAG);
    }

    report_status(SERVICE_STOPPED, 0, 0);
}

/// Dispatch to Windows SCM; blocks until the service stops.
pub fn run_dispatcher(runner: RunFn) -> Result<()> {
    let _ = SERVICE_RUNNER.set(runner);
    let mut name = wide_z(SERVICE_NAME);
    let table = [
        ServiceTableEntryW { service_name: name.as_mut_ptr(), service_proc: Some(service_main) },
        ServiceTableEntryW { service_name: std::ptr::null_mut(), service_proc: None },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        bail!(
            "StartServiceCtrlDispatcherW failed: {} (hint: use --console when running from a terminal)",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Register (or upgrade in-place if already installed) `SplitVPNSvc` as
/// `SERVICE_AUTO_START` with 1s / 5s / 30s failure recovery, and start it.
pub fn install_service(exe_path: &Path) -> Result<()> {
    splitvpn_core::win::validate_local_exe_path(exe_path, true)?;
    splitvpn_core::win::reject_reparse_ancestors(exe_path)?;
    let sc = unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
    };
    if sc.is_null() {
        bail!("OpenSCManagerW failed (run as administrator): {}", std::io::Error::last_os_error());
    }
    let name = wide_z(SERVICE_NAME);
    let display = wide_z(DISPLAY_NAME);
    let bin = wide_z(&format!("\"{}\"", exe_path.display()));
    let access = SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS | DELETE;
    let mut svc = unsafe {
        CreateServiceW(
            sc,
            name.as_ptr(),
            display.as_ptr(),
            access,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(), // LocalSystem
            std::ptr::null(),
        )
    };
    if svc.is_null() {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS) {
            svc = unsafe { OpenServiceW(sc, name.as_ptr(), access) };
            if svc.is_null() {
                let oe = std::io::Error::last_os_error();
                unsafe { CloseServiceHandle(sc) };
                bail!("OpenServiceW(existing {SERVICE_NAME}) failed: {oe}");
            }
            let ok_cfg = unsafe {
                ChangeServiceConfigW(
                    svc,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display.as_ptr(),
                )
            };
            if ok_cfg == 0 {
                let ce = std::io::Error::last_os_error();
                unsafe {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(sc);
                }
                bail!("ChangeServiceConfigW failed during upgrade: {ce}");
            }
        } else {
            unsafe { CloseServiceHandle(sc) };
            bail!("CreateServiceW failed: {err}");
        }
    }

    let mut desc_w = wide_z("Per-app split-tunnel WireGuard engine for SplitVPN.");
    let desc = ServiceDescriptionW { description: desc_w.as_mut_ptr() };
    let ok_desc = unsafe {
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, (&desc as *const ServiceDescriptionW).cast())
    };
    let mut actions = [
        ScAction { r#type: SC_ACTION_RESTART, delay: 1_000 },
        ScAction { r#type: SC_ACTION_RESTART, delay: 5_000 },
        ScAction { r#type: SC_ACTION_RESTART, delay: 30_000 },
    ];
    let fa = ServiceFailureActionsW {
        reset_period: 86_400,
        reboot_msg: std::ptr::null_mut(),
        command: std::ptr::null_mut(),
        actions_count: actions.len() as u32,
        actions: actions.as_mut_ptr(),
    };
    let ok_fa = unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&fa as *const ServiceFailureActionsW).cast(),
        )
    };
    let cfg_err = std::io::Error::last_os_error();
    let started = unsafe { StartServiceW(svc, 0, std::ptr::null()) };
    let start_err = std::io::Error::last_os_error();
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(sc);
    }
    if ok_desc == 0 || ok_fa == 0 {
        bail!("ChangeServiceConfig2W failed: {cfg_err}");
    }
    if started == 0 && start_err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
        bail!("StartServiceW failed: {start_err}");
    }
    Ok(())
}

/// Stop (requiring `SERVICE_STOPPED` within 5s) and unregister `SplitVPNSvc`.
pub fn uninstall_service() -> Result<()> {
    let sc = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if sc.is_null() {
        bail!("OpenSCManagerW failed (run as administrator): {}", std::io::Error::last_os_error());
    }
    let name = wide_z(SERVICE_NAME);
    let svc = unsafe { OpenServiceW(sc, name.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE) };
    if svc.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { CloseServiceHandle(sc) };
        bail!("OpenServiceW({SERVICE_NAME}) failed: {err}");
    }
    let mut st = ServiceStatus {
        service_type: 0,
        current_state: 0,
        controls_accepted: 0,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint: 0,
    };
    unsafe {
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stopped = false;
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut st) != 0 && st.current_state == SERVICE_STOPPED {
                stopped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !stopped {
            CloseServiceHandle(svc);
            CloseServiceHandle(sc);
            bail!("SplitVPNSvc did not reach SERVICE_STOPPED within 5s; refusing to leave locked binaries");
        }
        let ok = DeleteService(svc);
        let err = std::io::Error::last_os_error();
        CloseServiceHandle(svc);
        CloseServiceHandle(sc);
        if ok == 0 {
            bail!("DeleteService failed: {err}");
        }
    }
    Ok(())
}
