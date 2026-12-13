//! `splitvpn-tray`: lightweight standard-user tray process (< 5 MB RAM, 0 GPU).
//!
//! Talks to `splitvpn-svc` over `\\.\pipe\splitvpn-ctl-v1`, renders truthful
//! 3-axis status from [`ServiceState`], answers "10 seconds before a call"
//! without waking the globe or firing probes, and launches `splitvpn-ui.exe`
//! on demand.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use splitvpn_core::ipc::{IpcClient, IpcRequest, IpcResponse, PIPE_NAME};
use splitvpn_core::state::{OverrideMode, ServiceState, TrayVisualState};
use std::ffi::c_void;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder, TrayIconEvent};

const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: *mut c_void,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetMessageW(msg: *mut Msg, hwnd: *mut c_void, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn SetTimer(hwnd: *mut c_void, id: usize, elapse_ms: u32, func: *const c_void) -> usize;
}

const WM_TIMER: u32 = 0x0113;

/// Render a 32x32 RGBA tray icon with both color AND distinct geometry so state
/// is never communicated by color alone (WCAG / Anti-Slop R-25).
fn tray_icon_for(state: TrayVisualState) -> tray_icon::Icon {
    let (r, g, b) = match state {
        TrayVisualState::Protected => (31u8, 199u8, 126u8), // Protected Emerald
        TrayVisualState::Armed => (34u8, 100u8, 223u8),     // Ocean Cobalt
        TrayVisualState::Connecting => (245u8, 183u8, 49u8), // Amber
        TrayVisualState::Blocked => (240u8, 98u8, 114u8),   // Coral red
        TrayVisualState::Degraded => (240u8, 140u8, 41u8),  // Orange
        TrayVisualState::Off => (115u8, 125u8, 136u8),      // Slate grey
    };
    let mut px = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32i32 {
        for x in 0..32i32 {
            let (dx, dy) = (x - 16, y - 16);
            let d2 = dx * dx + dy * dy;
            let inside = match state {
                // Hollow ring for Armed/Idle; solid split disc for Protected;
                // diamond for Blocked/Degraded; subtle disc for Off.
                TrayVisualState::Armed => (9 * 9..=14 * 14).contains(&d2),
                TrayVisualState::Blocked | TrayVisualState::Degraded => dx.abs() + dy.abs() <= 14,
                _ => d2 <= 14 * 14,
            };
            if inside {
                let lift = if x >= 16 { 28 } else { 0 };
                px.extend_from_slice(&[
                    r.saturating_add(lift),
                    g.saturating_add(lift),
                    b.saturating_add(lift),
                    255,
                ]);
            } else {
                px.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    tray_icon::Icon::from_rgba(px, 32, 32).expect("valid 32x32 icon")
}

fn spawn_ui() {
    // Fail closed if current_exe() cannot be resolved (L-2: no relative PATH search).
    let Some(ui_exe) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("splitvpn-ui.exe"))) else {
        return;
    };
    if ui_exe.is_file() {
        let _ = Command::new(ui_exe).spawn();
    }
}

fn query_state() -> Option<ServiceState> {
    match IpcClient::request_once(PIPE_NAME, CLIENT_VERSION, &IpcRequest::GetState) {
        Ok(IpcResponse::State { state }) => Some(*state),
        _ => None,
    }
}

fn send_cmd(req: IpcRequest) {
    let _ = IpcClient::request_once(PIPE_NAME, CLIENT_VERSION, &req);
}

fn refresh_tray(tray: &TrayIcon, status_item: &MenuItem, last_visual: &mut Option<TrayVisualState>) {
    let (visual, verdict) = match query_state() {
        Some(st) => (st.tray_visual(), st.tray_verdict()),
        None => (
            TrayVisualState::Degraded,
            "SplitVPN: Service stopped (open SplitVPN for details)".to_string(),
        ),
    };
    status_item.set_text(&verdict);
    let _ = tray.set_tooltip(Some(&verdict));
    if *last_visual != Some(visual) {
        let _ = tray.set_icon(Some(tray_icon_for(visual)));
        *last_visual = Some(visual);
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attrs: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
}

struct TrayMutexGuard(*mut c_void);
impl Drop for TrayMutexGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn acquire_tray_single_instance() -> Option<TrayMutexGuard> {
    use std::os::windows::ffi::OsStrExt;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    let name: Vec<u16> = std::ffi::OsStr::new("Local\\SplitVPN-Tray-SingleInstance-v1")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if h.is_null() {
        return None;
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        unsafe { CloseHandle(h) };
        return None;
    }
    Some(TrayMutexGuard(h))
}

fn main() -> anyhow::Result<()> {
    let open_ui_on_start = std::env::args().any(|a| a == "--open-ui");
    let Some(_single) = acquire_tray_single_instance() else {
        if open_ui_on_start {
            spawn_ui();
        }
        return Ok(());
    };
    if open_ui_on_start {
        spawn_ui();
    }
    let menu = Menu::new();
    let status_item = MenuItem::new("SplitVPN: Checking service...", false, None);
    let open_item = MenuItem::new("Open SplitVPN", true, None);
    let mode_auto = MenuItem::new("Mode: Auto-Connect", true, None);
    let mode_on = MenuItem::new("Mode: Always On", true, None);
    let mode_off = MenuItem::new("Pause Protection", true, None);
    let reconnect_item = MenuItem::new("Reconnect Now", true, None);
    let quit_item = MenuItem::new("Quit Tray", true, None);

    menu.append(&status_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&open_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&mode_auto)?;
    menu.append(&mode_on)?;
    menu.append(&mode_off)?;
    menu.append(&reconnect_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&quit_item)?;

    let tray = TrayIconBuilder::new()
        .with_tooltip("SplitVPN")
        .with_icon(tray_icon_for(TrayVisualState::Off))
        .with_menu(Box::new(menu))
        .build()?;

    let open_id = open_item.id().clone();
    let auto_id = mode_auto.id().clone();
    let on_id = mode_on.id().clone();
    let off_id = mode_off.id().clone();
    let recon_id = reconnect_item.id().clone();
    let quit_id = quit_item.id().clone();

    let dirty = Arc::new(Mutex::new(true));
    let dirty_m = dirty.clone();

    TrayIconEvent::set_event_handler(Some(|e: TrayIconEvent| {
        if let TrayIconEvent::DoubleClick { .. } = e {
            spawn_ui();
        }
    }));

    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        if e.id == open_id {
            spawn_ui();
        } else if e.id == auto_id {
            send_cmd(IpcRequest::SetOverride { mode: OverrideMode::AutoConnect });
            *dirty_m.lock().unwrap() = true;
        } else if e.id == on_id {
            send_cmd(IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn });
            *dirty_m.lock().unwrap() = true;
        } else if e.id == off_id {
            send_cmd(IpcRequest::SetOverride { mode: OverrideMode::ExplicitlyOff });
            *dirty_m.lock().unwrap() = true;
        } else if e.id == recon_id {
            send_cmd(IpcRequest::ReconnectNow);
            *dirty_m.lock().unwrap() = true;
        } else if e.id == quit_id {
            unsafe { PostQuitMessage(0) };
        }
    })));

    let mut last_visual = None;
    refresh_tray(&tray, &status_item, &mut last_visual);

    unsafe {
        SetTimer(std::ptr::null_mut(), 1, 2000, std::ptr::null());
        let mut msg = Msg {
            hwnd: std::ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
        };
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if msg.message == WM_TIMER || *dirty.lock().unwrap() {
                *dirty.lock().unwrap() = false;
                refresh_tray(&tray, &status_item, &mut last_visual);
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
