//! `splitvpn-ui`: unprivileged on-demand desktop window.
//!
//! Closing the window exits this process completely so GPU and UI memory drop to
//! 0 MB while idle. All routing state and mutations go over the hardened named
//! pipe to `splitvpn-svc`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apps;
mod globe;
mod gui;
mod icons;
mod prefs;
mod startup;
mod theme;
mod widgets;
mod world_map;

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;

const ERROR_ALREADY_EXISTS: i32 = 183;
const SW_RESTORE: i32 = 9;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attrs: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn FindWindowW(class_name: *const u16, window_name: *const u16) -> *mut c_void;
    fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: *mut c_void,
        attr: u32,
        value: *const c_void,
        size: u32,
    ) -> i32;
}

struct SingleInstanceGuard(*mut c_void);
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Focus an already-running SplitVPN window instead of opening duplicates.
fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name = wide_z("Local\\SplitVPN-DesktopUI-SingleInstance-v1");
    let h = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if h.is_null() {
        return None;
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        let title = wide_z("SplitVPN");
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        unsafe { CloseHandle(h) };
        return None;
    }
    Some(SingleInstanceGuard(h))
}

/// Sync the native Windows 11 titlebar light/dark chrome with the active UI theme.
pub fn sync_native_titlebar_theme(dark: bool) {
    let title = wide_z("SplitVPN");
    let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if hwnd.is_null() {
        return;
    }
    let val: i32 = if dark { 1 } else { 0 };
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&val as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--minimized") {
        if let Some(tray) = startup::sibling_tray_exe() {
            let _ = std::process::Command::new(tray).spawn();
        }
        return;
    }
    let saved_prefs = prefs::UiPrefs::load_default();
    let mut demo: Option<gui::DemoScenario> = None;
    let mut initial_theme = saved_prefs.theme_mode;
    let mut initial_accent = saved_prefs.accent_preset;
    let mut theme_overridden = false;
    let mut zoom: f32 = 1.0;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--demo" => {
                demo = match it.next().as_deref() {
                    Some("recovery") => Some(gui::DemoScenario::RecoveryBlocked),
                    Some("unknown") => Some(gui::DemoScenario::UnknownState),
                    Some("rehearse") => Some(gui::DemoScenario::Rehearse),
                    Some("multiexit") => Some(gui::DemoScenario::MultiExit),
                    Some("stutter") => Some(gui::DemoScenario::Stutter),
                    _ => Some(gui::DemoScenario::Protected),
                };
            }
            "--theme" => {
                theme_overridden = true;
                initial_theme = match it.next().as_deref() {
                    Some("light") => theme::ThemeMode::Light,
                    Some("hc") | Some("high-contrast") => theme::ThemeMode::HighContrast,
                    _ => theme::ThemeMode::Dark,
                };
            }
            "--zoom" => {
                if let Some(v) = it.next().and_then(|s| s.parse::<f32>().ok()) {
                    zoom = v.clamp(1.0, 2.5);
                }
            }
            _ => {}
        }
    }
    if demo.is_some() && !theme_overridden {
        initial_theme = theme::ThemeMode::Dark;
        initial_accent = theme::AccentPreset::OceanCobalt;
    }
    // Single-instance lock applies to live user windows (allow parallel --demo captures).
    let _guard = if demo.is_none() {
        match acquire_single_instance() {
            Some(g) => Some(g),
            None => return,
        }
    } else {
        None
    };

    if let Err(e) = gui::run(demo, initial_theme, initial_accent, zoom) {
        eprintln!("{e}");
    }
}
