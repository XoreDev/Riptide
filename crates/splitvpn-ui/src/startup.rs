//! Windows per-user login startup registration (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
//!
//! Runs inside the interactive user's `splitvpn-ui` process (never `LocalSystem`),
//! requires zero UAC elevation, and writes exact quoted paths to sibling
//! `splitvpn-tray.exe` (`--open-ui` omitted when `start_minimized` is enabled).

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const HKEY_CURRENT_USER: isize = 0x8000_0001_u32 as isize;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "SplitVPN";

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        hkey: isize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam_desired: u32,
        security_attrs: *const c_void,
        result: *mut isize,
        disposition: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: u32,
        value_type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: isize, value_name: *const u16) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Format the HKCU `Run` command line for `tray_exe`.
pub fn format_startup_command(tray_exe: &Path, start_minimized: bool) -> String {
    if start_minimized {
        format!("\"{}\"", tray_exe.display())
    } else {
        format!("\"{}\" --open-ui", tray_exe.display())
    }
}

/// Resolve the sibling `splitvpn-tray.exe` next to the current `splitvpn-ui.exe`.
pub fn sibling_tray_exe() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let tray = cur.parent()?.join("splitvpn-tray.exe");
    if tray.is_file() {
        Some(tray)
    } else {
        None
    }
}

/// Sync `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SplitVPN` to match
/// the user's `run_on_startup` and `start_minimized` preferences.
pub fn sync_windows_startup(run_on_startup: bool, start_minimized: bool) -> Result<(), String> {
    let subkey = wide_z(RUN_SUBKEY);
    let val_name = wide_z(RUN_VALUE_NAME);
    let mut hkey: isize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 || hkey == 0 {
        return Err(format!("Could not open Windows startup registry key (code {rc})."));
    }

    let res = if run_on_startup {
        let target = sibling_tray_exe()
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| "Could not locate SplitVPN executable path.".to_string())?;
        let cmd = format_startup_command(&target, start_minimized);
        let cmd_w = wide_z(&cmd);
        let byte_len = (cmd_w.len() * std::mem::size_of::<u16>()) as u32;
        let wr = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                cmd_w.as_ptr().cast(),
                byte_len,
            )
        };
        if wr == 0 {
            Ok(())
        } else {
            Err(format!("Could not save Windows startup entry (code {wr})."))
        }
    } else {
        let del = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
        if del == 0 || del == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("Could not remove Windows startup entry (code {del})."))
        }
    };

    unsafe { RegCloseKey(hkey) };
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_command_uses_open_ui_only_when_not_minimized() {
        let p = Path::new(r"C:\Program Files\SplitVPN\splitvpn-tray.exe");
        assert_eq!(
            format_startup_command(p, true),
            r#""C:\Program Files\SplitVPN\splitvpn-tray.exe""#
        );
        assert_eq!(
            format_startup_command(p, false),
            r#""C:\Program Files\SplitVPN\splitvpn-tray.exe" --open-ui"#
        );
    }
}
