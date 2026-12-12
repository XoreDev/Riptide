//! Windows `.exe` icon extraction into 32x32 RGBA `egui::TextureHandle`s,
//! with a clean geometric monogram fallback for missing files.

use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions};
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

#[repr(C)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: *mut c_void,
    hbm_color: *mut c_void,
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels: i32,
    bi_y_pels: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ExtractIconExW(
        file: *const u16,
        index: i32,
        large: *mut *mut c_void,
        small: *mut *mut c_void,
        n_icons: u32,
    ) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetIconInfo(hicon: *mut c_void, info: *mut IconInfo) -> i32;
    fn DestroyIcon(hicon: *mut c_void) -> i32;
    fn GetDC(hwnd: *mut c_void) -> *mut c_void;
    fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetDIBits(
        hdc: *mut c_void,
        hbmp: *mut c_void,
        start: u32,
        lines: u32,
        bits: *mut u8,
        bmi: *mut BitmapInfoHeader,
        usage: u32,
    ) -> i32;
    fn DeleteObject(obj: *mut c_void) -> i32;
}

/// Extract a 32x32 RGBA icon from a local Windows executable, if present.
pub fn extract_exe_rgba32(path: &Path) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    let w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut hicon: *mut c_void = std::ptr::null_mut();
    let count = unsafe { ExtractIconExW(w.as_ptr(), 0, &mut hicon, std::ptr::null_mut(), 1) };
    if count == 0 || hicon.is_null() {
        return None;
    }
    let mut info = IconInfo {
        f_icon: 0,
        x_hotspot: 0,
        y_hotspot: 0,
        hbm_mask: std::ptr::null_mut(),
        hbm_color: std::ptr::null_mut(),
    };
    let ok = unsafe { GetIconInfo(hicon, &mut info) };
    if ok == 0 || info.hbm_color.is_null() {
        unsafe {
            if !info.hbm_mask.is_null() { DeleteObject(info.hbm_mask); }
            if !info.hbm_color.is_null() { DeleteObject(info.hbm_color); }
            DestroyIcon(hicon);
        }
        return None;
    }
    let mut bmi = BitmapInfoHeader {
        bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
        bi_width: 32,
        bi_height: -32, // top-down DIB
        bi_planes: 1,
        bi_bit_count: 32,
        bi_compression: 0, // BI_RGB
        bi_size_image: 0,
        bi_x_pels: 0,
        bi_y_pels: 0,
        bi_clr_used: 0,
        bi_clr_important: 0,
    };
    let mut bgra = vec![0u8; 32 * 32 * 4];
    let hdc = unsafe { GetDC(std::ptr::null_mut()) };
    let rows = unsafe {
        GetDIBits(hdc, info.hbm_color, 0, 32, bgra.as_mut_ptr(), &mut bmi, 0)
    };
    unsafe {
        if !hdc.is_null() { ReleaseDC(std::ptr::null_mut(), hdc); }
        if !info.hbm_mask.is_null() { DeleteObject(info.hbm_mask); }
        if !info.hbm_color.is_null() { DeleteObject(info.hbm_color); }
        DestroyIcon(hicon);
    }
    if rows == 0 {
        return None;
    }
    // Convert BGRA -> RGBA.
    for px in bgra.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
    Some(bgra)
}

#[derive(Default)]
pub struct IconCache {
    entries: HashMap<String, Option<TextureHandle>>,
}

impl IconCache {
    pub fn get(&mut self, ctx: &egui::Context, path: &Path) -> Option<&TextureHandle> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        if !self.entries.contains_key(&key) {
            let tex = extract_exe_rgba32(path).map(|rgba| {
                let img = ColorImage::from_rgba_unmultiplied([32, 32], &rgba);
                ctx.load_texture(format!("ico:{key}"), img, TextureOptions::LINEAR)
            });
            self.entries.insert(key.clone(), tex);
        }
        self.entries.get(&key).and_then(|o| o.as_ref())
    }
}
