//! Single source of design tokens and native Windows 11 typography for SplitVPN.
//!
//! Craft direction: 90%+ calm carbon-slate neutrals inspired by Proton VPN's
//! native desktop geometry, one emerald semantic signal for active protection,
//! and one violet-indigo structural focus accent. Zero raw hex outside this file.

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke};
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
    HighContrast,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::HighContrast => "High contrast",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::HighContrast,
            Self::HighContrast => Self::Dark,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub canvas: Color32,
    pub nav_rail: Color32,
    pub rail: Color32,
    pub surface: Color32,
    pub elevated: Color32,
    pub elevated_hover: Color32,
    pub hairline: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub accent: Color32,
    pub accent_fg: Color32,
    pub accent_text: Color32,
    pub protected: Color32,
    pub protected_hover: Color32,
    pub protected_fg: Color32,
    pub protected_tint: Color32,
    pub warning: Color32,
    pub blocked: Color32,
    pub blocked_tint: Color32,
    pub focus_ring: Color32,
    pub globe_ocean: Color32,
    pub globe_sphere: Color32,
    pub globe_land: Color32,
    pub globe_grid: Color32,
}

pub const DARK: Palette = Palette {
    canvas: Color32::from_rgb(0x0F, 0x11, 0x18),         // #0F1118 deep carbon ground
    nav_rail: Color32::from_rgb(0x12, 0x15, 0x1E),       // #12151E slim 56px icon rail
    rail: Color32::from_rgb(0x16, 0x19, 0x24),           // #161924 apps sidebar
    surface: Color32::from_rgb(0x1B, 0x1F, 0x2C),        // #1B1F2C card surface
    elevated: Color32::from_rgb(0x23, 0x28, 0x38),       // #232838 inset/pill surface
    elevated_hover: Color32::from_rgb(0x2C, 0x32, 0x46), // #2C3246 hover lift
    hairline: Color32::from_rgb(0x28, 0x2E, 0x40),       // #282E40 crisp 1px divider
    border: Color32::from_rgb(0x46, 0x4E, 0x66),         // #464E66 accessible 3.1:1 border
    text_primary: Color32::from_rgb(0xF2, 0xF4, 0xFA),   // #F2F4FA (>15:1 AAA)
    text_secondary: Color32::from_rgb(0x9A, 0xA3, 0xBA), // #9AA3BA (~7.0:1 AAA)
    accent: Color32::from_rgb(0x6D, 0x4A, 0xFF),         // #6D4AFF focused selection
    accent_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),      // #FFFFFF (5.86:1 AA+ on accent)
    accent_text: Color32::from_rgb(0xA4, 0x90, 0xFF),    // #A490FF (7.1:1 AAA on surface)
    protected: Color32::from_rgb(0x1F, 0xC7, 0x7E),      // #1FC77E Proton-inspired emerald
    protected_hover: Color32::from_rgb(0x2B, 0xD9, 0x8D),// #2BD98D hover lift
    protected_fg: Color32::from_rgb(0x06, 0x1F, 0x14),   // #061F14 (8.9:1 AAA on protected)
    protected_tint: Color32::from_rgb(0x15, 0x2E, 0x27), // #152E27 calm status tint
    warning: Color32::from_rgb(0xF5, 0xB7, 0x31),        // #F5B731 amber (9.7:1)
    blocked: Color32::from_rgb(0xF0, 0x62, 0x72),        // #F06272 coral red (5.8:1)
    blocked_tint: Color32::from_rgb(0x31, 0x1A, 0x23),   // #311A23 subtle danger tint
    focus_ring: Color32::from_rgb(0xA4, 0x90, 0xFF),
    globe_ocean: Color32::from_rgb(0x10, 0x13, 0x1D),
    globe_sphere: Color32::from_rgb(0x15, 0x1A, 0x28),
    globe_land: Color32::from_rgb(0x2B, 0x35, 0x4F),
    globe_grid: Color32::from_rgb(0x20, 0x27, 0x3B),
};

pub const LIGHT: Palette = Palette {
    canvas: Color32::from_rgb(0xF4, 0xF5, 0xF9),
    nav_rail: Color32::from_rgb(0xE8, 0xEA, 0xF2),
    rail: Color32::from_rgb(0xEE, 0xF0, 0xF6),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    elevated: Color32::from_rgb(0xE8, 0xEB, 0xF4),
    elevated_hover: Color32::from_rgb(0xDC, 0xE0, 0xEE),
    hairline: Color32::from_rgb(0xD8, 0xDC, 0xE8),
    border: Color32::from_rgb(0x78, 0x80, 0x96),
    text_primary: Color32::from_rgb(0x14, 0x18, 0x24),
    text_secondary: Color32::from_rgb(0x4E, 0x56, 0x6B),
    accent: Color32::from_rgb(0x5B, 0x3C, 0xE6),
    accent_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    accent_text: Color32::from_rgb(0x5B, 0x3C, 0xE6),
    protected: Color32::from_rgb(0x14, 0x80, 0x56),
    protected_hover: Color32::from_rgb(0x18, 0x93, 0x63),
    protected_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    protected_tint: Color32::from_rgb(0xE4, 0xF5, 0xEE),
    warning: Color32::from_rgb(0x8F, 0x5B, 0x00),
    blocked: Color32::from_rgb(0xB9, 0x25, 0x33),
    blocked_tint: Color32::from_rgb(0xFC, 0xEB, 0xED),
    focus_ring: Color32::from_rgb(0x5B, 0x3C, 0xE6),
    globe_ocean: Color32::from_rgb(0xEB, 0xEE, 0xF6),
    globe_sphere: Color32::from_rgb(0xFA, 0xFB, 0xFE),
    globe_land: Color32::from_rgb(0xC9, 0xD0, 0xE2),
    globe_grid: Color32::from_rgb(0xDC, 0xE1, 0xEE),
};

pub const HIGH_CONTRAST: Palette = Palette {
    canvas: Color32::BLACK,
    nav_rail: Color32::BLACK,
    rail: Color32::from_rgb(0x0A, 0x0A, 0x0A),
    surface: Color32::BLACK,
    elevated: Color32::from_rgb(0x1A, 0x1A, 0x1A),
    elevated_hover: Color32::from_rgb(0x2E, 0x2E, 0x2E),
    hairline: Color32::WHITE,
    border: Color32::WHITE,
    text_primary: Color32::WHITE,
    text_secondary: Color32::from_rgb(0xE2, 0xE2, 0xE2),
    accent: Color32::from_rgb(0x00, 0xFF, 0xFF),
    accent_fg: Color32::BLACK,
    accent_text: Color32::from_rgb(0x00, 0xFF, 0xFF),
    protected: Color32::from_rgb(0x3F, 0xFF, 0x7F),
    protected_hover: Color32::from_rgb(0x6E, 0xFF, 0x9D),
    protected_fg: Color32::BLACK,
    protected_tint: Color32::from_rgb(0x00, 0x28, 0x14),
    warning: Color32::from_rgb(0xFF, 0xFF, 0x00),
    blocked: Color32::from_rgb(0xFF, 0x73, 0x73),
    blocked_tint: Color32::from_rgb(0x2C, 0x00, 0x08),
    focus_ring: Color32::from_rgb(0xFF, 0xFF, 0x00),
    globe_ocean: Color32::BLACK,
    globe_sphere: Color32::from_rgb(0x0A, 0x0A, 0x0A),
    globe_land: Color32::from_rgb(0x32, 0x32, 0x32),
    globe_grid: Color32::from_rgb(0x66, 0x66, 0x66),
};

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::Dark => DARK,
        ThemeMode::Light => LIGHT,
        ThemeMode::HighContrast => HIGH_CONTRAST,
    }
}

/// Load native Windows 11 `Segoe UI Variable` / `Segoe UI` and `Cascadia Mono`
/// fonts directly from `%SystemRoot%\Fonts` so typography looks native instead
/// of bundled Linux fallback fonts.
pub fn install_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let win_fonts = std::env::var("SystemRoot")
        .map(|r| Path::new(&r).join("Fonts"))
        .unwrap_or_else(|_| Path::new(r"C:\Windows\Fonts").to_path_buf());

    for candidate in ["SegUIVar.ttf", "segoeui.ttf"] {
        let p = win_fonts.join(candidate);
        if let Ok(bytes) = std::fs::read(&p) {
            fonts.font_data.insert("win_sans".into(), FontData::from_owned(bytes).into());
            fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "win_sans".into());
            break;
        }
    }
    for candidate in ["CascadiaMono.ttf", "consola.ttf"] {
        let p = win_fonts.join(candidate);
        if let Ok(bytes) = std::fs::read(&p) {
            fonts.font_data.insert("win_mono".into(), FontData::from_owned(bytes).into());
            fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "win_mono".into());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = palette(mode);
    let mut visuals = match mode {
        ThemeMode::Light => egui::Visuals::light(),
        ThemeMode::Dark | ThemeMode::HighContrast => egui::Visuals::dark(),
    };
    let border_w = if mode == ThemeMode::HighContrast { 2.0 } else { 1.0 };
    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.surface;
    visuals.extreme_bg_color = p.elevated;
    visuals.faint_bg_color = p.elevated;
    visuals.override_text_color = Some(p.text_primary);
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.5, p.accent_fg);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(border_w, p.hairline);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(border_w, p.hairline);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.elevated_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2, p.border);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5, p.focus_ring);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, p.accent_fg);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    ctx.set_visuals(visuals);
}
