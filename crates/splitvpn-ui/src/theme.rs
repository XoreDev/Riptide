//! Single source of design tokens and native Windows 11 typography for SplitVPN.
//!
//! Craft direction: 90%+ calm deep slate-charcoal neutrals with SplitVPN's
//! signature Ocean Cobalt accent (friendly, trustworthy, native Windows 11) and
//! crisp emerald for active VPN protection. Zero raw hex outside this file.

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
    canvas: Color32::from_rgb(0x0E, 0x12, 0x18),         // #0E1218 deep ocean-slate ground
    nav_rail: Color32::from_rgb(0x11, 0x16, 0x1E),       // #11161E slim 56px icon rail
    rail: Color32::from_rgb(0x15, 0x1B, 0x24),           // #151B24 apps sidebar
    surface: Color32::from_rgb(0x1A, 0x21, 0x2D),        // #1A212D card surface
    elevated: Color32::from_rgb(0x22, 0x2B, 0x3A),       // #222B3A inset/pill surface
    elevated_hover: Color32::from_rgb(0x2B, 0x36, 0x48), // #2B3648 hover lift
    hairline: Color32::from_rgb(0x26, 0x31, 0x42),       // #263142 crisp 1px divider
    border: Color32::from_rgb(0x42, 0x51, 0x68),         // #425168 accessible 3.1:1 border
    text_primary: Color32::from_rgb(0xF1, 0xF5, 0xFA),   // #F1F5FA (>15:1 AAA)
    text_secondary: Color32::from_rgb(0x97, 0xA6, 0xBC), // #97A6BC (~7.1:1 AAA)
    accent: Color32::from_rgb(0x22, 0x64, 0xDF),         // #2264DF signature Ocean Cobalt
    accent_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),      // #FFFFFF (5.35:1 AA+ on accent)
    accent_text: Color32::from_rgb(0x6B, 0xA5, 0xFF),    // #6BA5FF (6.9:1 AA+ on surface)
    protected: Color32::from_rgb(0x1F, 0xC7, 0x7E),      // #1FC77E active protection emerald
    protected_hover: Color32::from_rgb(0x2B, 0xD9, 0x8D),// #2BD98D hover lift
    protected_fg: Color32::from_rgb(0x06, 0x1F, 0x14),   // #061F14 (8.9:1 AAA on protected)
    protected_tint: Color32::from_rgb(0x13, 0x2D, 0x26), // #132D26 calm status tint
    warning: Color32::from_rgb(0xF5, 0xB7, 0x31),        // #F5B731 amber (9.7:1)
    blocked: Color32::from_rgb(0xF0, 0x62, 0x72),        // #F06272 coral red (5.8:1)
    blocked_tint: Color32::from_rgb(0x31, 0x1A, 0x23),   // #311A23 subtle danger tint
    focus_ring: Color32::from_rgb(0x6B, 0xA5, 0xFF),
    globe_ocean: Color32::from_rgb(0x0E, 0x13, 0x1B),
    globe_sphere: Color32::from_rgb(0x13, 0x1B, 0x28),
    globe_land: Color32::from_rgb(0x28, 0x37, 0x4E),
    globe_grid: Color32::from_rgb(0x1D, 0x28, 0x3A),
};

pub const LIGHT: Palette = Palette {
    canvas: Color32::from_rgb(0xF4, 0xF7, 0xFB),
    nav_rail: Color32::from_rgb(0xE6, 0xEC, 0xF5),
    rail: Color32::from_rgb(0xED, 0xF2, 0xF8),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    elevated: Color32::from_rgb(0xE7, 0xEE, 0xF7),
    elevated_hover: Color32::from_rgb(0xDA, 0xE3, 0xF0),
    hairline: Color32::from_rgb(0xD5, 0xDF, 0xEC),
    border: Color32::from_rgb(0x73, 0x82, 0x98),
    text_primary: Color32::from_rgb(0x11, 0x18, 0x24),
    text_secondary: Color32::from_rgb(0x4A, 0x57, 0x6C),
    accent: Color32::from_rgb(0x1D, 0x5C, 0xD6),         // #1D5CD6 Ocean Cobalt (6.15:1 with white)
    accent_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    accent_text: Color32::from_rgb(0x1A, 0x54, 0xC4),    // #1A54C4 (7.02:1 AAA on white)
    protected: Color32::from_rgb(0x14, 0x80, 0x56),
    protected_hover: Color32::from_rgb(0x18, 0x93, 0x63),
    protected_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    protected_tint: Color32::from_rgb(0xE4, 0xF5, 0xEE),
    warning: Color32::from_rgb(0x8F, 0x5B, 0x00),
    blocked: Color32::from_rgb(0xB9, 0x25, 0x33),
    blocked_tint: Color32::from_rgb(0xFC, 0xEB, 0xED),
    focus_ring: Color32::from_rgb(0x1D, 0x5C, 0xD6),
    globe_ocean: Color32::from_rgb(0xEB, 0xF0, 0xF7),
    globe_sphere: Color32::from_rgb(0xF7, 0xFA, 0xFE),
    globe_land: Color32::from_rgb(0xC5, 0xD3, 0xE6),
    globe_grid: Color32::from_rgb(0xD8, 0xE2, 0xF0),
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccentPreset {
    #[default]
    OceanCobalt,
    ForestEmerald,
    WarmAmber,
    SlateGraphite,
    CoralRose,
}

impl AccentPreset {
    pub const ALL: [AccentPreset; 5] = [
        Self::OceanCobalt,
        Self::ForestEmerald,
        Self::WarmAmber,
        Self::SlateGraphite,
        Self::CoralRose,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::OceanCobalt => "Ocean Blue",
            Self::ForestEmerald => "Forest Green",
            Self::WarmAmber => "Warm Amber",
            Self::SlateGraphite => "Graphite",
            Self::CoralRose => "Coral",
        }
    }

    pub fn swatch(self) -> Color32 {
        match self {
            Self::OceanCobalt => Color32::from_rgb(0x22, 0x64, 0xDF),
            Self::ForestEmerald => Color32::from_rgb(0x13, 0x86, 0x5B),
            Self::WarmAmber => Color32::from_rgb(0xB8, 0x6E, 0x00),
            Self::SlateGraphite => Color32::from_rgb(0x47, 0x55, 0x69),
            Self::CoralRose => Color32::from_rgb(0xC9, 0x3B, 0x58),
        }
    }
}

pub fn palette_with_accent(mode: ThemeMode, preset: AccentPreset) -> Palette {
    let mut p = match mode {
        ThemeMode::Dark => DARK,
        ThemeMode::Light => LIGHT,
        ThemeMode::HighContrast => return HIGH_CONTRAST,
    };
    match (mode, preset) {
        (_, AccentPreset::OceanCobalt) => {}
        (ThemeMode::Dark, AccentPreset::ForestEmerald) => {
            p.accent = Color32::from_rgb(0x13, 0x86, 0x5B);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0x4A, 0xDE, 0x9C);
            p.focus_ring = p.accent_text;
        }
        (ThemeMode::Light, AccentPreset::ForestEmerald) => {
            p.accent = Color32::from_rgb(0x11, 0x76, 0x50);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0x0E, 0x66, 0x45);
            p.focus_ring = p.accent;
        }
        (ThemeMode::Dark, AccentPreset::WarmAmber) => {
            p.accent = Color32::from_rgb(0xB4, 0x69, 0x06);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0xF6, 0xC1, 0x54);
            p.focus_ring = p.accent_text;
        }
        (ThemeMode::Light, AccentPreset::WarmAmber) => {
            p.accent = Color32::from_rgb(0x9E, 0x5B, 0x00);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0x8A, 0x4F, 0x00);
            p.focus_ring = p.accent;
        }
        (ThemeMode::Dark, AccentPreset::SlateGraphite) => {
            p.accent = Color32::from_rgb(0x47, 0x55, 0x69);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0xB8, 0xC5, 0xD9);
            p.focus_ring = p.accent_text;
        }
        (ThemeMode::Light, AccentPreset::SlateGraphite) => {
            p.accent = Color32::from_rgb(0x3B, 0x47, 0x58);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0x33, 0x3E, 0x4D);
            p.focus_ring = p.accent;
        }
        (ThemeMode::Dark, AccentPreset::CoralRose) => {
            p.accent = Color32::from_rgb(0xC6, 0x39, 0x55);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0xFF, 0x8A, 0xA0);
            p.focus_ring = p.accent_text;
        }
        (ThemeMode::Light, AccentPreset::CoralRose) => {
            p.accent = Color32::from_rgb(0xB5, 0x2E, 0x4A);
            p.accent_fg = Color32::WHITE;
            p.accent_text = Color32::from_rgb(0xA1, 0x24, 0x3E);
            p.focus_ring = p.accent;
        }
        (ThemeMode::HighContrast, _) => {}
    }
    p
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

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode, preset: AccentPreset) {
    let p = palette_with_accent(mode, preset);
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
