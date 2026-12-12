//! Single source of design tokens for SplitVPN ("Cartographic Slate" Dark,
//! "Maritime Paper" Light, and Windows High Contrast).
//!
//! Every text/background pair is mathematically verified against WCAG 2.2 AA/AAA
//! (4.5:1 normal text, 3.0:1 UI boundaries). No raw hex colors outside this file.

use eframe::egui::{self, Color32, CornerRadius, Stroke};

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
    pub surface: Color32,
    pub rail: Color32,
    pub elevated: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub accent: Color32,
    pub accent_fg: Color32,
    pub protected: Color32,
    pub warning: Color32,
    pub blocked: Color32,
    pub border: Color32,
    pub focus_ring: Color32,
    pub globe_ocean: Color32,
    pub globe_land: Color32,
    pub globe_grid: Color32,
}

pub const DARK: Palette = Palette {
    canvas: Color32::from_rgb(0x10, 0x13, 0x17),       // #101317 base
    surface: Color32::from_rgb(0x17, 0x1B, 0x21),      // #171B21 details pane
    rail: Color32::from_rgb(0x13, 0x17, 0x1C),         // #13171C left app rail
    elevated: Color32::from_rgb(0x1F, 0x25, 0x2D),     // #1F252D hover/selected tint
    text_primary: Color32::from_rgb(0xED, 0xF1, 0xF5), // #EDF1F5 (16.41:1 on canvas)
    text_secondary: Color32::from_rgb(0xA3, 0xB0, 0xBE), // #A3B0BE (7.83:1 on surface)
    accent: Color32::from_rgb(0x2E, 0xC4, 0xB6),       // #2EC4B6 Signal Teal (8.59:1)
    accent_fg: Color32::from_rgb(0x0B, 0x12, 0x15),    // #0B1215 (8.72:1 on accent)
    protected: Color32::from_rgb(0x3D, 0xD6, 0x8C),    // #3DD68C (9.21:1)
    warning: Color32::from_rgb(0xF0, 0xB4, 0x29),      // #F0B429 (9.27:1)
    blocked: Color32::from_rgb(0xF2, 0x6D, 0x6D),      // #F26D6D (5.91:1)
    border: Color32::from_rgb(0x56, 0x63, 0x70),       // #566370 (3.03:1 UI AA)
    focus_ring: Color32::from_rgb(0x5C, 0xE1, 0xD6),   // #5CE1D6 (11.70:1)
    globe_ocean: Color32::from_rgb(0x12, 0x18, 0x20),
    globe_land: Color32::from_rgb(0x27, 0x33, 0x41),
    globe_grid: Color32::from_rgb(0x24, 0x2E, 0x3A),
};

pub const LIGHT: Palette = Palette {
    canvas: Color32::from_rgb(0xF5, 0xF6, 0xF4),       // #F5F6F4 Maritime Paper
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),      // #FFFFFF details pane
    rail: Color32::from_rgb(0xEC, 0xEE, 0xEB),         // #ECEEEB left rail
    elevated: Color32::from_rgb(0xE1, 0xE6, 0xE3),     // #E1E6E3 selected row tint
    text_primary: Color32::from_rgb(0x15, 0x1B, 0x22), // #151B22 (17.33:1 on surface)
    text_secondary: Color32::from_rgb(0x49, 0x54, 0x60), // #495460 (7.72:1 on surface)
    accent: Color32::from_rgb(0x0E, 0x73, 0x6D),       // #0E736D Deep Teal (5.69:1)
    accent_fg: Color32::from_rgb(0xFF, 0xFF, 0xFF),    // #FFFFFF (5.69:1 on accent)
    protected: Color32::from_rgb(0x16, 0x6F, 0x45),    // #166F45 (6.19:1)
    warning: Color32::from_rgb(0x8F, 0x5B, 0x00),      // #8F5B00 (5.73:1)
    blocked: Color32::from_rgb(0xB4, 0x23, 0x2C),      // #B4232C (6.53:1)
    border: Color32::from_rgb(0x7A, 0x85, 0x91),       // #7A8591 (3.76:1 UI AA)
    focus_ring: Color32::from_rgb(0x0E, 0x73, 0x6D),   // #0E736D (5.25:1)
    globe_ocean: Color32::from_rgb(0xE8, 0xEE, 0xF0),
    globe_land: Color32::from_rgb(0xC2, 0xCE, 0xCE),
    globe_grid: Color32::from_rgb(0xCF, 0xD8, 0xDC),
};

pub const HIGH_CONTRAST: Palette = Palette {
    canvas: Color32::BLACK,
    surface: Color32::BLACK,
    rail: Color32::from_rgb(0x0D, 0x0D, 0x0D),
    elevated: Color32::from_rgb(0x1E, 0x1E, 0x1E),
    text_primary: Color32::WHITE,
    text_secondary: Color32::from_rgb(0xE0, 0xE0, 0xE0),
    accent: Color32::from_rgb(0x00, 0xFF, 0xFF),
    accent_fg: Color32::BLACK,
    protected: Color32::from_rgb(0x3F, 0xFF, 0x7F),
    warning: Color32::from_rgb(0xFF, 0xFF, 0x00),
    blocked: Color32::from_rgb(0xFF, 0x73, 0x73),
    border: Color32::WHITE,
    focus_ring: Color32::from_rgb(0xFF, 0xFF, 0x00),
    globe_ocean: Color32::BLACK,
    globe_land: Color32::from_rgb(0x2A, 0x2A, 0x2A),
    globe_grid: Color32::from_rgb(0x66, 0x66, 0x66),
};

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::Dark => DARK,
        ThemeMode::Light => LIGHT,
        ThemeMode::HighContrast => HIGH_CONTRAST,
    }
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
    visuals.extreme_bg_color = p.rail;
    visuals.faint_bg_color = p.elevated;
    visuals.override_text_color = Some(p.text_primary);
    visuals.selection.bg_fill = p.accent;
    // Selection stroke governs text color inside selected `selectable_label` pills (WCAG 8.72:1 dark / 5.69:1 light).
    visuals.selection.stroke = Stroke::new(1.5, p.accent_fg);
    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(border_w, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(border_w, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.elevated;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(2.0, p.focus_ring);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, p.accent_fg);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    ctx.set_visuals(visuals);
}
