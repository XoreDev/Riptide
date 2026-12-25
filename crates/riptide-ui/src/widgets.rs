//! Bespoke native-grade custom UI components and consistent 1.6px vector icons
//! (Proton-VPN-inspired craft, zero default egui chrome on primary controls).

use crate::theme::Palette;
use eframe::egui::{self, Align2, Color32, CornerRadius, CursorIcon, FontId, Pos2, Rect, Response, Sense, Stroke, Vec2};
use std::f32::consts::PI;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavIcon {
    Shield,
    Activity,
    Sliders,
    Theme,
}

/// Hand-drawn vector icon set at uniform 1.6px stroke weight (zero emoji).
pub fn draw_nav_icon(painter: &egui::Painter, center: Pos2, icon: NavIcon, color: Color32) {
    let s = Stroke::new(1.65, color);
    match icon {
        NavIcon::Shield => {
            let pts = [
                Pos2::new(center.x, center.y - 8.5),
                Pos2::new(center.x + 7.2, center.y - 5.5),
                Pos2::new(center.x + 6.5, center.y + 1.5),
                Pos2::new(center.x, center.y + 8.5),
                Pos2::new(center.x - 6.5, center.y + 1.5),
                Pos2::new(center.x - 7.2, center.y - 5.5),
                Pos2::new(center.x, center.y - 8.5),
            ];
            for pair in pts.windows(2) {
                painter.line_segment([pair[0], pair[1]], s);
            }
        }
        NavIcon::Activity => {
            let pts = [
                Pos2::new(center.x - 8.5, center.y + 1.0),
                Pos2::new(center.x - 4.0, center.y + 1.0),
                Pos2::new(center.x - 1.5, center.y - 6.5),
                Pos2::new(center.x + 2.0, center.y + 6.5),
                Pos2::new(center.x + 4.8, center.y + 1.0),
                Pos2::new(center.x + 8.5, center.y + 1.0),
            ];
            for pair in pts.windows(2) {
                painter.line_segment([pair[0], pair[1]], s);
            }
        }
        NavIcon::Sliders => {
            for (dy, knob_x) in [(-5.0, -3.0), (0.0, 3.5), (5.0, -1.5)] {
                let y = center.y + dy;
                painter.line_segment([Pos2::new(center.x - 8.0, y), Pos2::new(center.x + 8.0, y)], s);
                painter.circle_filled(Pos2::new(center.x + knob_x, y), 2.4, color);
            }
        }
        NavIcon::Theme => {
            painter.circle_stroke(center, 6.8, s);
            // Half-moon fill on right side
            let mut pts = Vec::with_capacity(10);
            for i in 0..=8 {
                let a = -PI * 0.5 + (i as f32 / 8.0) * PI;
                pts.push(Pos2::new(center.x + a.cos() * 5.2, center.y + a.sin() * 5.2));
            }
            painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        }
    }
}

/// Crisp geometric power icon for Quick Connect / Disconnect CTA.
pub fn draw_power_glyph(painter: &egui::Painter, center: Pos2, color: Color32) {
    let s = Stroke::new(1.85, color);
    let r = 6.2;
    let steps = 16;
    let start_a = -PI * 0.28;
    let end_a = PI * 1.28;
    let mut prev = None;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let a = start_a + t * (end_a - start_a);
        let p = Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r);
        if let Some(p0) = prev {
            painter.line_segment([p0, p], s);
        }
        prev = Some(p);
    }
    painter.line_segment(
        [Pos2::new(center.x, center.y - 7.8), Pos2::new(center.x, center.y - 1.2)],
        s,
    );
}

/// Slim 42x42 Proton-style nav rail icon button with real active indicator bar.
pub fn nav_rail_button(
    ui: &mut egui::Ui,
    icon: NavIcon,
    tooltip: &str,
    active: bool,
    pal: Palette,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(42.0, 42.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text(tooltip);
    let p = ui.painter();

    let bg = if active {
        pal.elevated
    } else if resp.hovered() {
        pal.elevated_hover
    } else {
        Color32::TRANSPARENT
    };
    if bg != Color32::TRANSPARENT {
        p.rect_filled(rect, CornerRadius::same(10), bg);
    }
    if active {
        // Real active-destination marker on the left edge (R-31).
        let bar = Rect::from_min_max(
            Pos2::new(rect.left() - 6.0, rect.top() + 9.0),
            Pos2::new(rect.left() - 2.5, rect.bottom() - 9.0),
        );
        p.rect_filled(bar, CornerRadius::same(2), pal.accent_text);
    }
    let fg = if active {
        pal.text_primary
    } else if resp.hovered() {
        pal.text_primary
    } else {
        pal.text_secondary
    };
    draw_nav_icon(p, rect.center(), icon, fg);
    resp
}

/// Smooth animated Proton-style pill toggle switch (`38x21`).
pub fn toggle_switch(ui: &mut egui::Ui, checked: &mut bool, pal: Palette) -> Response {
    let size = Vec2::new(38.0, 21.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if resp.clicked() {
        *checked = !*checked;
        resp.mark_changed();
    }
    let anim = ui.ctx().animate_bool_with_time(resp.id, *checked, 0.14);
    let track_bg = if *checked {
        pal.protected
    } else if resp.hovered() {
        pal.elevated_hover
    } else {
        pal.elevated
    };
    let track_border = if *checked { pal.protected } else { pal.border };
    let p = ui.painter();
    let r = rect.height() * 0.5;
    p.rect_filled(rect, CornerRadius::same(r as u8), track_bg);
    p.rect_stroke(rect, CornerRadius::same(r as u8), Stroke::new(1.0, track_border), egui::StrokeKind::Inside);

    let knob_r = r - 3.0;
    let cx = egui::lerp((rect.left() + r)..=(rect.right() - r), anim);
    let knob_col = if *checked { pal.protected_fg } else { pal.text_primary };
    p.circle_filled(Pos2::new(cx, rect.center().y), knob_r, knob_col);
    resp
}

/// Bespoke Proton-style primary Connect / Disconnect CTA button (`162x44`).
pub fn primary_cta_button(
    ui: &mut egui::Ui,
    label: &str,
    is_disconnect: bool,
    pal: Palette,
) -> Response {
    let size = Vec2::new(162.0, 44.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let p = ui.painter();

    let (fill, stroke, fg, icon_col) = if is_disconnect {
        let f = if resp.hovered() { pal.blocked_tint } else { pal.elevated };
        (f, Stroke::new(1.3, pal.blocked), pal.text_primary, pal.blocked)
    } else {
        let f = if resp.hovered() { pal.protected_hover } else { pal.protected };
        (f, Stroke::new(1.0, f), pal.protected_fg, pal.protected_fg)
    };

    p.rect_filled(rect, CornerRadius::same(10), fill);
    p.rect_stroke(rect, CornerRadius::same(10), stroke, egui::StrokeKind::Inside);

    let icon_pos = Pos2::new(rect.left() + 26.0, rect.center().y);
    draw_power_glyph(p, icon_pos, icon_col);
    p.text(
        Pos2::new(rect.center().x + 9.0, rect.center().y),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(14.5),
        fg,
    );
    resp
}

/// Dedicated circular vector `x` close/remove button (`26x26`) that never steals
/// or loses clicks to parent cards.
pub fn icon_close_button(ui: &mut egui::Ui, tooltip: &str, pal: Palette) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text(tooltip);
    let p = ui.painter();
    if resp.hovered() {
        p.circle_filled(rect.center(), 12.0, pal.blocked_tint);
    }
    let col = if resp.hovered() { pal.blocked } else { pal.text_secondary };
    let c = rect.center();
    let d = 4.2;
    let st = Stroke::new(1.6, col);
    p.line_segment([Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)], st);
    p.line_segment([Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)], st);
    resp
}

/// Sleek right-aligned `+ Add` action chip for the running apps list (`56x24`).
pub fn add_chip_button(ui: &mut egui::Ui, pal: Palette) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(54.0, 24.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let p = ui.painter();
    let bg = if resp.hovered() { pal.accent } else { pal.elevated };
    let fg = if resp.hovered() { pal.accent_fg } else { pal.text_primary };
    p.rect_filled(rect, CornerRadius::same(6), bg);
    p.text(rect.center(), Align2::CENTER_CENTER, "+ Add", FontId::proportional(11.5), fg);
    resp
}

/// Clean matte-elevated secondary button (`min_h = 30px`, zero janky default chrome).
pub fn secondary_button(ui: &mut egui::Ui, label: &str, pal: Palette) -> Response {
    let font = FontId::proportional(12.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, pal.text_primary);
    let w = (galley.size().x + 22.0).max(72.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 30.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let p = ui.painter();
    let bg = if resp.hovered() { pal.elevated_hover } else { pal.elevated };
    let border = if resp.hovered() { pal.border } else { pal.hairline };
    p.rect_filled(rect, CornerRadius::same(7), bg);
    p.rect_stroke(rect, CornerRadius::same(7), Stroke::new(1.0, border), egui::StrokeKind::Inside);
    p.galley(
        Pos2::new(rect.center().x - galley.size().x * 0.5, rect.center().y - galley.size().y * 0.5),
        galley,
        pal.text_primary,
    );
    resp
}

/// Unified inset two-way segmented control (`Personal WARP` | `Custom .conf`).
/// Returns `Some(true)` if right was clicked, `Some(false)` if left was clicked.
pub fn segmented_two_way(
    ui: &mut egui::Ui,
    left_label: &str,
    right_label: &str,
    right_selected: bool,
    pal: Palette,
) -> Option<bool> {
    let mut clicked = None;
    egui::Frame::new()
        .fill(pal.canvas)
        .stroke(Stroke::new(1.0, pal.hairline))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for (is_right, text) in [(false, left_label), (true, right_label)] {
                    let active = right_selected == is_right;
                    let font = FontId::proportional(12.0);
                    let fg = if active { pal.accent_fg } else { pal.text_secondary };
                    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
                    let w = galley.size().x + 18.0;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 26.0), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    let p = ui.painter();
                    let bg = if active {
                        pal.accent
                    } else if resp.hovered() {
                        pal.elevated
                    } else {
                        Color32::TRANSPARENT
                    };
                    if bg != Color32::TRANSPARENT {
                        p.rect_filled(rect, CornerRadius::same(6), bg);
                    }
                    let txt_col = if active {
                        pal.accent_fg
                    } else if resp.hovered() {
                        pal.text_primary
                    } else {
                        pal.text_secondary
                    };
                    p.text(rect.center(), Align2::CENTER_CENTER, text, FontId::proportional(12.0), txt_col);
                    if resp.clicked() {
                        clicked = Some(is_right);
                    }
                }
            });
        });
    clicked
}

/// Custom inset search box with vector magnifier and inline clear button.
pub fn search_input(ui: &mut egui::Ui, query: &mut String, focus_now: bool, pal: Palette) {
    egui::Frame::new()
        .fill(pal.canvas)
        .stroke(Stroke::new(1.0, pal.hairline))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                // Vector magnifying glass icon.
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                let p = ui.painter();
                let c = Pos2::new(icon_rect.center().x - 1.5, icon_rect.center().y - 1.5);
                let st = Stroke::new(1.4, pal.text_secondary);
                p.circle_stroke(c, 4.2, st);
                p.line_segment([Pos2::new(c.x + 3.0, c.y + 3.0), Pos2::new(c.x + 6.2, c.y + 6.2)], st);

                let id = ui.make_persistent_id("app_search_box");
                let clear_w = if query.is_empty() { 0.0 } else { 20.0 };
                let edit_w = (ui.available_width() - clear_w - 4.0).max(40.0);
                let resp = ui.add_sized(
                    [edit_w, 18.0],
                    egui::TextEdit::singleline(query)
                        .id(id)
                        .frame(egui::Frame::NONE)
                        .hint_text(egui::RichText::new("Search apps (Ctrl+F)").color(pal.text_secondary)),
                );
                if focus_now {
                    resp.request_focus();
                }
                if !query.is_empty() && icon_close_button(ui, "Clear search", pal).clicked() {
                    query.clear();
                }
            });
        });
}
