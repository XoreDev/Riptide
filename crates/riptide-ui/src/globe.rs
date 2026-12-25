//! Offline 3D orthographic Earth globe powered by dissolved Natural Earth 110m
//! coastlines (`world_map.rs`), exact hemisphere clipping, filled continent
//! silhouettes, bounded zoom (`1.0x..=2.8x`), and honest offline exit resolver.

use crate::theme::Palette;
use crate::world_map::LAND_POLYGONS;
use eframe::egui::{self, Color32, CornerRadius, Mesh, Pos2, Rect, Sense, Shape, Stroke, Vec2};
use riptide_core::geo::TraceInfo;
use std::f32::consts::{PI, TAU};

pub const MIN_GLOBE_ZOOM: f32 = 1.0;
pub const MAX_GLOBE_ZOOM: f32 = 2.8;

#[derive(Clone, Debug)]
pub struct GeoPoint {
    pub label: String,
    pub lat_deg: f32,
    pub lon_deg: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExitLocation {
    pub country_code: String,
    pub country_name: String,
    pub city_label: String,
    pub coords: Option<(f32, f32)>,
    pub source_note: String,
}

impl ExitLocation {
    pub fn display_title(&self) -> String {
        if self.city_label.is_empty() {
            self.country_name.clone()
        } else {
            format!("{} ({})", self.country_name, self.city_label)
        }
    }

    pub fn to_geo_point(&self) -> Option<GeoPoint> {
        let (lat_deg, lon_deg) = self.coords?;
        let label = if self.country_code == "CF" {
            "Cloudflare WARP (Nearest)".to_string()
        } else if self.city_label.is_empty() {
            self.country_name.clone()
        } else if self.city_label == self.country_name {
            self.country_name.clone()
        } else {
            format!("{}, {}", self.city_label, self.country_name)
        };
        Some(GeoPoint { label, lat_deg, lon_deg })
    }
}

/// Clickable saved server pin rendered directly on the 3D globe for 1-click country switching.
#[derive(Clone, Debug)]
pub struct SavedServerPin {
    pub profile_name: String,
    pub label: String,
    pub lat_deg: f32,
    pub lon_deg: f32,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct RouteArc {
    pub origin: Option<GeoPoint>,
    pub exit: Option<GeoPoint>,
    pub is_protected: bool,
    pub is_blocked: bool,
    pub rtt_ms: Option<u32>,
}

pub struct GlobeView {
    pub center_lat_deg: f32,
    pub center_lon_deg: f32,
    pub zoom: f32,
    pub is_hovered: bool,
    target_lat_deg: Option<f32>,
    target_lon_deg: Option<f32>,
}

impl Default for GlobeView {
    fn default() -> Self {
        Self {
            center_lat_deg: 34.0,
            center_lon_deg: 26.0,
            zoom: 1.0,
            is_hovered: false,
            target_lat_deg: None,
            target_lon_deg: None,
        }
    }
}

impl GlobeView {
    pub fn focus_on(&mut self, pt: &GeoPoint) {
        self.center_lat_deg = pt.lat_deg.clamp(-70.0, 70.0);
        self.center_lon_deg = wrap_lon(pt.lon_deg);
        self.target_lat_deg = None;
        self.target_lon_deg = None;
    }

    /// Smoothly fly the globe camera to `pt` over ~0.35s (0 fps once settled).
    pub fn fly_to(&mut self, pt: &GeoPoint) {
        self.target_lat_deg = Some(pt.lat_deg.clamp(-70.0, 70.0));
        self.target_lon_deg = Some(wrap_lon(pt.lon_deg));
    }

    pub fn set_zoom(&mut self, z: f32) {
        self.zoom = z.clamp(MIN_GLOBE_ZOOM, MAX_GLOBE_ZOOM);
    }

    pub fn adjust_zoom(&mut self, delta: f32) {
        self.set_zoom(self.zoom + delta);
    }

    /// Transform `(lat_deg, lon_deg)` to camera-space unit sphere `[x, y, z]`:
    /// `+x` right, `+y` down (screen convention), `+z` toward viewer (`z >= 0` visible).
    fn to_camera_xyz(&self, lat_deg: f32, lon_deg: f32) -> [f32; 3] {
        let lat = lat_deg.to_radians();
        let lon = lon_deg.to_radians();
        let lat0 = self.center_lat_deg.to_radians();
        let lon0 = self.center_lon_deg.to_radians();
        let dlon = lon - lon0;

        let cos_lat = lat.cos();
        let sin_lat = lat.sin();
        let cos_lat0 = lat0.cos();
        let sin_lat0 = lat0.sin();
        let cos_dlon = dlon.cos();

        let x = cos_lat * dlon.sin();
        let y = -(cos_lat0 * sin_lat - sin_lat0 * cos_lat * cos_dlon);
        let z = sin_lat0 * sin_lat + cos_lat0 * cos_lat * cos_dlon;
        [x, y, z]
    }

    /// Project `(lat_deg, lon_deg)` to normalized `[-1, 1]` sphere coordinates.
    /// Returns `None` when the point is on the back hemisphere.
    pub fn project(&self, lat_deg: f32, lon_deg: f32) -> Option<(f32, f32)> {
        let [x, y, z] = self.to_camera_xyz(lat_deg, lon_deg);
        if z < 0.0 { None } else { Some((x, y)) }
    }

    /// Paint the interactive offline Earth globe into `ui`, including clickable
    /// pins for any saved `.conf` server locations.
    /// Returns `(clicked_arc_idx, clicked_saved_profile_name)`.
    pub fn show_with_pins(
        &mut self,
        ui: &mut egui::Ui,
        pal: Palette,
        routes: &[RouteArc],
        saved_pins: &[SavedServerPin],
        height: f32,
    ) -> (Option<usize>, Option<String>) {
        let clicked_arc = self.show(ui, pal, routes, height);
        let mut clicked_profile = None;
        if !saved_pins.is_empty() {
            let rect = ui.min_rect();
            let center = rect.center();
            let radius = (rect.width().min(rect.height()) * 0.44 * self.zoom).max(52.0);
            let painter = ui.painter_at(rect);
            let pointer_pos = ui.input(|i| i.pointer.hover_pos());
            let primary_clicked = ui.input(|i| i.pointer.primary_clicked());

            for pin in saved_pins {
                if pin.active {
                    continue;
                }
                if let Some((nx, ny)) = self.project(pin.lat_deg, pin.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    let hovered = pointer_pos.is_some_and(|mp| mp.distance(p) <= 13.0);
                    let col = if hovered { pal.accent_text } else { pal.accent };
                    painter.circle_filled(p, if hovered { 5.2 } else { 3.8 }, col);
                    painter.circle_stroke(p, if hovered { 8.5 } else { 6.2 }, Stroke::new(1.2, pal.surface));
                    if hovered || self.zoom >= 1.35 {
                        let galley = painter.layout_no_wrap(
                            pin.label.clone(),
                            egui::FontId::proportional(10.5),
                            pal.text_primary,
                        );
                        let lbl_pos = p + Vec2::new(8.0, -galley.size().y * 0.5 - 2.0);
                        let lbl_rect = Rect::from_min_size(lbl_pos, galley.size() + Vec2::new(8.0, 4.0));
                        painter.rect_filled(lbl_rect, CornerRadius::same(5), pal.surface);
                        painter.rect_stroke(
                            lbl_rect,
                            CornerRadius::same(5),
                            Stroke::new(1.0, col),
                            egui::StrokeKind::Inside,
                        );
                        painter.galley(lbl_pos + Vec2::new(4.0, 2.0), galley, pal.text_primary);
                    }
                    if hovered && primary_clicked {
                        clicked_profile = Some(pin.profile_name.clone());
                    }
                }
            }
        }
        (clicked_arc, clicked_profile)
    }

    /// Paint the interactive offline Earth globe into `ui`. Supports pointer drag
    /// to rotate, bounded scroll-wheel zoom (`1.0x..=2.8x`) without leaking scroll
    /// to the parent page, and `+`/`-`/`Reset` buttons.
    pub fn show(&mut self, ui: &mut egui::Ui, pal: Palette, routes: &[RouteArc], height: f32) -> Option<usize> {
        let width = ui.available_width().max(240.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        self.is_hovered = resp.hovered() || ui.rect_contains_pointer(rect);

        if resp.dragged() {
            let d = resp.drag_delta();
            let scale = 0.42 / self.zoom;
            self.center_lon_deg = wrap_lon(self.center_lon_deg - d.x * scale);
            self.center_lat_deg = (self.center_lat_deg + d.y * scale).clamp(-75.0, 75.0);
            self.target_lat_deg = None;
            self.target_lon_deg = None;
        } else if let (Some(tlat), Some(tlon)) = (self.target_lat_deg, self.target_lon_deg) {
            let dlat = tlat - self.center_lat_deg;
            let dlon = wrap_lon(tlon - self.center_lon_deg);
            if dlat.abs() < 0.15 && dlon.abs() < 0.15 {
                self.center_lat_deg = tlat;
                self.center_lon_deg = tlon;
                self.target_lat_deg = None;
                self.target_lon_deg = None;
            } else {
                self.center_lat_deg += dlat * 0.18;
                self.center_lon_deg = wrap_lon(self.center_lon_deg + dlon * 0.18);
                ui.ctx().request_repaint();
            }
        }

        // Smooth bounded scroll-wheel zoom when hovering the globe canvas AND consume
        // the scroll delta so parent ScrollAreas never move when zooming the globe.
        if self.is_hovered {
            let scroll_y = ui.ctx().input_mut(|i| {
                let y = i.smooth_scroll_delta.y;
                if y.abs() > 0.1 {
                    i.smooth_scroll_delta = Vec2::ZERO;
                }
                y
            });
            if scroll_y.abs() > 0.5 {
                let step = (scroll_y / 220.0).clamp(-0.35, 0.35);
                self.adjust_zoom(step);
            }
        }

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(12), pal.globe_ocean);
        painter.rect_stroke(rect, CornerRadius::same(12), Stroke::new(1.0, pal.hairline), egui::StrokeKind::Inside);

        let bottom_caption_h = 30.0;
        let globe_rect = Rect::from_min_max(rect.min, Pos2::new(rect.max.x, rect.max.y - bottom_caption_h));
        let base_radius = (globe_rect.width().min(globe_rect.height()) * 0.45).max(52.0);
        let radius = base_radius * self.zoom;
        let center = globe_rect.center();

        // Subtle atmospheric rim glow + ocean sphere disc.
        let glow_col = Color32::from_rgba_unmultiplied(pal.accent.r(), pal.accent.g(), pal.accent.b(), 22);
        painter.circle_stroke(center, radius + 3.0, Stroke::new(6.0, glow_col));
        painter.circle_filled(center, radius, pal.globe_sphere);

        // Subtle ocean graticule (parallels + meridians) drawn underneath landmasses.
        let grid_stroke = Stroke::new(0.75, pal.globe_grid);
        for lat in [-60, -30, 0, 30, 60] {
            self.draw_clipped_curve(
                &painter,
                center,
                radius,
                &(0..=72).map(|i| (lat as f32, -180.0 + i as f32 * 5.0)).collect::<Vec<_>>(),
                false,
                grid_stroke,
            );
        }
        for lon in (-180..180).step_by(30) {
            self.draw_clipped_curve(
                &painter,
                center,
                radius,
                &(-80..=80).step_by(5).map(|lat| (lat as f32, lon as f32)).collect::<Vec<_>>(),
                false,
                grid_stroke,
            );
        }

        // Filled real-world Natural Earth 110m landmasses + crisp coastlines.
        let coast_col = blend_color(pal.globe_land, pal.text_secondary, 0.55);
        let coast_stroke = Stroke::new(1.05, coast_col);
        let mut land_mesh = Mesh::default();

        for ring in LAND_POLYGONS {
            let cam_pts = self.ring_to_camera_subdivided(ring);
            if cam_pts.iter().all(|v| v[2] < 0.0) {
                continue;
            }
            // 1. Filled land polygons clipped cleanly to the front hemisphere disk.
            let filled_loops = clip_ring_to_front_disk(&cam_pts);
            for poly in &filled_loops {
                append_triangulated_polygon(&mut land_mesh, poly, center, radius, pal.globe_land);
            }
        }
        if !land_mesh.indices.is_empty() {
            painter.add(Shape::mesh(land_mesh));
        }

        // 2. Crisp geographic coastline outlines (only true coast segments, never horizon chords).
        for ring in LAND_POLYGONS {
            let cam_pts = self.ring_to_camera_subdivided(ring);
            if cam_pts.iter().all(|v| v[2] < 0.0) {
                continue;
            }
            draw_front_coast_segments(&painter, center, radius, &cam_pts, coast_stroke);
        }

        // Crisp Earth horizon ring drawn over the limb for a clean circular finish.
        painter.circle_stroke(center, radius, Stroke::new(1.25, pal.border));

        // Route arcs (great-circle geodesic with subtle altitude lift and soft glow).
        let mut clicked_arc = None;
        for (idx, r) in routes.iter().enumerate() {
            let arc_color = if r.is_blocked {
                pal.blocked
            } else if r.is_protected {
                pal.protected
            } else {
                pal.warning
            };
            let arc_glow = Color32::from_rgba_unmultiplied(arc_color.r(), arc_color.g(), arc_color.b(), 64);
            if let (Some(orig), Some(exit)) = (&r.origin, &r.exit) {
                let pts = geodesic_samples(orig, exit, 40);
                let mut prev: Option<Pos2> = None;
                for (step_i, &(lat, lon)) in pts.iter().enumerate() {
                    if let Some((nx, ny)) = self.project(lat, lon) {
                        let t = step_i as f32 / (pts.len() - 1).max(1) as f32;
                        let lift = 1.0 + 0.065 * (PI * t).sin();
                        let pos = Pos2::new(center.x + nx * radius * lift, center.y + ny * radius * lift);
                        if let Some(p0) = prev {
                            painter.line_segment([p0, pos], Stroke::new(5.5, arc_glow));
                            painter.line_segment([p0, pos], Stroke::new(2.2, arc_color));
                        }
                        prev = Some(pos);
                    } else {
                        prev = None;
                    }
                }
                // Subtle animated pulse dot traveling along active protected geodesic arcs.
                if r.is_protected && pts.len() >= 4 {
                    let phase = ((ui.input(|i| i.time) * 0.45) % 1.0) as f32;
                    let idx_f = phase * (pts.len() - 1) as f32;
                    let p_idx = (idx_f as usize).min(pts.len() - 1);
                    let (plat, plon) = pts[p_idx];
                    if let Some((nx, ny)) = self.project(plat, plon) {
                        let lift = 1.0 + 0.065 * (PI * phase).sin();
                        let pos = Pos2::new(center.x + nx * radius * lift, center.y + ny * radius * lift);
                        painter.circle_filled(pos, 3.2, Color32::WHITE);
                        painter.circle_stroke(pos, 6.0, Stroke::new(1.2, arc_color));
                    }
                }
                if let Some((nx, ny)) = self.project(orig.lat_deg, orig.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 4.0, pal.text_primary);
                    painter.circle_stroke(p, 6.5, Stroke::new(1.0, pal.border));
                    let galley = painter.layout_no_wrap(
                        orig.label.clone(),
                        egui::FontId::proportional(11.0),
                        pal.text_primary,
                    );
                    let lbl_pos = p + Vec2::new(9.0, -galley.size().y * 0.5 - 2.0);
                    let lbl_rect = Rect::from_min_size(lbl_pos, galley.size() + Vec2::new(8.0, 4.0));
                    painter.rect_filled(lbl_rect, CornerRadius::same(5), Color32::from_rgba_unmultiplied(pal.surface.r(), pal.surface.g(), pal.surface.b(), 220));
                    painter.galley(lbl_pos + Vec2::new(4.0, 2.0), galley, pal.text_primary);
                }
                if let Some((nx, ny)) = self.project(exit.lat_deg, exit.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 5.2, arc_color);
                    painter.circle_stroke(p, 9.2, Stroke::new(1.5, arc_color));
                    let tag_text = match r.rtt_ms {
                        Some(ms) => format!("{}  |  {} ms", exit.label, ms),
                        None => exit.label.clone(),
                    };
                    let font = egui::FontId::proportional(11.5);
                    let galley = painter.layout_no_wrap(tag_text, font, pal.text_primary);
                    let preferred_x = if p.x + 14.0 + galley.size().x + 12.0 > rect.right() - 8.0 {
                        p.x - galley.size().x - 24.0
                    } else {
                        p.x + 13.0
                    };
                    let tag_pos = Pos2::new(preferred_x, p.y - galley.size().y * 0.5 - 3.0);
                    let tag_rect = Rect::from_min_size(tag_pos, galley.size() + Vec2::new(12.0, 6.0));
                    painter.rect_filled(tag_rect, CornerRadius::same(6), pal.surface);
                    painter.rect_stroke(tag_rect, CornerRadius::same(6), Stroke::new(1.0, pal.hairline), egui::StrokeKind::Inside);
                    painter.galley(tag_pos + Vec2::new(6.0, 3.0), galley, pal.text_primary);
                    if resp.clicked() && resp.interact_pointer_pos().is_some_and(|mp| mp.distance(p) <= 22.0) {
                        clicked_arc = Some(idx);
                    }
                }
            }
        }

        // Subtle bottom-left caption.
        let caption = if routes.iter().any(|r| r.exit.is_some()) {
            format!("Drag to rotate  |  Scroll to zoom ({:.1}x)", self.zoom)
        } else if routes.is_empty() {
            format!("Drag to explore  |  Scroll to zoom ({:.1}x)", self.zoom)
        } else {
            "Server country: Unknown (not listed in this profile)".into()
        };
        painter.text(
            Pos2::new(rect.left() + 14.0, rect.bottom() - 10.0),
            egui::Align2::LEFT_BOTTOM,
            caption,
            egui::FontId::proportional(11.0),
            pal.text_secondary,
        );

        // Sleek floating zoom capsule in bottom-right (`new_child` keeps layout cursor untouched).
        let cap_rect = Rect::from_min_size(Pos2::new(rect.right() - 118.0, rect.bottom() - 34.0), Vec2::new(106.0, 26.0));
        painter.rect_filled(cap_rect, CornerRadius::same(7), pal.surface);
        painter.rect_stroke(cap_rect, CornerRadius::same(7), Stroke::new(1.0, pal.hairline), egui::StrokeKind::Inside);

        let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(cap_rect));
        child_ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let segs = [
                ("-", self.zoom > MIN_GLOBE_ZOOM + 0.01, -0.3_f32, 30.0_f32, "Zoom out"),
                ("rst", true, 0.0_f32, 46.0_f32, "Reset zoom to 1.0x"),
                ("+", self.zoom < MAX_GLOBE_ZOOM - 0.01, 0.3_f32, 30.0_f32, "Zoom in (max 2.8x)"),
            ];
            for (kind, enabled, delta, w, tip) in segs {
                let (r, b) = ui.allocate_exact_size(Vec2::new(w, 26.0), Sense::click());
                let b = if enabled {
                    b.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip)
                } else {
                    b
                };
                if enabled && b.hovered() {
                    ui.painter().rect_filled(r.shrink(2.0), CornerRadius::same(5), pal.elevated_hover);
                }
                let lbl = if kind == "rst" { format!("{:.1}x", self.zoom) } else { kind.to_string() };
                let col = if enabled { pal.text_primary } else { pal.border };
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, lbl, egui::FontId::proportional(12.0), col);
                if enabled && b.clicked() {
                    if kind == "rst" {
                        self.set_zoom(1.0);
                    } else {
                        self.adjust_zoom(delta);
                    }
                }
            }
        });

        clicked_arc
    }

    fn ring_to_camera_subdivided(&self, ring: &[(f32, f32)]) -> Vec<[f32; 3]> {
        let mut out = Vec::with_capacity(ring.len());
        let n = ring.len();
        if n < 3 {
            return out;
        }
        let max_cos = (6.0_f32).to_radians().cos();
        let cam: Vec<[f32; 3]> = ring.iter().map(|&(lat, lon)| self.to_camera_xyz(lat, lon)).collect();
        for i in 0..n {
            let a = cam[i];
            let b = cam[(i + 1) % n];
            out.push(a);
            let dot = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]).clamp(-1.0, 1.0);
            if dot < max_cos {
                let steps = ((dot.acos().to_degrees() / 6.0).ceil() as usize).clamp(2, 16);
                for s in 1..steps {
                    let t = s as f32 / steps as f32;
                    let m = normalize3([
                        a[0] + (b[0] - a[0]) * t,
                        a[1] + (b[1] - a[1]) * t,
                        a[2] + (b[2] - a[2]) * t,
                    ]);
                    out.push(m);
                }
            }
        }
        out
    }

    fn draw_clipped_curve(
        &self,
        painter: &egui::Painter,
        center: Pos2,
        radius: f32,
        pts: &[(f32, f32)],
        closed: bool,
        stroke: Stroke,
    ) {
        if pts.len() < 2 {
            return;
        }
        let cam: Vec<[f32; 3]> = pts.iter().map(|&(lat, lon)| self.to_camera_xyz(lat, lon)).collect();
        let seg_count = if closed { cam.len() } else { cam.len() - 1 };
        for i in 0..seg_count {
            let a = cam[i];
            let b = cam[(i + 1) % cam.len()];
            if let Some((p0, p1)) = clip_segment_front(a, b) {
                painter.line_segment(
                    [
                        Pos2::new(center.x + p0[0] * radius, center.y + p0[1] * radius),
                        Pos2::new(center.x + p1[0] * radius, center.y + p1[1] * radius),
                    ],
                    stroke,
                );
            }
        }
    }
}

fn normalize3(v: [f32; 3]) -> [f32; 3] {
    let n = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-6);
    [v[0] / n, v[1] / n, v[2] / n]
}

fn blend_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let mix = |x: u8, y: u8| -> u8 { ((x as f32) * (1.0 - t) + (y as f32) * t).round().clamp(0.0, 255.0) as u8 };
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

/// Exact intersection of spherical edge `a -> b` with the horizon plane `z = 0`,
/// normalized onto the unit circle `x^2 + y^2 = 1`.
fn horizon_intersection(a: [f32; 3], b: [f32; 3]) -> [f32; 2] {
    let denom = a[2] - b[2];
    let t = if denom.abs() < 1e-7 { 0.5 } else { (a[2] / denom).clamp(0.0, 1.0) };
    let x = a[0] + (b[0] - a[0]) * t;
    let y = a[1] + (b[1] - a[1]) * t;
    let len = (x * x + y * y).sqrt().max(1e-6);
    [x / len, y / len]
}

fn clip_segment_front(a: [f32; 3], b: [f32; 3]) -> Option<([f32; 2], [f32; 2])> {
    match (a[2] >= 0.0, b[2] >= 0.0) {
        (true, true) => Some(([a[0], a[1]], [b[0], b[1]])),
        (false, false) => None,
        (true, false) => Some(([a[0], a[1]], horizon_intersection(a, b))),
        (false, true) => Some((horizon_intersection(a, b), [b[0], b[1]])),
    }
}

fn draw_front_coast_segments(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    cam_pts: &[[f32; 3]],
    stroke: Stroke,
) {
    let n = cam_pts.len();
    for i in 0..n {
        if let Some((p0, p1)) = clip_segment_front(cam_pts[i], cam_pts[(i + 1) % n]) {
            painter.line_segment(
                [
                    Pos2::new(center.x + p0[0] * radius, center.y + p0[1] * radius),
                    Pos2::new(center.x + p1[0] * radius, center.y + p1[1] * radius),
                ],
                stroke,
            );
        }
    }
}

/// Clip an outward-CCW 3D ring on the unit sphere against the front hemisphere (`z >= 0`),
/// returning zero or more simple closed 2D polygons in normalized `[-1, 1]` disk coordinates.
fn clip_ring_to_front_disk(cam_pts: &[[f32; 3]]) -> Vec<Vec<[f32; 2]>> {
    let n = cam_pts.len();
    if n < 3 {
        return Vec::new();
    }
    let vis_count = cam_pts.iter().filter(|v| v[2] >= 0.0).count();
    if vis_count == 0 {
        return Vec::new();
    }
    if vis_count == n {
        return vec![cam_pts.iter().map(|v| [v[0], v[1]]).collect()];
    }

    // Find a back-hemisphere vertex so we never split a visible chain across index 0.
    let start = match cam_pts.iter().position(|v| v[2] < 0.0) {
        Some(idx) => idx,
        None => return vec![cam_pts.iter().map(|v| [v[0], v[1]]).collect()],
    };

    // Extract maximal visible chains: each starts on the horizon (entry) and ends on the horizon (exit).
    let mut chains: Vec<Vec<[f32; 2]>> = Vec::new();
    let mut cur: Option<Vec<[f32; 2]>> = None;
    for step in 0..n {
        let a = cam_pts[(start + step) % n];
        let b = cam_pts[(start + step + 1) % n];
        let a_in = a[2] >= 0.0;
        let b_in = b[2] >= 0.0;
        match (a_in, b_in) {
            (false, true) => {
                let h = horizon_intersection(a, b);
                cur = Some(vec![h, [b[0], b[1]]]);
            }
            (true, true) => {
                if let Some(c) = cur.as_mut() {
                    c.push([b[0], b[1]]);
                }
            }
            (true, false) => {
                let h = horizon_intersection(a, b);
                if let Some(mut c) = cur.take() {
                    c.push(h);
                    if c.len() >= 3 {
                        chains.push(c);
                    }
                }
            }
            (false, false) => {}
        }
    }
    if chains.is_empty() {
        return Vec::new();
    }

    // Visually CCW in screen coords (+x right, +y down) means DECREASING atan2(y, x).
    // Sort all horizon endpoints (exits & entries) by decreasing angle and stitch each exit
    // to the next entry along the horizon circle in visually-CCW order.
    #[derive(Clone, Copy)]
    struct Event {
        angle: f32,
        chain_idx: usize,
        is_entry: bool,
    }
    let mut events = Vec::with_capacity(chains.len() * 2);
    for (idx, c) in chains.iter().enumerate() {
        let entry = c[0];
        let exit = *c.last().unwrap();
        events.push(Event { angle: entry[1].atan2(entry[0]), chain_idx: idx, is_entry: true });
        events.push(Event { angle: exit[1].atan2(exit[0]), chain_idx: idx, is_entry: false });
    }
    events.sort_by(|a, b| b.angle.total_cmp(&a.angle));

    // For each exit event, find the immediately following entry event in the sorted CCW ring.
    let mut next_chain: Vec<Option<usize>> = vec![None; chains.len()];
    let m = events.len();
    for i in 0..m {
        if !events[i].is_entry {
            for off in 1..=m {
                let ev = events[(i + off) % m];
                if ev.is_entry {
                    next_chain[events[i].chain_idx] = Some(ev.chain_idx);
                    break;
                }
            }
        }
    }

    let mut visited = vec![false; chains.len()];
    let mut polygons = Vec::new();
    for start_c in 0..chains.len() {
        if visited[start_c] {
            continue;
        }
        let mut poly: Vec<[f32; 2]> = Vec::new();
        let mut cur_c = start_c;
        let mut guard = 0;
        while !visited[cur_c] && guard <= chains.len() {
            visited[cur_c] = true;
            guard += 1;
            let chain = &chains[cur_c];
            poly.extend_from_slice(chain);
            let exit_pt = *chain.last().unwrap();
            let Some(nxt) = next_chain[cur_c] else { break };
            let entry_pt = chains[nxt][0];
            // Walk visually CCW (decreasing angle) along the unit circle from exit_pt to entry_pt.
            let a0 = exit_pt[1].atan2(exit_pt[0]);
            let a1 = entry_pt[1].atan2(entry_pt[0]);
            let mut delta = a0 - a1;
            while delta < 0.0 {
                delta += TAU;
            }
            if delta > 0.05 && delta < TAU - 0.02 {
                let arc_steps = ((delta / (6.0_f32).to_radians()).ceil() as usize).clamp(2, 60);
                for s in 1..arc_steps {
                    let ang = a0 - delta * (s as f32 / arc_steps as f32);
                    poly.push([ang.cos(), ang.sin()]);
                }
            }
            cur_c = nxt;
            if cur_c == start_c {
                break;
            }
        }
        if poly.len() >= 3 {
            polygons.push(poly);
        }
    }
    polygons
}

/// Clean 2D ear-clipping triangulation for simple (possibly concave) continent rings.
fn append_triangulated_polygon(
    mesh: &mut Mesh,
    raw_poly: &[[f32; 2]],
    center: Pos2,
    radius: f32,
    color: Color32,
) {
    // Deduplicate consecutive coincident points.
    let mut pts: Vec<[f32; 2]> = Vec::with_capacity(raw_poly.len());
    for &p in raw_poly {
        if pts.last().is_none_or(|q| (p[0] - q[0]).hypot(p[1] - q[1]) > 1e-4) {
            pts.push(p);
        }
    }
    while pts.len() >= 2 && (pts[0][0] - pts[pts.len() - 1][0]).hypot(pts[0][1] - pts[pts.len() - 1][1]) <= 1e-4 {
        pts.pop();
    }
    if pts.len() < 3 {
        return;
    }

    // Ensure positive 2D signed area in local coordinates so ear test sign is uniform.
    let area2: f32 = (0..pts.len())
        .map(|i| {
            let a = pts[i];
            let b = pts[(i + 1) % pts.len()];
            a[0] * b[1] - b[0] * a[1]
        })
        .sum();
    if area2.abs() < 1e-6 {
        return;
    }
    if area2 < 0.0 {
        pts.reverse();
    }

    let base_idx = mesh.vertices.len() as u32;
    for p in &pts {
        mesh.colored_vertex(
            Pos2::new(center.x + p[0] * radius, center.y + p[1] * radius),
            color,
        );
    }

    let mut idx_list: Vec<usize> = (0..pts.len()).collect();
    let mut guard = pts.len().saturating_mul(pts.len()).min(80_000);
    let mut i = 0usize;
    while idx_list.len() > 3 && guard > 0 {
        guard -= 1;
        let len = idx_list.len();
        let prev = idx_list[(i + len - 1) % len];
        let curr = idx_list[i % len];
        let next = idx_list[(i + 1) % len];
        let a = pts[prev];
        let b = pts[curr];
        let c = pts[next];

        if cross2(a, b, c) > 1e-7 {
            let mut has_inside = false;
            for &other in &idx_list {
                if other == prev || other == curr || other == next {
                    continue;
                }
                if point_in_triangle(pts[other], a, b, c) {
                    has_inside = true;
                    break;
                }
            }
            if !has_inside {
                mesh.add_triangle(base_idx + prev as u32, base_idx + curr as u32, base_idx + next as u32);
                idx_list.remove(i % len);
                i = i.saturating_sub(1);
                continue;
            }
        }
        i = (i + 1) % len;
    }
    if idx_list.len() == 3 {
        mesh.add_triangle(
            base_idx + idx_list[0] as u32,
            base_idx + idx_list[1] as u32,
            base_idx + idx_list[2] as u32,
        );
    }
}

#[inline]
fn cross2(a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> f32 {
    (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
}

#[inline]
fn point_in_triangle(p: [f32; 2], a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> bool {
    let c1 = cross2(a, b, p);
    let c2 = cross2(b, c, p);
    let c3 = cross2(c, a, p);
    c1 >= -1e-7 && c2 >= -1e-7 && c3 >= -1e-7
}

/// Great-circle spherical linear interpolation between `a` and `b`.
pub fn geodesic_samples(a: &GeoPoint, b: &GeoPoint, steps: usize) -> Vec<(f32, f32)> {
    let to_xyz = |lat_deg: f32, lon_deg: f32| -> [f32; 3] {
        let (lat, lon) = (lat_deg.to_radians(), lon_deg.to_radians());
        [lat.cos() * lon.cos(), lat.cos() * lon.sin(), lat.sin()]
    };
    let va = to_xyz(a.lat_deg, a.lon_deg);
    let vb = to_xyz(b.lat_deg, b.lon_deg);
    let dot = (va[0] * vb[0] + va[1] * vb[1] + va[2] * vb[2]).clamp(-1.0, 1.0);
    let omega = dot.acos();
    let sin_o = omega.sin();

    let n = steps.max(2);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f32 / (n - 1) as f32;
        let v = if sin_o.abs() < 1e-4 {
            [va[0] * (1.0 - t) + vb[0] * t, va[1] * (1.0 - t) + vb[1] * t, va[2] * (1.0 - t) + vb[2] * t]
        } else {
            let k0 = ((1.0 - t) * omega).sin() / sin_o;
            let k1 = (t * omega).sin() / sin_o;
            [va[0] * k0 + vb[0] * k1, va[1] * k0 + vb[1] * k1, va[2] * k0 + vb[2] * k1]
        };
        let norm = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-6);
        let lat = (v[2] / norm).asin().to_degrees();
        let lon = v[1].atan2(v[0]).to_degrees();
        out.push((lat, lon));
    }
    out
}

fn wrap_lon(mut lon: f32) -> f32 {
    while lon > 180.0 {
        lon -= 360.0;
    }
    while lon < -180.0 {
        lon += 360.0;
    }
    lon
}

/// Resolve exact connected location, preferring live tunnel-verified trace data
/// (`ip`, `loc`, `colo`) before falling back to offline endpoint/filename hints.
pub fn resolve_exit_location_verified(
    verified: Option<&TraceInfo>,
    endpoint: Option<&str>,
    use_own_config: bool,
    config_name: Option<&str>,
) -> ExitLocation {
    if let Some(tr) = verified {
        let city_label = match (&tr.city, &tr.colo) {
            (Some(c), Some(colo)) => format!("{c} · {colo}"),
            (Some(c), None) => c.clone(),
            (None, Some(colo)) => format!("Datacenter {colo}"),
            (None, None) => String::new(),
        };
        return ExitLocation {
            country_code: tr.country_code.clone(),
            country_name: tr.country_name.clone(),
            city_label,
            coords: tr.coords(),
            source_note: format!("Verified live through VPN ({})", tr.ip),
        };
    }
    resolve_exit_location(endpoint, use_own_config, config_name)
}

/// Offline country & city resolver from endpoint IP prefix or imported `.conf`
/// filename tokens. Stays honest (`Unknown`) when neither is recognized.
pub fn resolve_exit_location(
    endpoint: Option<&str>,
    use_own_config: bool,
    config_name: Option<&str>,
) -> ExitLocation {
    if let Some(ep) = endpoint {
        if ep.starts_with("185.159.157.") {
            return ExitLocation {
                country_code: "NL".into(),
                country_name: "Netherlands".into(),
                city_label: "Amsterdam".into(),
                coords: Some((52.37, 4.90)),
                source_note: "Matched from server address".into(),
            };
        }
        if ep.starts_with("103.107.196.") {
            return ExitLocation {
                country_code: "SG".into(),
                country_name: "Singapore".into(),
                city_label: "Singapore".into(),
                coords: Some((1.35, 103.82)),
                source_note: "Matched from server address".into(),
            };
        }
        if ep.starts_with("188.114.") || ep.starts_with("162.159.") {
            return ExitLocation {
                country_code: "CF".into(),
                country_name: "Cloudflare WARP".into(),
                city_label: "Nearest Server".into(),
                coords: Some((50.11, 8.68)),
                source_note: "Cloudflare nearest server".into(),
            };
        }
        if ep.starts_with("127.") {
            return ExitLocation {
                country_code: "LO".into(),
                country_name: "Local Test".into(),
                city_label: "Loopback".into(),
                coords: Some((50.11, 8.68)),
                source_note: "Local loopback test server".into(),
            };
        }
    }

    if use_own_config
        && let Some(name) = config_name
    {
        let tokens: Vec<String> = name
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let has = |keys: &[&str]| tokens.iter().any(|t| keys.iter().any(|k| t == k));
        let mapped = if has(&["nl", "netherlands", "ams", "amsterdam"]) {
            Some(("NL", "Netherlands", "Amsterdam", (52.37, 4.90)))
        } else if has(&["de", "germany", "fra", "frankfurt", "ber"]) {
            Some(("DE", "Germany", "Frankfurt", (50.11, 8.68)))
        } else if has(&["us", "usa", "ny", "nyc", "lax", "mia", "ash"]) {
            Some(("US", "United States", "United States", (40.71, -74.01)))
        } else if has(&["uk", "gb", "lon", "london"]) {
            Some(("GB", "United Kingdom", "London", (51.51, -0.13)))
        } else if has(&["jp", "japan", "tok", "tokyo", "nrt"]) {
            Some(("JP", "Japan", "Tokyo", (35.68, 139.69)))
        } else if has(&["sg", "singapore", "sin"]) {
            Some(("SG", "Singapore", "Singapore", (1.35, 103.82)))
        } else if has(&["ch", "switzerland", "zrh", "zurich"]) {
            Some(("CH", "Switzerland", "Zurich", (47.37, 8.54)))
        } else if has(&["se", "sweden", "sto", "stockholm"]) {
            Some(("SE", "Sweden", "Stockholm", (59.33, 18.07)))
        } else if has(&["fr", "france", "par", "paris"]) {
            Some(("FR", "France", "Paris", (48.86, 2.35)))
        } else if has(&["ca", "canada", "tor", "toronto"]) {
            Some(("CA", "Canada", "Toronto", (43.65, -79.38)))
        } else {
            None
        };
        if let Some((code, country, city, coords)) = mapped {
            return ExitLocation {
                country_code: code.into(),
                country_name: country.into(),
                city_label: city.into(),
                coords: Some(coords),
                source_note: "Detected from profile filename".into(),
            };
        }
    }

    if !use_own_config && endpoint.is_some() {
        return ExitLocation {
            country_code: "CF".into(),
            country_name: "Cloudflare WARP".into(),
            city_label: "Nearest Server".into(),
            coords: Some((50.11, 8.68)),
            source_note: "Cloudflare nearest server".into(),
        };
    }

    ExitLocation {
        country_code: "??".into(),
        country_name: "Unknown country".into(),
        city_label: endpoint.unwrap_or("Not connected").into(),
        coords: None,
        source_note: "Country not listed in this profile".into(),
    }
}

/// Offline coarse endpoint-prefix geolocation lookup; returns `None` when unmapped.
#[cfg(test)]
pub fn coarse_exit_for_endpoint(endpoint: &str) -> Option<GeoPoint> {
    resolve_exit_location(Some(endpoint), true, None).to_geo_point()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orthographic_projection_culls_back_hemisphere() {
        let g = GlobeView { center_lat_deg: 0.0, center_lon_deg: 0.0, ..Default::default() };
        assert!(g.project(0.0, 0.0).is_some());
        assert!(g.project(0.0, 180.0).is_none());
    }

    #[test]
    fn geodesic_samples_connect_endpoints() {
        let a = GeoPoint { label: "A".into(), lat_deg: 25.2, lon_deg: 55.3 };
        let b = GeoPoint { label: "B".into(), lat_deg: 52.37, lon_deg: 4.90 };
        let pts = geodesic_samples(&a, &b, 16);
        assert_eq!(pts.len(), 16);
        assert!((pts[0].0 - a.lat_deg).abs() < 0.05);
        assert!((pts[15].0 - b.lat_deg).abs() < 0.05);
    }

    #[test]
    fn unknown_exit_stays_honestly_none() {
        assert!(coarse_exit_for_endpoint("203.0.113.42:51820").is_none());
        assert!(coarse_exit_for_endpoint("185.159.157.2:51820").is_some());
    }

    #[test]
    fn globe_zoom_clamps_within_safe_bounds() {
        let mut g = GlobeView::default();
        g.set_zoom(0.1);
        assert!((g.zoom - MIN_GLOBE_ZOOM).abs() < 1e-6);
        g.set_zoom(99.0);
        assert!((g.zoom - MAX_GLOBE_ZOOM).abs() < 1e-6);
    }

    #[test]
    fn resolves_country_from_prefix_or_profile_name_and_stays_honest_when_unknown() {
        let nl = resolve_exit_location(Some("185.159.157.2:51820"), true, None);
        assert_eq!((nl.country_code.as_str(), nl.country_name.as_str()), ("NL", "Netherlands"));

        let jp = resolve_exit_location(Some("203.0.113.9:51820"), true, Some("proton-jp-free-01.conf"));
        assert_eq!((jp.country_code.as_str(), jp.country_name.as_str()), ("JP", "Japan"));

        let unk = resolve_exit_location(Some("203.0.113.9:51820"), true, Some("custom.conf"));
        assert_eq!(unk.country_code, "??");
        assert!(unk.coords.is_none());
    }

    #[test]
    fn natural_earth_globe_clips_and_triangulates_all_viewpoints() {
        for (lat, lon) in [(34.0, 26.0), (20.0, -90.0), (15.0, 120.0), (-25.0, 135.0)] {
            let g = GlobeView { center_lat_deg: lat, center_lon_deg: lon, ..Default::default() };
            let mut mesh = Mesh::default();
            for ring in LAND_POLYGONS {
                let cam = g.ring_to_camera_subdivided(ring);
                for poly in clip_ring_to_front_disk(&cam) {
                    append_triangulated_polygon(&mut mesh, &poly, Pos2::new(200.0, 200.0), 150.0, Color32::GRAY);
                }
            }
            assert!(mesh.indices.len() >= 120, "expected real landmass triangles at ({lat}, {lon})");
            assert_eq!(mesh.indices.len() % 3, 0);
        }
    }
}
