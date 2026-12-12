//! Offline 3D orthographic connection globe with bounded zoom (`1.0x..=2.8x`)
//! and offline country/exit location resolver (0 fps at rest, zero network calls).

use crate::theme::Palette;
use eframe::egui::{self, CornerRadius, Pos2, Rect, Sense, Stroke, Vec2};
use std::f32::consts::PI;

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
        Some(GeoPoint {
            label: format!("{} [{}]", self.city_label, self.country_code),
            lat_deg,
            lon_deg,
        })
    }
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
}

impl Default for GlobeView {
    fn default() -> Self {
        Self { center_lat_deg: 36.0, center_lon_deg: 28.0, zoom: 1.0, is_hovered: false }
    }
}

impl GlobeView {
    pub fn focus_on(&mut self, pt: &GeoPoint) {
        self.center_lat_deg = pt.lat_deg.clamp(-70.0, 70.0);
        self.center_lon_deg = wrap_lon(pt.lon_deg);
    }

    pub fn set_zoom(&mut self, z: f32) {
        self.zoom = z.clamp(MIN_GLOBE_ZOOM, MAX_GLOBE_ZOOM);
    }

    pub fn adjust_zoom(&mut self, delta: f32) {
        self.set_zoom(self.zoom + delta);
    }

    /// Project `(lat_deg, lon_deg)` to normalized `[-1, 1]` sphere coordinates.
    /// Returns `None` when the point is on the back hemisphere.
    pub fn project(&self, lat_deg: f32, lon_deg: f32) -> Option<(f32, f32)> {
        let lat = lat_deg.to_radians();
        let lon = lon_deg.to_radians();
        let lat0 = self.center_lat_deg.to_radians();
        let lon0 = self.center_lon_deg.to_radians();
        let dlon = lon - lon0;

        let cos_c = lat0.sin() * lat.sin() + lat0.cos() * lat.cos() * dlon.cos();
        if cos_c < 0.0 {
            return None;
        }
        let x = lat.cos() * dlon.sin();
        let y = -(lat0.cos() * lat.sin() - lat0.sin() * lat.cos() * dlon.cos());
        Some((x, y))
    }

    /// Paint the interactive offline globe into `ui`. Supports pointer drag to
    /// rotate, bounded scroll-wheel zoom (`1.0x..=2.8x`), and `+`/`-`/`Reset`
    /// controls so the globe never disappears. Returns the clicked route arc index.
    pub fn show(&mut self, ui: &mut egui::Ui, pal: Palette, routes: &[RouteArc], height: f32) -> Option<usize> {
        let width = ui.available_width().max(240.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        self.is_hovered = resp.hovered() || ui.rect_contains_pointer(rect);

        if resp.dragged() {
            let d = resp.drag_delta();
            let scale = 0.42 / self.zoom;
            self.center_lon_deg = wrap_lon(self.center_lon_deg - d.x * scale);
            self.center_lat_deg = (self.center_lat_deg + d.y * scale).clamp(-75.0, 75.0);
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
        let base_radius = (globe_rect.width().min(globe_rect.height()) * 0.46).max(52.0);
        let radius = base_radius * self.zoom;
        let center = globe_rect.center();

        // Subtle outer horizon ring + sphere disc.
        painter.circle_filled(center, radius, pal.globe_sphere);
        painter.circle_stroke(center, radius, Stroke::new(1.2, pal.border));

        // Graticule (parallels + meridians).
        let grid_stroke = Stroke::new(0.8, pal.globe_grid);
        for lat in [-60, -30, 0, 30, 60] {
            self.draw_polyline(
                &painter,
                center,
                radius,
                &(0..=72).map(|i| (lat as f32, -180.0 + i as f32 * 5.0)).collect::<Vec<_>>(),
                grid_stroke,
            );
        }
        for lon in (-180..180).step_by(30) {
            self.draw_polyline(
                &painter,
                center,
                radius,
                &(-80..=80).step_by(5).map(|lat| (lat as f32, lon as f32)).collect::<Vec<_>>(),
                grid_stroke,
            );
        }

        // Offline Natural Earth 110m simplified coastlines (segment-stroked).
        let land_halo = Stroke::new(2.8 * self.zoom.sqrt(), pal.globe_land);
        let coast_stroke = Stroke::new(1.25, pal.text_secondary);
        for poly in CONTINENTS {
            self.draw_polyline(&painter, center, radius, poly, land_halo);
            self.draw_polyline(&painter, center, radius, poly, coast_stroke);
        }

        // Route arcs (great-circle geodesic with subtle altitude lift).
        let mut clicked_arc = None;
        for (idx, r) in routes.iter().enumerate() {
            let arc_color = if r.is_blocked {
                pal.blocked
            } else if r.is_protected {
                pal.protected
            } else {
                pal.warning
            };
            if let (Some(orig), Some(exit)) = (&r.origin, &r.exit) {
                let pts = geodesic_samples(orig, exit, 32);
                let mut prev: Option<Pos2> = None;
                for (step_i, &(lat, lon)) in pts.iter().enumerate() {
                    if let Some((nx, ny)) = self.project(lat, lon) {
                        let t = step_i as f32 / (pts.len() - 1).max(1) as f32;
                        let lift = 1.0 + 0.07 * (PI * t).sin();
                        let pos = Pos2::new(center.x + nx * radius * lift, center.y + ny * radius * lift);
                        if let Some(p0) = prev {
                            painter.line_segment([p0, pos], Stroke::new(2.4, arc_color));
                        }
                        prev = Some(pos);
                    } else {
                        prev = None;
                    }
                }
                if let Some((nx, ny)) = self.project(orig.lat_deg, orig.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 4.0, pal.text_primary);
                    painter.text(
                        p + Vec2::new(7.0, -7.0),
                        egui::Align2::LEFT_BOTTOM,
                        &orig.label,
                        egui::FontId::proportional(11.0),
                        pal.text_secondary,
                    );
                }
                if let Some((nx, ny)) = self.project(exit.lat_deg, exit.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 5.5, arc_color);
                    painter.circle_stroke(p, 9.0, Stroke::new(1.5, arc_color));
                    // Crisp floating label pill so the city tag never clashes with coastlines.
                    let tag_text = match r.rtt_ms {
                        Some(ms) => format!("{}  ·  {} ms", exit.label, ms),
                        None => exit.label.clone(),
                    };
                    let font = egui::FontId::proportional(11.5);
                    let galley = painter.layout_no_wrap(tag_text, font, pal.text_primary);
                    let tag_pos = p + Vec2::new(13.0, -galley.size().y * 0.5 - 3.0);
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

        // Subtle bottom-left status caption.
        let caption = if routes.iter().any(|r| r.exit.is_some()) {
            format!("Drag to rotate  |  Scroll to zoom ({:.1}x)", self.zoom)
        } else if routes.is_empty() {
            format!("Drag to explore  |  Scroll to zoom ({:.1}x)", self.zoom)
        } else {
            "Exit location: Unknown (not verified from server metadata)".into()
        };
        painter.text(
            Pos2::new(rect.left() + 14.0, rect.bottom() - 10.0),
            egui::Align2::LEFT_BOTTOM,
            caption,
            egui::FontId::proportional(11.0),
            pal.text_secondary,
        );

        // Sleek bespoke floating zoom capsule in bottom-right (`new_child` keeps layout cursor untouched).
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

    fn draw_polyline(&self, painter: &egui::Painter, center: Pos2, radius: f32, pts: &[(f32, f32)], stroke: Stroke) {
        let mut prev: Option<Pos2> = None;
        for &(lat, lon) in pts {
            if let Some((nx, ny)) = self.project(lat, lon) {
                let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                if let Some(p0) = prev {
                    painter.line_segment([p0, p], stroke);
                }
                prev = Some(p);
            } else {
                prev = None;
            }
        }
    }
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
                source_note: "Matched from server prefix".into(),
            };
        }
        if ep.starts_with("103.107.196.") {
            return ExitLocation {
                country_code: "SG".into(),
                country_name: "Singapore".into(),
                city_label: "Singapore".into(),
                coords: Some((1.35, 103.82)),
                source_note: "Matched from server prefix".into(),
            };
        }
        if ep.starts_with("188.114.") || ep.starts_with("162.159.") {
            return ExitLocation {
                country_code: "CF".into(),
                country_name: "Cloudflare WARP".into(),
                city_label: "Nearest Edge (Anycast)".into(),
                coords: Some((50.11, 8.68)),
                source_note: "Cloudflare Anycast edge (nearest datacenter)".into(),
            };
        }
        if ep.starts_with("127.") {
            return ExitLocation {
                country_code: "LO".into(),
                country_name: "Local Lab".into(),
                city_label: "Loopback Peer".into(),
                coords: Some((50.11, 8.68)),
                source_note: "Local loopback test peer".into(),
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
            Some(("US", "United States", "US Server", (40.71, -74.01)))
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
                source_note: "Inferred from profile name".into(),
            };
        }
    }

    if !use_own_config && endpoint.is_some() {
        return ExitLocation {
            country_code: "CF".into(),
            country_name: "Cloudflare WARP".into(),
            city_label: "Nearest Edge".into(),
            coords: Some((50.11, 8.68)),
            source_note: "Cloudflare WARP Anycast".into(),
        };
    }

    ExitLocation {
        country_code: "??".into(),
        country_name: "Unknown country".into(),
        city_label: endpoint.unwrap_or("Not connected").into(),
        coords: None,
        source_note: "Server location not verified from metadata".into(),
    }
}

/// Offline coarse endpoint-prefix geolocation lookup; returns `None` when unmapped.
pub fn coarse_exit_for_endpoint(endpoint: &str) -> Option<GeoPoint> {
    resolve_exit_location(Some(endpoint), true, None).to_geo_point()
}

/// Compact Natural Earth 110m simplified continent outlines `(lat_deg, lon_deg)`.
const CONTINENTS: &[&[(f32, f32)]] = &[
    // North America
    &[
        (70.0, -162.0), (60.0, -140.0), (49.0, -125.0), (32.0, -117.0), (18.0, -104.0),
        (10.0, -84.0), (22.0, -88.0), (30.0, -82.0), (45.0, -64.0), (60.0, -65.0),
        (70.0, -95.0), (70.0, -162.0),
    ],
    // South America
    &[
        (10.0, -75.0), (4.0, -52.0), (-6.0, -35.0), (-23.0, -42.0), (-54.0, -68.0),
        (-40.0, -74.0), (-5.0, -81.0), (10.0, -75.0),
    ],
    // Europe
    &[
        (36.0, -9.0), (43.0, -9.0), (49.0, -5.0), (54.0, 8.0), (60.0, 5.0),
        (70.0, 26.0), (66.0, 42.0), (52.0, 40.0), (44.0, 38.0), (41.0, 28.0),
        (38.0, 22.0), (44.0, 12.0), (43.0, 3.0), (36.0, -5.0), (36.0, -9.0),
    ],
    // Africa
    &[
        (35.0, -6.0), (37.0, 10.0), (31.0, 32.0), (12.0, 44.0), (11.0, 51.0),
        (-10.0, 40.0), (-34.0, 25.0), (-34.0, 18.0), (-15.0, 12.0), (5.0, 9.0),
        (5.0, -8.0), (15.0, -17.0), (35.0, -6.0),
    ],
    // Asia
    &[
        (41.0, 28.0), (52.0, 40.0), (68.0, 68.0), (72.0, 105.0), (66.0, 170.0),
        (52.0, 140.0), (38.0, 128.0), (22.0, 114.0), (10.0, 106.0), (1.0, 103.0),
        (16.0, 96.0), (22.0, 88.0), (8.0, 77.0), (24.0, 67.0), (26.0, 56.0),
        (13.0, 45.0), (31.0, 35.0), (41.0, 28.0),
    ],
    // Australia
    &[
        (-12.0, 130.0), (-12.0, 142.0), (-26.0, 153.0), (-38.0, 148.0),
        (-35.0, 136.0), (-34.0, 115.0), (-22.0, 114.0), (-12.0, 130.0),
    ],
    // Greenland
    &[
        (60.0, -45.0), (68.0, -24.0), (82.0, -25.0), (80.0, -60.0), (65.0, -53.0), (60.0, -45.0),
    ],
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orthographic_projection_culls_back_hemisphere() {
        let g = GlobeView { center_lat_deg: 0.0, center_lon_deg: 0.0, zoom: 1.0, is_hovered: false };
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
}
