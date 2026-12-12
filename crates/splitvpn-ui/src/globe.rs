//! Offline orthographic Connection Globe (0 fps at rest).
//!
//! Geometry: simplified Public Domain Natural Earth 110m continental outlines
//! embedded directly in the binary (zero runtime downloads, zero trackers).
//! Accessibility: always paired with a keyboard-navigable Active Routes Table
//! so every route fact is available without vision or pointer input.

use crate::theme::Palette;
use eframe::egui::{self, Pos2, Sense, Stroke, Vec2};
use std::f32::consts::PI;

#[derive(Clone, Debug, PartialEq)]
pub struct GeoPoint {
    pub label: String,
    pub lat_deg: f32,
    pub lon_deg: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RouteArc {
    pub app_label: String,
    pub origin: Option<GeoPoint>,
    pub exit: Option<GeoPoint>,
    pub status_label: String,
    pub is_protected: bool,
    pub is_blocked: bool,
    pub rtt_ms: Option<u32>,
}

/// Interactive orthographic globe state (0 fps when untouched).
pub struct GlobeView {
    pub center_lat_deg: f32,
    pub center_lon_deg: f32,
}

impl Default for GlobeView {
    fn default() -> Self {
        Self { center_lat_deg: 28.0, center_lon_deg: 25.0 }
    }
}

impl GlobeView {
    /// Center smoothly (instant snap under reduced motion) on the midpoint of an arc.
    pub fn focus_on(&mut self, pt: &GeoPoint) {
        self.center_lat_deg = pt.lat_deg.clamp(-70.0, 70.0);
        self.center_lon_deg = wrap_lon(pt.lon_deg);
    }

    /// Project `(lat_deg, lon_deg)` onto unit orthographic sphere centered at
    /// `(center_lat_deg, center_lon_deg)`. Returns `Some((nx, ny))` in `[-1, 1]`
    /// if on the visible front hemisphere, or `None` if occluded behind horizon.
    pub fn project(&self, lat_deg: f32, lon_deg: f32) -> Option<(f32, f32)> {
        let phi = lat_deg.to_radians();
        let lam = lon_deg.to_radians();
        let phi0 = self.center_lat_deg.to_radians();
        let lam0 = self.center_lon_deg.to_radians();
        let dlam = lam - lam0;

        let cos_c = phi0.sin() * phi.sin() + phi0.cos() * phi.cos() * dlam.cos();
        if cos_c < 0.0 {
            return None;
        }
        let x = phi.cos() * dlam.sin();
        let y = -(phi0.cos() * phi.sin() - phi0.sin() * phi.cos() * dlam.cos());
        Some((x, y))
    }

    /// Draw the offline globe into `ui`. Never requests continuous repaints (0 fps at rest).
    pub fn show(&mut self, ui: &mut egui::Ui, pal: Palette, routes: &[RouteArc], height: f32) -> Option<usize> {
        let width = ui.available_width().max(220.0);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        if resp.dragged() {
            let delta = resp.drag_delta();
            self.center_lon_deg = wrap_lon(self.center_lon_deg - delta.x * 0.45);
            self.center_lat_deg = (self.center_lat_deg + delta.y * 0.35).clamp(-75.0, 75.0);
        }

        let painter = ui.painter_at(rect);
        // Reserve 22px at the bottom of the globe frame so the caption never touches the globe rim.
        let globe_area = egui::Rect::from_min_max(rect.min, Pos2::new(rect.max.x, rect.max.y - 22.0));
        let center = globe_area.center();
        let radius = (globe_area.width().min(globe_area.height()) * 0.46).max(48.0);

        // Ocean disc + crisp outer border.
        painter.circle_filled(center, radius, pal.globe_ocean);
        painter.circle_stroke(center, radius, Stroke::new(1.5, pal.border));

        // Subtle graticule lines (every 30 deg).
        let grid_stroke = Stroke::new(0.75, pal.globe_grid);
        for lat in [-60, -30, 0, 30, 60] {
            self.draw_polyline(&painter, center, radius, &(0..=72).map(|i| (lat as f32, -180.0 + i as f32 * 5.0)).collect::<Vec<_>>(), grid_stroke);
        }
        for lon in (-180..180).step_by(30) {
            self.draw_polyline(&painter, center, radius, &(-80..=80).step_by(5).map(|lat| (lat as f32, lon as f32)).collect::<Vec<_>>(), grid_stroke);
        }

        // Offline Natural Earth 110m simplified coastlines (segment-stroked to avoid concave miter spikes).
        let land_halo = Stroke::new(2.8, pal.globe_land);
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
                pal.accent
            } else {
                pal.warning
            };
            if let (Some(orig), Some(exit)) = (&r.origin, &r.exit) {
                let pts = geodesic_samples(orig, exit, 28);
                let mut prev: Option<Pos2> = None;
                for (step_i, &(lat, lon)) in pts.iter().enumerate() {
                    if let Some((nx, ny)) = self.project(lat, lon) {
                        let t = step_i as f32 / (pts.len() - 1).max(1) as f32;
                        let lift = 1.0 + 0.08 * (PI * t).sin();
                        let pos = Pos2::new(center.x + nx * radius * lift, center.y + ny * radius * lift);
                        if let Some(p0) = prev {
                            painter.line_segment([p0, pos], Stroke::new(2.2, arc_color));
                        }
                        prev = Some(pos);
                    } else {
                        prev = None;
                    }
                }
                if let Some((nx, ny)) = self.project(orig.lat_deg, orig.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 4.0, pal.text_primary);
                    painter.text(p + Vec2::new(6.0, -8.0), egui::Align2::LEFT_BOTTOM, &orig.label, egui::FontId::proportional(11.0), pal.text_secondary);
                }
                if let Some((nx, ny)) = self.project(exit.lat_deg, exit.lon_deg) {
                    let p = Pos2::new(center.x + nx * radius, center.y + ny * radius);
                    painter.circle_filled(p, 5.0, arc_color);
                    painter.circle_stroke(p, 7.5, Stroke::new(1.5, arc_color));
                    painter.text(p + Vec2::new(9.0, 0.0), egui::Align2::LEFT_CENTER, &exit.label, egui::FontId::proportional(11.5), pal.text_primary);
                    if resp.clicked() && resp.interact_pointer_pos().is_some_and(|mp| mp.distance(p) <= 18.0) {
                        clicked_arc = Some(idx);
                    }
                }
            }
        }

        // Honest caption inside bottom-left of globe frame when exit is unknown.
        let caption = if routes.is_empty() {
            "Idle: no active tunnel route".to_string()
        } else if routes.iter().all(|r| r.exit.is_none()) {
            "Exit location: Unknown (not verified from peer metadata)".to_string()
        } else {
            "Drag globe to inspect route (0 fps at rest)".to_string()
        };
        painter.text(
            Pos2::new(rect.left() + 8.0, rect.bottom() - 6.0),
            egui::Align2::LEFT_BOTTOM,
            caption,
            egui::FontId::proportional(11.0),
            pal.text_secondary,
        );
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

/// Offline coarse endpoint-prefix geolocation lookup for well-known public
/// relays/prefixes; returns `None` (honest `Unknown`) when unmapped.
pub fn coarse_exit_for_endpoint(endpoint: &str) -> Option<GeoPoint> {
    if endpoint.starts_with("185.159.157.") {
        Some(GeoPoint { label: "Amsterdam (NL)".into(), lat_deg: 52.37, lon_deg: 4.90 })
    } else if endpoint.starts_with("103.107.196.") {
        Some(GeoPoint { label: "Singapore (SG)".into(), lat_deg: 1.35, lon_deg: 103.82 })
    } else if endpoint.starts_with("188.114.") || endpoint.starts_with("162.159.") {
        Some(GeoPoint { label: "Cloudflare Edge (Anycast)".into(), lat_deg: 50.11, lon_deg: 8.68 })
    } else if endpoint.starts_with("127.") {
        Some(GeoPoint { label: "Local Lab Peer".into(), lat_deg: 50.1, lon_deg: 8.7 })
    } else {
        None
    }
}

/// Simplified Public Domain Natural Earth 110m landmass outlines (lat, lon).
const CONTINENTS: &[&[(f32, f32)]] = &[
    // Europe
    &[(36.0, -9.0), (43.0, -9.0), (48.0, -4.0), (51.0, 2.0), (54.0, 9.0), (59.0, 5.0), (70.0, 25.0), (68.0, 40.0), (60.0, 30.0), (55.0, 21.0), (46.0, 30.0), (41.0, 29.0), (38.0, 23.0), (40.0, 18.0), (45.0, 13.0), (43.0, 5.0), (36.0, -5.0), (36.0, -9.0)],
    // UK / Ireland
    &[(50.0, -5.5), (55.0, -5.0), (58.5, -3.0), (53.0, 1.5), (51.0, 1.3), (50.0, -5.5)],
    // Africa
    &[(35.0, -6.0), (37.0, 10.0), (32.0, 15.0), (31.0, 32.0), (22.0, 37.0), (12.0, 44.0), (11.0, 51.0), (2.0, 45.0), (-10.0, 40.0), (-26.0, 33.0), (-34.5, 20.0), (-33.0, 18.0), (-18.0, 12.0), (-6.0, 12.0), (4.0, 9.0), (5.0, -4.0), (15.0, -17.0), (28.0, -13.0), (35.0, -6.0)],
    // Arabian Peninsula & Asia
    &[(31.0, 35.0), (28.0, 35.0), (13.0, 44.0), (17.0, 54.0), (23.0, 59.0), (26.0, 56.0), (30.0, 48.0), (25.0, 62.0), (23.0, 69.0), (8.0, 77.0), (22.0, 89.0), (16.0, 97.0), (1.5, 104.0), (10.0, 109.0), (22.0, 114.0), (31.0, 122.0), (40.0, 124.0), (43.0, 135.0), (54.0, 140.0), (65.0, 175.0), (72.0, 140.0), (74.0, 100.0), (70.0, 65.0), (65.0, 45.0), (45.0, 40.0), (37.0, 36.0), (31.0, 35.0)],
    // Japan
    &[(31.0, 130.0), (35.0, 139.0), (41.0, 141.0), (44.0, 145.0), (39.0, 140.0), (34.0, 131.0), (31.0, 130.0)],
    // Australia
    &[(-12.0, 131.0), (-12.0, 142.0), (-20.0, 149.0), (-34.0, 151.0), (-38.0, 145.0), (-35.0, 135.0), (-34.0, 115.0), (-22.0, 114.0), (-15.0, 124.0), (-12.0, 131.0)],
    // North America
    &[(70.0, -162.0), (60.0, -165.0), (55.0, -133.0), (48.0, -124.0), (33.0, -118.0), (20.0, -105.0), (10.0, -84.0), (21.0, -87.0), (26.0, -97.0), (30.0, -85.0), (25.0, -80.0), (35.0, -75.0), (45.0, -60.0), (58.0, -63.0), (62.0, -78.0), (68.0, -95.0), (71.0, -130.0), (70.0, -162.0)],
    // South America
    &[(11.0, -75.0), (10.0, -62.0), (0.0, -50.0), (-7.0, -35.0), (-23.0, -43.0), (-35.0, -54.0), (-54.0, -68.0), (-46.0, -75.0), (-18.0, -71.0), (-5.0, -81.0), (8.0, -78.0), (11.0, -75.0)],
    // Greenland
    &[(60.0, -44.0), (70.0, -53.0), (82.0, -35.0), (75.0, -20.0), (65.0, -37.0), (60.0, -44.0)],
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orthographic_projection_culls_back_hemisphere() {
        let g = GlobeView { center_lat_deg: 25.0, center_lon_deg: 55.0 };
        assert!(g.project(25.0, 55.0).is_some(), "center point must be visible");
        assert!(g.project(-25.0, -125.0).is_none(), "antipode must be culled");
    }

    #[test]
    fn geodesic_samples_connect_endpoints() {
        let a = GeoPoint { label: "Dubai".into(), lat_deg: 25.2, lon_deg: 55.3 };
        let b = GeoPoint { label: "Frankfurt".into(), lat_deg: 50.1, lon_deg: 8.7 };
        let pts = geodesic_samples(&a, &b, 16);
        assert_eq!(pts.len(), 16);
        assert!((pts[0].0 - a.lat_deg).abs() < 0.05);
        assert!((pts[15].0 - b.lat_deg).abs() < 0.05);
    }

    #[test]
    fn unknown_exit_stays_honestly_none() {
        assert!(coarse_exit_for_endpoint("203.0.113.42:51820").is_none());
        assert!(coarse_exit_for_endpoint("188.114.97.1:2408").is_some());
    }
}
