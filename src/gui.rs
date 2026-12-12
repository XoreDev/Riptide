//! Window + tray icon.

use crate::config::WgConfig;
use crate::engine::{self, Engine};
use crate::rules::{self, AppRules, Settings};
use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder, TrayIconEvent};

struct RunningApp {
    name: String,
    path: PathBuf,
}

type PrepMsg = (u64, Result<WgConfig, String>);

/// Tracks in-flight async config preparation with a monotonic generation ID so
/// completions from superseded configs (e.g., user switched profile or clicked
/// Disconnect mid-probe) are discarded instead of starting a stale engine.
struct PrepTracker {
    generation: u64,
    pending: Option<mpsc::Receiver<PrepMsg>>,
}

impl PrepTracker {
    fn new() -> Self {
        Self { generation: 0, pending: None }
    }

    fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Advance the generation and drop any in-flight receiver so stale work
    /// cannot apply after a disconnect or config switch.
    fn invalidate(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.pending = None;
        self.generation
    }

    /// Begin a new preparation attempt and return `(generation, sender)`.
    fn begin(&mut self) -> (u64, mpsc::Sender<PrepMsg>) {
        let req_gen = self.invalidate();
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        (req_gen, tx)
    }

    /// Poll for completion, discarding any result whose generation does not
    /// match the current generation.
    fn poll(&mut self) -> Option<Result<WgConfig, String>> {
        let rx = self.pending.as_ref()?;
        match rx.try_recv() {
            Ok((req_gen, res)) => {
                self.pending = None;
                if req_gen == self.generation {
                    Some(res)
                } else {
                    None
                }
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                None
            }
        }
    }
}

pub struct App {
    settings: Settings,
    settings_path: PathBuf,
    config: Option<WgConfig>,
    config_error: Option<String>,
    engine: Option<Engine>,
    error: Option<String>,
    running: Vec<RunningApp>,
    running_loaded: Option<Instant>,
    filter: String,
    hwnd: Arc<AtomicIsize>,
    quitting: Arc<AtomicBool>,
    _tray: Option<TrayIcon>,
    ctx: egui::Context,
    /// WARP config from the last successful preparation (reused on reconnect).
    warp_config: Option<WgConfig>,
    /// Background WARP registration / server test in progress (generation-guarded).
    prep: PrepTracker,
    prep_status: Arc<Mutex<String>>,
}

fn tray_image(connected: bool) -> tray_icon::Icon {
    // 32x32 rounded shield-ish dot: green when connected, grey when not.
    let (r, g, b) = if connected { (46, 160, 90) } else { (120, 120, 130) };
    let mut px = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32i32 {
        for x in 0..32i32 {
            let (dx, dy) = (x - 16, y - 16);
            let inside = dx * dx + dy * dy <= 14 * 14;
            let split = x >= 16; // right half lighter: "split" look
            let k = if split { 40 } else { 0 };
            if inside {
                px.extend_from_slice(&[(r + k).min(255) as u8, (g + k).min(255) as u8, (b + k).min(255) as u8, 255]);
            } else {
                px.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    tray_icon::Icon::from_rgba(px, 32, 32).expect("valid icon")
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings_path = Settings::default_path();
        let settings = Settings::load(&settings_path).unwrap_or_default();
        let hwnd = Arc::new(AtomicIsize::new(0));
        if let Ok(h) = cc.window_handle()
            && let RawWindowHandle::Win32(w) = h.as_raw() {
                hwnd.store(w.hwnd.get(), Ordering::SeqCst);
            }
        let quitting = Arc::new(AtomicBool::new(false));
        let tray = Self::make_tray(&cc.egui_ctx, hwnd.clone(), quitting.clone());

        let mut app = App {
            settings,
            settings_path,
            config: None,
            config_error: None,
            engine: None,
            error: None,
            running: Vec::new(),
            running_loaded: None,
            filter: String::new(),
            hwnd,
            quitting,
            _tray: tray,
            ctx: cc.egui_ctx.clone(),
            warp_config: None,
            prep: PrepTracker::new(),
            prep_status: Arc::new(Mutex::new(String::new())),
        };
        app.reload_config();
        app
    }

    fn make_tray(ctx: &egui::Context, hwnd: Arc<AtomicIsize>, quitting: Arc<AtomicBool>) -> Option<TrayIcon> {
        let menu = Menu::new();
        let show = MenuItem::new("Show splitvpn", true, None);
        let quit = MenuItem::new("Quit (disconnects)", true, None);
        menu.append(&show).ok()?;
        menu.append(&quit).ok()?;
        let (show_id, quit_id) = (show.id().clone(), quit.id().clone());

        let tray = TrayIconBuilder::new()
            .with_tooltip("splitvpn")
            .with_icon(tray_image(false))
            .with_menu(Box::new(menu))
            .build()
            .ok()?;

        let (c, h) = (ctx.clone(), hwnd.clone());
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::DoubleClick { .. } = e {
                crate::win::show_window(h.load(Ordering::SeqCst));
                c.request_repaint();
            }
        }));
        let c = ctx.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
            let hw = hwnd.load(Ordering::SeqCst);
            if e.id == show_id {
                crate::win::show_window(hw);
            } else if e.id == quit_id {
                quitting.store(true, Ordering::SeqCst);
                // The event loop only runs for a visible window.
                crate::win::show_window(hw);
                c.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            c.request_repaint();
        })));
        Some(tray)
    }

    fn save(&mut self) {
        if let Err(e) = self.settings.save(&self.settings_path) {
            self.error = Some(format!("Could not save settings: {e}"));
        }
    }

    fn reload_config(&mut self) {
        self.config = None;
        self.config_error = None;
        let Some(path) = &self.settings.config_path else { return };
        match std::fs::read_to_string(path).map_err(anyhow::Error::from).and_then(|t| WgConfig::parse(&t)) {
            Ok(c) => self.config = Some(c),
            Err(e) => self.config_error = Some(format!("{e:#}")),
        }
    }

    fn refresh_running(&mut self) {
        use sysinfo::{ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut seen = std::collections::HashSet::new();
        let mut list: Vec<RunningApp> = sys
            .processes()
            .values()
            .filter_map(|p| {
                let path = p.exe()?.to_path_buf();
                let key = rules::normalize(&path);
                if key.starts_with(r"c:\windows\") || !seen.insert(key) {
                    return None;
                }
                Some(RunningApp { name: p.name().to_string_lossy().into_owned(), path })
            })
            .collect();
        list.sort_by_key(|a| a.name.to_lowercase());
        self.running = list;
        self.running_loaded = Some(Instant::now());
    }

    fn add_app(&mut self, path: PathBuf) {
        let key = rules::normalize(&path);
        if !self.settings.apps.iter().any(|a| rules::normalize(a) == key) {
            self.settings.apps.push(path);
            self.save();
            self.restart_if_connected();
        }
    }

    fn restart_if_connected(&mut self) {
        if self.engine.is_some() {
            self.disconnect();
            self.connect();
        }
    }

    fn connect(&mut self) {
        self.error = None;
        if self.settings.apps.is_empty() {
            self.error = Some("Add at least one app to send through the VPN.".into());
            return;
        }
        if self.settings.use_own_config {
            match self.config.clone() {
                Some(cfg) => self.start_engine(&cfg),
                None => self.error = Some("Pick a WireGuard .conf first (Advanced).".into()),
            }
            return;
        }
        if let Some(cfg) = self.warp_config.clone() {
            self.start_engine(&cfg);
            return;
        }
        if !self.settings.warp_tos_accepted {
            self.error = Some("Tick the box to agree to Cloudflare's WARP terms first.".into());
            return;
        }
        // Registration and the server test take a few seconds: run them off the UI thread.
        let (req_gen, tx) = self.prep.begin();
        let (status, ctx) = (self.prep_status.clone(), self.ctx.clone());
        *status.lock().unwrap() = "Preparing…".into();
        std::thread::spawn(move || {
            let report = |m: &str| {
                *status.lock().unwrap() = m.to_string();
                ctx.request_repaint();
            };
            let r = crate::warp::prepare(&crate::warp::account_path(), true, &report).map_err(|e| format!("{e:#}"));
            let _ = tx.send((req_gen, r));
            ctx.request_repaint();
        });
    }

    fn poll_preparing(&mut self) {
        match self.prep.poll() {
            Some(Ok(cfg)) => {
                self.warp_config = Some(cfg.clone());
                self.start_engine(&cfg);
            }
            Some(Err(e)) => {
                self.error = Some(e);
            }
            None => {}
        }
    }

    fn start_engine(&mut self, cfg: &WgConfig) {
        let rules = AppRules::new(&self.settings.apps);
        match Engine::start(cfg, rules, self.settings.tunnel_dns, &engine::exe_dir()) {
            Ok(e) => {
                self.engine = Some(e);
                if let Some(t) = &self._tray {
                    t.set_icon(Some(tray_image(true))).ok();
                    t.set_tooltip(Some("splitvpn: connected")).ok();
                }
            }
            Err(e) => self.error = Some(format!("{e:#}")),
        }
    }

    fn disconnect(&mut self) {
        self.prep.invalidate();
        if let Some(e) = self.engine.take() {
            e.stop();
        }
        if let Some(t) = &self._tray {
            t.set_icon(Some(tray_image(false))).ok();
            t.set_tooltip(Some("splitvpn: off")).ok();
        }
    }

    fn status_ui(&mut self, ui: &mut egui::Ui) {
        let Some(engine) = &self.engine else {
            ui.label("Off. Every app uses your normal connection.");
            return;
        };
        let s = engine.stats();
        let up = match s.handshake_age {
            Some(age) if age < Duration::from_secs(180) => {
                ui.colored_label(egui::Color32::from_rgb(46, 160, 90), format!("Connected (handshake {}s ago)", age.as_secs()));
                true
            }
            _ => {
                ui.colored_label(egui::Color32::from_rgb(200, 150, 40), "Connecting… (no handshake yet)");
                false
            }
        };
        ui.label(format!(
            "Sent {}  •  Received {}  •  {} flows in tunnel",
            human(s.tx_bytes),
            human(s.rx_bytes),
            s.tunnelled_flows
        ));
        if let (Some(ep), Some(ip)) = (s.endpoint, s.tunnel_ip) {
            ui.weak(format!("Peer {ep}  •  tunnel address {ip}"));
        }
        if !up {
            ui.weak("Selected apps get no network until the handshake succeeds (kill switch).");
        }
        if let Some(err) = s.last_error {
            ui.colored_label(egui::Color32::from_rgb(200, 70, 60), format!("Last error: {err}"));
        }
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
}

fn human(b: usize) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{b} B")
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Closing the window hides it to the tray; Quit in the tray exits.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::win::hide_window(self.hwnd.load(Ordering::SeqCst));
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("splitvpn");
            ui.add_space(4.0);

            // ---- connection
            self.poll_preparing();
            ui.horizontal(|ui| {
                let connected = self.engine.is_some();
                let busy = self.prep.is_busy();
                let label = if connected { "Disconnect" } else if busy { "Connecting…" } else { "Connect" };
                if ui.add_enabled(!busy, egui::Button::new(label).min_size(egui::vec2(120.0, 30.0))).clicked() {
                    if connected {
                        self.disconnect()
                    } else {
                        self.warp_config = None; // re-test servers on a manual connect
                        self.connect()
                    }
                }
            });
            if self.prep.is_busy() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(self.prep_status.lock().unwrap().clone());
                });
            } else {
                self.status_ui(ui);
            }
            if let Some(e) = &self.error {
                ui.colored_label(egui::Color32::from_rgb(200, 70, 60), e);
            }
            if !self.settings.use_own_config {
                let mut agreed = self.settings.warp_tos_accepted;
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut agreed, "I agree to Cloudflare's WARP").changed() {
                        self.settings.warp_tos_accepted = agreed;
                        self.save();
                    }
                    ui.hyperlink_to("Terms of Service", crate::warp::TOS_URL);
                });
                ui.weak("Uses a free Cloudflare WARP account, created on first connect. splitvpn is not made by Cloudflare.");
            }
            ui.separator();

            // ---- apps in tunnel
            ui.strong("Apps that use the VPN");
            let mut remove = None;
            if self.settings.apps.is_empty() {
                ui.weak("None yet. Everything else always uses your normal connection.");
            }
            for (i, a) in self.settings.apps.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    ui.label(file_name(a)).on_hover_text(a.display().to_string());
                });
            }
            if let Some(i) = remove {
                self.settings.apps.remove(i);
                self.save();
                self.restart_if_connected();
            }
            if ui.button("Browse for an .exe…").clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file() {
                    self.add_app(p);
                }
            ui.add_space(6.0);

            // ---- running processes picker
            egui::CollapsingHeader::new("Add a running app").default_open(true).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Filter");
                    ui.text_edit_singleline(&mut self.filter);
                    if ui.button("Refresh").clicked() || self.running_loaded.is_none() {
                        self.refresh_running();
                    }
                });
                let f = self.filter.to_lowercase();
                let chosen: std::collections::HashSet<String> =
                    self.settings.apps.iter().map(|p| rules::normalize(p)).collect();
                let mut add = None;
                egui::ScrollArea::vertical().id_salt("running").max_height(260.0).show(ui, |ui| {
                    for r in &self.running {
                        if !f.is_empty() && !r.name.to_lowercase().contains(&f) {
                            continue;
                        }
                        let already = chosen.contains(&rules::normalize(&r.path));
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!already, egui::Button::new("Add").small()).clicked() {
                                add = Some(r.path.clone());
                            }
                            ui.label(&r.name).on_hover_text(r.path.display().to_string());
                        });
                    }
                });
                if let Some(p) = add {
                    self.add_app(p);
                }
            });
            ui.separator();

            // ---- advanced
            egui::CollapsingHeader::new("Advanced").default_open(false).show(ui, |ui| {
                let mut dns = self.settings.tunnel_dns;
                if ui
                    .checkbox(&mut dns, "Send DNS lookups through the VPN (prevents DNS leaks)")
                    .on_hover_text("Windows resolves names for every app in one service, so this applies to all apps' DNS.")
                    .changed()
                {
                    self.settings.tunnel_dns = dns;
                    self.save();
                    self.restart_if_connected();
                }
                let mut own = self.settings.use_own_config;
                if ui.checkbox(&mut own, "Use my own WireGuard .conf instead of Cloudflare WARP").changed() {
                    self.prep.invalidate();
                    self.settings.use_own_config = own;
                    self.save();
                    self.restart_if_connected();
                }
                if self.settings.use_own_config {
                    ui.horizontal(|ui| {
                        match &self.settings.config_path {
                            Some(p) => ui.label(file_name(p)).on_hover_text(p.display().to_string()),
                            None => ui.weak("none chosen"),
                        };
                        if ui.button("Choose .conf…").clicked()
                            && let Some(p) = rfd::FileDialog::new().add_filter("WireGuard config", &["conf"]).pick_file()
                        {
                            self.prep.invalidate();
                            self.settings.config_path = Some(p);
                            self.save();
                            self.reload_config();
                            self.restart_if_connected();
                        }
                    });
                    if let Some(c) = &self.config {
                        ui.weak(format!(
                            "Endpoint {}  •  address {}  •  DNS {}  •  MTU {}",
                            c.endpoint,
                            c.tunnel_ipv4().map(|a| a.to_string()).unwrap_or_default(),
                            c.dns_ipv4().map(|a| a.to_string()).unwrap_or_else(|| "none".into()),
                            c.mtu
                        ));
                    }
                    if let Some(e) = &self.config_error {
                        ui.colored_label(egui::Color32::from_rgb(200, 70, 60), e);
                    }
                }
            });
        });
    }

    fn on_exit(&mut self) {
        self.disconnect();
    }
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([520.0, 680.0]).with_title("splitvpn"),
        ..Default::default()
    };
    eframe::run_native("splitvpn", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(endpoint: &str) -> WgConfig {
        WgConfig::parse(&format!(
            "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
             Address = 10.64.12.7/32\n[Peer]\n\
             PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n\
             AllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}\n"
        ))
        .unwrap()
    }

    #[test]
    fn stale_preparation_is_discarded_after_invalidation_or_switch() {
        let mut tracker = PrepTracker::new();
        let (gen_a, tx_a) = tracker.begin();
        assert!(tracker.is_busy());

        // User switches profile / disconnects before A finishes.
        tracker.invalidate();
        assert!(!tracker.is_busy());
        let _ = tx_a.send((gen_a, Ok(sample_cfg("127.0.0.1:51820"))));
        assert!(tracker.poll().is_none(), "invalidated prep must not deliver stale config");

        // Start B; even if a stale generation tag arrives on B's channel, discard it.
        let (gen_b, tx_b) = tracker.begin();
        assert_ne!(gen_a, gen_b);
        tx_b.send((gen_a, Ok(sample_cfg("127.0.0.1:51820")))).unwrap();
        assert!(tracker.poll().is_none(), "mismatched generation must be discarded");
    }

    #[test]
    fn active_preparation_delivers_matching_generation() {
        let mut tracker = PrepTracker::new();
        let (gen_b, tx_b) = tracker.begin();
        tx_b.send((gen_b, Ok(sample_cfg("127.0.0.1:51821")))).unwrap();
        let cfg = tracker.poll().expect("matching generation delivered").unwrap();
        assert_eq!(cfg.endpoint, "127.0.0.1:51821");
        assert!(!tracker.is_busy());
    }
}
