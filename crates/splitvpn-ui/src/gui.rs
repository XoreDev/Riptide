//! Unprivileged IPC-backed settings & status window (exits on close).
//! Ticket 5 will upgrade this window to the full Slint Cartographic Slate UI
//! and offline Natural Earth globe while preserving the exact IPC contract.

use eframe::egui;
use splitvpn_core::ipc::{IpcClient, IpcRequest, IpcResponse, PIPE_NAME};
use splitvpn_core::rules;
use splitvpn_core::state::{
    DataPathState, EnforcementState, HandshakeState, OverrideMode, ServiceState, TrayVisualState,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

struct RunningApp {
    name: String,
    path: PathBuf,
}

pub struct App {
    state: Option<ServiceState>,
    service_error: Option<String>,
    last_poll: Instant,
    running: Vec<RunningApp>,
    running_loaded: Option<Instant>,
    filter: String,
}

impl App {
    pub fn new() -> Self {
        let mut app = Self {
            state: None,
            service_error: None,
            last_poll: Instant::now() - Duration::from_secs(10),
            running: Vec::new(),
            running_loaded: None,
            filter: String::new(),
        };
        app.poll_service();
        app
    }

    fn send(&mut self, req: IpcRequest) {
        match IpcClient::request_once(PIPE_NAME, CLIENT_VERSION, &req) {
            Ok(IpcResponse::State { state }) => {
                self.state = Some(*state);
                self.service_error = None;
            }
            Ok(IpcResponse::Error { message, .. }) => {
                self.service_error = Some(message);
            }
            Ok(_) => {}
            Err(e) => {
                self.state = None;
                self.service_error = Some(format!(
                    "SplitVPN background service is unavailable ({e}). Start splitvpn-svc as administrator or install the service."
                ));
            }
        }
        self.last_poll = Instant::now();
    }

    fn poll_service(&mut self) {
        self.send(IpcRequest::GetState);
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
}

fn human(b: u64) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.0} KB", b / 1e3)
    } else {
        format!("{b:.0} B")
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.poll_service();
        }
        ui.ctx().request_repaint_after(Duration::from_secs(1));

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("SplitVPN");
            ui.add_space(4.0);

            if let Some(err) = &self.service_error {
                ui.colored_label(egui::Color32::from_rgb(242, 109, 109), err);
                if ui.button("Retry connection to service").clicked() {
                    self.poll_service();
                }
                ui.separator();
            }

            let Some(st) = self.state.clone() else {
                return;
            };

            // Truthful single-source-of-truth verdict + 3 independent evidence axes.
            let color = match st.tray_visual() {
                TrayVisualState::Protected => egui::Color32::from_rgb(61, 214, 140),
                TrayVisualState::Armed => egui::Color32::from_rgb(46, 196, 182),
                TrayVisualState::Connecting => egui::Color32::from_rgb(240, 180, 41),
                TrayVisualState::Blocked | TrayVisualState::Degraded => egui::Color32::from_rgb(242, 109, 109),
                TrayVisualState::Off => egui::Color32::from_rgb(163, 176, 190),
            };
            ui.colored_label(color, st.tray_verdict());
            ui.weak(format!(
                "Enforcement: {:?}  |  Handshake: {:?}  |  Data path: {:?}",
                st.enforcement, st.handshake, st.data_path
            ));
            if matches!(st.enforcement, EnforcementState::Capturing { .. }) {
                ui.label(format!(
                    "Sent {}  |  Received {}  |  {} tunnelled flows",
                    human(st.tx_bytes),
                    human(st.rx_bytes),
                    st.tunnelled_flows
                ));
            }
            if let Some(rem) = st.grace_remaining_secs {
                ui.weak(format!("Last selected app exited; returning to idle guard in {rem}s."));
            }
            if let Some(err) = &st.last_error {
                ui.colored_label(egui::Color32::from_rgb(242, 109, 109), format!("Service notice: {err}"));
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                for (label, mode) in [
                    ("Auto-Connect", OverrideMode::AutoConnect),
                    ("Always On", OverrideMode::ManualAlwaysOn),
                    ("Pause Protection", OverrideMode::ExplicitlyOff),
                ] {
                    if ui.selectable_label(st.override_mode == mode, label).clicked() {
                        self.send(IpcRequest::SetOverride { mode });
                    }
                }
                if ui.button("Reconnect").clicked() {
                    self.send(IpcRequest::ReconnectNow);
                }
            });

            if !st.use_own_config {
                let mut agreed = st.warp_tos_accepted;
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut agreed, "Use personal experimental Cloudflare WARP (agree to").changed() {
                        self.send(IpcRequest::SetConfig {
                            use_own_config: st.use_own_config,
                            config_name: st.config_name.clone(),
                            config_text: None,
                            tunnel_dns: st.tunnel_dns,
                            warp_tos_accepted: agreed,
                        });
                    }
                    ui.hyperlink_to("Terms of Service", splitvpn_core::warp::TOS_URL);
                    ui.label(")");
                });
            }
            ui.separator();

            // Selected apps list.
            ui.strong("Protected apps");
            if st.apps.is_empty() {
                ui.weak("No apps chosen yet. Add a running app or browse for an .exe below.");
            }
            let mut apps = st.apps.clone();
            let mut changed = false;
            let mut remove_idx = None;
            for (i, a) in apps.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("Remove").clicked() {
                        remove_idx = Some(i);
                    }
                    ui.label(file_name(a)).on_hover_text(a.display().to_string());
                });
            }
            if let Some(i) = remove_idx {
                apps.remove(i);
                changed = true;
            }
            if ui.button("Browse for an .exe...").clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
            {
                let key = rules::normalize(&p);
                if !apps.iter().any(|x| rules::normalize(x) == key) {
                    apps.push(p);
                    changed = true;
                }
            }

            ui.add_space(6.0);
            egui::CollapsingHeader::new("Add a running app").default_open(true).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Filter");
                    ui.text_edit_singleline(&mut self.filter);
                    if ui.button("Refresh").clicked() || self.running_loaded.is_none() {
                        self.refresh_running();
                    }
                });
                let f = self.filter.to_lowercase();
                let chosen: std::collections::HashSet<String> = apps.iter().map(|p| rules::normalize(p)).collect();
                egui::ScrollArea::vertical().id_salt("running").max_height(240.0).show(ui, |ui| {
                    for r in &self.running {
                        if !f.is_empty() && !r.name.to_lowercase().contains(&f) {
                            continue;
                        }
                        let already = chosen.contains(&rules::normalize(&r.path));
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!already, egui::Button::new("Add").small()).clicked() {
                                apps.push(r.path.clone());
                                changed = true;
                            }
                            ui.label(&r.name).on_hover_text(r.path.display().to_string());
                        });
                    }
                });
            });

            if changed {
                self.send(IpcRequest::SetApps { apps });
            }

            ui.separator();
            egui::CollapsingHeader::new("WireGuard profile & DNS").default_open(false).show(ui, |ui| {
                let mut dns = st.tunnel_dns;
                if ui.checkbox(&mut dns, "Send system DNS (port 53) through tunnel (admin only, machine-wide)").changed() {
                    self.send(IpcRequest::SetConfig {
                        use_own_config: st.use_own_config,
                        config_name: st.config_name.clone(),
                        config_text: None,
                        tunnel_dns: dns,
                        warp_tos_accepted: st.warp_tos_accepted,
                    });
                }
                let mut own = st.use_own_config;
                if ui.checkbox(&mut own, "Use my own WireGuard .conf profile (recommended)").changed() {
                    self.send(IpcRequest::SetConfig {
                        use_own_config: own,
                        config_name: st.config_name.clone(),
                        config_text: None,
                        tunnel_dns: st.tunnel_dns,
                        warp_tos_accepted: st.warp_tos_accepted,
                    });
                }
                if own {
                    ui.horizontal(|ui| {
                        match &st.config_name {
                            Some(name) => ui.label(name),
                            None => ui.weak("No .conf imported yet"),
                        };
                        if ui.button("Import .conf...").clicked()
                            && let Some(p) = rfd::FileDialog::new().add_filter("WireGuard config", &["conf"]).pick_file()
                        {
                            // Read under the unprivileged user's own token (C-3 fix).
                            match std::fs::read_to_string(&p) {
                                Ok(text) if text.len() <= splitvpn_core::ipc::MAX_CONFIG_TEXT_BYTES => {
                                    match splitvpn_core::config::WgConfig::parse(&text) {
                                        Ok(_) => self.send(IpcRequest::SetConfig {
                                            use_own_config: true,
                                            config_name: Some(file_name(&p)),
                                            config_text: Some(text),
                                            tunnel_dns: st.tunnel_dns,
                                            warp_tos_accepted: st.warp_tos_accepted,
                                        }),
                                        Err(e) => self.service_error = Some(format!("Invalid .conf: {e:#}")),
                                    }
                                }
                                Ok(_) => {
                                    self.service_error = Some("WireGuard .conf exceeds 16 KiB limit.".into());
                                }
                                Err(e) => {
                                    self.service_error = Some(format!("Could not read .conf: {e}"));
                                }
                            }
                        }
                    });
                }
            });

            // Suppress unused imports if enums only debug-printed above.
            let _ = (HandshakeState::None, DataPathState::Unverified);
        });
    }
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 680.0])
            .with_title("SplitVPN"),
        ..Default::default()
    };
    eframe::run_native("SplitVPN", options, Box::new(|_cc| Ok(Box::new(App::new()))))
}
