//! Friendly Proton-VPN-inspired split-tunnel interface for SplitVPN.
//!
//! Design contract:
//! - Everyday screen: pick apps on the left, see your connected country & status,
//!   click Quick Connect / Disconnect, and explore the zoomable offline globe.
//! - Zero-misclick running-apps picker: auto-refreshes every 1 second, pauses
//!   reordering/removals while hovered, holds exited processes for 5 seconds
//!   to stop flicker, and filters Windows system noise.
//! - Progressive disclosure: power-user diagnostics (Rehearse a Rule, Stutter &
//!   Voice, Why direct receipts, Route check, Lineage) sit behind the Advanced
//!   toggle so normal users never face wall-of-settings complexity.
//! - Resource rule: 0 fps globe at rest; closing the window exits this process
//!   completely so GPU memory drops to 0 MB.

use crate::globe::{self, ExitLocation, GeoPoint, GlobeView, RouteArc};
use crate::icons::IconCache;
use crate::theme::{self, Palette, ThemeMode};
use eframe::egui::{self, CornerRadius, RichText, Stroke, Vec2};
use splitvpn_core::ipc::{IpcClient, IpcRequest, IpcResponse, MAX_CONFIG_TEXT_BYTES, PIPE_NAME};
use splitvpn_core::lineage::DEFAULT_EXCLUDED_HELPERS;
use splitvpn_core::multi_exit::ExitSummary;
use splitvpn_core::receipts::{DecisionReason, DecisionReceipt, Disposition, RulePreview};
use splitvpn_core::rehearsal::{
    self, ActiveTrialInfo, ProposedRuleChange, RehearsalReport, RouteOutcome,
};
use splitvpn_core::rules;
use splitvpn_core::scheduler::StutterSample;
use splitvpn_core::state::{
    DataPathState, EnforcementState, HandshakeState, OverrideMode, ServiceState, TrayVisualState,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const RUNNING_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const EXIT_GRACE_DURATION: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemoScenario {
    Protected,
    RecoveryBlocked,
    UnknownState,
    Rehearse,
    MultiExit,
    Stutter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetailTab {
    SelectedApp,
    Rehearse,
    Stutter,
    Receipts,
    Profile,
    RouteCheck,
}

#[derive(Clone, Debug)]
struct RouteCheckResult {
    timestamp_label: String,
    selected_egress: String,
    unselected_egress: String,
    dns_scope: String,
    verdict: String,
    is_offline_fixture: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningApp {
    pub key: String,
    pub name: String,
    pub path: PathBuf,
    pub alive: bool,
    pub missing_since: Option<Instant>,
}

/// Anti-flicker, hover-safe running-apps list.
///
/// Updates every 1 second without jumping under the user's cursor:
/// - While `frozen` (pointer hovered over list), incoming updates queue in
///   `pending` and apply calmly the moment the pointer leaves.
/// - Exiting processes remain in place for 5 seconds before removal so short
///   background helpers never flicker in and out.
/// - Newly launched apps append cleanly instead of reshuffling rows above.
#[derive(Default)]
pub struct StableRunningList {
    items: Vec<RunningApp>,
    pending: Option<Vec<(String, String, PathBuf)>>,
    initialized: bool,
}

impl StableRunningList {
    pub fn items(&self) -> &[RunningApp] {
        &self.items
    }

    pub fn update(&mut self, snapshot: Vec<(String, String, PathBuf)>, frozen: bool, now: Instant) {
        if frozen && self.initialized {
            self.pending = Some(snapshot);
            return;
        }
        self.apply_snapshot(snapshot, now);
    }

    pub fn flush_if_unfrozen(&mut self, frozen: bool, now: Instant) {
        if !frozen && let Some(snap) = self.pending.take() {
            self.apply_snapshot(snap, now);
        }
    }

    fn apply_snapshot(&mut self, mut snapshot: Vec<(String, String, PathBuf)>, now: Instant) {
        if !self.initialized {
            snapshot.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
            self.items = snapshot
                .into_iter()
                .map(|(key, name, path)| RunningApp {
                    key,
                    name,
                    path,
                    alive: true,
                    missing_since: None,
                })
                .collect();
            self.initialized = true;
            return;
        }

        let live_map: HashMap<String, (String, PathBuf)> =
            snapshot.into_iter().map(|(k, n, p)| (k, (n, p))).collect();
        let mut present_keys = HashSet::with_capacity(self.items.len());

        for item in &mut self.items {
            present_keys.insert(item.key.clone());
            if let Some((name, path)) = live_map.get(&item.key) {
                item.name = name.clone();
                item.path = path.clone();
                item.alive = true;
                item.missing_since = None;
            } else {
                item.alive = false;
                item.missing_since.get_or_insert(now);
            }
        }

        // Prune items that have been closed longer than EXIT_GRACE_DURATION.
        self.items.retain(|item| {
            item.alive
                || item
                    .missing_since
                    .is_none_or(|t| now.saturating_duration_since(t) < EXIT_GRACE_DURATION)
        });

        // Append newly started apps in alphabetical order without shifting existing rows.
        let mut newcomers: Vec<(String, String, PathBuf)> = live_map
            .into_iter()
            .filter(|(k, _)| !present_keys.contains(k))
            .map(|(k, (n, p))| (k, n, p))
            .collect();
        newcomers.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
        for (key, name, path) in newcomers {
            self.items.push(RunningApp {
                key,
                name,
                path,
                alive: true,
                missing_since: None,
            });
        }
    }
}

/// Filter out Windows OS / background daemon noise so everyday users see
/// recognizable apps (Discord, browsers, games, media tools).
fn is_background_noise(key: &str, exe_name: &str) -> bool {
    if key.starts_with(r"c:\windows\") {
        return true;
    }
    let lower = exe_name.to_ascii_lowercase();
    const NOISE_PREFIXES: &[&str] = &[
        "splitvpn-",
        "crashpad",
        "gameinput",
        "defender",
        "securityhealth",
        "msmpeng",
        "runtimebroker",
        "searchhost",
        "shellexperience",
        "startmenuexperience",
        "textinputhost",
        "widgetservice",
        "backgroundtaskhost",
        "applicationframehost",
        "svchost",
        "conhost",
        "dllhost",
        "fontdrvhost",
        "sihost",
        "taskhostw",
        "ctfmon",
        "audiodg",
        "smartscreen",
        "werfault",
    ];
    if lower.contains("crashpad") {
        return true;
    }
    NOISE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub struct App {
    demo: Option<DemoScenario>,
    theme_mode: ThemeMode,
    show_advanced: bool,
    state: Option<ServiceState>,
    receipts: Vec<DecisionReceipt>,
    service_error: Option<String>,
    quick_hint: Option<String>,
    support_notice: Option<String>,
    last_poll: Instant,
    running: StableRunningList,
    last_running_scan: Option<Instant>,
    running_list_hovered: bool,
    filter: String,
    selected_app_idx: Option<usize>,
    rule_preview: Option<RulePreview>,
    rehearsal_change: Option<ProposedRuleChange>,
    rehearsal_report: Option<RehearsalReport>,
    active_tab: DetailTab,
    globe: GlobeView,
    icons: IconCache,
    route_check: Option<RouteCheckResult>,
    origin_city: GeoPoint,
}

impl App {
    pub fn new(demo: Option<DemoScenario>, theme_mode: ThemeMode) -> Self {
        let mut app = Self {
            demo,
            theme_mode,
            show_advanced: false,
            state: None,
            receipts: Vec::new(),
            service_error: None,
            quick_hint: None,
            support_notice: None,
            last_poll: Instant::now() - Duration::from_secs(10),
            running: StableRunningList::default(),
            last_running_scan: None,
            running_list_hovered: false,
            filter: String::new(),
            selected_app_idx: Some(0),
            rule_preview: None,
            rehearsal_change: None,
            rehearsal_report: None,
            active_tab: DetailTab::SelectedApp,
            globe: GlobeView::default(),
            icons: IconCache::default(),
            route_check: None,
            origin_city: GeoPoint { label: "Your PC".into(), lat_deg: 25.2, lon_deg: 55.3 },
        };
        if let Some(sc) = demo {
            app.load_demo_scenario(sc);
        } else {
            app.poll_service();
        }
        app
    }

    fn load_demo_scenario(&mut self, scenario: DemoScenario) {
        let discord = PathBuf::from(r"C:\Users\Owner\AppData\Local\Discord\app-1.0.9267\Discord.exe");
        let opera = PathBuf::from(r"C:\Users\Owner\AppData\Local\Programs\Opera GX\120.0.5543.204\opera.exe");
        let (enforcement, handshake, data_path, endpoint, last_error): (_, _, _, _, Option<String>) = match scenario {
            DemoScenario::Protected | DemoScenario::Rehearse | DemoScenario::MultiExit | DemoScenario::Stutter => (
                EnforcementState::Capturing { active_apps: vec!["Discord.exe".into(), "opera.exe".into()] },
                HandshakeState::Established { age_secs: 14, peer_endpoint: "185.159.157.2:51820".into() },
                DataPathState::Verified {
                    rtt_ms: Some(29),
                    checked_ago_secs: 4,
                    probe_scope: "live-tunnel-rx".into(),
                },
                Some("185.159.157.2:51820".into()),
                None,
            ),
            DemoScenario::RecoveryBlocked => (
                EnforcementState::Capturing { active_apps: vec!["Discord.exe".into()] },
                HandshakeState::Handshaking,
                DataPathState::Blackholed { tx_without_rx_secs: 7 },
                Some("162.159.192.1:2408".into()),
                Some("Peer stopped answering data packets. Selected apps stay blocked until reconnect succeeds.".into()),
            ),
            DemoScenario::UnknownState => (
                EnforcementState::Capturing { active_apps: vec!["Discord.exe".into()] },
                HandshakeState::Established { age_secs: 22, peer_endpoint: "203.0.113.42:51820".into() },
                DataPathState::Unverified,
                Some("203.0.113.42:51820".into()),
                None,
            ),
        };
        self.state = Some(ServiceState {
            override_mode: OverrideMode::ManualAlwaysOn,
            enforcement,
            handshake,
            data_path,
            config_generation: 3,
            tx_bytes: 18_420_000,
            rx_bytes: if scenario == DemoScenario::RecoveryBlocked { 0 } else { 94_110_000 },
            tunnelled_flows: 6,
            packets_tunnelled: 41_200,
            tunnel_ip: Some("10.64.12.7".into()),
            endpoint,
            apps: vec![discord.clone(), opera],
            tunnel_dns: false,
            use_own_config: scenario != DemoScenario::RecoveryBlocked,
            config_name: if scenario == DemoScenario::UnknownState {
                Some("custom-server.conf".into())
            } else {
                Some("proton-free-nl.conf".into())
            },
            warp_tos_accepted: true,
            last_error,
            active_trial: if scenario == DemoScenario::Rehearse {
                Some(ActiveTrialInfo {
                    remaining_secs: 54,
                    summary: "Add opera.exe to protected apps".into(),
                })
            } else {
                None
            },
            exits: if scenario == DemoScenario::MultiExit {
                vec![
                    ExitSummary {
                        name: "Netherlands (Amsterdam)".into(),
                        endpoint: "185.159.157.2:51820".into(),
                        tunnel_ip: "10.64.1.2".into(),
                        active_apps: vec!["Discord.exe".into()],
                        rtt_ms: Some(29),
                        protected: true,
                        blocked: false,
                    },
                    ExitSummary {
                        name: "Singapore".into(),
                        endpoint: "103.107.196.4:51820".into(),
                        tunnel_ip: "10.65.2.9".into(),
                        active_apps: vec!["opera.exe".into()],
                        rtt_ms: Some(84),
                        protected: true,
                        blocked: false,
                    },
                ]
            } else {
                Vec::new()
            },
            protect_child_processes: scenario == DemoScenario::MultiExit,
            voice_priority_apps: vec!["discord.exe".into()],
            stutter_samples: if scenario == DemoScenario::Stutter {
                (0..16u16)
                    .map(|i| {
                        let secs_ago = 15 - i;
                        let burst = (6..=10).contains(&i);
                        let rtt_gap = (11..=12).contains(&i);
                        StutterSample {
                            secs_ago,
                            local_queue_delay_us: if burst { 1_450 } else { 220 + (i as u32 % 3) * 45 },
                            peer_rtt_ms: if rtt_gap { None } else { Some(if burst { 34 } else { 28 + (i as u32 % 2) }) },
                            voice_kbps: 72,
                            bulk_kbps: if burst { 14_200 } else { 640 },
                            voice_preempted_pkts: if burst { 48 } else { 0 },
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            },
            ..Default::default()
        });
        self.receipts = vec![
            DecisionReceipt {
                seq: 3,
                age_secs: 6,
                app_name: "Discord.exe".into(),
                proto: "UDP".into(),
                disposition: Disposition::Tunnel,
                reason: DecisionReason::MatchedRuleTunnel,
                explanation: DecisionReason::MatchedRuleTunnel.explain().into(),
            },
            DecisionReceipt {
                seq: 2,
                age_secs: 18,
                app_name: "Unknown".into(),
                proto: "UDP".into(),
                disposition: Disposition::Direct,
                reason: DecisionReason::UnknownOwnerDirect,
                explanation: DecisionReason::UnknownOwnerDirect.explain().into(),
            },
        ];
        self.rule_preview = Some(RulePreview {
            normalized_pattern: rules::normalize(&discord),
            survives_updates: true,
            matched_executables: vec![discord],
        });
        match scenario {
            DemoScenario::Rehearse => {
                let spotify = PathBuf::from(r"C:\Users\Owner\AppData\Roaming\Spotify\Spotify.exe");
                let change = ProposedRuleChange::AddApp { path: spotify };
                if let Some(st) = &self.state {
                    let samples = rehearsal::build_local_samples(&st.apps, &change, &self.receipts);
                    self.rehearsal_report = Some(rehearsal::rehearse_policy(
                        &st.apps,
                        st.tunnel_dns,
                        &change,
                        &samples,
                    ));
                    self.rehearsal_change = Some(change);
                }
                self.show_advanced = true;
                self.active_tab = DetailTab::Rehearse;
            }
            DemoScenario::Stutter => {
                self.show_advanced = true;
                self.active_tab = DetailTab::Stutter;
            }
            _ => {}
        }
        self.globe.focus_on(&GeoPoint { label: "Focus".into(), lat_deg: 36.0, lon_deg: 32.0 });
    }

    fn send(&mut self, req: IpcRequest) {
        if self.demo.is_some() {
            return;
        }
        match IpcClient::request_once(PIPE_NAME, CLIENT_VERSION, &req) {
            Ok(IpcResponse::State { state }) => {
                self.state = Some(*state);
                self.service_error = None;
            }
            Ok(IpcResponse::Receipts { receipts }) => {
                self.receipts = receipts;
            }
            Ok(IpcResponse::RulePreview { preview }) => {
                self.rule_preview = Some(preview);
            }
            Ok(IpcResponse::Rehearsal { report }) => {
                self.rehearsal_report = Some(report);
            }
            Ok(IpcResponse::SupportBundle { redacted_json }) => {
                let out = std::env::temp_dir().join("splitvpn-support-redacted.json");
                match std::fs::write(&out, redacted_json) {
                    Ok(()) => {
                        self.support_notice = Some(format!(
                            "Saved redacted support bundle (zero keys or usernames) to {}",
                            out.display()
                        ));
                    }
                    Err(e) => self.service_error = Some(format!("Could not write support bundle: {e}")),
                }
            }
            Ok(IpcResponse::Error { message, .. }) => {
                self.service_error = Some(message);
            }
            Ok(_) => {}
            Err(e) => {
                self.state = None;
                self.service_error = Some(format!(
                    "SplitVPN background service is not running ({e}). Start splitvpn-svc as administrator or install the Windows service."
                ));
            }
        }
        self.last_poll = Instant::now();
    }

    fn poll_service(&mut self) {
        if self.demo.is_some() {
            return;
        }
        self.send(IpcRequest::GetState);
        if self.state.is_some() && self.show_advanced && self.active_tab == DetailTab::Receipts {
            self.send(IpcRequest::GetReceipts);
        }
    }

    fn scan_running_apps(&mut self) {
        use sysinfo::{ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut seen = HashSet::new();
        let mut snap: Vec<(String, String, PathBuf)> = Vec::new();
        for p in sys.processes().values() {
            let Some(exe) = p.exe() else { continue };
            let path = exe.to_path_buf();
            let name = p.name().to_string_lossy().into_owned();
            let key = rules::normalize(&path);
            if is_background_noise(&key, &name) || !seen.insert(key.clone()) {
                continue;
            }
            snap.push((key, name, path));
        }
        let now = Instant::now();
        self.running.update(snap, self.running_list_hovered, now);
        self.last_running_scan = Some(now);
    }

    fn active_location(&self, st: &ServiceState) -> ExitLocation {
        globe::resolve_exit_location(
            st.endpoint.as_deref(),
            st.use_own_config,
            st.config_name.as_deref(),
        )
    }

    fn routes_for_globe(&self, st: &ServiceState) -> Vec<RouteArc> {
        if !st.exits.is_empty() {
            return st
                .exits
                .iter()
                .map(|ex| RouteArc {
                    app_label: if ex.active_apps.is_empty() {
                        ex.name.clone()
                    } else {
                        ex.active_apps.join(", ")
                    },
                    origin: Some(self.origin_city.clone()),
                    exit: globe::coarse_exit_for_endpoint(&ex.endpoint),
                    status_label: if ex.blocked {
                        "Blocked".into()
                    } else if ex.protected {
                        "Protected".into()
                    } else {
                        "Connecting".into()
                    },
                    is_protected: ex.protected && !ex.blocked,
                    is_blocked: ex.blocked,
                    rtt_ms: ex.rtt_ms,
                })
                .collect();
        }
        match &st.enforcement {
            EnforcementState::Capturing { active_apps } => {
                let loc = self.active_location(st);
                let rtt_ms = match &st.data_path {
                    DataPathState::Verified { rtt_ms, .. } => *rtt_ms,
                    _ => None,
                };
                let visual = st.tray_visual();
                let label = if active_apps.is_empty() {
                    "Selected apps".into()
                } else {
                    active_apps.join(", ")
                };
                vec![RouteArc {
                    app_label: label,
                    origin: Some(self.origin_city.clone()),
                    exit: loc.to_geo_point(),
                    status_label: status_word(visual).into(),
                    is_protected: visual == TrayVisualState::Protected,
                    is_blocked: visual == TrayVisualState::Blocked,
                    rtt_ms,
                }]
            }
            _ => Vec::new(),
        }
    }

    fn start_rehearsal(&mut self, change: ProposedRuleChange) {
        self.rehearsal_change = Some(change.clone());
        self.show_advanced = true;
        self.active_tab = DetailTab::Rehearse;
        if self.demo.is_some() {
            if let Some(st) = &self.state {
                let samples = rehearsal::build_local_samples(&st.apps, &change, &self.receipts);
                self.rehearsal_report = Some(rehearsal::rehearse_policy(
                    &st.apps,
                    st.tunnel_dns,
                    &change,
                    &samples,
                ));
            }
        } else {
            self.send(IpcRequest::RehearseChange { change });
        }
    }

    fn load_offline_route_fixture(&mut self) {
        self.route_check = Some(RouteCheckResult {
            timestamp_label: "Offline fixture (no external network requests sent)".into(),
            selected_egress: "104.28.218.187 (Tunnel peer)".into(),
            unselected_egress: "198.51.100.14 (Direct ISP)".into(),
            dns_scope: "System DNS redirected through tunnel (optional)".into(),
            verdict: "Split verified in fixture: selected and unselected egress differ.".into(),
            is_offline_fixture: true,
        });
    }

    fn import_conf_dialog(&mut self, st: &ServiceState) {
        if let Some(p) = rfd::FileDialog::new().add_filter("WireGuard config", &["conf"]).pick_file() {
            match std::fs::read_to_string(&p) {
                Ok(text) if text.len() <= MAX_CONFIG_TEXT_BYTES => {
                    match splitvpn_core::config::WgConfig::parse(&text) {
                        Ok(_) => self.send(IpcRequest::SetConfig {
                            use_own_config: true,
                            config_name: Some(file_name(&p)),
                            config_text: Some(text),
                            tunnel_dns: st.tunnel_dns,
                            warp_tos_accepted: true,
                        }),
                        Err(e) => self.service_error = Some(format!("Invalid .conf: {e:#}")),
                    }
                }
                Ok(_) => self.service_error = Some("WireGuard .conf exceeds 16 KiB limit.".into()),
                Err(e) => self.service_error = Some(format!("Could not read .conf: {e}")),
            }
        }
    }
}

fn status_word(v: TrayVisualState) -> &'static str {
    match v {
        TrayVisualState::Protected => "Protected",
        TrayVisualState::Armed => "Ready (auto)",
        TrayVisualState::Connecting => "Connecting",
        TrayVisualState::Blocked => "Reconnecting",
        TrayVisualState::Degraded => "Needs attention",
        TrayVisualState::Off => "Disconnected",
    }
}

fn status_color(v: TrayVisualState, pal: Palette) -> egui::Color32 {
    match v {
        TrayVisualState::Protected => pal.protected,
        TrayVisualState::Armed => pal.accent_text,
        TrayVisualState::Connecting => pal.warning,
        TrayVisualState::Blocked | TrayVisualState::Degraded => pal.blocked,
        TrayVisualState::Off => pal.text_secondary,
    }
}

fn draw_status_glyph(ui: &mut egui::Ui, v: TrayVisualState, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
    let c = rect.center();
    let p = ui.painter();
    match v {
        TrayVisualState::Protected => {
            p.circle_filled(c, 5.0, color);
        }
        TrayVisualState::Armed => {
            p.circle_stroke(c, 4.5, Stroke::new(1.8, color));
        }
        TrayVisualState::Blocked | TrayVisualState::Degraded => {
            let pts = vec![
                egui::pos2(c.x, c.y - 5.5),
                egui::pos2(c.x + 5.5, c.y),
                egui::pos2(c.x, c.y + 5.5),
                egui::pos2(c.x - 5.5, c.y),
            ];
            p.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        TrayVisualState::Connecting => {
            p.rect_filled(egui::Rect::from_center_size(c, Vec2::splat(9.0)), 2.0, color);
        }
        TrayVisualState::Off => {
            p.line_segment([egui::pos2(c.x - 5.0, c.y), egui::pos2(c.x + 5.0, c.y)], Stroke::new(2.0, color));
        }
    }
}

fn draw_app_icon(ui: &mut egui::Ui, icons: &mut IconCache, path: &Path, pal: Palette) {
    if let Some(tex) = icons.get(ui.ctx(), path) {
        ui.image((tex.id(), Vec2::splat(20.0)));
    } else {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(5), pal.elevated);
        p.rect_stroke(rect, CornerRadius::same(5), Stroke::new(1.0, pal.border), egui::StrokeKind::Inside);
        let initial = file_name(path).chars().next().unwrap_or('A').to_ascii_uppercase().to_string();
        p.text(rect.center(), egui::Align2::CENTER_CENTER, initial, egui::FontId::proportional(11.0), pal.text_primary);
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

fn pill_button(ui: &mut egui::Ui, selected: bool, label: &str, pal: Palette) -> egui::Response {
    let fg = if selected { pal.accent_fg } else { pal.text_primary };
    let fill = if selected { pal.accent } else { pal.surface };
    let border = if selected { pal.accent } else { pal.border };
    let btn = egui::Button::new(RichText::new(label).color(fg).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(8));
    ui.add(btn)
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        theme::apply_theme(&ctx, self.theme_mode);
        let pal = theme::palette(self.theme_mode);

        // Live mode: poll service every 2s and refresh running apps every 1s (0 fps in demo).
        if self.demo.is_none() {
            if self.last_poll.elapsed() >= Duration::from_secs(2) {
                self.poll_service();
            }
            if self
                .last_running_scan
                .is_none_or(|t| t.elapsed() >= RUNNING_REFRESH_INTERVAL)
            {
                self.scan_running_apps();
            } else {
                self.running.flush_if_unfrozen(self.running_list_hovered, Instant::now());
            }
            ctx.request_repaint_after(RUNNING_REFRESH_INTERVAL);
        } else if self.last_running_scan.is_none() {
            self.scan_running_apps();
        }

        let focus_search = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F));

        // Drag-and-drop .exe onto window adds app rule cleanly.
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .filter(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe")))
                .collect()
        });
        if !dropped.is_empty() && let Some(st) = &self.state {
            let mut apps = st.apps.clone();
            let mut changed = false;
            for p in dropped {
                let k = rules::normalize(&p);
                if !apps.iter().any(|x| rules::normalize(x) == k) {
                    apps.push(p);
                    changed = true;
                }
            }
            if changed {
                self.quick_hint = None;
                self.send(IpcRequest::SetApps { apps });
            }
        }

        // ---------------- Top Header Bar
        egui::Panel::top("top_bar")
            .frame(egui::Frame::new().fill(pal.surface).inner_margin(egui::Margin::symmetric(16, 10)).stroke(Stroke::new(1.0, pal.border)))
            .show(ui, |ui| {
                let wide = ui.available_width() >= 660.0;
                ui.horizontal(|ui| {
                    ui.label(RichText::new("SplitVPN").size(17.0).strong().color(pal.text_primary));
                    if wide && self.demo.is_some() {
                        ui.add_space(8.0);
                        ui.label(RichText::new("Preview mode").small().color(pal.warning));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(format!("Theme: {}", self.theme_mode.label())).clicked() {
                            self.theme_mode = self.theme_mode.next();
                        }
                        if pill_button(ui, self.show_advanced, "Advanced", pal).clicked() {
                            self.show_advanced = !self.show_advanced;
                            if self.show_advanced && self.active_tab == DetailTab::Receipts {
                                self.send(IpcRequest::GetReceipts);
                            }
                        }
                        if let Some(st) = &self.state {
                            let v = st.tray_visual();
                            let c = status_color(v, pal);
                            ui.label(RichText::new(status_word(v)).strong().color(c));
                            draw_status_glyph(ui, v, c);
                        }
                    });
                });
                if !wide && self.demo.is_some() {
                    ui.add_space(2.0);
                    ui.label(RichText::new("Preview mode").small().color(pal.warning));
                }
            });

        // ---------------- Left Sidebar: Protected Apps + Stable Auto-Updating Running Apps
        let rail_width = (ui.available_width() * 0.34).clamp(180.0, 290.0);
        egui::Panel::left("apps_rail")
            .exact_size(rail_width)
            .resizable(false)
            .frame(egui::Frame::new().fill(pal.rail).inner_margin(egui::Margin::same(12)).stroke(Stroke::new(1.0, pal.border)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Protected apps").strong().color(pal.text_primary));
                    if let Some(st) = &self.state {
                        ui.label(RichText::new(format!("({})", st.apps.len())).small().color(pal.text_secondary));
                    }
                });
                ui.add_space(6.0);
                let search_id = ui.make_persistent_id("app_search_box");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .id(search_id)
                        .hint_text("Search apps (Ctrl+F)")
                        .desired_width(f32::INFINITY),
                );
                if focus_search {
                    resp.request_focus();
                }
                ui.add_space(8.0);

                let Some(st) = self.state.clone() else {
                    ui.label(RichText::new("Waiting for SplitVPN service...").color(pal.text_secondary));
                    return;
                };

                let mut apps = st.apps.clone();
                let mut apps_changed = false;
                let active_names: HashSet<String> = match &st.enforcement {
                    EnforcementState::Capturing { active_apps } => {
                        active_apps.iter().map(|s| s.to_lowercase()).collect()
                    }
                    _ => HashSet::new(),
                };

                if apps.is_empty() {
                    egui::Frame::new()
                        .fill(pal.surface)
                        .stroke(Stroke::new(1.0, pal.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Pick any app below to route it through SplitVPN. Everything else stays direct.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                } else {
                    let mut remove_idx: Option<usize> = None;
                    egui::ScrollArea::vertical().id_salt("protected_list").max_height(200.0).show(ui, |ui| {
                        for (idx, path) in apps.iter().enumerate() {
                            let name = file_name(path);
                            if !self.filter.is_empty()
                                && !name.to_lowercase().contains(&self.filter.to_lowercase())
                            {
                                continue;
                            }
                            let selected = self.selected_app_idx == Some(idx);
                            let is_running = active_names.contains(&name.to_lowercase());
                            let frame = egui::Frame::new()
                                .fill(if selected { pal.elevated } else { pal.surface })
                                .stroke(Stroke::new(if selected { 1.5 } else { 1.0 }, if selected { pal.accent_text } else { pal.border }))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(8, 6));
                            let row = frame.show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    draw_app_icon(ui, &mut self.icons, path, pal);
                                    let btn_w = 26.0;
                                    let col_w = (ui.available_width() - btn_w - 6.0).max(52.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(col_w, 30.0),
                                        egui::Layout::top_down(egui::Align::LEFT),
                                        |ui| {
                                            ui.add(egui::Label::new(RichText::new(&name).strong().color(pal.text_primary)).truncate());
                                            let state_txt = if is_running { "Running" } else { "Ready" };
                                            let state_col = if is_running { pal.protected } else { pal.text_secondary };
                                            ui.label(RichText::new(state_txt).small().color(state_col));
                                        },
                                    );
                                    if ui
                                        .add(egui::Button::new(RichText::new("x").small().color(pal.text_secondary)).min_size(Vec2::new(22.0, 22.0)))
                                        .on_hover_text(format!("Remove {name}"))
                                        .clicked()
                                    {
                                        remove_idx = Some(idx);
                                    }
                                });
                            });
                            if row.response.interact(egui::Sense::click()).clicked() {
                                self.selected_app_idx = Some(idx);
                                if self.demo.is_none() {
                                    self.send(IpcRequest::PreviewRule { path: path.clone() });
                                }
                            }
                            ui.add_space(4.0);
                        }
                    });
                    if let Some(rm) = remove_idx {
                        apps.remove(rm);
                        apps_changed = true;
                        self.selected_app_idx = if apps.is_empty() { None } else { Some(0) };
                    }
                }

                ui.add_space(6.0);
                if ui.button("Browse for an .exe...").clicked()
                    && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
                {
                    let key = rules::normalize(&p);
                    if !apps.iter().any(|x| rules::normalize(x) == key) {
                        apps.push(p);
                        apps_changed = true;
                    }
                }
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Running apps").strong().color(pal.text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let hint = if self.running_list_hovered {
                            "Paused while pointing"
                        } else {
                            "Live (1s)"
                        };
                        ui.label(RichText::new(hint).small().color(pal.text_secondary));
                    });
                });
                ui.add_space(4.0);

                let f = self.filter.to_lowercase();
                let chosen: HashSet<String> = apps.iter().map(|p| rules::normalize(p)).collect();
                let scroll_out = egui::ScrollArea::vertical().id_salt("running_picker").show(ui, |ui| {
                    let mut visible_count = 0usize;
                    for r in self.running.items() {
                        if chosen.contains(&r.key) {
                            continue;
                        }
                        if !f.is_empty() && !r.name.to_lowercase().contains(&f) {
                            continue;
                        }
                        visible_count += 1;
                        ui.horizontal(|ui| {
                            draw_app_icon(ui, &mut self.icons, &r.path, pal);
                            let add_w = 46.0;
                            let name_w = (ui.available_width() - add_w - 8.0).max(48.0);
                            let name_col = if r.alive { pal.text_primary } else { pal.text_secondary };
                            ui.allocate_ui_with_layout(
                                Vec2::new(name_w, 20.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_min_width(name_w);
                                    ui.set_max_width(name_w);
                                    ui.add(egui::Label::new(RichText::new(&r.name).color(name_col)).truncate())
                                        .on_hover_text(r.path.display().to_string());
                                },
                            );
                            if ui.add(egui::Button::new("Add").small()).clicked() {
                                apps.push(r.path.clone());
                                apps_changed = true;
                            }
                        });
                    }
                    if visible_count == 0 {
                        ui.label(RichText::new("No matching apps running right now.").small().color(pal.text_secondary));
                    }
                });
                // Freeze list order whenever the pointer hovers anywhere over the running-apps scroll viewport!
                self.running_list_hovered = ui.rect_contains_pointer(scroll_out.inner_rect);

                if apps_changed {
                    self.quick_hint = None;
                    self.send(IpcRequest::SetApps { apps });
                }
            });

        // ---------------- Main Stage: Proton-Inspired Click & Connect + Zoomable Globe
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.canvas).inner_margin(egui::Margin::same(16)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if let Some(err) = self.service_error.clone() {
                        egui::Frame::new()
                            .fill(pal.surface)
                            .stroke(Stroke::new(1.5, pal.blocked))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&err).color(pal.blocked));
                                if ui.button("Retry connection to service").clicked() {
                                    self.poll_service();
                                }
                            });
                        ui.add_space(10.0);
                    }
                    if let Some(msg) = &self.support_notice {
                        ui.label(RichText::new(msg).color(pal.protected));
                        ui.add_space(6.0);
                    }

                    let Some(st) = self.state.clone() else {
                        return;
                    };

                    // Active timed rule trial banner with 1-click Undo / Keep.
                    if let Some(trial) = &st.active_trial {
                        egui::Frame::new()
                            .fill(pal.surface)
                            .stroke(Stroke::new(1.5, pal.warning))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Rule trial active ({}s left): {}",
                                            trial.remaining_secs, trial.summary
                                        ))
                                        .strong()
                                        .color(pal.warning),
                                    );
                                    if ui.button("Undo now").clicked() {
                                        self.send(IpcRequest::UndoTrial);
                                    }
                                    if ui.button("Keep permanently").clicked() {
                                        self.send(IpcRequest::CommitTrial);
                                    }
                                });
                            });
                        ui.add_space(10.0);
                    }

                    // -------- Hero Click & Connect Card (Country + Status + Primary Button)
                    let v = st.tray_visual();
                    let vc = status_color(v, pal);
                    let loc = self.active_location(&st);
                    let is_active_tunnel = matches!(
                        v,
                        TrayVisualState::Protected | TrayVisualState::Connecting | TrayVisualState::Blocked
                    );
                    let card_border = if v == TrayVisualState::Protected {
                        pal.protected
                    } else if v == TrayVisualState::Blocked || v == TrayVisualState::Degraded {
                        pal.blocked
                    } else {
                        pal.border
                    };

                    egui::Frame::new()
                        .fill(pal.surface)
                        .stroke(Stroke::new(1.2, card_border))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(egui::Margin::same(16))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                // Left: Country badge + clear location + calm subline.
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        // Crisp country-code badge pill.
                                        let badge_code = if is_active_tunnel {
                                            loc.country_code.as_str()
                                        } else if !st.use_own_config {
                                            "CF"
                                        } else {
                                            loc.country_code.as_str()
                                        };
                                        egui::Frame::new()
                                            .fill(if v == TrayVisualState::Protected { pal.protected } else { pal.elevated })
                                            .stroke(Stroke::new(1.0, card_border))
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(egui::Margin::symmetric(8, 3))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(badge_code)
                                                        .monospace()
                                                        .strong()
                                                        .color(if v == TrayVisualState::Protected {
                                                            pal.protected_fg
                                                        } else {
                                                            pal.text_primary
                                                        }),
                                                );
                                            });
                                        let headline = if let Some(prep) = &st.preparing_status {
                                            prep.clone()
                                        } else if is_active_tunnel {
                                            loc.display_title()
                                        } else if v == TrayVisualState::Armed {
                                            format!("Ready: {}", if st.use_own_config { loc.display_title() } else { "Cloudflare WARP (Nearest Edge)".into() })
                                        } else {
                                            "Not connected".into()
                                        };
                                        ui.label(RichText::new(headline).size(18.0).strong().color(pal.text_primary));
                                    });

                                    ui.add_space(4.0);
                                    let rtt_part = match &st.data_path {
                                        DataPathState::Verified { rtt_ms: Some(ms), .. } => format!("  |  {ms} ms"),
                                        _ => String::new(),
                                    };
                                    let subline = if is_active_tunnel {
                                        format!(
                                            "{}{}  |  Down {}  |  Up {}  |  {} app(s)",
                                            status_word(v),
                                            rtt_part,
                                            human(st.rx_bytes),
                                            human(st.tx_bytes),
                                            st.apps.len()
                                        )
                                    } else if v == TrayVisualState::Armed {
                                        format!("Auto-connect armed for {} app(s). Launches as soon as they open.", st.apps.len())
                                    } else if st.apps.is_empty() {
                                        "Pick at least one app on the left, then click Quick Connect.".into()
                                    } else {
                                        format!("{} app(s) ready. Click Quick Connect to protect them.", st.apps.len())
                                    };
                                    ui.label(RichText::new(subline).small().color(if is_active_tunnel { vc } else { pal.text_secondary }));
                                });

                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if is_active_tunnel {
                                        let btn = egui::Button::new(
                                            RichText::new("Disconnect").size(14.5).strong().color(pal.text_primary),
                                        )
                                        .fill(pal.elevated)
                                        .stroke(Stroke::new(1.5, pal.blocked))
                                        .corner_radius(CornerRadius::same(10))
                                        .min_size(Vec2::new(136.0, 40.0));
                                        if ui.add(btn).clicked() {
                                            self.quick_hint = None;
                                            self.send(IpcRequest::SetOverride { mode: OverrideMode::ExplicitlyOff });
                                        }
                                    } else {
                                        let btn = egui::Button::new(
                                            RichText::new("Quick Connect").size(14.5).strong().color(pal.protected_fg),
                                        )
                                        .fill(pal.protected)
                                        .stroke(Stroke::new(1.0, pal.protected))
                                        .corner_radius(CornerRadius::same(10))
                                        .min_size(Vec2::new(144.0, 40.0));
                                        if ui.add(btn).clicked() {
                                            if st.apps.is_empty() {
                                                self.quick_hint = Some("Add at least one app from the left panel first (for example Discord or your browser).".into());
                                            } else {
                                                self.quick_hint = None;
                                                self.send(IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn });
                                            }
                                        }
                                    }
                                });
                            });

                            if let Some(hint) = &self.quick_hint {
                                ui.add_space(6.0);
                                ui.label(RichText::new(hint).small().color(pal.warning));
                            }
                            if let Some(err) = &st.last_error {
                                ui.add_space(6.0);
                                ui.label(RichText::new(err).small().color(pal.blocked));
                            }

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                let mut auto_on = st.override_mode == OverrideMode::AutoConnect;
                                if ui
                                    .checkbox(&mut auto_on, "Auto-connect automatically when protected apps open")
                                    .changed()
                                {
                                    let next = if auto_on {
                                        OverrideMode::AutoConnect
                                    } else if is_active_tunnel {
                                        OverrideMode::ManualAlwaysOn
                                    } else {
                                        OverrideMode::ExplicitlyOff
                                    };
                                    self.send(IpcRequest::SetOverride { mode: next });
                                }
                                if is_active_tunnel {
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.button("Reconnect").clicked() {
                                            self.send(IpcRequest::ReconnectNow);
                                        }
                                    });
                                }
                            });
                        });

                    ui.add_space(12.0);

                    // -------- Zoomable Offline Connection Globe
                    let routes = self.routes_for_globe(&st);
                    let globe_h = if self.show_advanced { 215.0 } else { 275.0 };
                    if self.globe.show(ui, pal, &routes, globe_h).is_some() {
                        self.show_advanced = true;
                        self.active_tab = DetailTab::Stutter;
                    }

                    // Compact route readout below globe (keyboard-accessible equivalent).
                    if !routes.is_empty() {
                        ui.add_space(6.0);
                        for r in &routes {
                            let exit_lbl = r
                                .exit
                                .as_ref()
                                .map(|g| g.label.as_str())
                                .unwrap_or("Unknown server location");
                            let rtt_lbl = r.rtt_ms.map(|m| format!("{m} ms")).unwrap_or_else(|| "Measuring".into());
                            ui.label(
                                RichText::new(format!("Route: {}  ->  {}  |  {}  |  {}", r.app_label, exit_lbl, r.status_label, rtt_lbl))
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        }
                    }

                    ui.add_space(12.0);

                    // -------- Simple Everyday Connection Settings Card (Zero friction!)
                    egui::Frame::new()
                        .fill(pal.surface)
                        .stroke(Stroke::new(1.0, pal.border))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Tunnel:").strong().color(pal.text_primary));
                                if pill_button(ui, !st.use_own_config, "Personal Cloudflare WARP (Free)", pal).clicked()
                                    && st.use_own_config
                                {
                                    self.send(IpcRequest::SetConfig {
                                        use_own_config: false,
                                        config_name: st.config_name.clone(),
                                        config_text: None,
                                        tunnel_dns: st.tunnel_dns,
                                        warp_tos_accepted: true,
                                    });
                                }
                                let own_label = match &st.config_name {
                                    Some(n) if st.use_own_config => format!("Custom: {n}"),
                                    _ => "Custom WireGuard .conf".into(),
                                };
                                if pill_button(ui, st.use_own_config, &own_label, pal).clicked() {
                                    if st.config_name.is_some() {
                                        self.send(IpcRequest::SetConfig {
                                            use_own_config: true,
                                            config_name: st.config_name.clone(),
                                            config_text: None,
                                            tunnel_dns: st.tunnel_dns,
                                            warp_tos_accepted: true,
                                        });
                                    } else {
                                        self.import_conf_dialog(&st);
                                    }
                                }
                                if ui.button("Import .conf...").clicked() {
                                    self.import_conf_dialog(&st);
                                }
                            });
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                let mut dns = st.tunnel_dns;
                                if ui
                                    .checkbox(&mut dns, "Send System DNS through tunnel (optional)")
                                    .changed()
                                {
                                    self.send(IpcRequest::SetConfig {
                                        use_own_config: st.use_own_config,
                                        config_name: st.config_name.clone(),
                                        config_text: None,
                                        tunnel_dns: dns,
                                        warp_tos_accepted: true,
                                    });
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    let adv_lbl = if self.show_advanced { "Hide advanced tools" } else { "Advanced tools..." };
                                    if ui.button(adv_lbl).clicked() {
                                        self.show_advanced = !self.show_advanced;
                                    }
                                });
                            });
                        });

                    // -------- Progressive Disclosure: Power-User Advanced Tools
                    if self.show_advanced {
                        ui.add_space(12.0);
                        ui.horizontal_wrapped(|ui| {
                            for (tab, label) in [
                                (DetailTab::SelectedApp, "App rule"),
                                (DetailTab::Rehearse, "Rehearse rule"),
                                (DetailTab::Stutter, "Stutter & voice"),
                                (DetailTab::Receipts, "Why direct?"),
                                (DetailTab::Profile, "Profile details"),
                                (DetailTab::RouteCheck, "Check my routes"),
                            ] {
                                if pill_button(ui, self.active_tab == tab, label, pal).clicked() {
                                    self.active_tab = tab;
                                    if tab == DetailTab::Receipts {
                                        self.send(IpcRequest::GetReceipts);
                                    }
                                }
                            }
                        });
                        ui.separator();
                        ui.add_space(8.0);

                        match self.active_tab {
                            DetailTab::SelectedApp => self.show_selected_app_tab(ui, &st, pal),
                            DetailTab::Rehearse => self.show_rehearse_tab(ui, &st, pal),
                            DetailTab::Stutter => self.show_stutter_tab(ui, &st, pal),
                            DetailTab::Receipts => self.show_receipts_tab(ui, pal),
                            DetailTab::Profile => self.show_profile_tab(ui, &st, pal),
                            DetailTab::RouteCheck => self.show_route_check_tab(ui, pal),
                        }
                    }
                });
            });
    }
}

impl App {
    fn show_selected_app_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        let Some(idx) = self.selected_app_idx.filter(|&i| i < st.apps.len()) else {
            ui.label(RichText::new("Select a protected app on the left to inspect its rule and voice priority.").color(pal.text_secondary));
            return;
        };
        let path = st.apps[idx].clone();
        ui.horizontal(|ui| {
            draw_app_icon(ui, &mut self.icons, &path, pal);
            ui.label(RichText::new(file_name(&path)).size(15.0).strong().color(pal.text_primary));
        });
        ui.label(RichText::new(path.display().to_string()).monospace().small().color(pal.text_secondary));
        ui.add_space(8.0);

        let norm = rules::normalize(&path);
        let survives = norm.contains('*');
        ui.label(RichText::new("Update-resilient match pattern").strong().color(pal.text_primary));
        ui.label(RichText::new(&norm).monospace().small().color(pal.accent_text));
        ui.label(
            RichText::new(if survives {
                "Version folders are wildcarded so app auto-updates keep working."
            } else {
                "Matches this exact executable path."
            })
            .small()
            .color(pal.text_secondary),
        );
        if let Some(prev) = &self.rule_preview {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Matched on disk right now: {} executable(s)", prev.matched_executables.len()))
                    .small()
                    .color(pal.text_secondary),
            );
        }
        ui.add_space(8.0);
        let mut child_on = st.protect_child_processes;
        if ui.checkbox(&mut child_on, "Protect child helper processes spawned by selected launchers").changed() {
            self.send(IpcRequest::SetLineagePolicy { enabled: child_on });
        }
        ui.label(
            RichText::new(format!("Excluded by default: {}", DEFAULT_EXCLUDED_HELPERS.join(", ")))
                .small()
                .color(pal.text_secondary),
        );
        let app_exe = file_name(&path);
        let mut voice_on = st.voice_priority_apps.iter().any(|v| v.eq_ignore_ascii_case(&app_exe));
        if ui
            .checkbox(&mut voice_on, "Prioritize outbound voice packets ahead of bulk uploads")
            .changed()
        {
            self.send(IpcRequest::SetVoicePriority { app_name: app_exe, enabled: voice_on });
        }
        ui.add_space(8.0);
        if ui.button(format!("Rehearse removing {}", file_name(&path))).clicked() {
            self.start_rehearsal(ProposedRuleChange::RemoveApp { path });
        }
    }

    fn show_rehearse_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Rehearse a Rule: compare Current vs Proposed policy side by side. Zero packets are sent and live rules stay untouched until you Start Trial or Apply.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Rehearse adding an .exe...").clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
            {
                self.start_rehearsal(ProposedRuleChange::AddApp { path: p });
            }
            let dns_lbl = if st.tunnel_dns {
                "Rehearse turning DNS redirect OFF"
            } else {
                "Rehearse turning DNS redirect ON"
            };
            if ui.button(dns_lbl).clicked() {
                self.start_rehearsal(ProposedRuleChange::SetTunnelDns { enabled: !st.tunnel_dns });
            }
            if let Some(first_running) = self.running.items().first().map(|r| r.path.clone())
                && ui.button(format!("Rehearse adding {}", file_name(&first_running))).clicked()
            {
                self.start_rehearsal(ProposedRuleChange::AddApp { path: first_running });
            }
        });
        ui.add_space(8.0);

        let Some(report) = self.rehearsal_report.clone() else {
            ui.label(
                RichText::new("Pick any candidate rule change above to replay local traffic samples side by side.")
                    .color(pal.text_secondary),
            );
            return;
        };

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&report.change_summary).strong().color(pal.text_primary));
            ui.label(
                RichText::new(format!(
                    "| {} decision(s) change | {} network packets sent",
                    report.changed_count, report.network_packets_sent
                ))
                .monospace()
                .small()
                .color(pal.accent_text),
            );
        });
        if let Some(note) = &report.unobserved_note {
            ui.label(RichText::new(note).small().color(pal.warning));
        }
        ui.add_space(6.0);

        let outcome_color = |o: RouteOutcome| -> egui::Color32 {
            match o {
                RouteOutcome::Tunnel => pal.protected,
                RouteOutcome::Direct => pal.text_secondary,
                RouteOutcome::BlockedIpv6 => pal.blocked,
                RouteOutcome::Unknown => pal.warning,
            }
        };

        for (i, row) in report.rows.iter().enumerate() {
            let is_first = report.first_change_idx == Some(i);
            let border = if is_first {
                Stroke::new(1.5, pal.accent_text)
            } else if row.changed {
                Stroke::new(1.0, pal.warning)
            } else {
                Stroke::new(1.0, pal.border)
            };
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(border)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&row.sample_label).strong().color(pal.text_primary));
                        if is_first {
                            ui.label(RichText::new("[First changed decision]").small().strong().color(pal.accent_text));
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Current:").small().color(pal.text_secondary));
                        ui.label(RichText::new(row.current.label()).monospace().strong().color(outcome_color(row.current)));
                        ui.label(RichText::new("->  Proposed:").small().color(pal.text_secondary));
                        ui.label(RichText::new(row.proposed.label()).monospace().strong().color(outcome_color(row.proposed)));
                    });
                    ui.label(RichText::new(&row.reason).small().color(pal.text_secondary));
                });
            ui.add_space(4.0);
        }

        if let Some(change) = self.rehearsal_change.clone() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if pill_button(ui, true, "Start 60s trial (auto-undo)", pal).clicked() {
                    self.send(IpcRequest::StartTrial { change: change.clone(), duration_secs: 60 });
                }
                if ui.button("Apply permanently").clicked() {
                    let (apps, dns) = change.apply_to(&st.apps, st.tunnel_dns);
                    if apps != st.apps {
                        self.send(IpcRequest::SetApps { apps });
                    }
                    if dns != st.tunnel_dns {
                        self.send(IpcRequest::SetConfig {
                            use_own_config: st.use_own_config,
                            config_name: st.config_name.clone(),
                            config_text: None,
                            tunnel_dns: dns,
                            warp_tos_accepted: true,
                        });
                    }
                    self.rehearsal_change = None;
                    self.rehearsal_report = None;
                }
                if ui.button("Discard").clicked() {
                    self.rehearsal_change = None;
                    self.rehearsal_report = None;
                }
            });
        }
    }

    fn show_stutter_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Time-aligned local stutter diagnostics & outbound voice priority")
                .strong()
                .color(pal.text_primary),
        );
        ui.label(
            RichText::new(
                "Measured locally on this PC. External ISP hops beyond the WireGuard peer are outside SplitVPN's visibility.",
            )
            .small()
            .color(pal.text_secondary),
        );
        ui.add_space(6.0);

        let prio_list = if st.voice_priority_apps.is_empty() {
            "None selected".to_string()
        } else {
            st.voice_priority_apps.join(", ")
        };
        ui.label(
            RichText::new(format!("Voice-priority apps (jump ahead of bulk uploads): {prio_list}"))
                .small()
                .color(pal.accent_text),
        );
        ui.add_space(8.0);

        if st.stutter_samples.is_empty() {
            ui.label(
                RichText::new("No local stutter samples recorded yet. Click a live route arc while connected.")
                    .color(pal.text_secondary),
            );
            return;
        }

        let chart_w = ui.available_width().max(260.0);
        let chart_h = 116.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(chart_w, chart_h), egui::Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, CornerRadius::same(8), pal.surface);
        p.rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.0, pal.border), egui::StrokeKind::Inside);

        let n = st.stutter_samples.len().max(1);
        let pad_x = 10.0;
        let pad_y = 20.0;
        let inner = rect.shrink2(Vec2::new(pad_x, 8.0));
        let plot_top = inner.top() + pad_y;
        let plot_h = (inner.height() - pad_y - 16.0).max(28.0);
        let col_w = inner.width() / n as f32;

        p.text(
            egui::pos2(inner.left(), inner.top()),
            egui::Align2::LEFT_TOP,
            "Bars: Bulk upload vs Voice priority | Line: Peer RTT (hatched = Unavailable)",
            egui::FontId::proportional(11.0),
            pal.text_secondary,
        );

        let max_kbps = st
            .stutter_samples
            .iter()
            .map(|s| s.bulk_kbps + s.voice_kbps)
            .max()
            .unwrap_or(1000)
            .max(1000) as f32;
        let max_rtt = st
            .stutter_samples
            .iter()
            .filter_map(|s| s.peer_rtt_ms)
            .max()
            .unwrap_or(50)
            .max(50) as f32;

        let mut prev_rtt: Option<egui::Pos2> = None;
        for (i, s) in st.stutter_samples.iter().enumerate() {
            let x0 = inner.left() + i as f32 * col_w + 1.5;
            let x1 = inner.left() + (i + 1) as f32 * col_w - 1.5;
            let xm = 0.5 * (x0 + x1);
            let base_y = plot_top + plot_h;

            let bulk_h = (s.bulk_kbps as f32 / max_kbps) * (plot_h * 0.78);
            let voice_h = ((s.voice_kbps as f32 / max_kbps) * (plot_h * 0.78)).max(if s.voice_kbps > 0 { 3.0 } else { 0.0 });
            if bulk_h > 0.5 {
                p.rect_filled(
                    egui::Rect::from_min_max(egui::pos2(x0, base_y - bulk_h), egui::pos2(x1, base_y)),
                    CornerRadius::same(1),
                    pal.border,
                );
            }
            if voice_h > 0.5 {
                p.rect_filled(
                    egui::Rect::from_min_max(egui::pos2(x0, base_y - voice_h), egui::pos2(x1, base_y)),
                    CornerRadius::same(1),
                    pal.accent_text,
                );
            }

            if let Some(rtt) = s.peer_rtt_ms {
                let y = base_y - (rtt as f32 / max_rtt) * (plot_h * 0.92);
                let pt = egui::pos2(xm, y);
                if let Some(p0) = prev_rtt {
                    p.line_segment([p0, pt], Stroke::new(2.0, pal.protected));
                }
                p.circle_filled(pt, 2.5, pal.protected);
                prev_rtt = Some(pt);
            } else {
                prev_rtt = None;
                let gap = egui::Rect::from_min_max(egui::pos2(x0, plot_top), egui::pos2(x1, base_y));
                let hatch = Stroke::new(1.0, pal.warning);
                for k in 0..4 {
                    let yy = gap.top() + (k as f32 / 4.0) * gap.height();
                    p.line_segment([egui::pos2(gap.left(), yy + 6.0), egui::pos2(gap.right(), yy)], hatch);
                }
            }
        }
        p.text(
            egui::pos2(inner.left(), inner.bottom()),
            egui::Align2::LEFT_BOTTOM,
            "Hatched columns = Peer RTT Unavailable (never interpolated)",
            egui::FontId::proportional(10.5),
            pal.warning,
        );

        ui.add_space(8.0);
        ui.label(RichText::new("Recent aligned samples (keyboard table equivalent)").small().strong().color(pal.text_secondary));
        for s in st.stutter_samples.iter().rev().take(6) {
            let rtt_txt = s.peer_rtt_ms.map(|m| format!("{m:>3} ms")).unwrap_or_else(|| "Unavailable".into());
            let delay_ms = s.local_queue_delay_us as f64 / 1000.0;
            ui.label(
                RichText::new(format!(
                    "-{:>2}s | Queue {:>4.2} ms | RTT {:<11} | Bulk {:>5} kbps | Voice {:>3} kbps | Preempted {} pkts",
                    s.secs_ago, delay_ms, rtt_txt, s.bulk_kbps, s.voice_kbps, s.voice_preempted_pkts
                ))
                .monospace()
                .small()
                .color(if s.peer_rtt_ms.is_none() { pal.warning } else { pal.text_primary }),
            );
        }
    }

    fn show_receipts_tab(&mut self, ui: &mut egui::Ui, pal: Palette) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Recent content-free routing decisions (zero IPs or payloads stored)").small().color(pal.text_secondary));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Export redacted support bundle").clicked() {
                    self.send(IpcRequest::ExportRedactedSupport);
                }
                if ui.button("Refresh").clicked() {
                    self.send(IpcRequest::GetReceipts);
                }
            });
        });
        ui.add_space(6.0);
        if self.receipts.is_empty() {
            ui.label(RichText::new("No flow decisions recorded yet. Start a protected app to populate receipts.").color(pal.text_secondary));
            return;
        }
        for r in &self.receipts {
            let (badge, col) = match r.disposition {
                Disposition::Tunnel => ("TUNNEL", pal.protected),
                Disposition::Direct => ("DIRECT", pal.warning),
                Disposition::Blocked => ("BLOCKED", pal.blocked),
            };
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(badge).monospace().strong().color(col));
                        ui.label(RichText::new(format!("{} ({})", r.app_name, r.proto)).strong().color(pal.text_primary));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(format!("{}s ago", r.age_secs)).monospace().small().color(pal.text_secondary));
                        });
                    });
                    ui.label(RichText::new(&r.explanation).small().color(pal.text_secondary));
                });
            ui.add_space(4.0);
        }
    }

    fn show_profile_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        let loc = self.active_location(st);
        ui.label(RichText::new(format!("Current server location: {} ({})", loc.display_title(), loc.source_note)).strong().color(pal.text_primary));
        if let Some(ep) = &st.endpoint {
            ui.label(RichText::new(format!("WireGuard endpoint: {ep}")).monospace().small().color(pal.text_secondary));
        }
        if let Some(ip) = &st.tunnel_ip {
            ui.label(RichText::new(format!("Tunnel IP: {ip}")).monospace().small().color(pal.text_secondary));
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new("Default mode uses free personal Cloudflare WARP (Terms of Service are included in README.md). You can import any custom WireGuard .conf at any time.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(6.0);
        if ui.button("Import custom WireGuard .conf...").clicked() {
            self.import_conf_dialog(st);
        }
    }

    fn show_route_check_tab(&mut self, ui: &mut egui::Ui, pal: Palette) {
        ui.label(RichText::new("Opt-in route check disclosure").strong().color(pal.text_primary));
        ui.label(
            RichText::new(
                "Nothing is sent automatically. Running a live check contacts https://api.ipify.org once through the selected route and once directly.",
            )
            .small()
            .color(pal.text_secondary),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Load offline sample result").clicked() {
                self.load_offline_route_fixture();
            }
            if ui.button("Clear result").clicked() {
                self.route_check = None;
            }
        });
        ui.add_space(8.0);
        if let Some(res) = &self.route_check {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    if res.is_offline_fixture {
                        ui.label(RichText::new("OFFLINE FIXTURE (SIMULATED)").small().strong().color(pal.warning));
                    }
                    ui.label(RichText::new(&res.verdict).strong().color(pal.protected));
                    ui.label(RichText::new(format!("Checked: {}", res.timestamp_label)).small().color(pal.text_secondary));
                    ui.label(RichText::new(format!("Selected egress:   {}", res.selected_egress)).monospace().small());
                    ui.label(RichText::new(format!("Unselected egress: {}", res.unselected_egress)).monospace().small());
                    ui.label(RichText::new(format!("DNS scope:         {}", res.dns_scope)).small().color(pal.text_secondary));
                });
        } else {
            ui.label(RichText::new("No route check run yet.").color(pal.text_secondary));
        }
    }
}

pub fn run(demo: Option<DemoScenario>, initial_theme: ThemeMode, zoom: f32) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([940.0, 670.0])
            .with_min_inner_size([660.0, 500.0])
            .with_title("SplitVPN"),
        ..Default::default()
    };
    eframe::run_native(
        "SplitVPN",
        options,
        Box::new(move |cc| {
            if (zoom - 1.0).abs() > 0.01 {
                cc.egui_ctx.set_zoom_factor(zoom);
            }
            Ok(Box::new(App::new(demo, initial_theme)))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> (String, String, PathBuf) {
        let p = PathBuf::from(format!(r"C:\Apps\{name}"));
        (rules::normalize(&p), name.into(), p)
    }

    #[test]
    fn stable_running_list_freezes_on_hover_and_applies_anti_flicker_grace() {
        let mut list = StableRunningList::default();
        let t0 = Instant::now();
        list.update(vec![row("Discord.exe"), row("opera.exe")], false, t0);
        assert_eq!(list.items().len(), 2);

        // While hovered (`frozen = true`), closing Discord + launching Steam must NOT shift rows!
        list.update(vec![row("opera.exe"), row("Steam.exe")], true, t0 + Duration::from_secs(1));
        assert_eq!(list.items()[0].name, "Discord.exe");
        assert_eq!(list.items().len(), 2);

        // Once pointer leaves (`frozen = false`), pending update applies cleanly:
        // Discord stays in place during 5s exit grace (no sudden jump!), Steam appends at bottom.
        list.flush_if_unfrozen(false, t0 + Duration::from_secs(2));
        assert_eq!(list.items().len(), 3);
        assert_eq!(list.items()[0].name, "Discord.exe");
        assert!(!list.items()[0].alive);
        assert_eq!(list.items()[2].name, "Steam.exe");

        // After >5s grace expires, closed Discord quietly drops out.
        list.update(vec![row("opera.exe"), row("Steam.exe")], false, t0 + Duration::from_secs(8));
        assert_eq!(list.items().len(), 2);
        assert_eq!(list.items()[0].name, "opera.exe");
        assert_eq!(list.items()[1].name, "Steam.exe");
    }

    #[test]
    fn filters_windows_system_noise_from_running_apps_picker() {
        assert!(is_background_noise(r"c:\windows\system32\svchost.exe", "svchost.exe"));
        assert!(is_background_noise(r"c:\apps\splitvpn-svc.exe", "splitvpn-svc.exe"));
        assert!(is_background_noise(r"c:\apps\crashpad_handler.exe", "crashpad_handler.exe"));
        assert!(!is_background_noise(r"c:\apps\discord\discord.exe", "Discord.exe"));
    }
}
