//! Bespoke Proton-VPN-inspired native Windows desktop interface for SplitVPN.
//!
//! Architecture:
//! - Slim 56px vector icon navigation rail (Home, Diagnostics, Settings, Theme).
//! - Clean 280px apps sidebar: Protected apps with dedicated non-overlapping `x`
//!   remove button (live rule hot-swap with zero tunnel reconnect) + 1-second
//!   auto-updating Running apps list (hover-paused, 5s anti-flicker grace).
//! - Zero-scroll Home stage: Country + Status hero card with bespoke Quick
//!   Connect / Disconnect CTA, full-height scroll-isolated zoomable globe, and
//!   a sleek bottom dock with animated toggle switches (persisted Auto-Connect,
//!   Personal WARP / Custom .conf segmented control, optional System DNS).

use crate::globe::{self, ExitLocation, GeoPoint, GlobeView, RouteArc};
use crate::icons::IconCache;
use crate::theme::{self, Palette, ThemeMode};
use crate::widgets::{self, NavIcon};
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
enum NavSection {
    Home,
    Diagnostics,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagTab {
    Rehearse,
    Stutter,
    Receipts,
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

        self.items.retain(|item| {
            item.alive
                || item
                    .missing_since
                    .is_none_or(|t| now.saturating_duration_since(t) < EXIT_GRACE_DURATION)
        });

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

fn is_background_noise(key: &str, exe_name: &str) -> bool {
    if key.starts_with(r"c:\windows\") {
        return true;
    }
    let lower = exe_name.to_ascii_lowercase();
    if lower.contains("crashpad") {
        return true;
    }
    const NOISE_PREFIXES: &[&str] = &[
        "splitvpn-",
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
    NOISE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub struct App {
    demo: Option<DemoScenario>,
    theme_mode: ThemeMode,
    nav: NavSection,
    diag_tab: DiagTab,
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
            nav: NavSection::Home,
            diag_tab: DiagTab::Rehearse,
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
            auto_connect_enabled: true,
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
                self.nav = NavSection::Diagnostics;
                self.diag_tab = DiagTab::Rehearse;
            }
            DemoScenario::Stutter => {
                self.nav = NavSection::Diagnostics;
                self.diag_tab = DiagTab::Stutter;
            }
            _ => {}
        }
        self.globe.focus_on(&GeoPoint { label: "Focus".into(), lat_deg: 36.0, lon_deg: 32.0 });
    }

    fn send(&mut self, req: IpcRequest) {
        if self.demo.is_some() {
            // Allow interactive local preview of toggles and removals even in demo mode.
            if let Some(st) = self.state.as_mut() {
                match req {
                    IpcRequest::SetApps { apps } => st.apps = apps,
                    IpcRequest::SetAutoConnect { enabled } => st.auto_connect_enabled = enabled,
                    IpcRequest::SetOverride { mode } => st.override_mode = mode,
                    IpcRequest::SetConfig { use_own_config, tunnel_dns, .. } => {
                        st.use_own_config = use_own_config;
                        st.tunnel_dns = tunnel_dns;
                    }
                    _ => {}
                }
            }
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
                            "Saved redacted support bundle to {}",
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
                    "SplitVPN service is not running ({e}). Start splitvpn-svc as administrator or install the service."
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
        if self.state.is_some() && self.nav == NavSection::Diagnostics && self.diag_tab == DiagTab::Receipts {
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
                    origin: Some(self.origin_city.clone()),
                    exit: globe::coarse_exit_for_endpoint(&ex.endpoint),
                    is_protected: ex.protected && !ex.blocked,
                    is_blocked: ex.blocked,
                    rtt_ms: ex.rtt_ms,
                })
                .collect();
        }
        match &st.enforcement {
            EnforcementState::Capturing { .. } => {
                let loc = self.active_location(st);
                let rtt_ms = match &st.data_path {
                    DataPathState::Verified { rtt_ms, .. } => *rtt_ms,
                    _ => None,
                };
                let visual = st.tray_visual();
                vec![RouteArc {
                    origin: Some(self.origin_city.clone()),
                    exit: loc.to_geo_point(),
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
        self.nav = NavSection::Diagnostics;
        self.diag_tab = DiagTab::Rehearse;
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
        TrayVisualState::Armed => "Ready (auto-connect)",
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

fn draw_app_icon(ui: &mut egui::Ui, icons: &mut IconCache, path: &Path, pal: Palette) {
    if let Some(tex) = icons.get(ui.ctx(), path) {
        ui.image((tex.id(), Vec2::splat(20.0)));
    } else {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(5), pal.elevated);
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

        // Live polling: service every 2s, running apps every 1s (0 fps in demo).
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

        // Drag-and-drop .exe onto window adds app rule cleanly (hot-swaps with zero reconnect).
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

        // ---------------- 1. Slim 56px Proton-Style Icon Navigation Rail
        egui::Panel::left("proton_nav_rail")
            .exact_size(56.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(pal.nav_rail)
                    .inner_margin(egui::Margin::symmetric(7, 14))
                    .stroke(Stroke::new(1.0, pal.hairline)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    // Clean SplitVPN geometric shield brand badge.
                    let (mark, _) = ui.allocate_exact_size(Vec2::splat(36.0), egui::Sense::hover());
                    let p = ui.painter();
                    let mark_col = self
                        .state
                        .as_ref()
                        .map(|s| if s.tray_visual() == TrayVisualState::Protected { pal.protected } else { pal.accent })
                        .unwrap_or(pal.accent);
                    p.rect_filled(mark, CornerRadius::same(10), mark_col);
                    let glyph_col = if mark_col == pal.protected { pal.protected_fg } else { pal.accent_fg };
                    widgets::draw_nav_icon(p, mark.center(), NavIcon::Shield, glyph_col);

                    ui.add_space(18.0);
                    if widgets::nav_rail_button(ui, NavIcon::Shield, "Home & Map", self.nav == NavSection::Home, pal).clicked() {
                        self.nav = NavSection::Home;
                    }
                    ui.add_space(6.0);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Activity,
                        "Diagnostics (Rehearse, Stutter, Receipts)",
                        self.nav == NavSection::Diagnostics,
                        pal,
                    )
                    .clicked()
                    {
                        self.nav = NavSection::Diagnostics;
                        if self.diag_tab == DiagTab::Receipts {
                            self.send(IpcRequest::GetReceipts);
                        }
                    }
                    ui.add_space(6.0);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Sliders,
                        "Settings (Profile, Lineage, Voice)",
                        self.nav == NavSection::Settings,
                        pal,
                    )
                    .clicked()
                    {
                        self.nav = NavSection::Settings;
                    }

                    // Anchor theme button cleanly at bottom of the rail.
                    let rem = (ui.available_height() - 46.0).max(12.0);
                    ui.add_space(rem);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Theme,
                        &format!("Switch theme (current: {})", self.theme_mode.label()),
                        false,
                        pal,
                    )
                    .clicked()
                    {
                        self.theme_mode = self.theme_mode.next();
                    }
                });
            });

        // ---------------- 2. Clean Apps Sidebar (280px on Home)
        if self.nav == NavSection::Home {
            let rail_width = (ui.available_width() * 0.33).clamp(220.0, 286.0);
            egui::Panel::left("apps_sidebar")
                .exact_size(rail_width)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(pal.rail)
                        .inner_margin(egui::Margin::symmetric(14, 14))
                        .stroke(Stroke::new(1.0, pal.hairline)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Protected apps").size(14.0).strong().color(pal.text_primary));
                        if let Some(st) = &self.state {
                            ui.label(RichText::new(format!("{}", st.apps.len())).small().color(pal.text_secondary));
                        }
                    });
                    ui.add_space(8.0);
                    widgets::search_input(ui, &mut self.filter, focus_search, pal);
                    ui.add_space(10.0);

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
                            .stroke(Stroke::new(1.0, pal.hairline))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("Add an app below to protect it. Unselected apps always stay on your normal connection.")
                                        .small()
                                        .color(pal.text_secondary),
                                );
                            });
                    } else {
                        let mut remove_idx: Option<usize> = None;
                        egui::ScrollArea::vertical().id_salt("protected_list").max_height(190.0).show(ui, |ui| {
                            for (idx, path) in apps.iter().enumerate() {
                                let name = file_name(path);
                                if !self.filter.is_empty()
                                    && !name.to_lowercase().contains(&self.filter.to_lowercase())
                                {
                                    continue;
                                }
                                let is_running = active_names.contains(&name.to_lowercase());
                                // Flat, crisp Proton-style row with a dedicated non-overlapping `x` button!
                                egui::Frame::new()
                                    .fill(pal.surface)
                                    .stroke(Stroke::new(1.0, pal.hairline))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            draw_app_icon(ui, &mut self.icons, path, pal);
                                            let close_w = 28.0;
                                            let info_w = (ui.available_width() - close_w - 6.0).max(56.0);
                                            let info_resp = ui
                                                .allocate_ui_with_layout(
                                                    Vec2::new(info_w, 30.0),
                                                    egui::Layout::top_down(egui::Align::LEFT),
                                                    |ui| {
                                                        ui.set_min_width(info_w);
                                                        ui.set_max_width(info_w);
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&name).size(13.0).strong().color(pal.text_primary),
                                                            )
                                                            .truncate(),
                                                        );
                                                        let (st_txt, st_col) = if is_running && st.tray_visual() == TrayVisualState::Protected {
                                                            ("Protected", pal.protected)
                                                        } else if is_running {
                                                            ("Running", pal.accent_text)
                                                        } else {
                                                            ("Ready", pal.text_secondary)
                                                        };
                                                        ui.label(RichText::new(st_txt).small().color(st_col));
                                                    },
                                                )
                                                .response;
                                            if info_resp.interact(egui::Sense::click()).clicked() {
                                                self.selected_app_idx = Some(idx);
                                            }
                                            // Dedicated click rect ONLY for `x` (100% reliable removal).
                                            if widgets::icon_close_button(ui, &format!("Remove {name}"), pal).clicked() {
                                                remove_idx = Some(idx);
                                            }
                                        });
                                    });
                                ui.add_space(5.0);
                            }
                        });
                        if let Some(rm) = remove_idx {
                            apps.remove(rm);
                            apps_changed = true;
                            self.selected_app_idx = if apps.is_empty() { None } else { Some(0) };
                        }
                    }

                    ui.add_space(6.0);
                    if widgets::secondary_button(ui, "Browse for an .exe...", pal).clicked()
                        && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
                    {
                        let key = rules::normalize(&p);
                        if !apps.iter().any(|x| rules::normalize(x) == key) {
                            apps.push(p);
                            apps_changed = true;
                        }
                    }

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Running apps").size(13.5).strong().color(pal.text_primary));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let hint = if self.running_list_hovered {
                                "Paused"
                            } else {
                                "Live"
                            };
                            ui.label(RichText::new(hint).small().color(pal.text_secondary));
                        });
                    });
                    ui.add_space(6.0);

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
                                let add_w = 56.0;
                                let name_w = (ui.available_width() - add_w - 8.0).max(52.0);
                                let name_col = if r.alive { pal.text_primary } else { pal.text_secondary };
                                ui.allocate_ui_with_layout(
                                    Vec2::new(name_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.set_min_width(name_w);
                                        ui.set_max_width(name_w);
                                        ui.add(egui::Label::new(RichText::new(&r.name).size(12.5).color(name_col)).truncate())
                                            .on_hover_text(r.path.display().to_string());
                                    },
                                );
                                if widgets::add_chip_button(ui, pal).clicked() {
                                    apps.push(r.path.clone());
                                    apps_changed = true;
                                }
                            });
                            ui.add_space(3.0);
                        }
                        if visible_count == 0 {
                            ui.label(RichText::new("No matching apps running.").small().color(pal.text_secondary));
                        }
                    });
                    self.running_list_hovered = ui.rect_contains_pointer(scroll_out.inner_rect);

                    if apps_changed {
                        self.quick_hint = None;
                        self.send(IpcRequest::SetApps { apps });
                    }
                });
        }

        // ---------------- 3. Main Content Stage
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.canvas).inner_margin(egui::Margin::same(18)))
            .show(ui, |ui| match self.nav {
                NavSection::Home => self.show_home_stage(ui, pal),
                NavSection::Diagnostics => self.show_diagnostics_view(ui, pal),
                NavSection::Settings => self.show_settings_view(ui, pal),
            });
    }
}

impl App {
    /// Zero-scroll Proton-inspired Home stage:
    /// Hero Country + Quick Connect bar -> Full-height zoomable Globe -> Bottom quick-toggle dock.
    fn show_home_stage(&mut self, ui: &mut egui::Ui, pal: Palette) {
        if let Some(err) = self.service_error.clone() {
            egui::Frame::new()
                .fill(pal.blocked_tint)
                .stroke(Stroke::new(1.0, pal.blocked))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&err).color(pal.blocked));
                        if widgets::secondary_button(ui, "Retry", pal).clicked() {
                            self.poll_service();
                        }
                    });
                });
            ui.add_space(10.0);
        }

        let Some(st) = self.state.clone() else {
            return;
        };

        if let Some(trial) = &st.active_trial {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.2, pal.warning))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 8))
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
                        if widgets::secondary_button(ui, "Undo now", pal).clicked() {
                            self.send(IpcRequest::UndoTrial);
                        }
                        if widgets::secondary_button(ui, "Keep", pal).clicked() {
                            self.send(IpcRequest::CommitTrial);
                        }
                    });
                });
            ui.add_space(10.0);
        }

        // ---- Hero Connection Bar (Country Badge + Status + Bespoke Proton CTA)
        let v = st.tray_visual();
        let vc = status_color(v, pal);
        let loc = self.active_location(&st);
        let is_active_tunnel = matches!(
            v,
            TrayVisualState::Protected | TrayVisualState::Connecting | TrayVisualState::Blocked
        );

        let hero_wide = ui.available_width() >= 490.0;
        egui::Frame::new()
            .fill(pal.surface)
            .stroke(Stroke::new(
                1.0,
                if v == TrayVisualState::Protected { pal.protected } else { pal.hairline },
            ))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                let render_cta = |ui: &mut egui::Ui, this: &mut Self| {
                    if is_active_tunnel {
                        if widgets::primary_cta_button(ui, "Disconnect", true, pal).clicked() {
                            this.quick_hint = None;
                            this.send(IpcRequest::SetOverride { mode: OverrideMode::ExplicitlyOff });
                        }
                    } else if widgets::primary_cta_button(ui, "Quick Connect", false, pal).clicked() {
                        if st.apps.is_empty() {
                            this.quick_hint = Some("Add at least one app from the left panel first.".into());
                        } else {
                            this.quick_hint = None;
                            this.send(IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn });
                        }
                    }
                };
                let badge_code = if is_active_tunnel || st.use_own_config {
                    loc.country_code.as_str()
                } else {
                    "CF"
                };
                let (badge_bg, badge_fg) = if v == TrayVisualState::Protected {
                    (pal.protected_tint, pal.protected)
                } else {
                    (pal.elevated, pal.text_primary)
                };
                let headline = if let Some(prep) = &st.preparing_status {
                    prep.clone()
                } else if is_active_tunnel {
                    loc.display_title()
                } else if v == TrayVisualState::Armed {
                    format!(
                        "Armed · {}",
                        if st.use_own_config {
                            loc.display_title()
                        } else {
                            "Cloudflare WARP".into()
                        }
                    )
                } else {
                    "Not connected".into()
                };
                let rtt_part = match &st.data_path {
                    DataPathState::Verified { rtt_ms: Some(ms), .. } => format!("  ·  {ms} ms"),
                    _ => String::new(),
                };
                let subline = if is_active_tunnel {
                    format!(
                        "{}{}  ·  Down {}  ·  Up {}  ·  {} app(s)",
                        status_word(v),
                        rtt_part,
                        human(st.rx_bytes),
                        human(st.tx_bytes),
                        st.apps.len()
                    )
                } else if st.apps.is_empty() {
                    "Pick an app on the left, then click Quick Connect.".into()
                } else {
                    format!("{}  ·  {} app(s) selected", status_word(v), st.apps.len())
                };

                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            egui::Frame::new()
                                .fill(badge_bg)
                                .stroke(Stroke::new(1.0, if v == TrayVisualState::Protected { pal.protected } else { pal.hairline }))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(egui::Margin::symmetric(8, 3))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(badge_code).monospace().size(12.5).strong().color(badge_fg));
                                });
                            ui.label(RichText::new(&headline).size(19.0).strong().color(pal.text_primary));
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(&subline).size(12.5).color(if is_active_tunnel { vc } else { pal.text_secondary }));
                    });
                    if hero_wide {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            render_cta(ui, self);
                        });
                    }
                });
                if !hero_wide {
                    ui.add_space(10.0);
                    render_cta(ui, self);
                }

                if let Some(hint) = &self.quick_hint {
                    ui.add_space(6.0);
                    ui.label(RichText::new(hint).small().color(pal.warning));
                }
                if let Some(err) = &st.last_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).small().color(pal.blocked));
                }
            });

        ui.add_space(12.0);

        // ---- Full-Height Scroll-Isolated Zoomable Globe (Zero Page Scrollbar!)
        let dock_wide = ui.available_width() >= 530.0;
        let dock_reserved_h = if dock_wide { 74.0 } else { 112.0 };
        let globe_h = (ui.available_height() - dock_reserved_h).max(200.0);
        let routes = self.routes_for_globe(&st);
        if self.globe.show(ui, pal, &routes, globe_h).is_some() {
            self.nav = NavSection::Diagnostics;
            self.diag_tab = DiagTab::Stutter;
        }

        ui.add_space(12.0);

        // ---- Sleek Bottom Quick-Control Dock (Persisted Auto-Connect + Tunnel Mode + Optional DNS)
        egui::Frame::new()
            .fill(pal.surface)
            .stroke(Stroke::new(1.0, pal.hairline))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let mut ac = st.auto_connect_enabled;
                    if widgets::toggle_switch(ui, &mut ac, pal).clicked() {
                        self.send(IpcRequest::SetAutoConnect { enabled: ac });
                    }
                    ui.label(RichText::new("Auto-Connect").size(13.0).color(pal.text_primary))
                        .on_hover_text("Remembered across disconnects and restarts. Automatically connects when protected apps open.");

                    ui.add_space(12.0);

                    let right_lbl = match &st.config_name {
                        Some(n) if st.use_own_config => n.as_str(),
                        _ => "Custom .conf",
                    };
                    if let Some(picked_own) = widgets::segmented_two_way(
                        ui,
                        "Personal WARP",
                        right_lbl,
                        st.use_own_config,
                        pal,
                    ) {
                        if picked_own && st.config_name.is_none() {
                            self.import_conf_dialog(&st);
                        } else if picked_own != st.use_own_config {
                            self.send(IpcRequest::SetConfig {
                                use_own_config: picked_own,
                                config_name: st.config_name.clone(),
                                config_text: None,
                                tunnel_dns: st.tunnel_dns,
                                warp_tos_accepted: true,
                            });
                        }
                    }

                    if dock_wide {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new("System DNS").size(13.0).color(pal.text_secondary))
                                .on_hover_text("Optional: send system DNS queries (port 53) through the tunnel.");
                            let mut dns = st.tunnel_dns;
                            if widgets::toggle_switch(ui, &mut dns, pal).clicked() {
                                self.send(IpcRequest::SetConfig {
                                    use_own_config: st.use_own_config,
                                    config_name: st.config_name.clone(),
                                    config_text: None,
                                    tunnel_dns: dns,
                                    warp_tos_accepted: true,
                                });
                            }
                        });
                    } else {
                        ui.add_space(12.0);
                        let mut dns = st.tunnel_dns;
                        if widgets::toggle_switch(ui, &mut dns, pal).clicked() {
                            self.send(IpcRequest::SetConfig {
                                use_own_config: st.use_own_config,
                                config_name: st.config_name.clone(),
                                config_text: None,
                                tunnel_dns: dns,
                                warp_tos_accepted: true,
                            });
                        }
                        ui.label(RichText::new("System DNS").size(13.0).color(pal.text_secondary))
                            .on_hover_text("Optional: send system DNS queries (port 53) through the tunnel.");
                    }
                });
            });
    }

    fn show_diagnostics_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let Some(st) = self.state.clone() else {
            ui.label(RichText::new("Waiting for SplitVPN service...").color(pal.text_secondary));
            return;
        };
        ui.label(RichText::new("Diagnostics & Rule Rehearsal").size(20.0).strong().color(pal.text_primary));
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (DiagTab::Rehearse, "Rehearse a Rule"),
                (DiagTab::Stutter, "Stutter & Voice"),
                (DiagTab::Receipts, "Why Direct? (Receipts)"),
                (DiagTab::RouteCheck, "Route Check"),
            ] {
                let active = self.diag_tab == tab;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(13.0)
                        .strong()
                        .color(if active { pal.accent_fg } else { pal.text_primary }),
                )
                .fill(if active { pal.accent } else { pal.surface })
                .stroke(Stroke::new(1.0, if active { pal.accent } else { pal.hairline }))
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(110.0, 32.0));
                if ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    self.diag_tab = tab;
                    if tab == DiagTab::Receipts {
                        self.send(IpcRequest::GetReceipts);
                    }
                }
            }
        });
        ui.add_space(12.0);

        egui::ScrollArea::vertical().show(ui, |ui| match self.diag_tab {
            DiagTab::Rehearse => self.show_rehearse_tab(ui, &st, pal),
            DiagTab::Stutter => self.show_stutter_tab(ui, &st, pal),
            DiagTab::Receipts => self.show_receipts_tab(ui, pal),
            DiagTab::RouteCheck => self.show_route_check_tab(ui, pal),
        });
    }

    fn show_settings_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let Some(st) = self.state.clone() else {
            ui.label(RichText::new("Waiting for SplitVPN service...").color(pal.text_secondary));
            return;
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new("Settings").size(20.0).strong().color(pal.text_primary));
            ui.add_space(12.0);

            if let Some(msg) = &self.support_notice {
                ui.label(RichText::new(msg).color(pal.protected));
                ui.add_space(8.0);
            }

            // Connection & Profile card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Connection & WireGuard Profile").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(8.0);
                    let loc = self.active_location(&st);
                    ui.label(
                        RichText::new(format!("Active location: {} ({})", loc.display_title(), loc.source_note))
                            .color(pal.text_secondary),
                    );
                    if let Some(ep) = &st.endpoint {
                        ui.label(RichText::new(format!("Endpoint: {ep}")).monospace().small().color(pal.text_secondary));
                    }
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        if widgets::secondary_button(ui, "Import WireGuard .conf...", pal).clicked() {
                            self.import_conf_dialog(&st);
                        }
                        if widgets::secondary_button(ui, "Reconnect tunnel", pal).clicked() {
                            self.send(IpcRequest::ReconnectNow);
                        }
                        if widgets::secondary_button(ui, "Export redacted support bundle", pal).clicked() {
                            self.send(IpcRequest::ExportRedactedSupport);
                        }
                    });
                });

            ui.add_space(12.0);

            // Behavior & Protection card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Protection Behavior").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(10.0);

                    ui.horizontal(|ui| {
                        let mut ac = st.auto_connect_enabled;
                        if widgets::toggle_switch(ui, &mut ac, pal).clicked() {
                            self.send(IpcRequest::SetAutoConnect { enabled: ac });
                        }
                        ui.label(RichText::new("Auto-Connect when protected apps launch (saved across restarts)").color(pal.text_primary));
                    });
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        let mut dns = st.tunnel_dns;
                        if widgets::toggle_switch(ui, &mut dns, pal).clicked() {
                            self.send(IpcRequest::SetConfig {
                                use_own_config: st.use_own_config,
                                config_name: st.config_name.clone(),
                                config_text: None,
                                tunnel_dns: dns,
                                warp_tos_accepted: true,
                            });
                        }
                        ui.label(RichText::new("Send System DNS (port 53) through tunnel (optional)").color(pal.text_primary));
                    });
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        let mut lineage = st.protect_child_processes;
                        if widgets::toggle_switch(ui, &mut lineage, pal).clicked() {
                            self.send(IpcRequest::SetLineagePolicy { enabled: lineage });
                        }
                        ui.label(RichText::new("Protect child helper processes spawned by selected launchers").color(pal.text_primary));
                    });
                    ui.label(
                        RichText::new(format!("Excluded anti-cheat/crash helpers: {}", DEFAULT_EXCLUDED_HELPERS.join(", ")))
                            .small()
                            .color(pal.text_secondary),
                    );
                });

            ui.add_space(12.0);

            // Per-App Voice Priority card
            if !st.apps.is_empty() {
                egui::Frame::new()
                    .fill(pal.surface)
                    .stroke(Stroke::new(1.0, pal.hairline))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.label(RichText::new("Outbound Voice Priority").size(15.0).strong().color(pal.text_primary));
                        ui.label(
                            RichText::new("Selected apps jump ahead of bulk uploads inside the tunnel queue.")
                                .small()
                                .color(pal.text_secondary),
                        );
                        ui.add_space(8.0);
                        for path in &st.apps {
                            let exe = file_name(path);
                            let mut on = st.voice_priority_apps.iter().any(|v| v.eq_ignore_ascii_case(&exe));
                            ui.horizontal(|ui| {
                                if widgets::toggle_switch(ui, &mut on, pal).clicked() {
                                    self.send(IpcRequest::SetVoicePriority { app_name: exe.clone(), enabled: on });
                                }
                                draw_app_icon(ui, &mut self.icons, path, pal);
                                ui.label(RichText::new(&exe).color(pal.text_primary));
                            });
                            ui.add_space(4.0);
                        }
                    });
            }
        });
    }

    fn show_rehearse_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Compare Current vs Proposed policy side by side. Zero packets are sent and live rules stay untouched until you Start Trial or Apply.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if widgets::secondary_button(ui, "Rehearse adding .exe...", pal).clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
            {
                self.start_rehearsal(ProposedRuleChange::AddApp { path: p });
            }
            let dns_lbl = if st.tunnel_dns { "Rehearse DNS OFF" } else { "Rehearse DNS ON" };
            if widgets::secondary_button(ui, dns_lbl, pal).clicked() {
                self.start_rehearsal(ProposedRuleChange::SetTunnelDns { enabled: !st.tunnel_dns });
            }
            if let Some(first_running) = self.running.items().first().map(|r| r.path.clone())
                && widgets::secondary_button(ui, &format!("Rehearse {}", file_name(&first_running)), pal).clicked()
            {
                self.start_rehearsal(ProposedRuleChange::AddApp { path: first_running });
            }
        });
        ui.add_space(10.0);

        let Some(report) = self.rehearsal_report.clone() else {
            ui.label(RichText::new("Pick any candidate rule change above to preview its exact routing impact.").color(pal.text_secondary));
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
        ui.add_space(8.0);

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
                Stroke::new(1.0, pal.hairline)
            };
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(border)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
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
            ui.add_space(6.0);
        }

        if let Some(change) = self.rehearsal_change.clone() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if widgets::secondary_button(ui, "Start 60s trial (auto-undo)", pal).clicked() {
                    self.send(IpcRequest::StartTrial { change: change.clone(), duration_secs: 60 });
                }
                if widgets::secondary_button(ui, "Apply permanently", pal).clicked() {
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
                if widgets::secondary_button(ui, "Discard", pal).clicked() {
                    self.rehearsal_change = None;
                    self.rehearsal_report = None;
                }
            });
        }
    }

    fn show_stutter_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Measured locally on this PC. External ISP hops beyond the WireGuard peer are outside SplitVPN's visibility.")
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
            RichText::new(format!("Voice-priority apps: {prio_list}"))
                .small()
                .color(pal.accent_text),
        );
        ui.add_space(8.0);

        if st.stutter_samples.is_empty() {
            ui.label(RichText::new("No local stutter samples recorded yet.").color(pal.text_secondary));
            return;
        }

        let chart_w = ui.available_width().max(260.0);
        let chart_h = 132.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(chart_w, chart_h), egui::Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, CornerRadius::same(10), pal.surface);
        p.rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, pal.hairline), egui::StrokeKind::Inside);

        let n = st.stutter_samples.len().max(1);
        let inner = rect.shrink2(Vec2::new(12.0, 10.0));
        let plot_top = inner.top() + 20.0;
        let plot_h = (inner.height() - 36.0).max(32.0);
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
                    CornerRadius::same(2),
                    pal.border,
                );
            }
            if voice_h > 0.5 {
                p.rect_filled(
                    egui::Rect::from_min_max(egui::pos2(x0, base_y - voice_h), egui::pos2(x1, base_y)),
                    CornerRadius::same(2),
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

        ui.add_space(10.0);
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
            ui.label(RichText::new("Content-free routing decisions (zero IPs or payloads stored)").small().color(pal.text_secondary));
            if widgets::secondary_button(ui, "Refresh", pal).clicked() {
                self.send(IpcRequest::GetReceipts);
            }
            if widgets::secondary_button(ui, "Export redacted bundle", pal).clicked() {
                self.send(IpcRequest::ExportRedactedSupport);
            }
        });
        ui.add_space(8.0);
        if self.receipts.is_empty() {
            ui.label(RichText::new("No flow decisions recorded yet.").color(pal.text_secondary));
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
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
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
            ui.add_space(5.0);
        }
    }

    fn show_route_check_tab(&mut self, ui: &mut egui::Ui, pal: Palette) {
        ui.label(
            RichText::new("Nothing is sent automatically. Running a live check contacts https://api.ipify.org once through the selected route and once directly.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if widgets::secondary_button(ui, "Load offline sample", pal).clicked() {
                self.load_offline_route_fixture();
            }
            if widgets::secondary_button(ui, "Clear", pal).clicked() {
                self.route_check = None;
            }
        });
        ui.add_space(10.0);
        if let Some(res) = &self.route_check {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(12))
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
        }
    }
}

pub fn run(demo: Option<DemoScenario>, initial_theme: ThemeMode, zoom: f32) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 660.0])
            .with_min_inner_size([720.0, 520.0])
            .with_title("SplitVPN"),
        ..Default::default()
    };
    eframe::run_native(
        "SplitVPN",
        options,
        Box::new(move |cc| {
            theme::install_system_fonts(&cc.egui_ctx);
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

        list.update(vec![row("opera.exe"), row("Steam.exe")], true, t0 + Duration::from_secs(1));
        assert_eq!(list.items()[0].name, "Discord.exe");
        assert_eq!(list.items().len(), 2);

        list.flush_if_unfrozen(false, t0 + Duration::from_secs(2));
        assert_eq!(list.items().len(), 3);
        assert_eq!(list.items()[0].name, "Discord.exe");
        assert!(!list.items()[0].alive);
        assert_eq!(list.items()[2].name, "Steam.exe");

        list.update(vec![row("opera.exe"), row("Steam.exe")], false, t0 + Duration::from_secs(8));
        assert_eq!(list.items().len(), 2);
        assert_eq!(list.items()[0].name, "opera.exe");
        assert_eq!(list.items()[1].name, "Steam.exe");
    }

    #[test]
    fn filters_windows_system_noise_from_running_apps_picker() {
        assert!(is_background_noise(r"c:\windows\system32\svchost.exe", "svchost.exe"));
        assert!(is_background_noise(r"c:\apps\splitvpn-svc.exe", "splitvpn-svc.exe"));
        assert!(is_background_noise(r"c:\apps\mqrdcrashpadhandler.exe", "MQRDCrashpadHandler.exe"));
        assert!(!is_background_noise(r"c:\apps\discord\discord.exe", "Discord.exe"));
    }
}
