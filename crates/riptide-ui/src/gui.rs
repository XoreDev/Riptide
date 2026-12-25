//! Bespoke Proton-VPN-inspired native Windows desktop interface for Riptide.
//!
//! Architecture:
//! - Slim 56px vector icon navigation rail (Home, Tools & Status, Settings, Theme).
//! - Clean 280px apps sidebar: grouped Protected Apps and 1-second auto-updating
//!   Running Apps with clean human names (no `.exe`, duplicate runtimes and
//!   app helper binaries collapsed into one entry) and live hot-swap updates.
//! - Zero-scroll Home stage: Country + Status hero card with bespoke Quick
//!   Connect / Disconnect CTA, full-height scroll-isolated Natural Earth 3D
//!   globe, and sleek bottom dock with persisted Auto-Connect, Free WARP /
//!   Custom .conf selector, and optional DNS protection toggle.

use crate::apps::{self, AppGroup, AppMetaCache};
use crate::globe::{self, ExitLocation, GeoPoint, GlobeView, RouteArc, SavedServerPin};
use crate::icons::IconCache;
use crate::prefs::UiPrefs;
use crate::startup;
use crate::theme::{self, AccentPreset, Palette, ThemeMode};
use crate::widgets::{self, NavIcon};
use eframe::egui::{self, CornerRadius, RichText, Stroke, Vec2};
use riptide_core::geo::{self, TraceInfo};
use riptide_core::ipc::{IpcClient, IpcRequest, IpcResponse, MAX_CONFIG_TEXT_BYTES, PIPE_NAME};
use riptide_core::multi_exit::ExitSummary;
use riptide_core::receipts::{DecisionReason, DecisionReceipt, Disposition, RulePreview};
use riptide_core::rehearsal::{
    self, ActiveTrialInfo, ProposedRuleChange, RehearsalReport, RouteOutcome,
};
use riptide_core::rules::{self, DnsFilterMode, SplitMode};
use riptide_core::scheduler::StutterSample;
use riptide_core::state::{
    DataPathState, EnforcementState, HandshakeState, OverrideMode, ServiceState, TrayVisualState,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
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
enum PickerMode {
    Running,
    Installed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NavSection {
    Home,
    Tools,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolsTab {
    Preview,
    CallQuality,
    TrafficLog,
    TestConnection,
}

#[derive(Clone, Debug)]
struct ConnectionTestResult {
    verdict: String,
    is_ok: bool,
    normal_ip: String,
    normal_place: String,
    vpn_ip: String,
    vpn_place: String,
    dns_status: String,
    is_demo_sample: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningAppEntry {
    pub group_key: String,
    pub name: String,
    pub primary_path: PathBuf,
    pub paths: Vec<PathBuf>,
    pub rule_keys: Vec<String>,
    pub alive: bool,
    pub missing_since: Option<Instant>,
}

/// Anti-flicker, hover-safe grouped running-apps list.
#[derive(Default)]
pub struct StableRunningList {
    items: Vec<RunningAppEntry>,
    pending: Option<Vec<AppGroup>>,
    initialized: bool,
}

impl StableRunningList {
    pub fn items(&self) -> &[RunningAppEntry] {
        &self.items
    }

    pub fn update(&mut self, snapshot: Vec<AppGroup>, frozen: bool, now: Instant) {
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

    fn apply_snapshot(&mut self, mut snapshot: Vec<AppGroup>, now: Instant) {
        if !self.initialized {
            snapshot.sort_by(|a, b| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            });
            self.items = snapshot
                .into_iter()
                .map(|g| RunningAppEntry {
                    group_key: g.group_key,
                    name: g.display_name,
                    primary_path: g.primary_path,
                    paths: g.paths,
                    rule_keys: g.rule_keys,
                    alive: true,
                    missing_since: None,
                })
                .collect();
            self.initialized = true;
            return;
        }

        let live_map: HashMap<String, AppGroup> = snapshot
            .into_iter()
            .map(|g| (g.group_key.clone(), g))
            .collect();
        let mut present_keys = HashSet::with_capacity(self.items.len());

        for item in &mut self.items {
            present_keys.insert(item.group_key.clone());
            if let Some(g) = live_map.get(&item.group_key) {
                item.name = g.display_name.clone();
                item.primary_path = g.primary_path.clone();
                item.paths = g.paths.clone();
                item.rule_keys = g.rule_keys.clone();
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

        let mut newcomers: Vec<AppGroup> = live_map
            .into_iter()
            .filter(|(k, _)| !present_keys.contains(k))
            .map(|(_, g)| g)
            .collect();
        newcomers.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        });
        for g in newcomers {
            self.items.push(RunningAppEntry {
                group_key: g.group_key,
                name: g.display_name,
                primary_path: g.primary_path,
                paths: g.paths,
                rule_keys: g.rule_keys,
                alive: true,
                missing_since: None,
            });
        }
    }
}

pub struct App {
    demo: Option<DemoScenario>,
    theme_mode: ThemeMode,
    accent_preset: AccentPreset,
    nav: NavSection,
    tools_tab: ToolsTab,
    picker_mode: PickerMode,
    state: Option<ServiceState>,
    receipts: Vec<DecisionReceipt>,
    service_error: Option<String>,
    quick_hint: Option<String>,
    support_notice: Option<String>,
    last_poll: Instant,
    running: StableRunningList,
    installed_apps: Vec<AppGroup>,
    installed_scanned: bool,
    last_running_scan: Option<Instant>,
    running_list_hovered: bool,
    filter: String,
    rule_preview: Option<RulePreview>,
    rehearsal_change: Option<ProposedRuleChange>,
    rehearsal_report: Option<RehearsalReport>,
    globe: GlobeView,
    icons: IconCache,
    brand_tex: Option<egui::TextureHandle>,
    app_meta: AppMetaCache,
    conn_test: Option<ConnectionTestResult>,
    conn_test_rx: Option<mpsc::Receiver<Result<TraceInfo, String>>>,
    origin_city: GeoPoint,
    show_conn_details: bool,
    reveal_exit_ip: bool,
    last_titlebar_dark: Option<bool>,
    last_focused_exit_ip: Option<String>,
    last_show_individual: bool,
    last_speed_sample: Option<(Instant, u64, u64)>,
    live_rx_bps: u64,
    live_tx_bps: u64,
    palette_open: bool,
    palette_query: String,
    startup_synced: bool,
    bypass_domains_input: String,
    bypass_domains_loaded: bool,
}

impl App {
    pub fn new(demo: Option<DemoScenario>, theme_mode: ThemeMode, accent_preset: AccentPreset) -> Self {
        let mut app = Self {
            demo,
            theme_mode,
            accent_preset,
            nav: NavSection::Home,
            tools_tab: ToolsTab::Preview,
            picker_mode: PickerMode::Running,
            state: None,
            receipts: Vec::new(),
            service_error: None,
            quick_hint: None,
            support_notice: None,
            last_poll: Instant::now() - Duration::from_secs(10),
            running: StableRunningList::default(),
            installed_apps: Vec::new(),
            installed_scanned: false,
            last_running_scan: None,
            running_list_hovered: false,
            filter: String::new(),
            rule_preview: None,
            rehearsal_change: None,
            rehearsal_report: None,
            globe: GlobeView::default(),
            icons: IconCache::default(),
            brand_tex: None,
            app_meta: AppMetaCache::default(),
            conn_test: None,
            conn_test_rx: None,
            origin_city: GeoPoint { label: "Your PC".into(), lat_deg: 25.2, lon_deg: 55.3 },
            show_conn_details: false,
            reveal_exit_ip: false,
            last_titlebar_dark: None,
            last_focused_exit_ip: None,
            last_show_individual: false,
            last_speed_sample: None,
            live_rx_bps: 0,
            live_tx_bps: 0,
            palette_open: false,
            palette_query: String::new(),
            startup_synced: false,
            bypass_domains_input: String::new(),
            bypass_domains_loaded: false,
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
                Some("VPN server stopped responding. Your protected apps stay paused until reconnect finishes.".into()),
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
                    summary: "Add Opera GX to protected apps".into(),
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
                        name: "US (New York, NY)".into(),
                        endpoint: "203.0.113.20:51820".into(),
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
            verified_exit: if matches!(
                scenario,
                DemoScenario::Protected | DemoScenario::Rehearse | DemoScenario::MultiExit | DemoScenario::Stutter
            ) {
                Some(TraceInfo::from_coords(
                    "185.159.157.42".into(),
                    "NL".into(),
                    "Netherlands".into(),
                    Some("Amsterdam".into()),
                    Some("AMS".into()),
                    Some((52.37, 4.90)),
                ))
            } else {
                None
            },
            verified_origin: Some(TraceInfo::from_coords(
                "198.51.100.14".into(),
                "ES".into(),
                "Spain".into(),
                Some("Madrid".into()),
                Some("MAD".into()),
                Some((40.42, -3.70)),
            )),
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
                self.nav = NavSection::Tools;
                self.tools_tab = ToolsTab::Preview;
            }
            DemoScenario::Stutter => {
                self.nav = NavSection::Tools;
                self.tools_tab = ToolsTab::CallQuality;
            }
            _ => {}
        }
        self.globe.focus_on(&GeoPoint { label: "Focus".into(), lat_deg: 34.0, lon_deg: 26.0 });
    }

    fn persist_ui_prefs(&self) {
        if self.demo.is_none() {
            UiPrefs { theme_mode: self.theme_mode, accent_preset: self.accent_preset }.save_default();
        }
    }

    fn send(&mut self, req: IpcRequest) {
        if self.demo.is_some() {
            if let Some(st) = self.state.as_mut() {
                match req {
                    IpcRequest::SetApps { apps } => st.apps = apps,
                    IpcRequest::SetAutoConnect { enabled } => st.auto_connect_enabled = enabled,
                    IpcRequest::SetAvoidHomeCountry { enabled } => st.avoid_home_country = enabled,
                    IpcRequest::SetShowIndividualProcesses { enabled } => st.show_individual_processes = enabled,
                    IpcRequest::SetStartupOptions { run_on_startup, start_minimized } => {
                        st.run_on_startup = run_on_startup;
                        st.start_minimized = start_minimized;
                    }
                    IpcRequest::SetNetworkOptions { per_app_dns, bypass_lan, instant_socket_handoff } => {
                        st.per_app_dns = per_app_dns;
                        st.bypass_lan = bypass_lan;
                        st.instant_socket_handoff = instant_socket_handoff;
                    }
                    IpcRequest::SetSplitMode { mode } => st.split_mode = mode,
                    IpcRequest::SetDnsFilter { mode } => st.dns_filter_mode = mode,
                    IpcRequest::SetBypassDomains { domains } => st.bypass_domains = domains,
                    IpcRequest::SetAppPaused { path, paused } => {
                        let k = rules::normalize(&path);
                        st.paused_apps.retain(|p| rules::normalize(p) != k);
                        if paused {
                            st.paused_apps.push(path);
                        }
                    }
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
                let now = Instant::now();
                if let Some((prev_t, prev_rx, prev_tx)) = self.last_speed_sample {
                    let dt = now.saturating_duration_since(prev_t).as_secs_f64();
                    if dt >= 0.5 && state.rx_bytes >= prev_rx && state.tx_bytes >= prev_tx {
                        self.live_rx_bps = ((state.rx_bytes - prev_rx) as f64 / dt).round() as u64;
                        self.live_tx_bps = ((state.tx_bytes - prev_tx) as f64 / dt).round() as u64;
                    } else if state.rx_bytes < prev_rx {
                        self.live_rx_bps = 0;
                        self.live_tx_bps = 0;
                    }
                }
                self.last_speed_sample = Some((now, state.rx_bytes, state.tx_bytes));
                if !self.startup_synced {
                    self.startup_synced = true;
                    let _ = startup::sync_windows_startup(state.run_on_startup, state.start_minimized);
                }
                if !self.bypass_domains_loaded {
                    self.bypass_domains_loaded = true;
                    self.bypass_domains_input = state.bypass_domains.join(", ");
                }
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
                let out = std::env::temp_dir().join("riptide-support-log.json");
                match std::fs::write(&out, redacted_json) {
                    Ok(()) => {
                        self.support_notice = Some(format!(
                            "Saved private support log (no keys or IPs) to {}",
                            out.display()
                        ));
                    }
                    Err(e) => self.service_error = Some(format!("Could not save support log: {e}")),
                }
            }
            Ok(IpcResponse::Error { message, .. }) => {
                self.service_error = Some(message);
            }
            Ok(_) => {}
            Err(e) => {
                self.state = None;
                self.service_error = Some(format!(
                    "Riptide background service is not running ({e}). Start riptide-svc as administrator."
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
        if self.state.is_some() && self.nav == NavSection::Tools && self.tools_tab == ToolsTab::TrafficLog {
            self.send(IpcRequest::GetReceipts);
        }
    }

    fn scan_running_apps(&mut self) {
        if self.demo.is_some() {
            let demo_entries = [
                ("Brave", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
                ("Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                ("Firefox", r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                ("Minecraft", r"C:\XboxGames\Minecraft Launcher\Content\Minecraft.exe"),
                ("OBS Studio", r"C:\Program Files\obs-studio\bin\64bit\obs64.exe"),
                ("Spotify", r"C:\Program Files\Spotify\Spotify.exe"),
                ("Steam", r"C:\Program Files (x86)\Steam\steam.exe"),
                ("Telegram", r"C:\Program Files\Telegram Desktop\Telegram.exe"),
                ("Valorant", r"C:\Riot Games\VALORANT\live\VALORANT.exe"),
                ("VLC", r"C:\Program Files\VideoLAN\VLC\vlc.exe"),
                ("VS Code", r"C:\Program Files\Microsoft VS Code\Code.exe"),
            ];
            let groups: Vec<AppGroup> = demo_entries
                .into_iter()
                .map(|(name, raw_path)| {
                    let path = PathBuf::from(raw_path);
                    let rk = rules::normalize(&path);
                    AppGroup {
                        group_key: name.to_ascii_lowercase(),
                        display_name: name.to_string(),
                        primary_path: path.clone(),
                        paths: vec![path],
                        rule_keys: vec![rk],
                    }
                })
                .collect();
            let now = Instant::now();
            self.running.update(groups, self.running_list_hovered, now);
            self.last_running_scan = Some(now);
            return;
        }
        use sysinfo::{ProcessesToUpdate, System};
        let show_individual = self
            .state
            .as_ref()
            .is_some_and(|s| s.show_individual_processes);
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut raw_paths: Vec<PathBuf> = Vec::new();
        let mut seen = HashSet::new();
        for p in sys.processes().values() {
            let Some(exe) = p.exe() else { continue };
            let path = exe.to_path_buf();
            let name = p.name().to_string_lossy().into_owned();
            let key = rules::normalize(&path);
            // Always exclude Riptide's own processes so users cannot accidentally loop the tunnel.
            if name.to_ascii_lowercase().starts_with("riptide-") {
                continue;
            }
            if (!show_individual && apps::is_background_noise(&key, &name)) || !seen.insert(key) {
                continue;
            }
            raw_paths.push(path);
        }
        let groups = self.app_meta.list_paths(&raw_paths, show_individual);
        let now = Instant::now();
        self.running.update(groups, self.running_list_hovered, now);
        self.last_running_scan = Some(now);
    }

    fn active_location(&self, st: &ServiceState) -> ExitLocation {
        globe::resolve_exit_location_verified(
            st.verified_exit.as_ref(),
            st.endpoint.as_deref(),
            st.use_own_config,
            st.config_name.as_deref(),
        )
    }

    fn effective_origin(&self, st: &ServiceState) -> GeoPoint {
        if let Some(orig) = &st.verified_origin
            && let Some((lat_deg, lon_deg)) = orig.coords()
        {
            let label = match &orig.city {
                Some(c) => format!("Your PC ({c})"),
                None => "Your PC".into(),
            };
            return GeoPoint { label, lat_deg, lon_deg };
        }
        self.origin_city.clone()
    }

    fn routes_for_globe(&self, st: &ServiceState) -> Vec<RouteArc> {
        let origin = self.effective_origin(st);
        if !st.exits.is_empty() {
            return st
                .exits
                .iter()
                .map(|ex| RouteArc {
                    origin: Some(origin.clone()),
                    exit: globe::resolve_exit_location(Some(&ex.endpoint), true, Some(&ex.name)).to_geo_point(),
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
                    origin: Some(origin),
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
        self.nav = NavSection::Tools;
        self.tools_tab = ToolsTab::Preview;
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

    fn start_live_ip_check(&mut self) {
        if self.conn_test_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.conn_test_rx = Some(rx);
        let _ = std::thread::Builder::new().name("ip-check".into()).spawn(move || {
            let res = geo::fetch_cloudflare_trace(Duration::from_secs(5)).map_err(|e| format!("{e:#}"));
            let _ = tx.send(res);
        });
    }

    fn poll_live_ip_check(&mut self) {
        let Some(rx) = &self.conn_test_rx else { return };
        match rx.try_recv() {
            Ok(Ok(direct)) => {
                self.conn_test_rx = None;
                let normal_ip = direct.ip.clone();
                let normal_place = direct.display_place();
                let (vpn_ip, vpn_place, dns_status, is_ok, verdict) = if let Some(st) = &self.state {
                    let loc = self.active_location(st);
                    let connected = st.tray_visual() == TrayVisualState::Protected;
                    let dns_txt = if st.tunnel_dns {
                        "Website lookups (DNS) are protected through the VPN".into()
                    } else {
                        "Website lookups (DNS) use your normal internet (optional toggle in Settings)".into()
                    };
                    if let Some(ex) = &st.verified_exit
                        && connected
                    {
                        let differs = ex.ip != normal_ip;
                        let v = if differs {
                            format!(
                                "PASS: Split tunnel verified. Protected apps exit in {} ({}) while normal apps stay on {} ({}).",
                                ex.display_place(),
                                ex.ip,
                                normal_place,
                                normal_ip
                            )
                        } else {
                            format!(
                                "Warning: VPN IP matches your normal IP ({normal_ip}). Try reconnecting or picking another server."
                            )
                        };
                        (ex.ip.clone(), ex.display_place(), dns_txt, differs, v)
                    } else if connected {
                        (
                            st.endpoint.clone().unwrap_or_else(|| "Verifying...".into()),
                            loc.display_title(),
                            dns_txt,
                            true,
                            format!(
                                "Connected to {}. Normal internet IP is {normal_ip} ({normal_place}). Re-check in 2 seconds for exact VPN exit IP.",
                                loc.display_title()
                            ),
                        )
                    } else {
                        (
                            "Not connected".into(),
                            "Disconnected".into(),
                            dns_txt,
                            false,
                            format!("Normal internet IP is {normal_ip} ({normal_place}). Click Quick Connect on Home to protect your apps."),
                        )
                    }
                } else {
                    (
                        "Service offline".into(),
                        "Unavailable".into(),
                        "Unknown".into(),
                        false,
                        format!("Normal internet IP is {normal_ip} ({normal_place}), but the Riptide service is not running."),
                    )
                };
                self.conn_test = Some(ConnectionTestResult {
                    verdict,
                    is_ok,
                    normal_ip,
                    normal_place,
                    vpn_ip,
                    vpn_place,
                    dns_status,
                    is_demo_sample: false,
                });
            }
            Ok(Err(err)) => {
                self.conn_test_rx = None;
                self.conn_test = Some(ConnectionTestResult {
                    verdict: format!("Could not check your IP right now: {err}"),
                    is_ok: false,
                    normal_ip: "Unavailable".into(),
                    normal_place: "Check internet connection".into(),
                    vpn_ip: "Unchecked".into(),
                    vpn_place: "Unchecked".into(),
                    dns_status: "Unchecked".into(),
                    is_demo_sample: false,
                });
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => {
                self.conn_test_rx = None;
            }
        }
    }

    fn load_demo_connection_sample(&mut self) {
        self.conn_test = Some(ConnectionTestResult {
            verdict: "PASS: Split tunnel verified (preview sample). Protected apps exit in Amsterdam while normal apps stay direct.".into(),
            is_ok: true,
            normal_ip: "198.51.100.14".into(),
            normal_place: "Dubai, United Arab Emirates (DXB)".into(),
            vpn_ip: "185.159.157.42".into(),
            vpn_place: "Amsterdam, Netherlands (AMS)".into(),
            dns_status: "Website lookups (DNS) are protected through the VPN".into(),
            is_demo_sample: true,
        });
    }

    fn start_background_service(&mut self) {
        let Some(svc_exe) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("riptide-svc.exe")))
            .filter(|p| p.is_file())
        else {
            self.service_error = Some("Could not locate riptide-svc.exe next to riptide-ui.exe.".into());
            return;
        };
        launch_elevated_service_install(&svc_exe);
        self.quick_hint = Some("Requested administrator approval to start Riptide service. Click Retry in a second.".into());
    }

    fn apply_startup_options(&mut self, run_on_startup: bool, start_minimized: bool) {
        if self.demo.is_none()
            && let Err(e) = startup::sync_windows_startup(run_on_startup, start_minimized)
        {
            self.service_error = Some(e);
        }
        self.send(IpcRequest::SetStartupOptions { run_on_startup, start_minimized });
    }

    fn saved_pins_for_globe(&self, st: &ServiceState) -> Vec<SavedServerPin> {
        st.saved_profiles
            .iter()
            .filter_map(|p| {
                let loc = globe::resolve_exit_location(None, true, Some(&p.name));
                let (lat_deg, lon_deg) = loc.coords?;
                Some(SavedServerPin {
                    profile_name: p.name.clone(),
                    label: format!("{} ({})", p.country_name, p.country_code),
                    lat_deg,
                    lon_deg,
                    active: p.active,
                })
            })
            .collect()
    }

    fn import_conf_pack_dialog(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("WireGuard configs", &["conf"])
            .pick_files()
        {
            let mut pack = Vec::new();
            for p in files.into_iter().take(32) {
                if let Ok(text) = std::fs::read_to_string(&p)
                    && text.len() <= MAX_CONFIG_TEXT_BYTES
                    && riptide_core::config::WgConfig::parse(&text).is_ok()
                {
                    pack.push((raw_file_name(&p), text));
                }
            }
            if pack.is_empty() {
                self.service_error = Some("No valid WireGuard .conf files selected.".into());
            } else {
                let count = pack.len();
                self.send(IpcRequest::ImportProfilePack { profiles: pack });
                self.support_notice = Some(format!("Imported {count} WireGuard server profile(s) into your encrypted vault."));
            }
        }
    }

    fn import_conf_dialog(&mut self, st: &ServiceState) {
        if let Some(p) = rfd::FileDialog::new().add_filter("WireGuard config", &["conf"]).pick_file() {
            match std::fs::read_to_string(&p) {
                Ok(text) if text.len() <= MAX_CONFIG_TEXT_BYTES => {
                    match riptide_core::config::WgConfig::parse(&text) {
                        Ok(_) => self.send(IpcRequest::SetConfig {
                            use_own_config: true,
                            config_name: Some(raw_file_name(&p)),
                            config_text: Some(text),
                            tunnel_dns: st.tunnel_dns,
                            warp_tos_accepted: true,
                        }),
                        Err(e) => self.service_error = Some(format!("Invalid .conf file: {e:#}")),
                    }
                }
                Ok(_) => self.service_error = Some("WireGuard .conf file is too large (max 16 KB).".into()),
                Err(e) => self.service_error = Some(format!("Could not read .conf file: {e}")),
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

fn draw_app_icon(ui: &mut egui::Ui, icons: &mut IconCache, path: &Path, label: &str, pal: Palette) {
    if let Some(tex) = icons.get(ui.ctx(), path) {
        ui.image((tex.id(), Vec2::splat(20.0)));
    } else {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(5), pal.elevated);
        let initial = label.chars().next().unwrap_or('A').to_ascii_uppercase().to_string();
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

fn raw_file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

fn plain_outcome_label(o: RouteOutcome) -> &'static str {
    match o {
        RouteOutcome::Tunnel => "Uses VPN",
        RouteOutcome::Direct => "Normal Internet",
        RouteOutcome::BlockedIpv6 => "IPv6 Blocked (Safe)",
        RouteOutcome::Unknown => "Not sure yet",
    }
}

fn group_tooltip(name: &str, paths: &[PathBuf]) -> String {
    if paths.len() <= 1 {
        return paths.first().map(|p| p.display().to_string()).unwrap_or_else(|| name.to_string());
    }
    let names: Vec<String> = paths.iter().take(4).map(|p| raw_file_name(p)).collect();
    if paths.len() > 4 {
        format!("{name} (covers {} processes: {}, ...)", paths.len(), names.join(", "))
    } else {
        format!("{name} (covers {} processes: {})", paths.len(), names.join(", "))
    }
}

fn mask_ip(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.***.***", parts[0], parts[1])
    } else if ip.len() > 8 {
        format!("{}...", &ip[..8])
    } else {
        ip.to_string()
    }
}

fn launch_elevated_service_install(svc_exe: &Path) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    let to_w = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };
    let verb = to_w("runas");
    let file: Vec<u16> = svc_exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let params = to_w("--install");
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            0, // SW_HIDE
        );
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        theme::apply_theme(&ctx, self.theme_mode, self.accent_preset);
        let pal = theme::palette_with_accent(self.theme_mode, self.accent_preset);

        let want_dark_bar = self.theme_mode != ThemeMode::Light;
        if self.last_titlebar_dark != Some(want_dark_bar) {
            crate::sync_native_titlebar_theme(want_dark_bar);
            self.last_titlebar_dark = Some(want_dark_bar);
        }

        // Smoothly fly globe midpoint once whenever a newly verified exit location arrives.
        if let Some(st) = &self.state
            && let Some(ex) = &st.verified_exit
            && self.last_focused_exit_ip.as_deref() != Some(ex.ip.as_str())
        {
            self.last_focused_exit_ip = Some(ex.ip.clone());
            if let Some((elat, elon)) = ex.coords() {
                let orig = self.effective_origin(st);
                let mid = GeoPoint {
                    label: "Mid".into(),
                    lat_deg: (orig.lat_deg + elat) * 0.5,
                    lon_deg: (orig.lon_deg + elon) * 0.5,
                };
                if self.demo.is_some() {
                    self.globe.focus_on(&mid);
                } else {
                    self.globe.fly_to(&mid);
                }
            }
        }

        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
            self.palette_open = !self.palette_open;
            self.palette_query.clear();
        }
        if self.palette_open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.palette_open = false;
        }

        self.poll_live_ip_check();

        // Immediately refresh running/installed lists whenever grouping mode toggles.
        let cur_show_ind = self.state.as_ref().is_some_and(|s| s.show_individual_processes);
        if cur_show_ind != self.last_show_individual {
            self.last_show_individual = cur_show_ind;
            self.running = StableRunningList::default();
            self.installed_scanned = false;
            self.scan_running_apps();
        }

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

        // Drag-and-drop .exe onto window adds app cleanly (hot-swaps with zero reconnect).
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
                    let (mark, resp) = ui.allocate_exact_size(Vec2::splat(38.0), egui::Sense::hover());
                    let p = ui.painter();
                    let tex = self.brand_tex.get_or_insert_with(|| {
                        let img = egui::ColorImage::from_rgba_unmultiplied([64, 64], RIPTIDE_ICON_64_RGBA);
                        ui.ctx().load_texture("riptide_brand_logo", img, egui::TextureOptions::LINEAR)
                    });
                    p.image(
                        tex.id(),
                        mark,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        egui::Color32::WHITE,
                    );
                    let ring_col = match self.state.as_ref().map(|s| s.tray_visual()) {
                        Some(TrayVisualState::Protected) => Some(pal.protected),
                        Some(TrayVisualState::Connecting) => Some(pal.warning),
                        Some(TrayVisualState::Blocked | TrayVisualState::Degraded) => Some(pal.blocked),
                        _ => None,
                    };
                    if let Some(rc) = ring_col {
                        p.rect_stroke(
                            mark.expand(1.5),
                            CornerRadius::same(10),
                            Stroke::new(1.75, rc),
                            egui::StrokeKind::Outside,
                        );
                    }
                    resp.on_hover_text("Riptide");

                    ui.add_space(18.0);
                    if widgets::nav_rail_button(ui, NavIcon::Shield, "Home & Globe", self.nav == NavSection::Home, pal).clicked() {
                        self.nav = NavSection::Home;
                    }
                    ui.add_space(6.0);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Activity,
                        "Tools & Connection Status",
                        self.nav == NavSection::Tools,
                        pal,
                    )
                    .clicked()
                    {
                        self.nav = NavSection::Tools;
                        if self.tools_tab == ToolsTab::TrafficLog {
                            self.send(IpcRequest::GetReceipts);
                        }
                    }
                    ui.add_space(6.0);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Sliders,
                        "Settings",
                        self.nav == NavSection::Settings,
                        pal,
                    )
                    .clicked()
                    {
                        self.nav = NavSection::Settings;
                    }

                    let rem = (ui.available_height() - 46.0).max(12.0);
                    ui.add_space(rem);
                    if widgets::nav_rail_button(
                        ui,
                        NavIcon::Theme,
                        &format!("Switch color theme (current: {})", self.theme_mode.label()),
                        false,
                        pal,
                    )
                    .clicked()
                    {
                        self.theme_mode = self.theme_mode.next();
                        self.persist_ui_prefs();
                    }
                });
            });

        // ---------------- 2. Grouped Apps Sidebar (280px on Home)
        if self.nav == NavSection::Home {
            let rail_width = (ui.available_width() * 0.33).clamp(224.0, 288.0);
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
                    let Some(st) = self.state.clone() else {
                        ui.label(RichText::new("Protected apps").size(14.0).strong().color(pal.text_primary));
                        ui.add_space(8.0);
                        ui.label(RichText::new("Waiting for Riptide service...").color(pal.text_secondary));
                        return;
                    };

                    let protected_groups = self.app_meta.list_paths(&st.apps, st.show_individual_processes);
                    let list_heading = if st.split_mode == SplitMode::Exclude {
                        "Excluded apps"
                    } else {
                        "Protected apps"
                    };

                    ui.horizontal(|ui| {
                        ui.label(RichText::new(list_heading).size(14.0).strong().color(pal.text_primary));
                        ui.label(
                            RichText::new(format!("{}", protected_groups.len()))
                                .small()
                                .color(pal.text_secondary),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mode_lbl = if st.split_mode == SplitMode::Include { "Include" } else { "Exclude" };
                            let mode_tip = if st.split_mode == SplitMode::Include {
                                "Include mode: protect ONLY listed apps. Click to switch to Exclude mode (protect everything except listed games/apps)."
                            } else {
                                "Exclude mode: protect EVERY app EXCEPT listed games/apps. Click to switch back to Include mode."
                            };
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(mode_lbl).small().strong().color(pal.accent_text))
                                        .fill(pal.elevated)
                                        .stroke(Stroke::new(1.0, pal.hairline))
                                        .corner_radius(CornerRadius::same(6)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(mode_tip)
                                .clicked()
                            {
                                let next = if st.split_mode == SplitMode::Include {
                                    SplitMode::Exclude
                                } else {
                                    SplitMode::Include
                                };
                                self.send(IpcRequest::SetSplitMode { mode: next });
                            }
                        });
                    });
                    ui.add_space(8.0);
                    widgets::search_input(ui, &mut self.filter, focus_search, pal);
                    ui.add_space(10.0);

                    let mut apps = st.apps.clone();
                    let mut apps_changed = false;
                    let active_names: HashSet<String> = match &st.enforcement {
                        EnforcementState::Capturing { active_apps } => {
                            active_apps.iter().map(|s| s.to_ascii_lowercase()).collect()
                        }
                        _ => HashSet::new(),
                    };
                    let paused_keys: HashSet<String> = st.paused_apps.iter().map(|p| rules::normalize(p)).collect();

                    if protected_groups.is_empty() {
                        egui::Frame::new()
                            .fill(pal.surface)
                            .stroke(Stroke::new(1.0, pal.hairline))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                let empty_txt = if st.split_mode == SplitMode::Exclude {
                                    "All user apps are protected. Add a game or app below to leave it on your normal internet."
                                } else {
                                    "Add an app below to protect it. Other apps stay on your normal internet."
                                };
                                ui.label(RichText::new(empty_txt).small().color(pal.text_secondary));
                            });
                    } else {
                        let mut remove_keys: Option<HashSet<String>> = None;
                        let mut toggle_pause: Option<(Vec<PathBuf>, bool)> = None;
                        let mut cycle_exit: Option<(Vec<PathBuf>, Option<String>)> = None;
                        let f = self.filter.to_ascii_lowercase();
                        egui::ScrollArea::vertical().id_salt("protected_list").max_height(190.0).show(ui, |ui| {
                            for grp in &protected_groups {
                                if !f.is_empty() && !grp.display_name.to_ascii_lowercase().contains(&f) {
                                    continue;
                                }
                                let is_running = grp
                                    .paths
                                    .iter()
                                    .any(|p| active_names.contains(&raw_file_name(p).to_ascii_lowercase()));
                                let is_paused = grp.rule_keys.iter().all(|k| paused_keys.contains(k));
                                let app_total_bytes: u64 = grp
                                    .paths
                                    .iter()
                                    .map(|p| {
                                        let exe_l = raw_file_name(p).to_ascii_lowercase();
                                        st.app_traffic
                                            .iter()
                                            .filter(|t| t.app_name.eq_ignore_ascii_case(&exe_l))
                                            .map(|t| t.tx_bytes + t.rx_bytes)
                                            .sum::<u64>()
                                    })
                                    .sum();
                                let pinned_exit = grp
                                    .rule_keys
                                    .iter()
                                    .find_map(|k| st.app_exits.get(k))
                                    .cloned();
                                egui::Frame::new()
                                    .fill(pal.surface)
                                    .stroke(Stroke::new(1.0, if is_paused { pal.warning } else { pal.hairline }))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            draw_app_icon(ui, &mut self.icons, &grp.primary_path, &grp.display_name, pal);
                                            let has_multi = st.saved_profiles.len() >= 2 && st.split_mode == SplitMode::Include;
                                            let ctrl_w = if has_multi { 86.0 } else { 54.0 };
                                            let info_w = (ui.available_width() - ctrl_w - 6.0).max(48.0);
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(info_w, 30.0),
                                                egui::Layout::top_down(egui::Align::LEFT),
                                                |ui| {
                                                    ui.set_min_width(info_w);
                                                    ui.set_max_width(info_w);
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&grp.display_name)
                                                                .size(13.0)
                                                                .strong()
                                                                .color(if is_paused { pal.text_secondary } else { pal.text_primary }),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(group_tooltip(&grp.display_name, &grp.paths));
                                                    let (st_txt, st_col) = if is_paused {
                                                        ("Paused".to_string(), pal.warning)
                                                    } else if st.split_mode == SplitMode::Exclude {
                                                        ("Direct (excluded)".to_string(), pal.text_secondary)
                                                    } else if is_running && st.tray_visual() == TrayVisualState::Protected {
                                                        if app_total_bytes > 0 {
                                                            (format!("Protected | {}", human(app_total_bytes)), pal.protected)
                                                        } else {
                                                            ("Protected".to_string(), pal.protected)
                                                        }
                                                    } else if is_running {
                                                        ("Running".to_string(), pal.accent_text)
                                                    } else {
                                                        ("Ready".to_string(), pal.text_secondary)
                                                    };
                                                    ui.add(egui::Label::new(RichText::new(st_txt).small().color(st_col)).truncate());
                                                },
                                            );
                                            if has_multi {
                                                let code = pinned_exit
                                                    .as_deref()
                                                    .and_then(|n| geo::infer_country_from_profile_name(n).map(|(c, _)| c))
                                                    .unwrap_or("DEF");
                                                if ui
                                                    .add(
                                                        egui::Button::new(RichText::new(code).monospace().small().color(pal.accent_text))
                                                            .fill(pal.elevated)
                                                            .corner_radius(CornerRadius::same(5)),
                                                    )
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .on_hover_text("Click to cycle this app's dedicated VPN country")
                                                    .clicked()
                                                {
                                                    let next = match pinned_exit.as_deref() {
                                                        None => st.saved_profiles.first().map(|p| p.name.clone()),
                                                        Some(cur) => {
                                                            let pos = st.saved_profiles.iter().position(|p| p.name.eq_ignore_ascii_case(cur));
                                                            pos.and_then(|i| st.saved_profiles.get(i + 1)).map(|p| p.name.clone())
                                                        }
                                                    };
                                                    cycle_exit = Some((grp.paths.clone(), next));
                                                }
                                            }
                                            let pause_lbl = if is_paused { ">" } else { "||" };
                                            let pause_tip = if is_paused {
                                                format!("Resume VPN for {}", grp.display_name)
                                            } else {
                                                format!("Pause VPN for {} without removing it", grp.display_name)
                                            };
                                            if ui
                                                .add(
                                                    egui::Button::new(RichText::new(pause_lbl).small().color(pal.text_secondary))
                                                        .fill(pal.elevated)
                                                        .corner_radius(CornerRadius::same(5))
                                                        .min_size(Vec2::new(22.0, 22.0)),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text(pause_tip)
                                                .clicked()
                                            {
                                                toggle_pause = Some((grp.paths.clone(), !is_paused));
                                            }
                                            if widgets::icon_close_button(ui, &format!("Remove {}", grp.display_name), pal).clicked() {
                                                remove_keys = Some(grp.rule_keys.iter().cloned().collect());
                                            }
                                        });
                                    });
                                ui.add_space(5.0);
                            }
                        });
                        if let Some((paths, paused)) = toggle_pause {
                            for p in paths {
                                self.send(IpcRequest::SetAppPaused { path: p, paused });
                            }
                        }
                        if let Some((paths, next_exit)) = cycle_exit {
                            for p in paths {
                                self.send(IpcRequest::SetAppExit { path: p, profile_name: next_exit.clone() });
                            }
                        }
                        if let Some(rm) = remove_keys {
                            apps.retain(|p| !rm.contains(&rules::normalize(p)));
                            apps_changed = true;
                        }
                    }

                    ui.add_space(6.0);
                    if widgets::secondary_button(ui, "Add an app from disk...", pal).clicked()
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
                        let tab_btn = |ui: &mut egui::Ui, lbl: &str, active: bool| -> bool {
                            ui.add(
                                egui::Button::new(
                                    RichText::new(lbl)
                                        .size(12.5)
                                        .strong()
                                        .color(if active { pal.text_primary } else { pal.text_secondary }),
                                )
                                .fill(if active { pal.elevated } else { egui::Color32::TRANSPARENT })
                                .stroke(Stroke::new(1.0, if active { pal.hairline } else { egui::Color32::TRANSPARENT }))
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        };
                        if tab_btn(ui, "Running", self.picker_mode == PickerMode::Running) {
                            self.picker_mode = PickerMode::Running;
                        }
                        if tab_btn(ui, "Installed", self.picker_mode == PickerMode::Installed) {
                            self.picker_mode = PickerMode::Installed;
                            if !self.installed_scanned {
                                self.installed_apps = self.app_meta.discover_installed_apps(st.show_individual_processes);
                                self.installed_scanned = true;
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let hint = match self.picker_mode {
                                PickerMode::Running if self.running_list_hovered => "Paused",
                                PickerMode::Running => "Live",
                                PickerMode::Installed => "Scan",
                            };
                            ui.label(RichText::new(hint).small().color(pal.text_secondary));
                        });
                    });
                    ui.add_space(6.0);

                    let f = self.filter.to_ascii_lowercase();
                    let chosen: HashSet<String> = apps.iter().map(|p| rules::normalize(p)).collect();
                    let scroll_out = egui::ScrollArea::vertical().id_salt("running_picker").show(ui, |ui| {
                        let mut visible_count = 0usize;
                        if self.picker_mode == PickerMode::Running {
                            for r in self.running.items() {
                                if r.rule_keys.iter().all(|k| chosen.contains(k)) {
                                    continue;
                                }
                                if !f.is_empty() && !r.name.to_ascii_lowercase().contains(&f) {
                                    continue;
                                }
                                visible_count += 1;
                                ui.horizontal(|ui| {
                                    draw_app_icon(ui, &mut self.icons, &r.primary_path, &r.name, pal);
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
                                                .on_hover_text(group_tooltip(&r.name, &r.paths));
                                        },
                                    );
                                    if widgets::add_chip_button(ui, pal).clicked() {
                                        for p in &r.paths {
                                            let k = rules::normalize(p);
                                            if !apps.iter().any(|x| rules::normalize(x) == k) {
                                                apps.push(p.clone());
                                                apps_changed = true;
                                            }
                                        }
                                    }
                                });
                                ui.add_space(3.0);
                            }
                            if visible_count == 0 {
                                ui.label(RichText::new("No matching apps running.").small().color(pal.text_secondary));
                            }
                        } else {
                            for g in &self.installed_apps {
                                if g.rule_keys.iter().all(|k| chosen.contains(k)) {
                                    continue;
                                }
                                if !f.is_empty() && !g.display_name.to_ascii_lowercase().contains(&f) {
                                    continue;
                                }
                                visible_count += 1;
                                ui.horizontal(|ui| {
                                    draw_app_icon(ui, &mut self.icons, &g.primary_path, &g.display_name, pal);
                                    let add_w = 56.0;
                                    let name_w = (ui.available_width() - add_w - 8.0).max(52.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(name_w, 24.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.set_min_width(name_w);
                                            ui.set_max_width(name_w);
                                            ui.add(egui::Label::new(RichText::new(&g.display_name).size(12.5).color(pal.text_primary)).truncate())
                                                .on_hover_text(group_tooltip(&g.display_name, &g.paths));
                                        },
                                    );
                                    if widgets::add_chip_button(ui, pal).clicked() {
                                        for p in &g.paths {
                                            let k = rules::normalize(p);
                                            if !apps.iter().any(|x| rules::normalize(x) == k) {
                                                apps.push(p.clone());
                                                apps_changed = true;
                                            }
                                        }
                                    }
                                });
                                ui.add_space(3.0);
                            }
                            if visible_count == 0 {
                                ui.label(RichText::new("No additional installed apps found. Use 'Add an app from disk...' above.").small().color(pal.text_secondary));
                            }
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
                NavSection::Tools => self.show_tools_view(ui, pal),
                NavSection::Settings => self.show_settings_view(ui, pal),
            });

        // ---------------- 4. Quick Command Palette (Ctrl+K)
        if self.palette_open {
            self.show_command_palette(&ctx, pal);
        }
    }
}

impl App {
    /// Zero-scroll Proton-inspired Home stage:
    /// Hero Country + Quick Connect bar -> Full-height Natural Earth Globe -> Bottom dock.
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
                        if widgets::secondary_button(ui, "Start Background Service", pal).clicked() {
                            self.start_background_service();
                        }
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
                                "Test change active ({}s left): {}",
                                trial.remaining_secs, trial.summary
                            ))
                            .strong()
                            .color(pal.warning),
                        );
                        if widgets::secondary_button(ui, "Undo now", pal).clicked() {
                            self.send(IpcRequest::UndoTrial);
                        }
                        if widgets::secondary_button(ui, "Keep change", pal).clicked() {
                            self.send(IpcRequest::CommitTrial);
                        }
                    });
                });
            ui.add_space(10.0);
        }

        // ---- Hero Connection Bar (Country Badge + Status + Quick Connect CTA)
        let v = st.tray_visual();
        let vc = status_color(v, pal);
        let loc = self.active_location(&st);
        let grouped_app_count = self.app_meta.list_paths(&st.apps, st.show_individual_processes).len();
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
                    if let Some(ex) = &st.verified_exit {
                        ex.display_place()
                    } else {
                        loc.display_title()
                    }
                } else if v == TrayVisualState::Armed {
                    format!(
                        "Ready · {}",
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
                let app_word = if grouped_app_count == 1 { "app" } else { "apps" };
                let subline = if is_active_tunnel {
                    let traffic = if self.live_rx_bps >= 1024 || self.live_tx_bps >= 1024 {
                        format!("{}/s down  ·  {}/s up", human(self.live_rx_bps), human(self.live_tx_bps))
                    } else {
                        format!("Down {}  ·  Up {}", human(st.rx_bytes), human(st.tx_bytes))
                    };
                    format!(
                        "{}{}  ·  {}  ·  {} {}",
                        status_word(v),
                        rtt_part,
                        traffic,
                        grouped_app_count,
                        app_word,
                    )
                } else if grouped_app_count == 0 {
                    "Pick an app on the left, then click Quick Connect.".into()
                } else {
                    format!("{}  ·  {} {} selected", status_word(v), grouped_app_count, app_word)
                };

                ui.horizontal(|ui| {
                    let left_max = if hero_wide { (ui.available_width() - 186.0).max(200.0) } else { ui.available_width() };
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_max, 46.0),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_max_width(left_max);
                            ui.horizontal(|ui| {
                                egui::Frame::new()
                                    .fill(badge_bg)
                                    .stroke(Stroke::new(1.0, if v == TrayVisualState::Protected { pal.protected } else { pal.hairline }))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(egui::Margin::symmetric(8, 3))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(badge_code).monospace().size(12.5).strong().color(badge_fg));
                                    });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&headline).size(18.0).strong().color(pal.text_primary),
                                    )
                                    .truncate(),
                                );
                                if is_active_tunnel {
                                    let det_lbl = if self.show_conn_details { "Hide" } else { "Details" };
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new(det_lbl).small().color(pal.accent_text))
                                                .fill(pal.elevated)
                                                .stroke(Stroke::new(1.0, pal.hairline))
                                                .corner_radius(CornerRadius::same(6)),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        self.show_conn_details = !self.show_conn_details;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&subline).size(12.5).color(if is_active_tunnel { vc } else { pal.text_secondary }),
                                )
                                .truncate(),
                            );
                        },
                    );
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

                if is_active_tunnel && self.show_conn_details {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    let orig_pt = self.effective_origin(&st);
                    let dist_txt = loc
                        .coords
                        .map(|ec| format!("{} km", geo::haversine_km((orig_pt.lat_deg, orig_pt.lon_deg), ec)))
                        .unwrap_or_else(|| "Unknown".into());
                    egui::Grid::new("conn_details_grid")
                        .num_columns(2)
                        .spacing([18.0, 4.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Exact location").small().color(pal.text_secondary));
                            ui.label(RichText::new(&headline).small().strong().color(pal.text_primary));
                            ui.end_row();

                            if let Some(ex) = &st.verified_exit {
                                ui.label(RichText::new("VPN public IP").small().color(pal.text_secondary));
                                ui.horizontal(|ui| {
                                    let shown = if self.reveal_exit_ip { ex.ip.clone() } else { mask_ip(&ex.ip) };
                                    ui.label(RichText::new(&shown).monospace().small().color(pal.protected));
                                    let eye = if self.reveal_exit_ip { "Hide" } else { "Show" };
                                    if ui.small_button(eye).clicked() {
                                        self.reveal_exit_ip = !self.reveal_exit_ip;
                                    }
                                    if ui.small_button("Copy").clicked() {
                                        ui.ctx().copy_text(ex.ip.clone());
                                    }
                                });
                                ui.end_row();
                            }

                            if let Some(orig) = &st.verified_origin {
                                ui.label(RichText::new("Your normal region").small().color(pal.text_secondary));
                                ui.label(RichText::new(orig.display_place()).small().color(pal.text_primary));
                                ui.end_row();
                            }

                            ui.label(RichText::new("Distance to server").small().color(pal.text_secondary));
                            ui.label(RichText::new(dist_txt).small().color(pal.text_primary));
                            ui.end_row();

                            if let Some(ep) = &st.endpoint {
                                ui.label(RichText::new("Server address").small().color(pal.text_secondary));
                                ui.label(RichText::new(ep).monospace().small().color(pal.text_secondary));
                                ui.end_row();
                            }
                            if let Some(tip) = &st.tunnel_ip {
                                ui.label(RichText::new("Internal tunnel IP").small().color(pal.text_secondary));
                                ui.label(RichText::new(tip).monospace().small().color(pal.text_secondary));
                                ui.end_row();
                            }
                        });
                }

                if let Some(hint) = &self.quick_hint {
                    ui.add_space(6.0);
                    ui.label(RichText::new(hint).small().color(pal.warning));
                }
                if let Some(conflict) = &st.home_country_conflict {
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(pal.elevated)
                        .stroke(Stroke::new(1.0, pal.warning))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(conflict).small().color(pal.warning));
                                if widgets::secondary_button(ui, "Import another country .conf...", pal).clicked() {
                                    self.import_conf_dialog(&st);
                                }
                            });
                        });
                }
                if let Some(err) = &st.last_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).small().color(pal.blocked));
                }
            });

        ui.add_space(12.0);

        // ---- Full-Height Scroll-Isolated Natural Earth Globe
        let dock_wide = ui.available_width() >= if st.avoid_home_country { 660.0 } else { 530.0 };
        let dock_reserved_h = if dock_wide { 74.0 } else { 112.0 };
        let globe_h = (ui.available_height() - dock_reserved_h).max(200.0);
        let routes = self.routes_for_globe(&st);
        let saved_pins = self.saved_pins_for_globe(&st);
        let (clicked_arc, clicked_pin) = self.globe.show_with_pins(ui, pal, &routes, &saved_pins, globe_h);
        if let Some(prof_name) = clicked_pin {
            self.send(IpcRequest::SelectSavedProfile { name: prof_name });
        } else if clicked_arc.is_some() {
            self.nav = NavSection::Tools;
            self.tools_tab = ToolsTab::CallQuality;
        }

        ui.add_space(12.0);

        // ---- Sleek Bottom Quick-Control Dock
        egui::Frame::new()
            .fill(pal.surface)
            .stroke(Stroke::new(1.0, pal.hairline))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let mut ac = st.auto_connect_enabled;
                    if widgets::toggle_switch(ui, &mut ac, pal).clicked() {
                        self.send(IpcRequest::SetAutoConnect { enabled: ac });
                    }
                    ui.label(RichText::new("Auto-Connect").size(13.0).color(pal.text_primary))
                        .on_hover_text("Automatically connects whenever one of your protected apps opens. Stays saved across restarts.");

                    ui.add_space(10.0);

                    let right_lbl = match &st.config_name {
                        Some(n) if st.use_own_config => n.as_str(),
                        _ => "Custom .conf",
                    };
                    if let Some(picked_own) = widgets::segmented_two_way(
                        ui,
                        "Free WARP",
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

                    // Show "Avoid my country" on Home only after the user enables it in Settings.
                    if st.avoid_home_country {
                        ui.add_space(10.0);
                        let home_label = st
                            .verified_origin
                            .as_ref()
                            .map(|o| format!("{} ({})", o.country_name, o.country_code))
                            .unwrap_or_else(|| "your home country".into());
                        let avoid_tip = format!(
                            "Skip VPN servers located in {home_label}. Automatically switches to a saved foreign .conf server or alerts you if Free WARP routes locally."
                        );
                        let mut avoid = st.avoid_home_country;
                        if widgets::toggle_switch(ui, &mut avoid, pal).clicked() {
                            self.send(IpcRequest::SetAvoidHomeCountry { enabled: avoid });
                        }
                        ui.label(RichText::new("Avoid my country").size(13.0).color(pal.text_primary))
                            .on_hover_text(avoid_tip);
                    }

                    let dns_tip = "Sends website address lookups (DNS) from your protected apps through the VPN so your internet provider cannot see which sites you visit. Instant toggle, no reconnect or admin prompt needed.";
                    if dock_wide && !st.avoid_home_country {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new("Protect DNS").size(13.0).color(pal.text_secondary))
                                .on_hover_text(dns_tip);
                            let mut dns = st.per_app_dns;
                            if widgets::toggle_switch(ui, &mut dns, pal).clicked() {
                                self.send(IpcRequest::SetNetworkOptions {
                                    per_app_dns: dns,
                                    bypass_lan: st.bypass_lan,
                                    instant_socket_handoff: st.instant_socket_handoff,
                                });
                            }
                        });
                    } else {
                        ui.add_space(10.0);
                        let mut dns = st.per_app_dns;
                        if widgets::toggle_switch(ui, &mut dns, pal).clicked() {
                            self.send(IpcRequest::SetNetworkOptions {
                                per_app_dns: dns,
                                bypass_lan: st.bypass_lan,
                                instant_socket_handoff: st.instant_socket_handoff,
                            });
                        }
                        ui.label(RichText::new("Protect DNS").size(13.0).color(pal.text_secondary))
                            .on_hover_text(dns_tip);
                    }
                });
            });
    }

    fn show_tools_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let Some(st) = self.state.clone() else {
            ui.label(RichText::new("Waiting for Riptide service...").color(pal.text_secondary));
            return;
        };
        ui.label(RichText::new("Tools & Status").size(20.0).strong().color(pal.text_primary));
        ui.add_space(10.0);

        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (ToolsTab::Preview, "Preview Changes"),
                (ToolsTab::CallQuality, "Call Quality & Speed"),
                (ToolsTab::TrafficLog, "Traffic Log"),
                (ToolsTab::TestConnection, "Test Connection"),
            ] {
                let active = self.tools_tab == tab;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(13.0)
                        .strong()
                        .color(if active { pal.accent_fg } else { pal.text_primary }),
                )
                .fill(if active { pal.accent } else { pal.surface })
                .stroke(Stroke::new(1.0, if active { pal.accent } else { pal.hairline }))
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(118.0, 32.0));
                if ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    self.tools_tab = tab;
                    if tab == ToolsTab::TrafficLog {
                        self.send(IpcRequest::GetReceipts);
                    }
                }
            }
        });
        ui.add_space(12.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| match self.tools_tab {
                ToolsTab::Preview => self.show_preview_tab(ui, &st, pal),
                ToolsTab::CallQuality => self.show_call_quality_tab(ui, &st, pal),
                ToolsTab::TrafficLog => self.show_traffic_log_tab(ui, pal),
                ToolsTab::TestConnection => self.show_test_connection_tab(ui, pal),
            });
    }

    fn show_settings_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let Some(st) = self.state.clone() else {
            ui.label(RichText::new("Waiting for Riptide service...").color(pal.text_secondary));
            return;
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
            ui.label(RichText::new("Settings").size(20.0).strong().color(pal.text_primary));
            ui.add_space(12.0);

            if let Some(msg) = &self.support_notice {
                ui.label(RichText::new(msg).color(pal.protected));
                ui.add_space(8.0);
            }

            // 1. VPN Connection card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("VPN Connection").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(6.0);
                    let loc = self.active_location(&st);
                    ui.label(
                        RichText::new(format!("Server location: {} ({})", loc.display_title(), loc.source_note))
                            .color(pal.text_secondary),
                    );
                    if let Some(ep) = &st.endpoint {
                        ui.label(
                            RichText::new(format!("Server address: {ep}  |  Path MTU: {}", st.effective_mtu))
                                .monospace()
                                .small()
                                .color(pal.text_secondary),
                        );
                    }
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        if widgets::secondary_button(ui, "Use custom WireGuard .conf...", pal).clicked() {
                            self.import_conf_dialog(&st);
                        }
                        if widgets::secondary_button(ui, "Import multiple .conf files...", pal).clicked() {
                            self.import_conf_pack_dialog();
                        }
                        if widgets::secondary_button(ui, "Reconnect VPN", pal).clicked() {
                            self.send(IpcRequest::ReconnectNow);
                        }
                        if widgets::secondary_button(ui, "Save support log", pal).clicked() {
                            self.send(IpcRequest::ExportRedactedSupport);
                        }
                    });
                    if !st.saved_profiles.is_empty() {
                        ui.add_space(10.0);
                        ui.label(RichText::new("Saved WireGuard servers").size(13.0).strong().color(pal.text_primary));
                        ui.add_space(4.0);
                        let home_cc = st.verified_origin.as_ref().map(|o| o.country_code.as_str());
                        for prof in &st.saved_profiles {
                            let is_home = home_cc.is_some_and(|hc| prof.country_code.eq_ignore_ascii_case(hc));
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("[{}] {}", prof.country_code, prof.name))
                                        .monospace()
                                        .small()
                                        .color(if prof.active { pal.protected } else { pal.text_primary }),
                                );
                                ui.label(RichText::new(&prof.country_name).small().color(pal.text_secondary));
                                if is_home && st.avoid_home_country {
                                    ui.label(RichText::new("(Your country - skipped)").small().color(pal.warning));
                                }
                                if !prof.active && ui.small_button("Use").clicked() {
                                    self.send(IpcRequest::SelectSavedProfile { name: prof.name.clone() });
                                }
                                if ui.small_button("Remove").clicked() {
                                    self.send(IpcRequest::DeleteSavedProfile { name: prof.name.clone() });
                                }
                            });
                        }
                    }
                });

            ui.add_space(12.0);

            // 2. Protection Preferences card (every toggle explained in plain English!)
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Protection Preferences").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(12.0);

                    // Auto-Connect
                    ui.horizontal(|ui| {
                        let mut ac = st.auto_connect_enabled;
                        if widgets::toggle_switch(ui, &mut ac, pal).clicked() {
                            self.send(IpcRequest::SetAutoConnect { enabled: ac });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Auto-Connect").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Automatically turn on the VPN whenever a protected app opens. Your choice stays saved after restarts.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Avoid My Country
                    ui.horizontal(|ui| {
                        let mut avoid = st.avoid_home_country;
                        if widgets::toggle_switch(ui, &mut avoid, pal).clicked() {
                            self.send(IpcRequest::SetAvoidHomeCountry { enabled: avoid });
                        }
                        let home_txt = st
                            .verified_origin
                            .as_ref()
                            .map(|o| format!("{} ({})", o.country_name, o.country_code))
                            .unwrap_or_else(|| "the country you live in".into());
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Avoid My Country").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new(format!(
                                    "Skip VPN servers located in {home_txt}. Automatically switches to a saved foreign server or warns you if Free WARP connects locally."
                                ))
                                .small()
                                .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Protect App DNS Lookups (standard-user safe, ON by default)
                    ui.horizontal(|ui| {
                        let mut app_dns = st.per_app_dns;
                        if widgets::toggle_switch(ui, &mut app_dns, pal).clicked() {
                            self.send(IpcRequest::SetNetworkOptions {
                                per_app_dns: app_dns,
                                bypass_lan: st.bypass_lan,
                                instant_socket_handoff: st.instant_socket_handoff,
                            });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Protect App DNS Lookups").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Recommended. Sends website address lookups from your protected apps through the VPN so your ISP cannot see them. Works without administrator prompts.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Bypass Local Network (LAN)
                    ui.horizontal(|ui| {
                        let mut lan = st.bypass_lan;
                        if widgets::toggle_switch(ui, &mut lan, pal).clicked() {
                            self.send(IpcRequest::SetNetworkOptions {
                                per_app_dns: st.per_app_dns,
                                bypass_lan: lan,
                                instant_socket_handoff: st.instant_socket_handoff,
                            });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Bypass Local Network (LAN)").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Keep local printers, NAS drives, Chromecast, Plex, and LAN games reachable even when your browser or app is protected.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Switch Open Apps Immediately (SetTcpEntry opt-in)
                    ui.horizontal(|ui| {
                        let mut handoff = st.instant_socket_handoff;
                        if widgets::toggle_switch(ui, &mut handoff, pal).clicked() {
                            self.send(IpcRequest::SetNetworkOptions {
                                per_app_dns: st.per_app_dns,
                                bypass_lan: st.bypass_lan,
                                instant_socket_handoff: handoff,
                            });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Switch Open Apps Immediately").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Optional. Cleanly resets already-open connections when you add or remove an app so Chrome or Discord moves into the VPN in 0 seconds without restarting.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Built-In Zero-Latency DNS Ad & Tracker Blocker
                    ui.label(RichText::new("Ad & Tracker Blocker (Local DNS)").strong().color(pal.text_primary));
                    ui.label(
                        RichText::new("Blocks ad, telemetry, and malware domains locally for protected apps in under 0.1 ms.")
                            .small()
                            .color(pal.text_secondary),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        for (mode, lbl) in [
                            (DnsFilterMode::Off, "Off"),
                            (DnsFilterMode::Malware, "Malware Only"),
                            (DnsFilterMode::AdsAndTrackers, "Ads & Trackers"),
                        ] {
                            let active = st.dns_filter_mode == mode;
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(lbl)
                                            .small()
                                            .strong()
                                            .color(if active { pal.accent_fg } else { pal.text_primary }),
                                    )
                                    .fill(if active { pal.accent } else { pal.elevated })
                                    .stroke(Stroke::new(1.0, if active { pal.accent } else { pal.hairline }))
                                    .corner_radius(CornerRadius::same(7)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.send(IpcRequest::SetDnsFilter { mode });
                            }
                        }
                    });
                    ui.add_space(12.0);

                    // Direct Websites (Domain Bypass)
                    ui.label(RichText::new("Direct Websites (Domain Bypass)").strong().color(pal.text_primary));
                    ui.label(
                        RichText::new("Comma-separated domains that stay on your normal internet even inside a protected browser (example: bank.com, *.local).")
                            .small()
                            .color(pal.text_secondary),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.bypass_domains_input)
                                .hint_text("bank.com, *.gov.ae")
                                .desired_width(260.0),
                        );
                        if widgets::secondary_button(ui, "Apply domains", pal).clicked() {
                            let domains: Vec<String> = self
                                .bypass_domains_input
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            self.send(IpcRequest::SetBypassDomains { domains });
                        }
                    });
                    ui.add_space(12.0);

                    // System-Wide DNS (Admin)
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
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Protect System-Wide DNS (Admin)").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Optional. Forces port-53 DNS for ALL apps on this PC through the VPN. Requires administrator approval.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Include App Helpers & Launchers
                    ui.horizontal(|ui| {
                        let mut lineage = st.protect_child_processes;
                        if widgets::toggle_switch(ui, &mut lineage, pal).clicked() {
                            self.send(IpcRequest::SetLineagePolicy { enabled: lineage });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Include App Helpers & Launchers").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Also protect extra background windows or games opened by a launcher you picked (like Steam or Discord). Anti-cheat tools are always left alone.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    // Show Individual Processes & Services (OFF by default)
                    ui.horizontal(|ui| {
                        let mut indiv = st.show_individual_processes;
                        if widgets::toggle_switch(ui, &mut indiv, pal).clicked() {
                            self.send(IpcRequest::SetShowIndividualProcesses { enabled: indiv });
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Show Individual Processes & Services").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Off by default. Turn on to ungroup apps and show every individual executable and Windows background service separately (for example, Medal.exe and MedalEncoder.exe as separate entries).")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                });

            ui.add_space(12.0);

            // 3. Startup & System Tray card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Startup & System Tray").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(12.0);

                    ui.horizontal(|ui| {
                        let mut on_boot = st.run_on_startup;
                        if widgets::toggle_switch(ui, &mut on_boot, pal).clicked() {
                            self.apply_startup_options(on_boot, st.start_minimized);
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Run on Windows startup").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Automatically start Riptide when you sign in to Windows (saved in your Windows startup apps).")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    ui.horizontal(|ui| {
                        let mut minimized = st.start_minimized;
                        if widgets::toggle_switch(ui, &mut minimized, pal).clicked() {
                            self.apply_startup_options(st.run_on_startup, minimized);
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Start minimized to system tray").strong().color(pal.text_primary));
                            ui.label(
                                RichText::new("Start quietly in the taskbar tray (0 GPU, under 5 MB RAM) without opening the main window until you click the tray icon.")
                                    .small()
                                    .color(pal.text_secondary),
                            );
                        });
                    });
                });

            ui.add_space(12.0);

            // 4. Appearance & Accent Color card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Appearance").size(15.0).strong().color(pal.text_primary));
                    ui.label(
                        RichText::new("Pick an accent color and light or dark mode. Press Ctrl+K anytime for quick actions.")
                            .small()
                            .color(pal.text_secondary),
                    );
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        for preset in AccentPreset::ALL {
                            let active = self.accent_preset == preset;
                            let sw = preset.swatch();
                            let btn = egui::Button::new(
                                RichText::new(preset.label())
                                    .size(12.5)
                                    .strong()
                                    .color(if active { egui::Color32::WHITE } else { pal.text_primary }),
                            )
                            .fill(if active { sw } else { pal.elevated })
                            .stroke(Stroke::new(if active { 1.5 } else { 1.0 }, if active { sw } else { pal.hairline }))
                            .corner_radius(CornerRadius::same(8))
                            .min_size(Vec2::new(88.0, 30.0));
                            if ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                self.accent_preset = preset;
                                self.persist_ui_prefs();
                            }
                        }
                    });
                });

            ui.add_space(12.0);

            // 5. Security & Updates card
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.label(RichText::new("Security & Updates").size(15.0).strong().color(pal.text_primary));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Riptide v{CLIENT_VERSION} | Ed25519 signed update verifier + SHA-256 pinned WinDivert + DPAPI key vault"
                        ))
                        .small()
                        .color(pal.text_secondary),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("CLI automation: run riptide-ctl.exe status --json for scripts or Stream Deck hotkeys.")
                            .monospace()
                            .small()
                            .color(pal.accent_text),
                    );
                });

            ui.add_space(12.0);

            // 6. Keep Voice Calls Smooth card
            let protected_groups = self.app_meta.list_paths(&st.apps, st.show_individual_processes);
            if !protected_groups.is_empty() {
                egui::Frame::new()
                    .fill(pal.surface)
                    .stroke(Stroke::new(1.0, pal.hairline))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.label(RichText::new("Keep Voice Calls Smooth").size(15.0).strong().color(pal.text_primary));
                        ui.label(
                            RichText::new("Give selected voice apps (like Discord) priority over large uploads so your mic stays clear while uploading files.")
                                .small()
                                .color(pal.text_secondary),
                        );
                        ui.add_space(10.0);
                        for grp in &protected_groups {
                            let exe_names: Vec<String> = grp.paths.iter().map(|p| raw_file_name(p)).collect();
                            let mut on = exe_names.iter().any(|e| {
                                st.voice_priority_apps.iter().any(|v| v.eq_ignore_ascii_case(e))
                            });
                            ui.horizontal(|ui| {
                                if widgets::toggle_switch(ui, &mut on, pal).clicked() {
                                    for exe in &exe_names {
                                        self.send(IpcRequest::SetVoicePriority {
                                            app_name: exe.clone(),
                                            enabled: on,
                                        });
                                    }
                                }
                                draw_app_icon(ui, &mut self.icons, &grp.primary_path, &grp.display_name, pal);
                                ui.label(RichText::new(&grp.display_name).color(pal.text_primary));
                            });
                            ui.add_space(4.0);
                        }
                    });
            }
        });
    }

    fn show_preview_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Test adding an app or changing DNS before turning it on. Shows what will use the VPN without disconnecting anything.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if widgets::secondary_button(ui, "Preview adding an app...", pal).clicked()
                && let Some(p) = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
            {
                self.start_rehearsal(ProposedRuleChange::AddApp { path: p });
            }
            let dns_lbl = if st.tunnel_dns {
                "Preview Website Lookups OFF"
            } else {
                "Preview Website Lookups ON"
            };
            if widgets::secondary_button(ui, dns_lbl, pal).clicked() {
                self.start_rehearsal(ProposedRuleChange::SetTunnelDns { enabled: !st.tunnel_dns });
            }
            let running_choices: Vec<(String, PathBuf)> = self
                .running
                .items()
                .iter()
                .map(|r| (r.name.clone(), r.primary_path.clone()))
                .collect();
            if !running_choices.is_empty() {
                let mut picked_path: Option<PathBuf> = None;
                egui::ComboBox::from_id_salt("preview_running_app_picker")
                    .selected_text("Pick a running app...")
                    .show_ui(ui, |ui| {
                        for (name, path) in &running_choices {
                            if ui.selectable_label(false, name).clicked() {
                                picked_path = Some(path.clone());
                            }
                        }
                    });
                if let Some(p) = picked_path {
                    self.start_rehearsal(ProposedRuleChange::AddApp { path: p });
                }
            }
        });
        ui.add_space(10.0);

        let Some(report) = self.rehearsal_report.clone() else {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Pick any option above to see how your apps would be routed before making a real change.")
                            .color(pal.text_secondary),
                    );
                });
            return;
        };

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&report.change_summary).strong().color(pal.text_primary));
            ui.label(
                RichText::new(format!("|  {} app/setting change(s) previewed offline", report.changed_count))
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
                            ui.label(RichText::new("Changed").small().strong().color(pal.accent_text));
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Now:").small().color(pal.text_secondary));
                        ui.label(RichText::new(plain_outcome_label(row.current)).strong().color(outcome_color(row.current)));
                        ui.label(RichText::new("->  After change:").small().color(pal.text_secondary));
                        ui.label(RichText::new(plain_outcome_label(row.proposed)).strong().color(outcome_color(row.proposed)));
                    });
                    ui.label(RichText::new(&row.reason).small().color(pal.text_secondary));
                });
            ui.add_space(6.0);
        }

        if let Some(change) = self.rehearsal_change.clone() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if widgets::secondary_button(ui, "Try for 60s (auto-undo)", pal).clicked() {
                    self.send(IpcRequest::StartTrial { change: change.clone(), duration_secs: 60 });
                }
                if widgets::secondary_button(ui, "Apply now", pal).clicked() {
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
                if widgets::secondary_button(ui, "Cancel", pal).clicked() {
                    self.rehearsal_change = None;
                    self.rehearsal_report = None;
                }
            });
        }
    }

    fn show_call_quality_tab(&mut self, ui: &mut egui::Ui, st: &ServiceState, pal: Palette) {
        ui.label(
            RichText::new("Live ping and upload speed while connected. Helps you spot if heavy uploads are causing lag during calls or games.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(6.0);

        let prio_names: Vec<String> = st
            .voice_priority_apps
            .iter()
            .map(|n| apps::friendly_label_from_name(n))
            .collect();
        let prio_list = if prio_names.is_empty() {
            "None yet (turn on in Settings > Keep Voice Calls Smooth)".to_string()
        } else {
            prio_names.join(", ")
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Priority voice apps: {prio_list}")).small().color(pal.accent_text));
            if st.voice_priority_apps.is_empty() && widgets::secondary_button(ui, "Open Settings", pal).clicked() {
                self.nav = NavSection::Settings;
            }
        });
        ui.add_space(10.0);

        if st.stutter_samples.is_empty() {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    let msg = if st.tray_visual() == TrayVisualState::Protected {
                        "Collecting live speed and ping readings... they will appear here in a second."
                    } else {
                        "Connect Riptide on the Home screen to see your live ping and upload speed here."
                    };
                    ui.label(RichText::new(msg).color(pal.text_primary));
                });
            return;
        }

        let chart_w = ui.available_width().max(260.0);
        let chart_h = 136.0;
        let (rect, chart_resp) = ui.allocate_exact_size(Vec2::new(chart_w, chart_h), egui::Sense::hover());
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
            "Bars: Upload speed (normal vs voice)  |  Green line: Ping to VPN server",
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
            "Striped columns = Ping not measured yet  |  Hover any bar for details",
            egui::FontId::proportional(10.5),
            pal.warning,
        );

        // Interactive hover inspection across the live 1-Hz bars.
        if let Some(mp) = chart_resp.hover_pos()
            && inner.contains(mp)
            && !st.stutter_samples.is_empty()
        {
            let idx = (((mp.x - inner.left()) / col_w).floor() as isize)
                .clamp(0, st.stutter_samples.len() as isize - 1) as usize;
            let s = &st.stutter_samples[idx];
            let hi_x0 = inner.left() + idx as f32 * col_w;
            let hi_x1 = hi_x0 + col_w;
            p.rect_stroke(
                egui::Rect::from_min_max(egui::pos2(hi_x0, plot_top), egui::pos2(hi_x1, plot_top + plot_h)),
                CornerRadius::same(2),
                Stroke::new(1.5, pal.accent_text),
                egui::StrokeKind::Inside,
            );
            let rtt_s = s.peer_rtt_ms.map(|m| format!("{m} ms")).unwrap_or_else(|| "Waiting".into());
            let tip = format!(
                "{}s ago\nPing: {}\nUpload: {} kbps\nVoice: {} kbps\nQueue delay: {:.2} ms\nVoice preempted: {} pkts",
                s.secs_ago,
                rtt_s,
                s.bulk_kbps,
                s.voice_kbps,
                s.local_queue_delay_us as f64 / 1000.0,
                s.voice_preempted_pkts,
            );
            chart_resp.on_hover_text(tip);
        }

        ui.add_space(10.0);
        for s in st.stutter_samples.iter().rev().take(6) {
            let rtt_txt = s.peer_rtt_ms.map(|m| format!("{m:>3} ms")).unwrap_or_else(|| "Waiting".into());
            let delay_ms = s.local_queue_delay_us as f64 / 1000.0;
            ui.label(
                RichText::new(format!(
                    "-{:>2}s  |  Ping {:<7}  |  Upload {:>5} kbps  |  Voice {:>3} kbps  |  Queue delay {:>4.2} ms",
                    s.secs_ago, rtt_txt, s.bulk_kbps, s.voice_kbps, delay_ms
                ))
                .monospace()
                .small()
                .color(if s.peer_rtt_ms.is_none() { pal.warning } else { pal.text_primary }),
            );
        }
    }

    fn show_traffic_log_tab(&mut self, ui: &mut egui::Ui, pal: Palette) {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Shows which apps recently used the VPN and which used your normal internet, and why. No websites or IPs are recorded.")
                    .small()
                    .color(pal.text_secondary),
            );
            if widgets::secondary_button(ui, "Refresh", pal).clicked() {
                self.send(IpcRequest::GetReceipts);
            }
            if widgets::secondary_button(ui, "Save support log", pal).clicked() {
                self.send(IpcRequest::ExportRedactedSupport);
            }
        });
        ui.add_space(8.0);
        if self.receipts.is_empty() {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("No recent app activity yet. Connect Riptide and open a protected app to see entries here.")
                            .color(pal.text_secondary),
                    );
                });
            return;
        }
        for r in &self.receipts {
            let (badge, col) = match r.disposition {
                Disposition::Tunnel => ("VPN", pal.protected),
                Disposition::Direct => ("NORMAL", pal.warning),
                Disposition::Blocked => ("BLOCKED", pal.blocked),
            };
            let clean_app = apps::friendly_label_from_name(&r.app_name);
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(badge).monospace().strong().color(col));
                        ui.label(RichText::new(format!("{clean_app} ({})", r.proto)).strong().color(pal.text_primary));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(format!("{}s ago", r.age_secs)).monospace().small().color(pal.text_secondary));
                        });
                    });
                    ui.label(RichText::new(&r.explanation).small().color(pal.text_secondary));
                });
            ui.add_space(5.0);
        }
    }

    fn show_test_connection_tab(&mut self, ui: &mut egui::Ui, pal: Palette) {
        ui.label(
            RichText::new("5-Point Split Health Check: verifies your direct IP vs VPN IP, exit city, DNS protection, IPv6 guard, and path latency. Nothing is sent online until you click Run 5-Point Health Check.")
                .small()
                .color(pal.text_secondary),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let checking = self.conn_test_rx.is_some();
            if self.demo.is_some() {
                if widgets::secondary_button(ui, "Preview sample result", pal).clicked() {
                    self.load_demo_connection_sample();
                }
            } else {
                let lbl = if checking { "Running health check..." } else { "Run 5-Point Health Check" };
                if widgets::secondary_button(ui, lbl, pal).clicked() && !checking {
                    self.start_live_ip_check();
                }
            }
            if self.conn_test.is_some() && widgets::secondary_button(ui, "Reset", pal).clicked() {
                self.conn_test = None;
            }
        });
        ui.add_space(10.0);
        if let Some(st) = &self.state {
            let rtt_grade = match &st.data_path {
                DataPathState::Verified { rtt_ms: Some(ms), .. } if *ms <= 45 => format!("{ms} ms (Grade A+)"),
                DataPathState::Verified { rtt_ms: Some(ms), .. } if *ms <= 90 => format!("{ms} ms (Grade A)"),
                DataPathState::Verified { rtt_ms: Some(ms), .. } if *ms <= 160 => format!("{ms} ms (Grade B)"),
                DataPathState::Verified { rtt_ms: Some(ms), .. } => format!("{ms} ms (Grade C)"),
                _ => "Connect VPN to measure".into(),
            };
            let dns_mode = if st.tunnel_dns {
                "System-Wide VPN DNS active"
            } else if st.per_app_dns {
                "Per-App VPN DNS active"
            } else {
                "Normal ISP DNS (unprotected)"
            };
            let filter_lbl = match st.dns_filter_mode {
                DnsFilterMode::Off => "Off",
                DnsFilterMode::Malware => "Malware blocker ON",
                DnsFilterMode::AdsAndTrackers => "Ads & Trackers blocker ON",
            };
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.hairline))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(RichText::new("Live Protection Checklist").strong().color(pal.text_primary));
                    ui.add_space(6.0);
                    egui::Grid::new("five_point_health_grid")
                        .num_columns(2)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("1. Split Mode").small().color(pal.text_secondary));
                            let mode_s = if st.split_mode == SplitMode::Include {
                                format!("Include ({} protected)", st.apps.len())
                            } else {
                                format!("Exclude ({} direct exceptions)", st.apps.len())
                            };
                            ui.label(RichText::new(mode_s).small().color(pal.text_primary));
                            ui.end_row();

                            ui.label(RichText::new("2. DNS & Ad Filter").small().color(pal.text_secondary));
                            ui.label(RichText::new(format!("{dns_mode}  |  {filter_lbl}")).small().color(pal.protected));
                            ui.end_row();

                            ui.label(RichText::new("3. IPv6 Guard").small().color(pal.text_secondary));
                            ui.label(RichText::new("Dual-Stack tunneled when supported, fail-closed blocked otherwise").small().color(pal.protected));
                            ui.end_row();

                            ui.label(RichText::new("4. Local Network (LAN)").small().color(pal.text_secondary));
                            ui.label(
                                RichText::new(if st.bypass_lan { "Direct (printers/NAS/LAN reachable)" } else { "Strict tunnel" })
                                    .small()
                                    .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(RichText::new("5. Latency & Path MTU").small().color(pal.text_secondary));
                            ui.label(RichText::new(format!("{rtt_grade}  |  MTU {}", st.effective_mtu)).monospace().small().color(pal.text_primary));
                            ui.end_row();
                        });
                });
            ui.add_space(10.0);
        }
        if let Some(res) = &self.conn_test {
            egui::Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, if res.is_ok { pal.protected } else { pal.hairline }))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    if res.is_demo_sample {
                        ui.label(RichText::new("OFFLINE PREVIEW SAMPLE").small().strong().color(pal.warning));
                    }
                    ui.label(
                        RichText::new(&res.verdict)
                            .strong()
                            .color(if res.is_ok { pal.protected } else { pal.text_primary }),
                    );
                    ui.add_space(8.0);
                    egui::Grid::new("split_verify_grid")
                        .num_columns(2)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Normal internet IP").small().color(pal.text_secondary));
                            ui.label(
                                RichText::new(format!("{}  ({})", res.normal_ip, res.normal_place))
                                    .monospace()
                                    .small()
                                    .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Protected VPN IP").small().color(pal.text_secondary));
                            ui.label(
                                RichText::new(format!("{}  ({})", res.vpn_ip, res.vpn_place))
                                    .monospace()
                                    .small()
                                    .color(if res.is_ok { pal.protected } else { pal.text_primary }),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Website lookups (DNS)").small().color(pal.text_secondary));
                            ui.label(RichText::new(&res.dns_status).small().color(pal.text_secondary));
                            ui.end_row();
                        });
                });
        }
    }

    fn show_command_palette(&mut self, ctx: &egui::Context, pal: Palette) {
        let mut open = self.palette_open;
        egui::Window::new("Quick Actions (Ctrl+K)")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 72.0))
            .fixed_size(Vec2::new(420.0, 300.0))
            .open(&mut open)
            .show(ctx, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.palette_query)
                        .hint_text("Type a command (connect, disconnect, IP check, theme, settings)...")
                        .desired_width(f32::INFINITY),
                );
                resp.request_focus();
                ui.add_space(8.0);
                let q = self.palette_query.to_ascii_lowercase();
                let st = self.state.clone();
                let actions: &[(&str, &str)] = &[
                    ("Quick Connect VPN", "connect"),
                    ("Disconnect VPN", "disconnect"),
                    ("Check My IP (Test Connection)", "ip"),
                    ("Toggle Auto-Connect", "autoconnect"),
                    ("Toggle Avoid My Country", "avoid_country"),
                    ("Toggle Protect Website Lookups (DNS)", "dns"),
                    ("Toggle Show Individual Processes & Services", "individual_procs"),
                    ("Toggle Run on Windows Startup", "run_on_startup"),
                    ("Toggle Start Minimized to Tray", "start_minimized"),
                    ("Switch Theme (Dark / Light / High Contrast)", "theme"),
                    ("Open Tools & Status", "tools"),
                    ("Open Settings", "settings"),
                ];
                let mut chosen: Option<&str> = None;
                for &(label, id) in actions {
                    if !q.is_empty() && !label.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new(label).color(pal.text_primary))
                                .fill(pal.elevated)
                                .stroke(Stroke::new(1.0, pal.hairline))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(ui.available_width(), 32.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        chosen = Some(id);
                    }
                    ui.add_space(4.0);
                }
                if let Some(cmd) = chosen {
                    match cmd {
                        "connect" => self.send(IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn }),
                        "disconnect" => self.send(IpcRequest::SetOverride { mode: OverrideMode::ExplicitlyOff }),
                        "ip" => {
                            self.nav = NavSection::Tools;
                            self.tools_tab = ToolsTab::TestConnection;
                            if self.demo.is_none() {
                                self.start_live_ip_check();
                            } else {
                                self.load_demo_connection_sample();
                            }
                        }
                        "autoconnect" => {
                            if let Some(s) = &st {
                                self.send(IpcRequest::SetAutoConnect { enabled: !s.auto_connect_enabled });
                            }
                        }
                        "avoid_country" => {
                            if let Some(s) = &st {
                                self.send(IpcRequest::SetAvoidHomeCountry { enabled: !s.avoid_home_country });
                            }
                        }
                        "dns" => {
                            if let Some(s) = &st {
                                self.send(IpcRequest::SetConfig {
                                    use_own_config: s.use_own_config,
                                    config_name: s.config_name.clone(),
                                    config_text: None,
                                    tunnel_dns: !s.tunnel_dns,
                                    warp_tos_accepted: true,
                                });
                            }
                        }
                        "individual_procs" => {
                            if let Some(s) = &st {
                                self.send(IpcRequest::SetShowIndividualProcesses {
                                    enabled: !s.show_individual_processes,
                                });
                            }
                        }
                        "run_on_startup" => {
                            if let Some(s) = &st {
                                self.apply_startup_options(!s.run_on_startup, s.start_minimized);
                            }
                        }
                        "start_minimized" => {
                            if let Some(s) = &st {
                                self.apply_startup_options(s.run_on_startup, !s.start_minimized);
                            }
                        }
                        "theme" => {
                            self.theme_mode = self.theme_mode.next();
                            self.persist_ui_prefs();
                        }
                        "tools" => self.nav = NavSection::Tools,
                        "settings" => self.nav = NavSection::Settings,
                        _ => {}
                    }
                    self.palette_open = false;
                }
            });
        if !open {
            self.palette_open = false;
        }
    }
}

const RIPTIDE_ICON_64_RGBA: &[u8] = include_bytes!("../../../assets/riptide-icon-64.rgba");

pub fn run(
    demo: Option<DemoScenario>,
    initial_theme: ThemeMode,
    initial_accent: AccentPreset,
    zoom: f32,
) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 660.0])
            .with_min_inner_size([720.0, 520.0])
            .with_icon(egui::IconData {
                rgba: RIPTIDE_ICON_64_RGBA.to_vec(),
                width: 64,
                height: 64,
            })
            .with_title("Riptide"),
        ..Default::default()
    };
    eframe::run_native(
        "Riptide",
        options,
        Box::new(move |cc| {
            theme::install_system_fonts(&cc.egui_ctx);
            if (zoom - 1.0).abs() > 0.01 {
                cc.egui_ctx.set_zoom_factor(zoom);
            }
            Ok(Box::new(App::new(demo, initial_theme, initial_accent)))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(name: &str) -> AppGroup {
        let p = PathBuf::from(format!(r"C:\Apps\{name}.exe"));
        let rk = rules::normalize(&p);
        AppGroup {
            group_key: format!("stem:{}", name.to_ascii_lowercase()),
            display_name: name.into(),
            primary_path: p.clone(),
            paths: vec![p],
            rule_keys: vec![rk],
        }
    }

    #[test]
    fn stable_running_list_freezes_on_hover_and_applies_anti_flicker_grace() {
        let mut list = StableRunningList::default();
        let t0 = Instant::now();
        list.update(vec![group("Discord"), group("Opera GX")], false, t0);
        assert_eq!(list.items().len(), 2);

        list.update(vec![group("Opera GX"), group("Steam")], true, t0 + Duration::from_secs(1));
        assert_eq!(list.items()[0].name, "Discord");
        assert_eq!(list.items().len(), 2);

        list.flush_if_unfrozen(false, t0 + Duration::from_secs(2));
        assert_eq!(list.items().len(), 3);
        assert_eq!(list.items()[0].name, "Discord");
        assert!(!list.items()[0].alive);
        assert_eq!(list.items()[2].name, "Steam");

        list.update(vec![group("Opera GX"), group("Steam")], false, t0 + Duration::from_secs(8));
        assert_eq!(list.items().len(), 2);
        assert_eq!(list.items()[0].name, "Opera GX");
        assert_eq!(list.items()[1].name, "Steam");
    }
}
