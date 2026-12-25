//! Unified three-axis service state and auto-connect lifecycle controller.
//!
//! Both `splitvpn-tray` and `splitvpn-ui` render from the exact same
//! [`ServiceState`] snapshot pushed/served by `splitvpn-svc`, eliminating the
//! v0.1 mismatch where the tray turned green immediately on `Engine::start`
//! while the window checked handshake age.

use crate::geo::TraceInfo;
use crate::multi_exit::ExitSummary;
use crate::rehearsal::ActiveTrialInfo;
use crate::rules::{DnsFilterMode, SplitMode};
use crate::scheduler::StutterSample;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Axis 1: Are selected-app packets prevented from going direct?
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnforcementState {
    #[default]
    Off,
    /// Dynamic WFP ALE block + SOCKET(SNIFF) wakeup active; zero packet copies.
    IdleGuarded { guarded_apps: usize },
    /// WinDivert NETWORK capture active; tunnelled traffic routed through WireGuard.
    Capturing { active_apps: Vec<String> },
    /// Enforcement failed or degraded; reason names cause and fix.
    Degraded { reason: String },
}

/// Axis 2: Has WireGuard completed its Noise IK handshake?
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HandshakeState {
    #[default]
    None,
    Handshaking,
    Established { age_secs: u64, peer_endpoint: String },
}

/// Axis 3: Has real payload traffic returned through the tunnel?
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataPathState {
    #[default]
    Unverified,
    Verified {
        rtt_ms: Option<u32>,
        checked_ago_secs: u64,
        probe_scope: String,
    },
    /// Handshake is alive and TX is rising, but zero RX arrived (e.g., blocked endpoint).
    Blackholed { tx_without_rx_secs: u64 },
}

/// User override precedence: `ExplicitlyOff` > `ManualAlwaysOn` > `AutoConnect`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideMode {
    #[default]
    AutoConnect,
    ManualAlwaysOn,
    ExplicitlyOff,
}

/// Truthful tray icon and verdict classification derived solely from [`ServiceState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayVisualState {
    Off,
    Armed,
    Connecting,
    Protected,
    Blocked,
    Degraded,
}

/// Summary of a DPAPI-stored custom WireGuard `.conf` profile available for 1-click switching.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfileSummary {
    pub name: String,
    pub country_code: String,
    pub country_name: String,
    pub active: bool,
}

/// Cumulative per-app tunnel traffic snapshot for live sidebar speed meters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTrafficStat {
    pub app_name: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Single source of truth served by `splitvpn-svc` over IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceState {
    pub override_mode: OverrideMode,
    /// Persisted user preference: stays ON or OFF across disconnects, closes, and restarts.
    pub auto_connect_enabled: bool,
    pub enforcement: EnforcementState,
    pub handshake: HandshakeState,
    pub data_path: DataPathState,
    pub config_generation: u64,
    pub grace_remaining_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tunnelled_flows: usize,
    pub packets_tunnelled: u64,
    pub tunnel_ip: Option<String>,
    pub endpoint: Option<String>,
    pub apps: Vec<PathBuf>,
    pub tunnel_dns: bool,
    pub use_own_config: bool,
    pub config_name: Option<String>,
    pub warp_tos_accepted: bool,
    pub preparing_status: Option<String>,
    pub last_error: Option<String>,
    pub owner_sid: Option<String>,
    pub active_trial: Option<ActiveTrialInfo>,
    /// Multi-exit named peers currently active (Ticket 8).
    pub exits: Vec<ExitSummary>,
    /// Whether child helper processes inherit parent-launcher protection (Ticket 8).
    pub protect_child_processes: bool,
    /// Apps prioritized ahead of bulk tunnel uploaders (Ticket 9).
    pub voice_priority_apps: Vec<String>,
    /// Chronological 1-Hz local stutter diagnostics samples (Ticket 9).
    pub stutter_samples: Vec<StutterSample>,
    /// Verified live exit geolocation observed through the active tunnel.
    pub verified_exit: Option<TraceInfo>,
    /// Verified direct-ISP geolocation observed outside the tunnel.
    pub verified_origin: Option<TraceInfo>,
    /// User preference: avoid connecting to servers located in the user's home country.
    pub avoid_home_country: bool,
    /// Honest notice when `avoid_home_country` is on but active exit is in the user's home country.
    pub home_country_conflict: Option<String>,
    /// Saved WireGuard `.conf` profiles stored encrypted in the user's DPAPI vault.
    pub saved_profiles: Vec<SavedProfileSummary>,
    /// Off by default: when true, UI ungroups apps and lists every individual process/service.
    pub show_individual_processes: bool,
    /// Start SplitVPN automatically on Windows login.
    pub run_on_startup: bool,
    /// Launch quietly in the system tray without opening the desktop window.
    pub start_minimized: bool,
    /// Send port-53 DNS lookups from PROTECTED apps through the VPN (standard-user safe).
    pub per_app_dns: bool,
    /// Keep local LAN, router, printer, NAS, and mDNS/multicast direct.
    pub bypass_lan: bool,
    /// Opt-in: reset pre-existing TCP sockets on add/remove for 0s handoff.
    pub instant_socket_handoff: bool,
    /// Include listed apps vs Exclude listed apps (protect everything else).
    pub split_mode: SplitMode,
    /// Temporarily paused app rules (stay in list, bypass VPN until resumed).
    pub paused_apps: Vec<PathBuf>,
    /// Per-app exit server overrides: normalized app path -> saved profile name.
    pub app_exits: BTreeMap<String, String>,
    /// Built-in local zero-latency DNS ad/tracker/malware filter mode.
    pub dns_filter_mode: DnsFilterMode,
    /// Domain/SNI bypass patterns kept direct inside protected browsers.
    pub bypass_domains: Vec<String>,
    /// Live per-app cumulative TX/RX byte counters.
    pub app_traffic: Vec<AppTrafficStat>,
    /// Active effective tunnel MTU (may be raised dynamically via PMTUD).
    pub effective_mtu: u16,
}

impl ServiceState {
    /// Derive the truthful tray visual state.
    ///
    /// Hard invariant: `TrayVisualState::Protected` is returned ONLY when all
    /// three axes agree: `Capturing`, `Established` (age < 180s), and `Verified`.
    pub fn tray_visual(&self) -> TrayVisualState {
        if self.override_mode == OverrideMode::ExplicitlyOff {
            return TrayVisualState::Off;
        }
        match &self.enforcement {
            EnforcementState::Off => TrayVisualState::Off,
            EnforcementState::Degraded { .. } => TrayVisualState::Degraded,
            EnforcementState::IdleGuarded { .. } => TrayVisualState::Armed,
            EnforcementState::Capturing { .. } => {
                if matches!(self.data_path, DataPathState::Blackholed { .. }) {
                    return TrayVisualState::Blocked;
                }
                let hs_fresh = matches!(
                    self.handshake,
                    HandshakeState::Established { age_secs, .. } if age_secs < 180
                );
                let data_ok = matches!(self.data_path, DataPathState::Verified { .. });
                if hs_fresh && data_ok {
                    TrayVisualState::Protected
                } else if hs_fresh {
                    TrayVisualState::Connecting
                } else {
                    TrayVisualState::Blocked
                }
            }
        }
    }

    /// Plain-language single-line verdict for the "10 seconds before a call" tray readout.
    pub fn tray_verdict(&self) -> String {
        if let Some(prep) = &self.preparing_status {
            return format!("SplitVPN: {prep}");
        }
        match self.tray_visual() {
            TrayVisualState::Off => "SplitVPN: Off (every app uses your normal connection)".into(),
            TrayVisualState::Armed => match &self.enforcement {
                EnforcementState::IdleGuarded { guarded_apps } => {
                    format!("SplitVPN: Armed for {guarded_apps} app(s), idle")
                }
                _ => "SplitVPN: Armed, idle".into(),
            },
            TrayVisualState::Protected => {
                let where_txt = self
                    .verified_exit
                    .as_ref()
                    .map(|e| e.display_place())
                    .or_else(|| self.endpoint.clone())
                    .unwrap_or_else(|| "VPN server".into());
                let rtt = match &self.data_path {
                    DataPathState::Verified { rtt_ms: Some(ms), .. } => format!(" ({ms} ms)"),
                    _ => String::new(),
                };
                format!("SplitVPN: Protected via {where_txt}{rtt}")
            }
            TrayVisualState::Connecting => {
                "SplitVPN: Handshake established, verifying data path".into()
            }
            TrayVisualState::Blocked => match &self.data_path {
                DataPathState::Blackholed { tx_without_rx_secs } => {
                    format!("SplitVPN: Selected apps blocked (peer blackholed for {tx_without_rx_secs}s)")
                }
                _ => "SplitVPN: Selected apps blocked while VPN reconnects".into(),
            },
            TrayVisualState::Degraded => match &self.enforcement {
                EnforcementState::Degraded { reason } => format!("SplitVPN: Needs attention ({reason})"),
                _ => "SplitVPN: Needs attention".into(),
            },
        }
    }
}

/// Desired engine lifecycle action computed by [`AutoConnectController`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesiredEngine {
    /// Stop engine and remove idle guards (user explicitly turned protection off or 0 apps configured).
    Off,
    /// Close WinDivert NETWORK handle; keep dynamic WFP ALE + SOCKET(SNIFF) idle guard active.
    IdleGuard,
    /// Keep WinDivert NETWORK + WireGuard tunnel active.
    TunnelActive,
}

/// Pure, unit-testable state machine for auto-connect, grace period, override
/// precedence, and generation-guarded async preparation.
#[derive(Debug)]
pub struct AutoConnectController {
    override_mode: OverrideMode,
    auto_connect_enabled: bool,
    grace_period: Duration,
    grace_started: Option<Instant>,
    tunnel_active: bool,
    config_generation: u64,
}

impl AutoConnectController {
    pub fn new(grace_period: Duration) -> Self {
        Self {
            override_mode: OverrideMode::AutoConnect,
            auto_connect_enabled: true,
            grace_period,
            grace_started: None,
            tunnel_active: false,
            config_generation: 0,
        }
    }

    pub fn override_mode(&self) -> OverrideMode {
        self.override_mode
    }

    pub fn auto_connect_enabled(&self) -> bool {
        self.auto_connect_enabled
    }

    /// Update the persisted Auto-Connect preference WITHOUT hijacking the
    /// current session's connected/disconnected state.
    pub fn set_auto_connect_enabled(&mut self, enabled: bool) {
        self.auto_connect_enabled = enabled;
        // Never force-connect while the user is manually disconnected (`ExplicitlyOff`).
        // If passively sitting in `AutoConnect` and turned OFF, release passive arming.
        if !enabled && self.override_mode == OverrideMode::AutoConnect {
            self.override_mode = if self.tunnel_active {
                OverrideMode::ManualAlwaysOn
            } else {
                OverrideMode::ExplicitlyOff
            };
        }
    }

    /// Apply persisted preference on startup / session restore.
    pub fn apply_startup_preference(&mut self, auto_connect: bool) {
        self.auto_connect_enabled = auto_connect;
        self.override_mode = if auto_connect {
            OverrideMode::AutoConnect
        } else {
            OverrideMode::ExplicitlyOff
        };
    }

    pub fn set_override(&mut self, mode: OverrideMode) {
        self.override_mode = mode;
        if mode != OverrideMode::AutoConnect {
            self.grace_started = None;
        }
    }

    pub fn config_generation(&self) -> u64 {
        self.config_generation
    }

    /// Bump generation whenever profile/rules change so in-flight prep from an
    /// older config cannot take effect.
    pub fn bump_generation(&mut self) -> u64 {
        self.config_generation = self.config_generation.wrapping_add(1);
        self.config_generation
    }

    /// Returns `true` only if `gen_id` matches the active generation.
    pub fn accept_generation(&self, gen_id: u64) -> bool {
        gen_id == self.config_generation
    }

    /// Evaluate the next desired engine state given configured/running selected apps.
    pub fn evaluate(
        &mut self,
        configured_apps: usize,
        running_selected_apps: usize,
        now: Instant,
    ) -> (DesiredEngine, Option<u64>) {
        match self.override_mode {
            OverrideMode::ExplicitlyOff => {
                self.tunnel_active = false;
                self.grace_started = None;
                (DesiredEngine::Off, None)
            }
            OverrideMode::ManualAlwaysOn => {
                self.grace_started = None;
                if configured_apps == 0 {
                    self.tunnel_active = false;
                    (DesiredEngine::Off, None)
                } else {
                    self.tunnel_active = true;
                    (DesiredEngine::TunnelActive, None)
                }
            }
            OverrideMode::AutoConnect => {
                if configured_apps == 0 {
                    self.tunnel_active = false;
                    self.grace_started = None;
                    return (DesiredEngine::Off, None);
                }
                if running_selected_apps > 0 {
                    self.tunnel_active = true;
                    self.grace_started = None;
                    return (DesiredEngine::TunnelActive, None);
                }
                // Zero selected apps running right now.
                if !self.tunnel_active {
                    self.grace_started = None;
                    return (DesiredEngine::IdleGuard, None);
                }
                // Tunnel was active; honor last-app grace period before idling.
                if self.grace_period.is_zero() {
                    self.tunnel_active = false;
                    self.grace_started = None;
                    return (DesiredEngine::IdleGuard, None);
                }
                let start = *self.grace_started.get_or_insert(now);
                let elapsed = now.saturating_duration_since(start);
                if elapsed >= self.grace_period {
                    self.tunnel_active = false;
                    self.grace_started = None;
                    (DesiredEngine::IdleGuard, None)
                } else {
                    let rem = (self.grace_period - elapsed).as_secs().max(1);
                    (DesiredEngine::TunnelActive, Some(rem))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_visual_never_reports_protected_without_all_three_axes() {
        let mut st = ServiceState {
            override_mode: OverrideMode::AutoConnect,
            enforcement: EnforcementState::Capturing { active_apps: vec!["Discord.exe".into()] },
            handshake: HandshakeState::None,
            data_path: DataPathState::Unverified,
            ..Default::default()
        };
        // Engine started, no handshake yet -> Blocked (kill switch), NOT Protected.
        assert_eq!(st.tray_visual(), TrayVisualState::Blocked);

        // Handshake succeeded, but real data path not verified yet -> Connecting.
        st.handshake = HandshakeState::Established { age_secs: 2, peer_endpoint: "188.114.97.1:2408".into() };
        assert_eq!(st.tray_visual(), TrayVisualState::Connecting);

        // Real data verified -> Protected.
        st.data_path = DataPathState::Verified {
            rtt_ms: Some(28),
            checked_ago_secs: 5,
            probe_scope: "dns-1.1.1.1".into(),
        };
        assert_eq!(st.tray_visual(), TrayVisualState::Protected);

        // Stale handshake (>= 180s) -> Blocked.
        st.handshake = HandshakeState::Established { age_secs: 185, peer_endpoint: "188.114.97.1:2408".into() };
        assert_eq!(st.tray_visual(), TrayVisualState::Blocked);

        // Blackholed endpoint (handshake fresh, TX rising, 0 RX) -> Blocked.
        st.handshake = HandshakeState::Established { age_secs: 10, peer_endpoint: "162.159.192.1:2408".into() };
        st.data_path = DataPathState::Blackholed { tx_without_rx_secs: 6 };
        assert_eq!(st.tray_visual(), TrayVisualState::Blocked);

        // Idle guard -> Armed (never claims Protected).
        st.enforcement = EnforcementState::IdleGuarded { guarded_apps: 2 };
        assert_eq!(st.tray_visual(), TrayVisualState::Armed);

        // Explicit Off overrides everything.
        st.override_mode = OverrideMode::ExplicitlyOff;
        assert_eq!(st.tray_visual(), TrayVisualState::Off);
    }

    #[test]
    fn auto_connect_respects_grace_period_and_override_precedence() {
        let t0 = Instant::now();
        let mut ctrl = AutoConnectController::new(Duration::from_secs(15));

        // 0 configured apps -> Off.
        assert_eq!(ctrl.evaluate(0, 0, t0), (DesiredEngine::Off, None));
        // 1 configured app, 0 running -> IdleGuard.
        assert_eq!(ctrl.evaluate(1, 0, t0), (DesiredEngine::IdleGuard, None));
        // App launches -> TunnelActive immediately.
        assert_eq!(ctrl.evaluate(1, 1, t0 + Duration::from_secs(1)), (DesiredEngine::TunnelActive, None));
        // App exits -> stays TunnelActive during 15s grace.
        let (d, rem) = ctrl.evaluate(1, 0, t0 + Duration::from_secs(2));
        assert_eq!(d, DesiredEngine::TunnelActive);
        assert_eq!(rem, Some(15));
        let (d, rem) = ctrl.evaluate(1, 0, t0 + Duration::from_secs(12));
        assert_eq!(d, DesiredEngine::TunnelActive);
        assert_eq!(rem, Some(5));
        // App relaunches during grace -> grace cancelled.
        assert_eq!(ctrl.evaluate(1, 1, t0 + Duration::from_secs(13)), (DesiredEngine::TunnelActive, None));
        // App exits again and grace expires -> IdleGuard.
        let _ = ctrl.evaluate(1, 0, t0 + Duration::from_secs(20));
        assert_eq!(ctrl.evaluate(1, 0, t0 + Duration::from_secs(36)), (DesiredEngine::IdleGuard, None));

        // ManualAlwaysOn keeps tunnel up with 0 running apps.
        ctrl.set_override(OverrideMode::ManualAlwaysOn);
        assert_eq!(ctrl.evaluate(1, 0, t0 + Duration::from_secs(40)), (DesiredEngine::TunnelActive, None));

        // ExplicitlyOff overrides ManualAlwaysOn and running apps.
        ctrl.set_override(OverrideMode::ExplicitlyOff);
        assert_eq!(ctrl.evaluate(1, 3, t0 + Duration::from_secs(41)), (DesiredEngine::Off, None));
    }

    #[test]
    fn generation_guard_discards_stale_config_completions() {
        let mut ctrl = AutoConnectController::new(Duration::from_secs(15));
        let g1 = ctrl.bump_generation();
        assert!(ctrl.accept_generation(g1));
        let g2 = ctrl.bump_generation();
        assert!(!ctrl.accept_generation(g1));
        assert!(ctrl.accept_generation(g2));
    }

    #[test]
    fn service_state_tolerates_additive_unknown_fields() {
        let raw = r#"{"override_mode":"auto_connect","future_v2_field":true}"#;
        let st: ServiceState = serde_json::from_str(raw).expect("additive forward compat");
        assert_eq!(st.override_mode, OverrideMode::AutoConnect);
        assert_eq!(st.enforcement, EnforcementState::Off);
    }

    #[test]
    fn auto_connect_preference_persists_across_disconnect_and_does_not_force_connect() {
        let t0 = Instant::now();
        let mut ctrl = AutoConnectController::new(Duration::from_secs(15));
        ctrl.apply_startup_preference(true);
        assert!(ctrl.auto_connect_enabled());

        // User disconnects manually: preference stays true!
        ctrl.set_override(OverrideMode::ExplicitlyOff);
        assert!(ctrl.auto_connect_enabled());
        assert_eq!(ctrl.evaluate(1, 1, t0), (DesiredEngine::Off, None));

        // Toggling auto_connect OFF then ON while disconnected MUST NOT force-connect immediately.
        ctrl.set_auto_connect_enabled(false);
        assert!(!ctrl.auto_connect_enabled());
        ctrl.set_auto_connect_enabled(true);
        assert!(ctrl.auto_connect_enabled());
        assert_eq!(ctrl.evaluate(1, 1, t0), (DesiredEngine::Off, None));

        // Fresh startup with saved auto_connect=true arms and connects automatically.
        let mut rebooted = AutoConnectController::new(Duration::from_secs(15));
        rebooted.apply_startup_preference(true);
        assert_eq!(rebooted.evaluate(1, 1, t0), (DesiredEngine::TunnelActive, None));
    }
}
