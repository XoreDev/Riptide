//! `splitvpn-svc`: hardened privileged Windows Service owning WinDivert, WFP ALE
//! idle guard, WireGuard tunnel(s), and the local-only Named Pipe IPC server.

mod scm;

use anyhow::{bail, Context, Result};
use splitvpn_core::config::WgConfig;
use splitvpn_core::engine::{self, Engine};
use splitvpn_core::geo::{self, TraceInfo};
use splitvpn_core::ipc::{
    self, CallerIdentity, ErrorCode, IpcRequest, IpcResponse, MAX_APPS_COUNT,
    MAX_CONFIG_TEXT_BYTES, PIPE_NAME, SERVICE_PIPE_SDDL,
};
use splitvpn_core::receipts;
use splitvpn_core::rehearsal::{self, TimedTrialTracker};
use splitvpn_core::rules::{self, AppRules, Settings};
use splitvpn_core::scheduler::{StutterRing, StutterSample};
use splitvpn_core::state::{
    AppTrafficStat, AutoConnectController, DataPathState, DesiredEngine, EnforcementState,
    HandshakeState, OverrideMode, SavedProfileSummary, ServiceState,
};
use splitvpn_core::vault;
use splitvpn_core::win::{self, wfp::WfpAppBlocker, Address, Divert, WinDivertLib};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_GRACE_SECS: u64 = 15;
const MAX_IPC_WORKERS: usize = 16;
const RECONNECT_COOLDOWN: Duration = Duration::from_secs(3);

type PrepMsg = (u64, Result<WgConfig, String>);
type GeoMsg = (u64, Option<TraceInfo>, Option<TraceInfo>);

struct WorkerSlot(Arc<AtomicUsize>);
impl Drop for WorkerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ServiceRuntime {
    ctrl: AutoConnectController,
    settings: Settings,
    config_name: Option<String>,
    owner_sid: Option<String>,
    engine: Option<Engine>,
    blocker: Option<WfpAppBlocker>,
    desired_guarded: Vec<PathBuf>,
    applied_guarded: Vec<PathBuf>,
    cached_warp: Option<WgConfig>,
    cached_own: Option<WgConfig>,
    prep_rx: Option<mpsc::Receiver<PrepMsg>>,
    prep_status: Arc<Mutex<Option<String>>>,
    last_reconnect_at: Option<Instant>,
    last_error: Option<String>,
    last_rx_bytes: usize,
    last_stutter_voice_bytes: u64,
    last_stutter_bulk_bytes: u64,
    last_stutter_preempted: u64,
    last_stutter_at: Option<Instant>,
    stutter_ring: StutterRing,
    tx_without_rx_since: Option<Instant>,
    verified_rtt_ms: Option<u32>,
    verified_at: Option<Instant>,
    verified_exit: Option<TraceInfo>,
    verified_origin: Option<TraceInfo>,
    geo_rx: Option<mpsc::Receiver<GeoMsg>>,
    origin_rx: Option<mpsc::Receiver<Option<TraceInfo>>>,
    last_geo_attempt: Option<Instant>,
    home_country_conflict: Option<String>,
    saved_profiles: Vec<(String, WgConfig)>,
    active_apps: Vec<String>,
    grace_remaining: Option<u64>,
    trial: TimedTrialTracker,
    windivert_dir: PathBuf,
    data_root: PathBuf,
    stop_flag: Arc<AtomicBool>,
    idle_guard_active: Arc<AtomicBool>,
    sys: sysinfo::System,
}

/// Safe `%ProgramData%\splitvpn` root; refuses reparse points (C-4 fix).
fn secure_data_root() -> Result<PathBuf> {
    let pd = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .context("ProgramData environment variable is unset")?;
    let root = pd.join("splitvpn");
    if root.exists() && win::is_reparse_point(&root) {
        bail!("refusing to use reparse point {}", root.display());
    }
    Ok(root)
}

impl ServiceRuntime {
    fn new(
        data_root: PathBuf,
        windivert_dir: PathBuf,
        stop_flag: Arc<AtomicBool>,
        idle_guard_active: Arc<AtomicBool>,
    ) -> Self {
        Self {
            ctrl: AutoConnectController::new(Duration::from_secs(DEFAULT_GRACE_SECS)),
            settings: Settings {
                tunnel_dns: false,
                per_app_dns: true,
                bypass_lan: true,
                warp_tos_accepted: true,
                auto_connect: true,
                ..Default::default()
            },
            config_name: None,
            owner_sid: None,
            engine: None,
            blocker: None,
            desired_guarded: Vec::new(),
            applied_guarded: Vec::new(),
            cached_warp: None,
            cached_own: None,
            prep_rx: None,
            prep_status: Arc::new(Mutex::new(None)),
            last_reconnect_at: None,
            last_error: None,
            last_rx_bytes: 0,
            last_stutter_voice_bytes: 0,
            last_stutter_bulk_bytes: 0,
            last_stutter_preempted: 0,
            last_stutter_at: None,
            stutter_ring: StutterRing::default(),
            tx_without_rx_since: None,
            verified_rtt_ms: None,
            verified_at: None,
            verified_exit: None,
            verified_origin: None,
            geo_rx: None,
            origin_rx: None,
            last_geo_attempt: None,
            home_country_conflict: None,
            saved_profiles: Vec::new(),
            active_apps: Vec::new(),
            grace_remaining: None,
            trial: TimedTrialTracker::default(),
            windivert_dir,
            data_root,
            stop_flag,
            idle_guard_active,
            sys: sysinfo::System::new(),
        }
    }

    fn user_settings_path(&self) -> Option<PathBuf> {
        let sid = self.owner_sid.as_deref()?;
        let safe = ipc::sanitize_sid_dirname(sid).ok()?;
        let users_dir = self.data_root.join("users");
        if users_dir.exists() && win::is_reparse_point(&users_dir) {
            return None;
        }
        let user_dir = users_dir.join(safe);
        if user_dir.exists() && win::is_reparse_point(&user_dir) {
            return None;
        }
        Some(user_dir.join("settings.toml"))
    }

    fn user_vault_profile_path(&self) -> Option<PathBuf> {
        self.user_settings_path().map(|p| p.with_file_name("profile.wg.dpapi"))
    }

    fn user_warp_vault_path(&self) -> Option<PathBuf> {
        self.user_settings_path().map(|p| p.with_file_name("warp-account.dpapi"))
    }

    fn user_warp_legacy_toml_path(&self) -> Option<PathBuf> {
        self.user_settings_path().map(|p| p.with_file_name("warp-account.toml"))
    }

    /// Sync the currently selected named `.dpapi` profile into `profile.wg.dpapi`
    /// so service restarts always resume the exact active server (B-5, B-6).
    fn sync_active_vault_profile(&self, profile_name: &str) {
        let Some(dir) = self.user_profiles_dir() else { return };
        let Some(vp) = self.user_vault_profile_path() else { return };
        let src = dir.join(format!("{profile_name}.dpapi"));
        if let Ok(Some(mut bytes)) = vault::read_protected(&src, "wg-profile") {
            let _ = vault::atomic_write_protected(&vp, &bytes, "wg-profile");
            vault::zeroize_bytes(&mut bytes);
        }
    }

    /// Active (non-paused) apps used for rule matching and WFP guarding.
    fn effective_apps(&self) -> Vec<PathBuf> {
        if self.settings.paused_apps.is_empty() {
            return self.settings.apps.clone();
        }
        let paused: HashSet<String> = self.settings.paused_apps.iter().map(|p| rules::normalize(p)).collect();
        self.settings
            .apps
            .iter()
            .filter(|p| !paused.contains(&rules::normalize(p)))
            .cloned()
            .collect()
    }

    fn user_profiles_dir(&self) -> Option<PathBuf> {
        let dir = self.user_settings_path()?.with_file_name("profiles");
        if dir.exists() && win::is_reparse_point(&dir) {
            return None;
        }
        Some(dir)
    }

    fn sanitize_profile_name(raw: &str) -> Option<String> {
        let base = PathBuf::from(raw)
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cleaned: String = base
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
            .collect();
        let trimmed = cleaned.trim().to_string();
        if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains("..") {
            return None;
        }
        Some(trimmed)
    }

    fn save_named_profile(&mut self, name: &str, text: &str, cfg: WgConfig) -> Result<()> {
        let safe = Self::sanitize_profile_name(name).context("invalid profile filename")?;
        if let Some(dir) = self.user_profiles_dir() {
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(format!("{safe}.dpapi"));
            vault::atomic_write_protected(&path, text.as_bytes(), "wg-profile")?;
        }
        if let Some(slot) = self.saved_profiles.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&safe)) {
            slot.1 = cfg;
        } else if self.saved_profiles.len() < 32 {
            self.saved_profiles.push((safe, cfg));
            self.saved_profiles.sort_by_key(|(n, _)| n.to_ascii_lowercase());
        }
        Ok(())
    }

    fn load_saved_profiles(&mut self) {
        self.saved_profiles.clear();
        let Some(dir) = self.user_profiles_dir() else { return };
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        for ent in rd.flatten().take(32) {
            let p = ent.path();
            if win::is_reparse_point(&p) || !p.is_file() {
                continue;
            }
            let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let Some(name) = fname.strip_suffix(".dpapi") else { continue };
            if let Ok(Some(mut bytes)) = vault::read_protected(&p, "wg-profile") {
                if let Ok(text) = std::str::from_utf8(&bytes)
                    && let Ok(cfg) = WgConfig::parse(text)
                {
                    self.saved_profiles.push((name.to_string(), cfg));
                }
                vault::zeroize_bytes(&mut bytes);
            }
        }
        self.saved_profiles.sort_by_key(|(n, _)| n.to_ascii_lowercase());
    }

    fn saved_profile_summaries(&self) -> Vec<SavedProfileSummary> {
        self.saved_profiles
            .iter()
            .map(|(name, _)| {
                let (cc, cname) = geo::infer_country_from_profile_name(name)
                    .unwrap_or(("??", "Custom server"));
                let active = self.settings.use_own_config
                    && self
                        .config_name
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(name));
                SavedProfileSummary {
                    name: name.clone(),
                    country_code: cc.into(),
                    country_name: cname.into(),
                    active,
                }
            })
            .collect()
    }

    /// Find a saved `.conf` profile whose inferred country differs from `home_cc`.
    fn find_foreign_profile(&self, home_cc: &str) -> Option<(String, WgConfig)> {
        self.saved_profiles
            .iter()
            .find(|(name, _)| {
                geo::infer_country_from_profile_name(name)
                    .is_some_and(|(cc, _)| !cc.eq_ignore_ascii_case(home_cc))
            })
            .or_else(|| {
                // Fall back to any saved profile not explicitly tagged with home_cc
                self.saved_profiles.iter().find(|(name, _)| {
                    geo::infer_country_from_profile_name(name)
                        .is_none_or(|(cc, _)| !cc.eq_ignore_ascii_case(home_cc))
                })
            })
            .cloned()
    }

    fn evaluate_home_country_policy(&mut self) {
        if !self.settings.avoid_home_country {
            self.home_country_conflict = None;
            return;
        }
        let Some(orig) = self.verified_origin.clone() else {
            return;
        };
        let home_cc = orig.country_code.as_str();
        let home_name = orig.country_name.as_str();

        // Check whether current active exit (verified live OR inferred from selected .conf) is in home_cc.
        let live_same = self
            .verified_exit
            .as_ref()
            .is_some_and(|ex| ex.country_code.eq_ignore_ascii_case(home_cc));
        let conf_same = self.settings.use_own_config
            && self.config_name.as_deref().is_some_and(|n| {
                geo::infer_country_from_profile_name(n)
                    .is_some_and(|(cc, _)| cc.eq_ignore_ascii_case(home_cc))
            });

        if !live_same && !conf_same {
            self.home_country_conflict = None;
            return;
        }

        // If a saved custom `.conf` profile exists in a different country, switch automatically!
        if let Some((foreign_name, foreign_cfg)) = self.find_foreign_profile(home_cc) {
            let already_on_it = self.settings.use_own_config
                && self
                    .config_name
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(&foreign_name));
            if !already_on_it {
                self.settings.use_own_config = true;
                self.settings.active_profile_name = Some(foreign_name.clone());
                self.config_name = Some(foreign_name.clone());
                self.cached_own = Some(foreign_cfg);
                self.sync_active_vault_profile(&foreign_name);
                self.home_country_conflict = None;
                self.save_user_settings();
                if self.engine.is_some() {
                    self.ensure_idle_guard();
                    self.stop_engine();
                }
                return;
            }
        }

        self.home_country_conflict = Some(if !self.settings.use_own_config {
            format!(
                "Avoid My Country is on, but Free WARP always connects to your nearest server ({home_name}). Import a free WireGuard .conf from another country (such as Netherlands, Germany, or Japan) and SplitVPN will automatically skip {home_name} servers."
            )
        } else {
            let cname = self.config_name.as_deref().unwrap_or("your current .conf");
            format!(
                "Avoid My Country is on, but '{cname}' exits in your home country ({home_name}). Import a WireGuard .conf from another country to switch automatically."
            )
        });
    }

    fn load_user_settings(&mut self) {
        let Some(path) = self.user_settings_path() else { return };
        if path.exists() && !win::is_reparse_point(&path) {
            if let Ok(s) = Settings::load(&path) {
                self.settings = s;
                self.ctrl.apply_startup_preference(self.settings.auto_connect);
            }
        }
        // Load DPAPI-protected WireGuard profile(s) from service vault (never plaintext on disk).
        self.load_saved_profiles();
        // Restore persisted active profile name across restarts (B-5, B-6 fix).
        if let Some(saved_name) = self.settings.active_profile_name.clone()
            && let Some((found_name, found_cfg)) = self
                .saved_profiles
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(&saved_name))
                .cloned()
        {
            self.config_name = Some(found_name);
            self.cached_own = Some(found_cfg);
        } else if let Some(vp) = self.user_vault_profile_path()
            && let Ok(Some(mut bytes)) = vault::read_protected(&vp, "wg-profile")
        {
            if let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(cfg) = WgConfig::parse(text)
            {
                self.cached_own = Some(cfg);
            }
            vault::zeroize_bytes(&mut bytes);
        }
        // Kick off one background direct origin check so home country is known before Connect.
        if self.verified_origin.is_none() && self.origin_rx.is_none() {
            let (tx, rx) = mpsc::channel();
            self.origin_rx = Some(rx);
            let _ = std::thread::Builder::new().name("origin-probe".into()).spawn(move || {
                let _ = tx.send(geo::fetch_cloudflare_trace(Duration::from_secs(4)).ok());
            });
        }
    }

    fn save_user_settings(&mut self) {
        let Some(path) = self.user_settings_path() else { return };
        if self.data_root.exists() && win::is_reparse_point(&self.data_root) {
            self.last_error = Some("Refused saving settings to reparse point.".into());
            return;
        }
        if let Err(e) = self.settings.save(&path) {
            self.last_error = Some(format!("Could not save settings: {e}"));
        }
    }

    fn reset_user_session(&mut self) {
        self.invalidate_prep();
        self.stop_engine();
        self.clear_blocker();
        self.owner_sid = None;
        self.cached_own = None;
        self.cached_warp = None;
        self.saved_profiles.clear();
        self.home_country_conflict = None;
        self.origin_rx = None;
        self.active_apps.clear();
        self.trial = TimedTrialTracker::default();
        self.settings = Settings {
            tunnel_dns: false,
            per_app_dns: true,
            bypass_lan: true,
            warp_tos_accepted: true,
            auto_connect: true,
            ..Default::default()
        };
        self.config_name = None;
        self.ctrl.apply_startup_preference(true);
    }

    fn invalidate_prep(&mut self) {
        self.ctrl.bump_generation();
        self.prep_rx = None;
        *self.prep_status.lock().unwrap() = None;
    }

    fn stop_engine(&mut self) {
        if let Some(e) = self.engine.take() {
            e.stop();
        }
        self.last_rx_bytes = 0;
        self.last_stutter_voice_bytes = 0;
        self.last_stutter_bulk_bytes = 0;
        self.last_stutter_preempted = 0;
        self.last_stutter_at = None;
        self.stutter_ring = StutterRing::default();
        self.tx_without_rx_since = None;
        self.verified_rtt_ms = None;
        self.verified_at = None;
        self.verified_exit = None;
        self.geo_rx = None;
        self.last_geo_attempt = None;
    }

    fn clear_blocker(&mut self) {
        if let Some(mut b) = self.blocker.take() {
            let _ = b.clear();
        }
        self.desired_guarded.clear();
        self.applied_guarded.clear();
        self.idle_guard_active.store(false, Ordering::Release);
    }

    /// Expand version-wildcarded rules to concrete local `.exe` files on disk.
    fn concrete_guarded_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for p in &self.effective_apps() {
            if !win::is_reparse_point(p) && p.exists() && seen.insert(rules::normalize(p)) {
                out.push(p.clone());
            }
            if let (Some(exe_name), Some(parent)) = (p.file_name(), p.parent())
                && let Some(grandparent) = parent.parent()
                && !win::is_reparse_point(grandparent)
                && let Ok(entries) = std::fs::read_dir(grandparent)
            {
                let rule = AppRules::new(std::slice::from_ref(p));
                for ent in entries.flatten().take(32) {
                    let cand = ent.path().join(exe_name);
                    if !win::is_reparse_point(&cand)
                        && cand.exists()
                        && rule.matches(&cand)
                        && seen.insert(rules::normalize(&cand))
                    {
                        out.push(cand);
                    }
                }
            }
        }
        out
    }

    /// Install/refresh dynamic WFP ALE idle block filters without 1 Hz thrashing (M-1 fix).
    fn ensure_idle_guard(&mut self) {
        let desired = self.concrete_guarded_paths();
        if self.blocker.is_some() && self.desired_guarded == desired {
            return;
        }
        self.desired_guarded = desired.clone();
        if desired.is_empty() {
            self.clear_blocker();
            return;
        }
        match WfpAppBlocker::open() {
            Ok(mut b) => {
                let mut applied = Vec::new();
                for p in &desired {
                    if let Err(e) = b.block_app(p) {
                        self.last_error = Some(format!("WFP guard for {}: {e}", p.display()));
                    } else {
                        applied.push(p.clone());
                    }
                }
                // Swap new active session in before dropping old one (no unguarded gap).
                let old = self.blocker.replace(b);
                drop(old);
                self.applied_guarded = applied;
                self.idle_guard_active.store(!self.applied_guarded.is_empty(), Ordering::Release);
            }
            Err(e) => {
                self.last_error = Some(format!("WFP idle guard unavailable: {e}"));
            }
        }
    }

    fn start_tunnel_with(&mut self, cfg: &WgConfig) {
        let active_rules = AppRules::new(&self.effective_apps());
        let primary_name = if self.settings.use_own_config {
            self.config_name.clone().unwrap_or_else(|| "Custom server".into())
        } else {
            "Cloudflare WARP".into()
        };
        // Collect unique secondary WireGuard profiles referenced by per-app exit pins.
        let mut secondary_exits = Vec::new();
        let mut seen_sec = HashSet::new();
        for prof_name in self.settings.app_exits.values() {
            if self.settings.use_own_config
                && self.config_name.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(prof_name))
            {
                continue;
            }
            if seen_sec.insert(prof_name.to_ascii_lowercase())
                && let Some((found_name, found_cfg)) = self
                    .saved_profiles
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(prof_name))
                    .cloned()
            {
                secondary_exits.push(engine::SecondaryExitSpec { name: found_name, cfg: found_cfg });
            }
        }
        let opts = engine::EngineOptions {
            primary_name,
            rules: active_rules,
            split_mode: self.settings.split_mode,
            tunnel_dns: self.settings.tunnel_dns,
            per_app_dns: self.settings.per_app_dns,
            bypass_lan: self.settings.bypass_lan,
            protect_child_processes: self.settings.protect_child_processes,
            voice_priority_apps: self.settings.voice_priority_apps.clone(),
            dns_filter_mode: self.settings.dns_filter_mode,
            bypass_domains: self.settings.bypass_domains.clone(),
            secondary_exits,
            app_exits: self.settings.app_exits.clone(),
        };
        match Engine::start_advanced(cfg, opts, &self.windivert_dir) {
            Ok(eng) => {
                self.engine = Some(eng);
                // Remove WFP block ONLY after WinDivert NETWORK is actively capturing!
                self.clear_blocker();
                self.last_error = None;
                self.last_rx_bytes = 0;
                self.last_stutter_voice_bytes = 0;
                self.last_stutter_bulk_bytes = 0;
                self.last_stutter_preempted = 0;
                self.last_stutter_at = Some(Instant::now());
                self.stutter_ring = StutterRing::default();
                self.tx_without_rx_since = None;
                self.verified_rtt_ms = None;
                self.verified_at = None;
                self.verified_exit = None;
                self.geo_rx = None;
                self.last_geo_attempt = None;
            }
            Err(e) => {
                // Keep WFP guard engaged so selected apps stay safely blocked on engine failure.
                self.ensure_idle_guard();
                self.last_error = Some(format!("Engine start failed: {e:#}"));
            }
        }
    }

    fn ensure_tunnel_active(&mut self) {
        if self.engine.is_some() {
            return;
        }
        // Keep WFP block armed while preparing/starting tunnel (eliminates M-1 leak window!).
        self.ensure_idle_guard();

        if let Some(rx) = &self.prep_rx {
            match rx.try_recv() {
                Ok((gen_id, Ok(cfg))) => {
                    self.prep_rx = None;
                    *self.prep_status.lock().unwrap() = None;
                    if self.ctrl.accept_generation(gen_id) {
                        self.cached_warp = Some(cfg.clone());
                        self.start_tunnel_with(&cfg);
                    }
                    return;
                }
                Ok((gen_id, Err(e))) => {
                    self.prep_rx = None;
                    *self.prep_status.lock().unwrap() = None;
                    if self.ctrl.accept_generation(gen_id) {
                        self.last_error = Some(e);
                    }
                    return;
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.prep_rx = None;
                    *self.prep_status.lock().unwrap() = None;
                }
            }
        }

        if self.settings.use_own_config {
            match self.cached_own.clone() {
                Some(cfg) => self.start_tunnel_with(&cfg),
                None => self.last_error = Some("Import a valid WireGuard .conf profile first.".into()),
            }
            return;
        }
        if let Some(cfg) = self.cached_warp.clone() {
            self.start_tunnel_with(&cfg);
            return;
        }
        // Terms of Service are agreed on install/use per README.md; connect seamlessly via personal WARP.
        self.settings.warp_tos_accepted = true;
        let (Some(warp_dpapi), legacy_toml) = (self.user_warp_vault_path(), self.user_warp_legacy_toml_path()) else {
            self.last_error = Some("Cannot determine secure per-user storage path.".into());
            return;
        };
        let req_gen = self.ctrl.bump_generation();
        let (tx, rx) = mpsc::channel();
        let status = self.prep_status.clone();
        *status.lock().unwrap() = Some("Finding fastest WARP server...".into());
        let _ = std::thread::Builder::new().name("warp-prep".into()).spawn(move || {
            let report = |m: &str| {
                *status.lock().unwrap() = Some(m.to_string());
            };
            let res = splitvpn_core::warp::prepare_protected(
                &warp_dpapi,
                legacy_toml.as_deref(),
                true,
                &report,
            )
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send((req_gen, res));
        });
        self.prep_rx = Some(rx);
    }

    fn scan_running_selected(&mut self) {
        let eff = self.effective_apps();
        if eff.is_empty() && self.settings.split_mode == rules::SplitMode::Include {
            self.active_apps.clear();
            return;
        }
        self.sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let rules = AppRules::new(&eff);
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        for p in self.sys.processes().values() {
            if let Some(exe) = p.exe()
                && rules.matches(exe)
            {
                let name = p.name().to_string_lossy().into_owned();
                if seen.insert(name.to_lowercase()) {
                    names.push(name);
                }
            }
        }
        names.sort_by_key(|a| a.to_lowercase());
        self.active_apps = names;
    }

    fn hot_swap_or_restart_for_policy(&mut self, dns_changed: bool) {
        let eff = self.effective_apps();
        if let Some(eng) = &self.engine {
            if dns_changed {
                self.ensure_idle_guard();
                self.stop_engine();
            } else if eff.is_empty() && self.settings.split_mode == rules::SplitMode::Include {
                self.stop_engine();
                self.clear_blocker();
            } else {
                eng.update_policy_with_exit_names(
                    AppRules::new(&eff),
                    self.settings.split_mode,
                    self.settings.protect_child_processes,
                    &self.settings.voice_priority_apps,
                    &self.settings.app_exits,
                );
                let active_dns = if self.settings.per_app_dns {
                    self.active_wg_config().and_then(|c| c.dns_ipv4())
                } else {
                    None
                };
                eng.update_router_options(self.settings.bypass_lan, active_dns);
                eng.update_filtering(self.settings.dns_filter_mode, self.settings.bypass_domains.clone());
            }
        }
    }

    fn active_wg_config(&self) -> Option<&WgConfig> {
        if self.settings.use_own_config {
            self.cached_own.as_ref()
        } else {
            self.cached_warp.as_ref()
        }
    }

    fn reconcile(&mut self, now: Instant) {
        // Ticket 7: auto-revert any expired timed rule trial before reconciling (hot-swap when DNS unchanged, B-15).
        if let Some((prev_apps, prev_dns)) = self.trial.poll_expired(now) {
            let dns_changed = prev_dns != self.settings.tunnel_dns;
            self.settings.apps = prev_apps;
            self.settings.tunnel_dns = prev_dns;
            self.save_user_settings();
            self.hot_swap_or_restart_for_policy(dns_changed);
        }
        let configured_count = if self.settings.split_mode == rules::SplitMode::Exclude {
            1
        } else {
            self.effective_apps().len()
        };
        let active_count = if self.settings.split_mode == rules::SplitMode::Exclude {
            1
        } else {
            self.active_apps.len()
        };
        let (desired, grace_rem) = self.ctrl.evaluate(configured_count, active_count, now);
        self.grace_remaining = grace_rem;

        match desired {
            DesiredEngine::Off => {
                self.invalidate_prep();
                self.stop_engine();
                self.clear_blocker();
            }
            DesiredEngine::IdleGuard => {
                self.ensure_idle_guard();
                self.stop_engine();
            }
            DesiredEngine::TunnelActive => {
                self.ensure_tunnel_active();
            }
        }

        // Poll one-shot startup direct origin probe so home country is known early.
        if let Some(rx) = &self.origin_rx {
            match rx.try_recv() {
                Ok(orig) => {
                    self.origin_rx = None;
                    if orig.is_some() {
                        self.verified_origin = orig;
                        self.evaluate_home_country_policy();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.origin_rx = None;
                }
            }
        }

        // Poll background in-tunnel exit & direct origin trace probe.
        if let Some(rx) = &self.geo_rx {
            match rx.try_recv() {
                Ok((gen_id, exit_info, origin_info)) => {
                    self.geo_rx = None;
                    if gen_id == self.ctrl.config_generation() && self.engine.is_some() {
                        if exit_info.is_some() {
                            self.verified_exit = exit_info;
                        }
                        if origin_info.is_some() {
                            self.verified_origin = origin_info;
                        }
                        self.evaluate_home_country_policy();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.geo_rx = None;
                }
            }
        }

        if let Some(eng) = &self.engine {
            let st = eng.stats();
            if let Some(rtt) = st.rtt_ms {
                self.verified_rtt_ms = Some(rtt);
            }
            if st.rx_bytes > self.last_rx_bytes {
                self.last_rx_bytes = st.rx_bytes;
                self.verified_at = Some(now);
                self.tx_without_rx_since = None;
            } else if st.tx_bytes > 0 && st.rx_bytes == 0 && st.handshake_age.is_some() {
                self.tx_without_rx_since.get_or_insert(now);
            }

            // Once WireGuard handshake succeeds, probe exact exit city/country/IP through
            // the live tunnel (once per session, retrying after 15s only on failure).
            if st.handshake_age.is_some()
                && self.verified_exit.is_none()
                && self.geo_rx.is_none()
                && self
                    .last_geo_attempt
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(15))
            {
                self.last_geo_attempt = Some(now);
                let probe = eng.probe_handle();
                let need_origin = self.verified_origin.is_none();
                let cur_gen = self.ctrl.config_generation();
                let (tx, rx) = mpsc::channel();
                self.geo_rx = Some(rx);
                let _ = std::thread::Builder::new().name("geo-probe".into()).spawn(move || {
                    let exit_info = probe.fetch_exit_trace(Duration::from_secs(4)).ok();
                    let origin_info = if need_origin {
                        geo::fetch_cloudflare_trace(Duration::from_secs(4)).ok()
                    } else {
                        None
                    };
                    let _ = tx.send((cur_gen, exit_info, origin_info));
                });
            }

            let elapsed = self
                .last_stutter_at
                .map(|t| now.saturating_duration_since(t))
                .unwrap_or_else(|| Duration::from_secs(1));
            if elapsed >= Duration::from_secs(1) {
                let secs = elapsed.as_secs_f64().max(0.5);
                let delta_voice = st.voice_bytes.saturating_sub(self.last_stutter_voice_bytes);
                let delta_bulk = st.bulk_bytes.saturating_sub(self.last_stutter_bulk_bytes);
                let delta_preempt = st.voice_preempted_pkts.saturating_sub(self.last_stutter_preempted);
                let voice_kbps = ((delta_voice as f64 * 8.0) / 1000.0 / secs).round() as u32;
                let bulk_kbps = ((delta_bulk as f64 * 8.0) / 1000.0 / secs).round() as u32;
                self.stutter_ring.push(StutterSample {
                    secs_ago: 0,
                    local_queue_delay_us: st.max_queue_delay_us,
                    peer_rtt_ms: st.rtt_ms.or(self.verified_rtt_ms),
                    voice_kbps,
                    bulk_kbps,
                    voice_preempted_pkts: delta_preempt.min(u32::MAX as u64) as u32,
                });
                self.last_stutter_voice_bytes = st.voice_bytes;
                self.last_stutter_bulk_bytes = st.bulk_bytes;
                self.last_stutter_preempted = st.voice_preempted_pkts;
                self.last_stutter_at = Some(now);
            }
        }
    }

    fn snapshot(&self) -> ServiceState {
        let now = Instant::now();
        let prep_status = self.prep_status.lock().unwrap().clone();
        let (handshake, data_path, tx_bytes, rx_bytes, tunnelled_flows, packets_tunnelled, endpoint, tunnel_ip, eng_err, app_traffic) =
            if let Some(eng) = &self.engine {
                let s = eng.stats();
                let ep_str = s.endpoint.map(|e| e.to_string());
                let hs = match (s.handshake_age, &ep_str) {
                    (Some(age), Some(ep)) => HandshakeState::Established {
                        age_secs: age.as_secs(),
                        peer_endpoint: ep.clone(),
                    },
                    _ => HandshakeState::Handshaking,
                };
                let dp = if let Some(since) = self.tx_without_rx_since
                    && now.saturating_duration_since(since) >= Duration::from_secs(5)
                {
                    DataPathState::Blackholed {
                        tx_without_rx_secs: now.saturating_duration_since(since).as_secs(),
                    }
                } else if let Some(vt) = self.verified_at {
                    DataPathState::Verified {
                        rtt_ms: self.verified_rtt_ms,
                        checked_ago_secs: now.saturating_duration_since(vt).as_secs(),
                        probe_scope: "live-tunnel-rx".into(),
                    }
                } else {
                    DataPathState::Unverified
                };
                let traffic = s
                    .app_bytes
                    .into_iter()
                    .map(|(app_name, tx_bytes, rx_bytes)| AppTrafficStat { app_name, tx_bytes, rx_bytes })
                    .collect();
                (
                    hs,
                    dp,
                    s.tx_bytes as u64,
                    s.rx_bytes as u64,
                    s.tunnelled_flows,
                    s.packets_tunnelled,
                    ep_str,
                    s.tunnel_ip.map(|ip| ip.to_string()),
                    s.last_error,
                    traffic,
                )
            } else {
                (HandshakeState::None, DataPathState::Unverified, 0, 0, 0, 0, None, None, None, Vec::new())
            };

        let enforcement = if self.ctrl.override_mode() == OverrideMode::ExplicitlyOff {
            EnforcementState::Off
        } else if self.engine.is_some() {
            EnforcementState::Capturing { active_apps: self.active_apps.clone() }
        } else if self.blocker.is_some() {
            EnforcementState::IdleGuarded { guarded_apps: self.applied_guarded.len() }
        } else if let Some(err) = &self.last_error {
            EnforcementState::Degraded { reason: err.clone() }
        } else {
            EnforcementState::Off
        };

        ServiceState {
            override_mode: self.ctrl.override_mode(),
            auto_connect_enabled: self.ctrl.auto_connect_enabled(),
            enforcement,
            handshake,
            data_path,
            config_generation: self.ctrl.config_generation(),
            grace_remaining_secs: self.grace_remaining,
            tx_bytes,
            rx_bytes,
            tunnelled_flows,
            packets_tunnelled,
            tunnel_ip,
            endpoint,
            apps: self.settings.apps.clone(),
            tunnel_dns: self.settings.tunnel_dns,
            use_own_config: self.settings.use_own_config,
            config_name: self.config_name.clone(),
            warp_tos_accepted: self.settings.warp_tos_accepted,
            preparing_status: prep_status,
            last_error: eng_err.or_else(|| self.last_error.clone()),
            owner_sid: self.owner_sid.clone(),
            active_trial: self.trial.info(now),
            exits: self.engine.as_ref().map(|e| e.exit_summaries()).unwrap_or_default(),
            protect_child_processes: self.settings.protect_child_processes,
            voice_priority_apps: self.settings.voice_priority_apps.clone(),
            stutter_samples: self.stutter_ring.snapshot(),
            verified_exit: self.verified_exit.clone(),
            verified_origin: self.verified_origin.clone(),
            avoid_home_country: self.settings.avoid_home_country,
            home_country_conflict: self.home_country_conflict.clone(),
            saved_profiles: self.saved_profile_summaries(),
            show_individual_processes: self.settings.show_individual_processes,
            run_on_startup: self.settings.run_on_startup,
            start_minimized: self.settings.start_minimized,
            per_app_dns: self.settings.per_app_dns,
            bypass_lan: self.settings.bypass_lan,
            instant_socket_handoff: self.settings.instant_socket_handoff,
            split_mode: self.settings.split_mode,
            paused_apps: self.settings.paused_apps.clone(),
            app_exits: self.settings.app_exits.clone(),
            dns_filter_mode: self.settings.dns_filter_mode,
            bypass_domains: self.settings.bypass_domains.clone(),
            app_traffic,
            effective_mtu: self
                .engine
                .as_ref()
                .map(|e| e.stats().effective_mtu)
                .unwrap_or_else(|| self.active_wg_config().map(|c| c.mtu).unwrap_or(1280)),
        }
    }

    fn handle_request(&mut self, caller: &CallerIdentity, req: IpcRequest) -> IpcResponse {
        if let Err((code, message)) = ipc::authorize_request(caller, self.owner_sid.as_deref(), &req) {
            return IpcResponse::Error { code, message };
        }
        // Never bind owner_sid on Hello (H-4 fix); bind only on first authenticated interactive request.
        if !matches!(req, IpcRequest::Hello { .. })
            && self.owner_sid.is_none()
            && caller.session_id != 0
            && let Ok(safe_sid) = ipc::sanitize_sid_dirname(&caller.user_sid)
        {
            self.owner_sid = Some(safe_sid);
            self.load_user_settings();
        }
        match req {
            IpcRequest::Hello { min_proto, max_proto, .. } => match ipc::negotiate_protocol(min_proto, max_proto) {
                Some(v) => IpcResponse::Welcome {
                    negotiated_proto: v,
                    service_version: SERVICE_VERSION.into(),
                    capabilities: vec![
                        "state_v1".into(),
                        "wfp_idle_guard".into(),
                        "auto_connect".into(),
                    ],
                },
                None => IpcResponse::Error {
                    code: ErrorCode::IncompatibleProtocol,
                    message: format!(
                        "Client protocol {min_proto}..={max_proto} incompatible with service {}..={}",
                        ipc::PROTO_MIN,
                        ipc::PROTO_MAX
                    ),
                },
            },
            IpcRequest::GetState => IpcResponse::State { state: Box::new(self.snapshot()) },
            IpcRequest::SetOverride { mode } => {
                self.ctrl.set_override(mode);
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetAutoConnect { enabled } => {
                self.settings.auto_connect = enabled;
                self.ctrl.set_auto_connect_enabled(enabled);
                self.save_user_settings();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetApps { apps } => {
                if apps.len() > MAX_APPS_COUNT {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: format!("At most {MAX_APPS_COUNT} app rules are allowed."),
                    };
                }
                for p in &apps {
                    if let Err(e) = win::validate_local_exe_path(p, caller.is_admin) {
                        return IpcResponse::Error { code: ErrorCode::InvalidRequest, message: e.to_string() };
                    }
                }
                let old_rules = AppRules::new(&self.settings.apps);
                let new_rules = AppRules::new(&apps);
                let mut changed_paths = Vec::new();
                for p in &apps {
                    if !old_rules.matches(p) {
                        changed_paths.push(p.clone());
                    }
                }
                for p in &self.settings.apps {
                    if !new_rules.matches(p) {
                        changed_paths.push(p.clone());
                    }
                }
                self.settings.apps = apps;
                self.last_error = None;
                self.save_user_settings();
                // Hot-swap rules into the live Engine with ZERO disconnect/re-handshake!
                self.hot_swap_or_restart_for_policy(false);
                self.scan_running_selected();
                // Opt-in 0s socket handoff: reset established TCP sockets for changed apps.
                if self.settings.instant_socket_handoff && !changed_paths.is_empty() && self.engine.is_some() {
                    let changed_rules = AppRules::new(&changed_paths);
                    let pids: Vec<u32> = self
                        .sys
                        .processes()
                        .iter()
                        .filter_map(|(pid, proc_info)| {
                            proc_info
                                .exe()
                                .filter(|exe| changed_rules.matches(exe))
                                .map(|_| pid.as_u32())
                        })
                        .collect();
                    let _ = win::reset_tcp_connections_for_pids(&pids);
                }
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetConfig {
                use_own_config,
                config_name,
                config_text,
                tunnel_dns,
                warp_tos_accepted,
            } => {
                // Machine-wide port-53 DNS redirect requires Admin privilege (H-2 fix).
                if tunnel_dns && !caller.is_admin {
                    return IpcResponse::Error {
                        code: ErrorCode::AccessDenied,
                        message: "Enabling machine-wide DNS tunnelling requires administrator privileges.".into(),
                    };
                }
                if let Some(ref text) = config_text {
                    if text.len() > MAX_CONFIG_TEXT_BYTES {
                        return IpcResponse::Error {
                            code: ErrorCode::InvalidRequest,
                            message: format!("WireGuard config exceeds {MAX_CONFIG_TEXT_BYTES} byte limit."),
                        };
                    }
                    match WgConfig::parse(text) {
                        Ok(cfg) => {
                            // Persist profile encrypted via DPAPI under service identity (zero plaintext keys on disk).
                            if let Some(vp) = self.user_vault_profile_path() {
                                if let Err(e) = vault::atomic_write_protected(&vp, text.as_bytes(), "wg-profile") {
                                    return IpcResponse::Error {
                                        code: ErrorCode::Internal,
                                        message: format!("Failed to store profile in DPAPI vault: {e}"),
                                    };
                                }
                            }
                            let clean_name = config_name
                                .as_deref()
                                .and_then(Self::sanitize_profile_name)
                                .unwrap_or_else(|| "imported.conf".into());
                            let _ = self.save_named_profile(&clean_name, text, cfg.clone());
                            self.cached_own = Some(cfg);
                            self.config_name = Some(clean_name.clone());
                            self.settings.active_profile_name = Some(clean_name);
                        }
                        Err(e) => {
                            return IpcResponse::Error {
                                code: ErrorCode::InvalidRequest,
                                message: format!("Invalid WireGuard configuration: {e}"),
                            };
                        }
                    }
                }
                self.invalidate_prep();
                self.last_error = None;
                self.settings.use_own_config = use_own_config;
                self.settings.tunnel_dns = tunnel_dns;
                self.settings.warp_tos_accepted = warp_tos_accepted || !use_own_config;
                self.save_user_settings();
                self.evaluate_home_country_policy();
                self.ensure_idle_guard();
                self.stop_engine();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::ReconnectNow => {
                let now = Instant::now();
                if let Some(prev) = self.last_reconnect_at
                    && now.saturating_duration_since(prev) < RECONNECT_COOLDOWN
                {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "Reconnect is cooling down; try again in a few seconds.".into(),
                    };
                }
                self.last_reconnect_at = Some(now);
                self.invalidate_prep();
                self.cached_warp = None;
                self.ensure_idle_guard();
                self.stop_engine();
                self.reconcile(now);
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::GetReceipts => {
                let receipts = self.engine.as_ref().map(|e| e.receipts()).unwrap_or_default();
                IpcResponse::Receipts { receipts }
            }
            IpcRequest::PreviewRule { path } => {
                if let Err(e) = win::validate_local_exe_path(&path, caller.is_admin) {
                    return IpcResponse::Error { code: ErrorCode::InvalidRequest, message: e.to_string() };
                }
                IpcResponse::RulePreview { preview: receipts::preview_rule_matches(&path) }
            }
            IpcRequest::RehearseChange { change } => {
                let receipts_now = self.engine.as_ref().map(|e| e.receipts()).unwrap_or_default();
                let samples = rehearsal::build_local_samples(&self.settings.apps, &change, &receipts_now);
                let report = rehearsal::rehearse_policy(
                    &self.settings.apps,
                    self.settings.tunnel_dns,
                    &change,
                    &samples,
                );
                IpcResponse::Rehearsal { report }
            }
            IpcRequest::StartTrial { change, duration_secs } => {
                let (next_apps, next_dns) = change.apply_to(&self.settings.apps, self.settings.tunnel_dns);
                if next_dns && !self.settings.tunnel_dns && !caller.is_admin {
                    return IpcResponse::Error {
                        code: ErrorCode::AccessDenied,
                        message: "Enabling machine-wide DNS tunnelling requires administrator privileges.".into(),
                    };
                }
                if next_apps.len() > MAX_APPS_COUNT {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: format!("At most {MAX_APPS_COUNT} app rules are allowed."),
                    };
                }
                for p in &next_apps {
                    if let Err(e) = win::validate_local_exe_path(p, caller.is_admin) {
                        return IpcResponse::Error { code: ErrorCode::InvalidRequest, message: e.to_string() };
                    }
                }
                let now = Instant::now();
                self.trial.start(
                    self.settings.apps.clone(),
                    self.settings.tunnel_dns,
                    duration_secs,
                    change.summary(),
                    now,
                );
                let dns_changed = next_dns != self.settings.tunnel_dns;
                self.settings.apps = next_apps;
                self.settings.tunnel_dns = next_dns;
                self.save_user_settings();
                self.hot_swap_or_restart_for_policy(dns_changed);
                self.reconcile(now);
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::UndoTrial => {
                if let Some((prev_apps, prev_dns)) = self.trial.undo() {
                    let dns_changed = prev_dns != self.settings.tunnel_dns;
                    self.settings.apps = prev_apps;
                    self.settings.tunnel_dns = prev_dns;
                    self.save_user_settings();
                    self.hot_swap_or_restart_for_policy(dns_changed);
                    self.reconcile(Instant::now());
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::CommitTrial => {
                self.trial.commit();
                self.save_user_settings();
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetLineagePolicy { enabled } => {
                self.settings.protect_child_processes = enabled;
                self.save_user_settings();
                if let Some(eng) = &self.engine {
                    eng.update_policy(
                        AppRules::new(&self.settings.apps),
                        self.settings.protect_child_processes,
                        &self.settings.voice_priority_apps,
                    );
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetVoicePriority { app_name, enabled } => {
                let norm = app_name.trim().to_ascii_lowercase();
                if norm.is_empty() || norm.len() > 128 {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "Invalid app name for voice priority.".into(),
                    };
                }
                self.settings.voice_priority_apps.retain(|a| !a.eq_ignore_ascii_case(&norm));
                if enabled {
                    self.settings.voice_priority_apps.push(norm);
                }
                self.save_user_settings();
                if let Some(eng) = &self.engine {
                    eng.update_policy(
                        AppRules::new(&self.settings.apps),
                        self.settings.protect_child_processes,
                        &self.settings.voice_priority_apps,
                    );
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetAvoidHomeCountry { enabled } => {
                self.settings.avoid_home_country = enabled;
                self.save_user_settings();
                self.evaluate_home_country_policy();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetShowIndividualProcesses { enabled } => {
                self.settings.show_individual_processes = enabled;
                self.save_user_settings();
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetStartupOptions { run_on_startup, start_minimized } => {
                self.settings.run_on_startup = run_on_startup;
                self.settings.start_minimized = start_minimized;
                self.save_user_settings();
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetNetworkOptions { per_app_dns, bypass_lan, instant_socket_handoff } => {
                self.settings.per_app_dns = per_app_dns;
                self.settings.bypass_lan = bypass_lan;
                self.settings.instant_socket_handoff = instant_socket_handoff;
                self.save_user_settings();
                self.hot_swap_or_restart_for_policy(false);
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetSplitMode { mode } => {
                self.settings.split_mode = mode;
                self.save_user_settings();
                self.hot_swap_or_restart_for_policy(false);
                self.scan_running_selected();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetAppPaused { path, paused } => {
                if let Err(e) = win::validate_local_exe_path(&path, caller.is_admin) {
                    return IpcResponse::Error { code: ErrorCode::InvalidRequest, message: e.to_string() };
                }
                let target = rules::normalize(&path);
                self.settings.paused_apps.retain(|p| rules::normalize(p) != target);
                if paused {
                    self.settings.paused_apps.push(path);
                }
                self.save_user_settings();
                self.hot_swap_or_restart_for_policy(false);
                self.scan_running_selected();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetAppExit { path, profile_name } => {
                if let Err(e) = win::validate_local_exe_path(&path, caller.is_admin) {
                    return IpcResponse::Error { code: ErrorCode::InvalidRequest, message: e.to_string() };
                }
                let key = rules::normalize(&path);
                match profile_name {
                    Some(raw) => {
                        let Some(safe) = Self::sanitize_profile_name(&raw) else {
                            return IpcResponse::Error {
                                code: ErrorCode::InvalidRequest,
                                message: "Invalid saved profile name.".into(),
                            };
                        };
                        if !self.saved_profiles.iter().any(|(n, _)| n.eq_ignore_ascii_case(&safe)) {
                            return IpcResponse::Error {
                                code: ErrorCode::InvalidRequest,
                                message: format!("Saved profile '{safe}' not found."),
                            };
                        }
                        self.settings.app_exits.insert(key, safe);
                    }
                    None => {
                        self.settings.app_exits.remove(&key);
                    }
                }
                self.save_user_settings();
                // Restart engine smoothly if a new secondary exit tunnel needs to be spun up.
                if let Some(eng) = &self.engine {
                    let needed: HashSet<String> = self
                        .settings
                        .app_exits
                        .values()
                        .filter(|p| {
                            !(self.settings.use_own_config
                                && self.config_name.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(p)))
                        })
                        .cloned()
                        .collect();
                    if !eng.has_all_secondary_exits(&needed) {
                        self.ensure_idle_guard();
                        self.stop_engine();
                        self.reconcile(Instant::now());
                    }
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetDnsFilter { mode } => {
                self.settings.dns_filter_mode = mode;
                self.save_user_settings();
                if let Some(eng) = &self.engine {
                    eng.update_filtering(self.settings.dns_filter_mode, self.settings.bypass_domains.clone());
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SetBypassDomains { domains } => {
                let cleaned: Vec<String> = domains
                    .into_iter()
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty() && d.len() <= 128 && d.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'*')))
                    .take(64)
                    .collect();
                self.settings.bypass_domains = cleaned;
                self.save_user_settings();
                if let Some(eng) = &self.engine {
                    eng.update_filtering(self.settings.dns_filter_mode, self.settings.bypass_domains.clone());
                }
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::ImportProfilePack { profiles } => {
                if profiles.is_empty() || profiles.len() > 32 {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "Import pack must contain 1 to 32 WireGuard profiles.".into(),
                    };
                }
                let mut imported = 0usize;
                for (name, text) in profiles {
                    if text.len() > MAX_CONFIG_TEXT_BYTES {
                        continue;
                    }
                    if let Some(safe) = Self::sanitize_profile_name(&name)
                        && let Ok(cfg) = WgConfig::parse(&text)
                        && self.save_named_profile(&safe, &text, cfg).is_ok()
                    {
                        imported += 1;
                    }
                }
                if imported == 0 {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "No valid WireGuard .conf files found in import pack.".into(),
                    };
                }
                self.evaluate_home_country_policy();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::SelectSavedProfile { name } => {
                let Some(safe) = Self::sanitize_profile_name(&name) else {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "Invalid saved profile name.".into(),
                    };
                };
                let Some((found_name, cfg)) = self
                    .saved_profiles
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&safe))
                    .cloned()
                else {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: format!("Saved profile '{safe}' not found."),
                    };
                };
                self.invalidate_prep();
                self.last_error = None;
                self.settings.use_own_config = true;
                self.settings.active_profile_name = Some(found_name.clone());
                self.config_name = Some(found_name.clone());
                self.cached_own = Some(cfg);
                self.sync_active_vault_profile(&found_name);
                self.save_user_settings();
                self.evaluate_home_country_policy();
                self.ensure_idle_guard();
                self.stop_engine();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::DeleteSavedProfile { name } => {
                let Some(safe) = Self::sanitize_profile_name(&name) else {
                    return IpcResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "Invalid saved profile name.".into(),
                    };
                };
                self.saved_profiles.retain(|(n, _)| !n.eq_ignore_ascii_case(&safe));
                self.settings.app_exits.retain(|_, v| !v.eq_ignore_ascii_case(&safe));
                if let Some(dir) = self.user_profiles_dir() {
                    let _ = std::fs::remove_file(dir.join(format!("{safe}.dpapi")));
                }
                let deleted_active = self.config_name.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(&safe));
                if deleted_active {
                    self.config_name = None;
                    self.settings.active_profile_name = None;
                    self.cached_own = None;
                    if let Some((next_name, next_cfg)) = self.saved_profiles.first().cloned() {
                        self.config_name = Some(next_name.clone());
                        self.settings.active_profile_name = Some(next_name.clone());
                        self.cached_own = Some(next_cfg);
                        self.sync_active_vault_profile(&next_name);
                    } else {
                        self.settings.use_own_config = false;
                        if let Some(vp) = self.user_vault_profile_path() {
                            let _ = std::fs::remove_file(vp);
                        }
                    }
                    self.save_user_settings();
                    // Immediately stop and reconnect away from the deleted server (B-7 fix).
                    self.invalidate_prep();
                    self.ensure_idle_guard();
                    self.stop_engine();
                } else {
                    self.save_user_settings();
                }
                self.evaluate_home_country_policy();
                self.reconcile(Instant::now());
                IpcResponse::State { state: Box::new(self.snapshot()) }
            }
            IpcRequest::ExportRedactedSupport => {
                let snap = self.snapshot();
                let recs = self.engine.as_ref().map(|e| e.receipts()).unwrap_or_default();
                match splitvpn_core::replay::build_redacted_replay(
                    SERVICE_VERSION,
                    &snap,
                    &recs,
                    &snap.stutter_samples,
                ) {
                    Ok(bundle) => {
                        let json = serde_json::to_string_pretty(&bundle).unwrap_or_default();
                        IpcResponse::SupportBundle { redacted_json: json }
                    }
                    Err(e) => IpcResponse::Error {
                        code: ErrorCode::Internal,
                        message: format!("Redacted replay export blocked: {e}"),
                    },
                }
            }
            IpcRequest::ShutdownService => {
                self.stop_flag.store(true, Ordering::SeqCst);
                IpcResponse::Ok
            }
        }
    }
}

/// Pure kernel routing-table lookup (sends zero packets) returning the active
/// default outbound IPv4 address so Wi-Fi <-> Ethernet roaming is detected fast.
fn detect_default_local_ipv4() -> Option<std::net::Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

fn run_service_loop(
    stop: &AtomicBool,
    session_reset: &AtomicBool,
    power_resume: &AtomicBool,
    pipe_name: &str,
    sddl: &str,
) {
    let data_root = match secure_data_root() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fatal: {e:#}");
            return;
        }
    };
    let stop_arc = Arc::new(AtomicBool::new(false));
    let idle_guard_active = Arc::new(AtomicBool::new(false));
    let rt = Arc::new(Mutex::new(ServiceRuntime::new(
        data_root,
        engine::exe_dir(),
        stop_arc.clone(),
        idle_guard_active.clone(),
    )));

    // Create first listening instance with FILE_FLAG_FIRST_PIPE_INSTANCE (C-2).
    // The accept loop always pre-creates the next listening instance BEFORE
    // spawning the worker that owns `stream`, so the kernel pipe refcount never
    // drops to 0 (1 -> 2 -> 1) and no idle anchor handle steals client connects.
    let first_listener = match ipc::create_pipe_instance(pipe_name, sddl, true) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("fatal: could not create first named pipe {pipe_name}: {e}");
            return;
        }
    };

    // Optional lightweight WinDivert SOCKET(SNIFF) wakeup thread (B-12 fix):
    // skips all mutex locking & process queries when tunnel is already active or off.
    let (wake_tx, wake_rx) = mpsc::channel::<()>();
    let sock_handle_slot: Arc<Mutex<Option<Arc<Divert>>>> = Arc::new(Mutex::new(None));
    let rt_sock = rt.clone();
    let stop_sock = stop_arc.clone();
    let idle_sock = idle_guard_active.clone();
    let slot_sock = sock_handle_slot.clone();
    let sock_thread = std::thread::Builder::new().name("socket-wake".into()).spawn(move || {
        let wd_dir = rt_sock.lock().unwrap().windivert_dir.clone();
        let Ok(lib) = WinDivertLib::load(&wd_dir).map(Arc::new) else { return };
        let Ok(handle) = Divert::open_layer(
            lib,
            "event == CONNECT or event == BIND",
            win::LAYER_SOCKET,
            0,
            win::FLAG_SNIFF | win::FLAG_RECV_ONLY,
        )
        .map(Arc::new) else {
            return;
        };
        *slot_sock.lock().unwrap() = Some(handle.clone());
        let mut addr = Address::default();
        let mut dummy = [0u8; 64];
        let mut last_wake = Instant::now() - Duration::from_secs(10);
        let mut pid_paths: std::collections::HashMap<u32, (u64, PathBuf)> = std::collections::HashMap::new();
        while !stop_sock.load(Ordering::Relaxed) {
            if handle.recv(&mut dummy, &mut addr).is_err() {
                break;
            }
            // Fast path: 0 locks and 0 syscalls whenever idle guard is NOT armed.
            if !idle_sock.load(Ordering::Acquire) {
                continue;
            }
            // Debounce wakeups to at most 4 Hz so bursty launches don't thrash process scans.
            if last_wake.elapsed() < Duration::from_millis(250) {
                continue;
            }
            let pid = addr.socket_process_id();
            let path = if let Some((ct, p)) = win::process_identity(pid) {
                if pid_paths.len() > 2048 {
                    pid_paths.clear();
                }
                pid_paths.insert(pid, (ct, p.clone()));
                Some(p)
            } else {
                None
            };
            if let Some(path) = path {
                let matched = {
                    let guard = rt_sock.lock().unwrap();
                    guard.engine.is_none()
                        && AppRules::new(&guard.effective_apps()).matches(&path)
                };
                if matched {
                    last_wake = Instant::now();
                    let _ = wake_tx.send(());
                }
            }
        }
    });

    // Hardened named-pipe IPC server thread with bounded concurrency (H-5).
    let rt_ipc = rt.clone();
    let stop_ipc = stop_arc.clone();
    let pipe_owned = pipe_name.to_string();
    let sddl_owned = sddl.to_string();
    let active_workers = Arc::new(AtomicUsize::new(0));
    let _ipc_thread = std::thread::Builder::new().name("ipc-server".into()).spawn(move || {
        let mut next_listener = Some(first_listener);
        while !stop_ipc.load(Ordering::Relaxed) {
            let srv = match next_listener.take() {
                Some(s) => s,
                None => match ipc::create_pipe_instance(&pipe_owned, &sddl_owned, false) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("pipe create error: {e}");
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                },
            };
            let Ok((caller, mut stream)) = srv.accept() else {
                continue;
            };
            // Pre-create next listening instance BEFORE handing `stream` to the
            // worker thread so pipe refcount stays >= 1 across disconnects (C-2).
            next_listener = ipc::create_pipe_instance(&pipe_owned, &sddl_owned, false).ok();
            let prev = active_workers.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_IPC_WORKERS {
                active_workers.fetch_sub(1, Ordering::AcqRel);
                let _ = ipc::write_frame(
                    &mut stream,
                    &IpcResponse::Error {
                        code: ErrorCode::Internal,
                        message: "Too many concurrent IPC clients.".into(),
                    },
                );
                continue;
            }
            let rt_c = rt_ipc.clone();
            let slot = WorkerSlot(active_workers.clone());
            let spawned = std::thread::Builder::new().name("ipc-worker".into()).spawn(move || {
                let _slot = slot;
                let mut negotiated = false;
                loop {
                    let Ok(req) = ipc::read_frame::<_, IpcRequest>(&mut stream) else {
                        break;
                    };
                    let resp = if !negotiated {
                        match &req {
                            IpcRequest::Hello { .. } => {
                                let r = rt_c.lock().unwrap().handle_request(&caller, req);
                                if matches!(r, IpcResponse::Welcome { .. }) {
                                    negotiated = true;
                                }
                                r
                            }
                            _ => IpcResponse::Error {
                                code: ErrorCode::InvalidRequest,
                                message: "First IPC message must be Hello.".into(),
                            },
                        }
                    } else {
                        rt_c.lock().unwrap().handle_request(&caller, req)
                    };
                    if ipc::write_frame(&mut stream, &resp).is_err() {
                        break;
                    }
                }
            });
            if spawned.is_err() {
                // WorkerSlot was moved into closure or dropped on spawn failure.
            }
        }
    });

    // Main reconcile loop (including sleep/wake & Wi-Fi <-> Ethernet roam recovery).
    let mut last_local_ip = detect_default_local_ipv4();
    let mut last_roam_check = Instant::now();
    while !stop.load(Ordering::Relaxed) && !stop_arc.load(Ordering::Relaxed) {
        if session_reset.swap(false, Ordering::SeqCst) {
            rt.lock().unwrap().reset_user_session();
        }
        let mut need_roam_reconnect = power_resume.swap(false, Ordering::SeqCst);
        if last_roam_check.elapsed() >= Duration::from_secs(5) {
            last_roam_check = Instant::now();
            let cur_ip = detect_default_local_ipv4();
            if cur_ip.is_some() && cur_ip != last_local_ip {
                last_local_ip = cur_ip;
                need_roam_reconnect = true;
            }
        }
        {
            let mut guard = rt.lock().unwrap();
            if need_roam_reconnect && guard.engine.is_some() {
                // Keep WFP idle guard engaged while rebinding the UDP socket after roam/wake (zero leak window).
                guard.ensure_idle_guard();
                guard.stop_engine();
                guard.verified_origin = None;
            }
            guard.scan_running_selected();
            guard.reconcile(Instant::now());
        }
        let _ = wake_rx.recv_timeout(Duration::from_secs(1));
    }

    stop_arc.store(true, Ordering::SeqCst);
    if let Some(h) = sock_handle_slot.lock().unwrap().take() {
        h.shutdown();
    }
    {
        let mut guard = rt.lock().unwrap();
        guard.stop_engine();
        guard.clear_blocker();
    }
    if let Ok(t) = sock_thread {
        let _ = t.join();
    }
}

fn scm_entry(stop: &AtomicBool, session_reset: &AtomicBool, power_resume: &AtomicBool) {
    run_service_loop(stop, session_reset, power_resume, PIPE_NAME, SERVICE_PIPE_SDDL);
}

fn main() -> Result<()> {
    // Restrict default DLL search directories immediately at startup (H-1).
    win::set_default_dll_directories_system32();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--install") => {
            let exe = std::env::current_exe().context("current_exe")?;
            scm::install_service(&exe)?;
            println!("Installed Windows service '{}' ({})", scm::SERVICE_NAME, exe.display());
            Ok(())
        }
        Some("--uninstall") => {
            scm::uninstall_service()?;
            println!("Uninstalled Windows service '{}'", scm::SERVICE_NAME);
            Ok(())
        }
        Some("--console") => {
            println!("splitvpn-svc {SERVICE_VERSION} running in console mode on {PIPE_NAME}");
            let stop = AtomicBool::new(false);
            let session_reset = AtomicBool::new(false);
            let power_resume = AtomicBool::new(false);
            run_service_loop(&stop, &session_reset, &power_resume, PIPE_NAME, SERVICE_PIPE_SDDL);
            Ok(())
        }
        Some("-h") | Some("--help") => {
            println!(
                "splitvpn-svc [--console | --install | --uninstall]\n\
                 Without flags, dispatches as Windows Service '{}'.",
                scm::SERVICE_NAME
            );
            Ok(())
        }
        None => scm::run_dispatcher(scm_entry),
        Some(other) => anyhow::bail!("unknown argument '{other}'"),
    }
}
