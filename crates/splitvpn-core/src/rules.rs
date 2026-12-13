//! Which apps use the tunnel, plus settings saved between runs.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    /// Use `config_path` instead of the automatic Cloudflare WARP account.
    #[serde(default)]
    pub use_own_config: bool,
    /// Path of the WireGuard .conf to use when `use_own_config` is set.
    pub config_path: Option<PathBuf>,
    /// Agreed to Cloudflare's WARP Terms of Service (covered by README terms on install/use).
    #[serde(default = "yes")]
    pub warp_tos_accepted: bool,
    /// Persisted Auto-Connect preference (survives disconnects, app closes, and PC restarts).
    #[serde(default = "yes")]
    pub auto_connect: bool,
    /// Full exe paths that go through the tunnel.
    pub apps: Vec<PathBuf>,
    /// Send all DNS (port 53) through the tunnel to the config's DNS server.
    #[serde(default = "yes")]
    pub tunnel_dns: bool,
    /// Inherit protection for child helper processes spawned by selected launchers (Ticket 8).
    #[serde(default)]
    pub protect_child_processes: bool,
    /// App executable names given outbound voice priority ahead of bulk uploads (Ticket 9).
    #[serde(default)]
    pub voice_priority_apps: Vec<String>,
    /// Avoid connecting to VPN servers located in the user's home country.
    #[serde(default)]
    pub avoid_home_country: bool,
    /// Off by default: when true, ungroup apps and show every individual process/service.
    #[serde(default)]
    pub show_individual_processes: bool,
    /// Start SplitVPN automatically when signing in to Windows (synced to HKCU Run).
    #[serde(default)]
    pub run_on_startup: bool,
    /// When starting on Windows login, stay minimized in the system tray (0 GPU).
    #[serde(default)]
    pub start_minimized: bool,
}

fn yes() -> bool {
    true
}

impl Settings {
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        base.join("splitvpn").join("settings.toml")
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Settings { tunnel_dns: false, warp_tos_accepted: true, auto_connect: true, ..Default::default() });
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}

/// Case-insensitive exe path matcher (Windows paths are case-insensitive).
#[derive(Clone, Debug, Default)]
pub struct AppRules {
    paths: HashSet<String>,
}

/// Lower-cased path with version folders replaced by `*`, so an app still
/// matches after it updates itself into a new folder:
/// `...\Discord\app-1.0.9267\Discord.exe` -> `...\discord\app-*\discord.exe`,
/// `...\Opera GX\120.0.5543.204\opera.exe` -> `...\opera gx\*\opera.exe`.
pub fn normalize(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let parts: Vec<&str> = s.split('\\').collect();
    let last = parts.len().saturating_sub(1);
    parts
        .iter()
        .enumerate()
        .map(|(i, c)| match () {
            _ if i == last => c.to_string(), // never the exe name itself
            _ if c.strip_prefix("app-").is_some_and(is_version) => "app-*".to_string(),
            _ if is_version(c) => "*".to_string(),
            _ => c.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\\")
}

/// "1.0.9267", "120.0.5543.204": digits separated by dots, at least one dot.
fn is_version(s: &str) -> bool {
    s.contains('.') && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

impl AppRules {
    pub fn new<'a>(apps: impl IntoIterator<Item = &'a PathBuf>) -> Self {
        AppRules { paths: apps.into_iter().map(|p| normalize(p)).collect() }
    }

    pub fn matches(&self, exe: &Path) -> bool {
        self.paths.contains(&normalize(exe))
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_ignores_case_and_prefix() {
        let r = AppRules::new(&[PathBuf::from(r"C:\Program Files\Mozilla Firefox\firefox.exe")]);
        assert!(r.matches(Path::new(r"\\?\c:\program files\mozilla firefox\FIREFOX.EXE")));
        assert!(!r.matches(Path::new(r"C:\Program Files\Google\Chrome\chrome.exe")));
    }

    #[test]
    fn match_survives_app_updates() {
        let r = AppRules::new(&[PathBuf::from(r"C:\Users\X\AppData\Local\Discord\app-1.0.9267\Discord.exe")]);
        assert!(r.matches(Path::new(r"C:\Users\X\AppData\Local\Discord\app-1.0.9301\Discord.exe")));
        assert!(!r.matches(Path::new(r"C:\Users\X\AppData\Local\Discord\Update.exe")));
        assert!(!r.matches(Path::new(r"C:\Users\X\AppData\Local\Slack\app-4.41.105\slack.exe")));

        let o = AppRules::new(&[PathBuf::from(r"C:\Users\X\AppData\Local\Programs\Opera GX\120.0.5543.204\opera.exe")]);
        assert!(o.matches(Path::new(r"C:\Users\X\AppData\Local\Programs\Opera GX\121.0.5600.1\opera.exe")));
        assert!(!o.matches(Path::new(r"C:\Users\X\AppData\Local\Programs\Opera GX\opera.exe")));
    }

    #[test]
    fn normal_folders_are_kept() {
        assert_eq!(normalize(Path::new(r"C:\Python3.13\python.exe")), r"c:\python3.13\python.exe");
        assert_eq!(normalize(Path::new(r"C:\Tools\7-Zip\7z.exe")), r"c:\tools\7-zip\7z.exe");
        assert_eq!(normalize(Path::new(r"C:\apps\1.2\v1.2.exe")), r"c:\apps\*\v1.2.exe");
    }

    #[test]
    fn settings_round_trip_and_defaults() {
        let dir = std::env::temp_dir().join(format!("splitvpn-test-{}", std::process::id()));
        let path = dir.join("s.toml");
        let fresh = Settings::load(&path).unwrap();
        assert!(!fresh.tunnel_dns, "machine-wide DNS tunnelling optional (off by default)");
        assert!(!fresh.use_own_config && fresh.warp_tos_accepted, "WARP ready by default per README terms");
        assert!(fresh.auto_connect, "auto_connect persisted and enabled by default");
        let s = Settings {
            config_path: Some(PathBuf::from(r"C:\vpn\home.conf")),
            apps: vec![PathBuf::from(r"C:\a.exe")],
            tunnel_dns: false,
            auto_connect: false,
            ..Default::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), s);
        std::fs::remove_dir_all(dir).ok();
    }
}
