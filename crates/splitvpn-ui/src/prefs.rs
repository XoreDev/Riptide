//! Persistent per-user desktop UI preferences (`%APPDATA%\splitvpn\ui-prefs.ini`).
//!
//! Stores theme mode and accent preset atomically so appearance survives closing
//! and reopening `splitvpn-ui.exe` (B-9 fix). Zero external dependencies.

use crate::theme::{AccentPreset, ThemeMode};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiPrefs {
    pub theme_mode: ThemeMode,
    pub accent_preset: AccentPreset,
}

impl UiPrefs {
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("splitvpn").join("ui-prefs.ini")
    }

    pub fn load_default() -> Self {
        Self::load(&Self::default_path())
    }

    pub fn load(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut prefs = Self::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            match (k.trim(), v.trim()) {
                ("theme", "dark") => prefs.theme_mode = ThemeMode::Dark,
                ("theme", "light") => prefs.theme_mode = ThemeMode::Light,
                ("theme", "high_contrast") => prefs.theme_mode = ThemeMode::HighContrast,
                ("accent", "ocean_cobalt") => prefs.accent_preset = AccentPreset::OceanCobalt,
                ("accent", "forest_emerald") => prefs.accent_preset = AccentPreset::ForestEmerald,
                ("accent", "warm_amber") => prefs.accent_preset = AccentPreset::WarmAmber,
                ("accent", "slate_graphite") => prefs.accent_preset = AccentPreset::SlateGraphite,
                ("accent", "coral_rose") => prefs.accent_preset = AccentPreset::CoralRose,
                _ => {}
            }
        }
        prefs
    }

    pub fn save_default(&self) {
        let _ = self.save(&Self::default_path());
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            let theme = match self.theme_mode {
                ThemeMode::Dark => "dark",
                ThemeMode::Light => "light",
                ThemeMode::HighContrast => "high_contrast",
            };
            let accent = match self.accent_preset {
                AccentPreset::OceanCobalt => "ocean_cobalt",
                AccentPreset::ForestEmerald => "forest_emerald",
                AccentPreset::WarmAmber => "warm_amber",
                AccentPreset::SlateGraphite => "slate_graphite",
                AccentPreset::CoralRose => "coral_rose",
            };
            let content = format!("theme={theme}\naccent={accent}\n");
            let tmp = parent.join(format!(".ui-prefs.{}.tmp", std::process::id()));
            {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(content.as_bytes())?;
                f.sync_all()?;
            }
            if splitvpn_core::win::atomic_replace_file(&tmp, path).is_err() {
                let _ = std::fs::remove_file(&tmp);
                std::fs::write(path, content)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_prefs_round_trip_theme_and_accent() {
        let dir = std::env::temp_dir().join(format!("splitvpn-uiprefs-{}", std::process::id()));
        let path = dir.join("ui-prefs.ini");
        let _ = std::fs::remove_dir_all(&dir);
        let p = UiPrefs { theme_mode: ThemeMode::Light, accent_preset: AccentPreset::ForestEmerald };
        p.save(&path).unwrap();
        assert_eq!(UiPrefs::load(&path), p);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
