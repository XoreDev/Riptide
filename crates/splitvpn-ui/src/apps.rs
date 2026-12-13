//! Smart Windows application grouping and clean display names (zero `.exe`
//! suffixes, zero duplicate runtime entries, automatic helper-process grouping).
//!
//! Examples:
//! - Multiple `node.exe` binaries across folders -> single `Node` group covering all paths.
//! - `Antigravity.exe` + `Antigravity\...\language_server.exe` -> single `Antigravity` group.
//! - `Medal.exe` + `MedalEncoder.exe` -> single `Medal` group.
//! - `lghub_agent.exe` + `lghub_system_tray.exe` -> single `Logitech G HUB` group.
//! - `codex.exe` + `codex-computer-use-swift.exe` -> single `Codex` group.

use splitvpn_core::rules;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGroup {
    /// Stable group identifier (e.g. `runtime:node`, `family:medal`, `root:...`).
    pub group_key: String,
    /// Human-friendly display name with no `.exe` suffix.
    pub display_name: String,
    /// Primary executable chosen for the app icon and sorting.
    pub primary_path: PathBuf,
    /// All distinct executable paths belonging to this logical app.
    pub paths: Vec<PathBuf>,
    /// Normalized rule keys (`rules::normalize`) corresponding to `paths`.
    pub rule_keys: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PeMeta {
    pub product_name: Option<String>,
    pub file_description: Option<String>,
}

/// Cached reader for Windows PE `ProductName` / `FileDescription` strings.
#[derive(Default)]
pub struct AppMetaCache {
    cache: HashMap<String, PeMeta>,
}

impl AppMetaCache {
    pub fn get(&mut self, path: &Path) -> &PeMeta {
        let key = path.to_string_lossy().to_ascii_lowercase();
        self.cache.entry(key).or_insert_with(|| read_pe_meta(path))
    }

    /// Return either smart-grouped apps (`show_individual = false`, default) or
    /// every distinct executable individually (`show_individual = true`).
    pub fn list_paths(&mut self, paths: &[PathBuf], show_individual: bool) -> Vec<AppGroup> {
        if show_individual {
            self.ungrouped_paths(paths)
        } else {
            self.group_paths(paths)
        }
    }

    /// Return one entry per distinct executable path without grouping or hiding
    /// helper services. Duplicate filenames across different folders include
    /// their parent folder name for clarity (e.g. `node.exe (nodejs)`).
    pub fn ungrouped_paths(&self, paths: &[PathBuf]) -> Vec<AppGroup> {
        let mut unique: Vec<(PathBuf, String, String)> = Vec::new();
        let mut seen = HashSet::new();
        let mut name_counts: HashMap<String, usize> = HashMap::new();

        for path in paths {
            let rk = rules::normalize(path);
            if !seen.insert(rk.clone()) {
                continue;
            }
            let fname = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            *name_counts.entry(fname.to_ascii_lowercase()).or_insert(0) += 1;
            unique.push((path.clone(), rk, fname));
        }

        let mut out: Vec<AppGroup> = unique
            .into_iter()
            .map(|(path, rk, fname)| {
                let display_name = if name_counts.get(&fname.to_ascii_lowercase()).copied().unwrap_or(0) > 1 {
                    let parent = path
                        .parent()
                        .and_then(|p| p.file_name())
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if parent.is_empty() {
                        fname
                    } else {
                        format!("{fname} ({parent})")
                    }
                } else {
                    fname
                };
                AppGroup {
                    group_key: format!("indiv:{rk}"),
                    display_name,
                    primary_path: path.clone(),
                    paths: vec![path],
                    rule_keys: vec![rk],
                }
            })
            .collect();

        out.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| a.group_key.cmp(&b.group_key))
        });
        out
    }

    /// Group a flat list of executable paths (from running processes or saved
    /// protected app rules) into clean, deduplicated logical `AppGroup`s.
    pub fn group_paths(&mut self, paths: &[PathBuf]) -> Vec<AppGroup> {
        let mut by_group: HashMap<String, Vec<(PathBuf, String, ExeClass)>> = HashMap::new();
        let mut seen_rule_keys = HashSet::new();

        for path in paths {
            let rk = rules::normalize(path);
            if !seen_rule_keys.insert(rk.clone()) {
                continue;
            }
            let meta = self.get(path).clone();
            let cls = classify_exe(path, Some(&meta));
            by_group.entry(cls.group_key.clone()).or_default().push((path.clone(), rk, cls));
        }

        let mut groups: Vec<AppGroup> = by_group
            .into_iter()
            .map(|(group_key, mut members)| {
                // Sort members so the primary GUI binary comes first.
                members.sort_by(|a, b| {
                    a.2.primary_rank
                        .cmp(&b.2.primary_rank)
                        .then_with(|| a.0.components().count().cmp(&b.0.components().count()))
                        .then_with(|| a.0.as_os_str().len().cmp(&b.0.as_os_str().len()))
                        .then_with(|| a.1.cmp(&b.1))
                });
                let primary_path = members[0].0.clone();
                let display_name = members
                    .iter()
                    .find(|m| !m.2.display_name.is_empty())
                    .map(|m| m.2.display_name.clone())
                    .unwrap_or_else(|| clean_stem(&exe_stem(&primary_path)));
                let all_paths: Vec<PathBuf> = members.iter().map(|m| m.0.clone()).collect();
                let rule_keys: Vec<String> = members.iter().map(|m| m.1.clone()).collect();
                AppGroup { group_key, display_name, primary_path, paths: all_paths, rule_keys }
            })
            .collect();

        groups.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| a.group_key.cmp(&b.group_key))
        });
        groups
    }

    /// Fast shallow scan of common Windows desktop install directories so users
    /// can add apps BEFORE opening them (ideal for Auto-Connect).
    pub fn discover_installed_apps(&mut self, show_individual: bool) -> Vec<AppGroup> {
        let mut found: Vec<PathBuf> = Vec::new();
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            roots.push(la.join("Programs"));
            for sub in ["Discord", "Medal", "Roblox", "Telegram Desktop", "Slack", "BraveSoftware", "Google"] {
                roots.push(la.join(sub));
            }
        }
        if let Some(ra) = std::env::var_os("APPDATA").map(PathBuf::from) {
            for sub in ["Spotify", "Telegram Desktop", "Zoom"] {
                roots.push(ra.join(sub));
            }
        }
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(pf) = std::env::var_os(env_key).map(PathBuf::from) {
                for sub in [
                    "Google\\Chrome\\Application",
                    "Mozilla Firefox",
                    "BraveSoftware\\Brave-Browser\\Application",
                    "Opera",
                    "Opera GX",
                    "Steam",
                    "VideoLAN\\VLC",
                    "obs-studio\\bin\\64bit",
                    "qBittorrent",
                    "Epic Games\\Launcher\\Portal\\Binaries\\Win64",
                    "LGHUB",
                    "MSI Afterburner",
                ] {
                    roots.push(pf.join(sub));
                }
            }
        }

        const SKIP_SUBSTR: &[&str] = &[
            "unins", "setup", "install", "update", "crash", "helper", "elevat",
            "report", "dump", "redist", "vcredist", "dxsetup", "pythonw",
        ];

        for root in roots {
            if !root.is_dir() || splitvpn_core::win::is_reparse_point(&root) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&root) else { continue };
            for ent in rd.flatten().take(40) {
                let p = ent.path();
                if splitvpn_core::win::is_reparse_point(&p) {
                    continue;
                }
                if p.is_file() {
                    maybe_push_installed(&p, SKIP_SUBSTR, &mut found);
                } else if p.is_dir() {
                    let Ok(sub_rd) = std::fs::read_dir(&p) else { continue };
                    for sub_ent in sub_rd.flatten().take(24) {
                        let sp = sub_ent.path();
                        if sp.is_file() && !splitvpn_core::win::is_reparse_point(&sp) {
                            maybe_push_installed(&sp, SKIP_SUBSTR, &mut found);
                        }
                    }
                }
                if found.len() >= 180 {
                    break;
                }
            }
        }
        self.list_paths(&found, show_individual)
    }
}

fn maybe_push_installed(path: &Path, skip: &[&str], out: &mut Vec<PathBuf>) {
    if !path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    if skip.iter().any(|s| lower.contains(s)) {
        return;
    }
    let key = rules::normalize(path);
    if is_background_noise(&key, &name) {
        return;
    }
    out.push(path.to_path_buf());
}

/// Filter out Windows OS / background system noise from the Running Apps picker.
pub fn is_background_noise(normalized_key: &str, exe_name: &str) -> bool {
    if normalized_key.starts_with(r"c:\windows\") {
        return true;
    }
    let lower = exe_name.to_ascii_lowercase();
    if lower.contains("crashpad")
        || lower.contains("crashhandler")
        || lower.contains("crashreporter")
        || lower.contains("feedprovider")
        || lower.contains("webview")
        || lower.contains("telemetry")
    {
        return true;
    }
    if normalized_key.contains(r"\windowsapps\microsoftwindows.")
        || normalized_key.contains(r"\windowsapps\microsoft.widgets")
        || normalized_key.contains(r"\windowsapps\microsoft.yourphone")
        || normalized_key.contains(r"\windowsapps\microsoft.windows")
    {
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
        "searchindexer",
        "shellexperience",
        "startmenuexperience",
        "textinputhost",
        "widgetservice",
        "widgets",
        "backgroundtaskhost",
        "applicationframehost",
        "phoneexperiencehost",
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
        "wermgr",
        "lockapp",
        "compattelrunner",
        "tiworker",
        "trustedinstaller",
        "microsoftstartfeedprovider",
        "microsoftedgeupdate",
        "googleupdate",
        "amplibraryagent",
    ];
    NOISE_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Strip `.exe` and return a friendly display name for any raw app/process string
/// (used for receipts, active app names, and voice priority lists).
pub fn friendly_label_from_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Unknown app".into();
    }
    let stem = trimmed
        .strip_suffix(".exe")
        .or_else(|| trimmed.strip_suffix(".EXE"))
        .unwrap_or(trimmed);
    let lower = stem.to_ascii_lowercase();
    if let Some((_, name)) = known_runtime(&lower) {
        return name.to_string();
    }
    if let Some((_, name)) = known_family(&lower, "") {
        return name.to_string();
    }
    clean_stem(stem)
}

#[derive(Clone, Debug)]
struct ExeClass {
    group_key: String,
    display_name: String,
    /// Lower rank = better candidate for the group's primary icon & entry.
    primary_rank: u8,
}

fn classify_exe(path: &Path, meta: Option<&PeMeta>) -> ExeClass {
    let stem = exe_stem(path);
    let stem_lower = stem.to_ascii_lowercase();
    let full_lower = path.to_string_lossy().to_ascii_lowercase();
    let helper_penalty = if is_helper_stem(&stem_lower) { 20 } else { 0 };

    // 1. Shared language runtimes always collapse across all installations into one clean app.
    if let Some((key, label)) = known_runtime(&stem_lower) {
        return ExeClass {
            group_key: format!("runtime:{key}"),
            display_name: label.to_string(),
            primary_rank: 5 + helper_penalty,
        };
    }

    // 2. Well-known multi-binary app families (by stem or path).
    if let Some((fam_key, fam_label)) = known_family(&stem_lower, &full_lower) {
        let exact_match_bonus = if stem_lower == fam_key { 0 } else { 5 };
        return ExeClass {
            group_key: format!("family:{fam_key}"),
            display_name: fam_label.to_string(),
            primary_rank: exact_match_bonus + helper_penalty,
        };
    }

    // 3. Install root directory (merges an app with all its bundled helpers/services/servers).
    if let Some((root_key, root_label)) = extract_install_root(path) {
        let root_lower = root_label.to_ascii_lowercase();
        if let Some((fam_key, fam_label)) = known_family(&root_lower, &full_lower) {
            let exact_match_bonus = if stem_lower == fam_key { 0 } else { 5 };
            return ExeClass {
                group_key: format!("family:{fam_key}"),
                display_name: fam_label.to_string(),
                primary_rank: exact_match_bonus + helper_penalty,
            };
        }
        let pe_name = meta.and_then(usable_pe_name);
        let display_name = if helper_penalty == 0 {
            pe_name.unwrap_or_else(|| clean_folder_name(&root_label))
        } else {
            clean_folder_name(&root_label)
        };
        let stem_matches_root = stem_lower.replace([' ', '-', '_'], "")
            == root_lower.replace([' ', '-', '_'], "");
        return ExeClass {
            group_key: format!("root:{root_key}"),
            display_name,
            primary_rank: (if stem_matches_root { 0 } else { 8 }) + helper_penalty,
        };
    }

    // 4. Non-generic PE ProductName (groups scattered binaries from the same suite).
    if let Some(pe_name) = meta.and_then(usable_pe_name) {
        return ExeClass {
            group_key: format!("product:{}", pe_name.to_ascii_lowercase()),
            display_name: pe_name,
            primary_rank: 10 + helper_penalty,
        };
    }

    // 5. Fallback: collapse identical stems cleanly without `.exe`.
    ExeClass {
        group_key: format!("stem:{stem_lower}"),
        display_name: clean_stem(&stem),
        primary_rank: 10 + helper_penalty,
    }
}

fn known_runtime(stem_lower: &str) -> Option<(&'static str, &'static str)> {
    if stem_lower == "node" || stem_lower == "nodejs" || stem_lower == "node_repl" {
        return Some(("node", "Node"));
    }
    if stem_lower == "python"
        || stem_lower == "pythonw"
        || stem_lower == "python3"
        || stem_lower.starts_with("python3.")
        || stem_lower.starts_with("pythonw3.")
    {
        return Some(("python", "Python"));
    }
    match stem_lower {
        "java" | "javaw" => Some(("java", "Java")),
        "deno" => Some(("deno", "Deno")),
        "bun" => Some(("bun", "Bun")),
        "pwsh" | "powershell" => Some(("powershell", "PowerShell")),
        _ => None,
    }
}

fn known_family(token_lower: &str, full_path_lower: &str) -> Option<(&'static str, &'static str)> {
    if token_lower.starts_with("antigravity") || full_path_lower.contains(r"\antigravity\") {
        return Some(("antigravity", "Antigravity"));
    }
    if token_lower.starts_with("codex") || full_path_lower.contains(r"\openai.codex") || full_path_lower.contains(r"\codex\") {
        return Some(("codex", "Codex"));
    }
    if token_lower.starts_with("chatgpt") || full_path_lower.contains("openai.chatgpt") {
        return Some(("chatgpt", "ChatGPT"));
    }
    if token_lower.starts_with("lghub") || full_path_lower.contains(r"\lghub\") {
        return Some(("lghub", "Logitech G HUB"));
    }
    if token_lower.starts_with("medal") || full_path_lower.contains(r"\medal\") {
        return Some(("medal", "Medal"));
    }
    if token_lower.starts_with("discord") || full_path_lower.contains(r"\discord\") {
        return Some(("discord", "Discord"));
    }
    if token_lower.starts_with("opera") || full_path_lower.contains(r"\opera gx\") {
        if full_path_lower.contains("opera gx") {
            return Some(("operagx", "Opera GX"));
        }
        return Some(("opera", "Opera"));
    }
    if token_lower.starts_with("msiafterburner") || full_path_lower.contains(r"\msi afterburner\") {
        return Some(("msiafterburner", "MSI Afterburner"));
    }
    if token_lower == "fvcontainer" || full_path_lower.contains(r"\frameviewsdk\") {
        return Some(("nvidia-frameview", "NVIDIA FrameView"));
    }
    if token_lower == "spotify" || full_path_lower.contains(r"\spotify\") {
        return Some(("spotify", "Spotify"));
    }
    if token_lower == "chrome" || full_path_lower.contains(r"\google\chrome\") {
        return Some(("chrome", "Google Chrome"));
    }
    if token_lower == "msedge" || full_path_lower.contains(r"\microsoft\edge\") {
        return Some(("msedge", "Microsoft Edge"));
    }
    if token_lower == "firefox" || full_path_lower.contains(r"\mozilla firefox\") {
        return Some(("firefox", "Firefox"));
    }
    if token_lower == "brave" || full_path_lower.contains(r"\brave-browser\") {
        return Some(("brave", "Brave"));
    }
    if (token_lower.starts_with("steam") || full_path_lower.contains(r"\steam\"))
        && !full_path_lower.contains(r"\steamapps\common\")
    {
        return Some(("steam", "Steam"));
    }
    if full_path_lower.contains(r"\microsoft vs code\") {
        return Some(("vscode", "VS Code"));
    }
    None
}

fn is_helper_stem(stem_lower: &str) -> bool {
    const HELPER_TOKENS: &[&str] = &[
        "helper",
        "agent",
        "service",
        "system_tray",
        "tray",
        "encoder",
        "updater",
        "update",
        "language_server",
        "server",
        "worker",
        "daemon",
        "bridge",
        "broker",
        "computer-use",
        "renderer",
        "cef",
        "webhelper",
        "container",
    ];
    HELPER_TOKENS.iter().any(|t| stem_lower.contains(t))
}

fn extract_install_root(path: &Path) -> Option<(String, String)> {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps.len() < 3 {
        return None;
    }
    let lower: Vec<String> = comps.iter().map(|s| s.to_ascii_lowercase()).collect();
    let last_dir = comps.len().saturating_sub(1); // index of filename

    // Steam games: ...\steamapps\common\<GameName>\...
    for i in 0..last_dir.saturating_sub(2) {
        if lower[i] == "steamapps" && lower[i + 1] == "common" {
            let game = &comps[i + 2];
            return Some((format!("steamgame:{}", game.to_ascii_lowercase()), game.clone()));
        }
    }

    // WindowsApps: ...\WindowsApps\<Publisher.App_ver_arch__hash>\...
    for i in 0..last_dir.saturating_sub(1) {
        if lower[i] == "windowsapps" {
            let pkg = &comps[i + 1];
            let base = pkg.split('_').next().unwrap_or(pkg);
            // Pick the last non-numeric segment (avoids `Python.3.13` -> `13`).
            let label = base
                .split('.')
                .rev()
                .find(|seg| seg.chars().any(|c| c.is_ascii_alphabetic()))
                .unwrap_or(base);
            return Some((format!("winapp:{}", base.to_ascii_lowercase()), label.to_string()));
        }
    }

    // AppData\Local\Programs\<App>\...
    for i in 0..last_dir.saturating_sub(2) {
        if (lower[i] == "local" || lower[i] == "roaming") && lower[i + 1] == "programs" {
            let app = &comps[i + 2];
            return Some((format!("programs:{}", app.to_ascii_lowercase()), app.clone()));
        }
    }

    // Program Files / Program Files (x86)
    const VENDOR_FOLDERS: &[&str] = &[
        "common files",
        "microsoft",
        "google",
        "adobe",
        "nvidia corporation",
        "epic games",
        "riot games",
        "electronic arts",
        "jetbrains",
        "mozilla",
        "intel",
        "amd",
        "corsair",
        "razer",
        "steelseries",
    ];
    for i in 0..last_dir.saturating_sub(1) {
        if lower[i] == "program files" || lower[i] == "program files (x86)" {
            let first = &comps[i + 1];
            let first_l = &lower[i + 1];
            if VENDOR_FOLDERS.contains(&first_l.as_str()) {
                // Skip nested vendor folders like `Common Files\Microsoft Shared\...`.
                let mut idx = i + 2;
                if first_l == "common files" && idx + 1 < last_dir {
                    idx += 1;
                }
                if idx < last_dir {
                    let app = &comps[idx];
                    return Some((
                        format!("pf:{}/{}", first_l, app.to_ascii_lowercase()),
                        app.clone(),
                    ));
                }
                return None;
            }
            return Some((format!("pf:{first_l}"), first.clone()));
        }
    }

    // AppData\Local\<App>\... or AppData\Roaming\<App>\...
    const SKIP_APPDATA_ROOTS: &[&str] = &[
        "programs",
        "packages",
        "temp",
        "microsoft",
        "npm",
        "nvm",
        "volta",
        "fnm",
        "pnpm",
        "yarn",
        "uv",
        "pip",
        "python",
        "cargo",
        "rustup",
        "scoop",
        "chocolatey",
        "windows",
        "cache",
        "crashdumps",
    ];
    for i in 0..last_dir.saturating_sub(1) {
        if (lower[i] == "local" || lower[i] == "roaming")
            && i > 0
            && lower[i - 1] == "appdata"
        {
            let app = &comps[i + 1];
            let app_l = &lower[i + 1];
            if !SKIP_APPDATA_ROOTS.contains(&app_l.as_str()) {
                return Some((format!("appdata:{app_l}"), app.clone()));
            }
        }
    }

    None
}

fn usable_pe_name(meta: &PeMeta) -> Option<String> {
    let cand = meta
        .product_name
        .as_deref()
        .or(meta.file_description.as_deref())?
        .trim();
    if cand.is_empty() || cand.len() > 48 {
        return None;
    }
    let cleaned = cand
        .replace(['®', '™', '©'], "")
        .replace("(R)", "")
        .replace("(TM)", "")
        .trim()
        .to_string();
    let lower = cleaned.to_ascii_lowercase();
    const GENERIC: &[&str] = &[
        "microsoft windows operating system",
        "windows operating system",
        "electron",
        "chromium",
        "qt",
        "node.js",
        "python",
        "openjdk",
        "application",
        "todo",
    ];
    if cleaned.is_empty()
        || lower.ends_with(".exe")
        || GENERIC.iter().any(|g| lower == *g || lower.starts_with("microsoft windows"))
    {
        return None;
    }
    Some(cleaned)
}

fn exe_stem(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn clean_folder_name(folder: &str) -> String {
    let trimmed = folder.trim();
    if trimmed.contains(' ') {
        return trimmed.to_string();
    }
    clean_stem(trimmed)
}

/// Convert a raw executable stem (e.g. `MSIAfterburner`, `mcp-for-blender`, `discord`)
/// into a clean human-readable name with no `.exe`.
pub fn clean_stem(stem: &str) -> String {
    let raw = stem
        .trim()
        .strip_suffix(".exe")
        .or_else(|| stem.trim().strip_suffix(".EXE"))
        .unwrap_or(stem.trim());
    if raw.is_empty() {
        return "App".into();
    }

    // Preserve well-known stylized names cleanly.
    match raw.to_ascii_lowercase().as_str() {
        "chatgpt" => return "ChatGPT".into(),
        "msiafterburner" => return "MSI Afterburner".into(),
        "lghub" => return "Logitech G HUB".into(),
        "vscode" => return "VS Code".into(),
        "obs64" | "obs32" => return "OBS Studio".into(),
        _ => {}
    }

    // Split separators (`_`, `-`) and CamelCase transitions (e.g. `MSIAfterburner` -> `MSI Afterburner`).
    let mut words: Vec<String> = Vec::new();
    for part in raw.split(['_', '-']).filter(|s| !s.is_empty()) {
        let chars: Vec<char> = part.chars().collect();
        let mut cur = String::new();
        for i in 0..chars.len() {
            let c = chars[i];
            if !cur.is_empty() && c.is_ascii_uppercase() {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower) {
                    words.push(cur);
                    cur = String::new();
                }
            }
            cur.push(c);
        }
        if !cur.is_empty() {
            words.push(cur);
        }
    }

    let formatted: Vec<String> = words
        .into_iter()
        .map(|w| {
            let lw = w.to_ascii_lowercase();
            match lw.as_str() {
                "mcp" | "msi" | "vpn" | "obs" | "rgb" | "ai" | "ui" | "sdk" | "gpu" | "cpu" => {
                    lw.to_ascii_uppercase()
                }
                "for" | "of" | "and" | "in" | "to" => lw,
                _ if w.chars().any(|c| c.is_ascii_uppercase()) => w,
                _ => {
                    let mut cs = w.chars();
                    match cs.next() {
                        Some(first) => format!("{}{}", first.to_ascii_uppercase(), cs.as_str()),
                        None => String::new(),
                    }
                }
            }
        })
        .collect();

    if formatted.is_empty() {
        raw.to_string()
    } else {
        formatted.join(" ")
    }
}

#[link(name = "version")]
unsafe extern "system" {
    fn GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
    fn GetFileVersionInfoW(file: *const u16, handle: u32, len: u32, data: *mut c_void) -> i32;
    fn VerQueryValueW(
        block: *const c_void,
        sub_block: *const u16,
        buf: *mut *const c_void,
        len: *mut u32,
    ) -> i32;
}

fn read_pe_meta(path: &Path) -> PeMeta {
    if !path.is_file() {
        return PeMeta::default();
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return PeMeta::default();
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) };
    if ok == 0 {
        return PeMeta::default();
    }

    let mut lang_codes: Vec<String> = Vec::new();
    let trans_q: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();
    let mut ptr: *const c_void = std::ptr::null();
    let mut len: u32 = 0;
    if unsafe { VerQueryValueW(buf.as_ptr() as *const c_void, trans_q.as_ptr(), &mut ptr, &mut len) } != 0
        && !ptr.is_null()
        && len >= 4
    {
        let words = unsafe { std::slice::from_raw_parts(ptr as *const u16, (len / 2) as usize) };
        if words.len() >= 2 {
            lang_codes.push(format!("{:04x}{:04x}", words[0], words[1]));
        }
    }
    lang_codes.push("040904b0".into());
    lang_codes.push("040904e4".into());

    let query_field = |field: &str| -> Option<String> {
        for lc in &lang_codes {
            let sub = format!("\\StringFileInfo\\{lc}\\{field}\0");
            let sub_w: Vec<u16> = sub.encode_utf16().collect();
            let mut val_ptr: *const c_void = std::ptr::null();
            let mut val_len: u32 = 0;
            if unsafe {
                VerQueryValueW(
                    buf.as_ptr() as *const c_void,
                    sub_w.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                )
            } != 0
                && !val_ptr.is_null()
                && val_len > 1
            {
                let slice = unsafe { std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize) };
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let s = String::from_utf16_lossy(&slice[..end]).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    };

    PeMeta {
        product_name: query_field("ProductName"),
        file_description: query_field("FileDescription"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_multiple_node_binaries_into_one_clean_node_entry() {
        let mut cache = AppMetaCache::default();
        let groups = cache.group_paths(&[
            PathBuf::from(r"C:\Program Files\nodejs\node.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\nvm\v22.14.0\node.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Antigravity\node.exe"),
            PathBuf::from(r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0\app\resources\node_repl.exe"),
            PathBuf::from(r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.13_3.13.0_x64__qbz5n2kfra8p0\python3.13.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Python\Python313\python.exe"),
        ]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].display_name, "Node");
        assert_eq!(groups[0].paths.len(), 4);
        assert_eq!(groups[1].display_name, "Python");
        assert_eq!(groups[1].paths.len(), 2);
        assert!(!groups[0].display_name.to_ascii_lowercase().contains(".exe"));
    }

    #[test]
    fn groups_app_helpers_and_strips_exe_suffixes() {
        let mut cache = AppMetaCache::default();
        let groups = cache.group_paths(&[
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Medal\app-4.2500.0\Medal.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Medal\app-4.2500.0\MedalEncoder.exe"),
            PathBuf::from(r"C:\Program Files\LGHUB\lghub_agent.exe"),
            PathBuf::from(r"C:\Program Files\LGHUB\lghub_system_tray.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Codex\codex.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Codex\codex-computer-use-swift.exe"),
            PathBuf::from(r"C:\Program Files (x86)\MSI Afterburner\MSIAfterburner.exe"),
            PathBuf::from(r"C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.0\ChatGPT.exe"),
        ]);

        let by_name: HashMap<&str, &AppGroup> =
            groups.iter().map(|g| (g.display_name.as_str(), g)).collect();
        assert_eq!(groups.len(), 6, "got: {:?}", groups.iter().map(|g| &g.display_name).collect::<Vec<_>>());
        assert_eq!(by_name["Antigravity"].paths.len(), 2);
        assert!(by_name["Antigravity"].primary_path.to_string_lossy().ends_with("Antigravity.exe"));
        assert_eq!(by_name["Medal"].paths.len(), 2);
        assert!(by_name["Medal"].primary_path.to_string_lossy().ends_with("Medal.exe"));
        assert_eq!(by_name["Logitech G HUB"].paths.len(), 2);
        assert_eq!(by_name["Codex"].paths.len(), 2);
        assert!(by_name["Codex"].primary_path.to_string_lossy().ends_with("codex.exe"));
        assert_eq!(by_name["MSI Afterburner"].paths.len(), 1);
        assert_eq!(by_name["ChatGPT"].paths.len(), 1);
        for g in &groups {
            assert!(!g.display_name.to_ascii_lowercase().contains(".exe"));
        }
    }

    #[test]
    fn filters_windows_feed_and_system_noise() {
        assert!(is_background_noise(r"c:\windows\system32\svchost.exe", "svchost.exe"));
        assert!(is_background_noise(
            r"c:\program files\windowsapps\microsoft.widgets_1.0\microsoftstartfeedprovider.exe",
            "MicrosoftStartFeedProvider.exe"
        ));
        assert!(!is_background_noise(r"c:\apps\discord\discord.exe", "Discord.exe"));
    }

    #[test]
    fn ungrouped_paths_keeps_every_service_and_disambiguates_duplicate_names() {
        let mut cache = AppMetaCache::default();
        let paths = vec![
            PathBuf::from(r"C:\Program Files\nodejs\node.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\nvm\v22.14.0\node.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Medal\app-4.2\Medal.exe"),
            PathBuf::from(r"C:\Users\User\AppData\Local\Medal\app-4.2\MedalEncoder.exe"),
        ];
        let grouped = cache.list_paths(&paths, false);
        assert_eq!(grouped.len(), 3);

        let indiv = cache.list_paths(&paths, true);
        assert_eq!(indiv.len(), 6);
        let names: Vec<&str> = indiv.iter().map(|g| g.display_name.as_str()).collect();
        assert!(names.contains(&"Antigravity.exe"));
        assert!(names.contains(&"language_server.exe"));
        assert!(names.contains(&"Medal.exe"));
        assert!(names.contains(&"MedalEncoder.exe"));
        assert!(names.contains(&"node.exe (nodejs)"));
        assert!(names.contains(&"node.exe (v22.14.0)"));
    }
}
