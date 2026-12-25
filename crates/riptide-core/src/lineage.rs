//! Process-tree lineage protection for launchers and child helpers.
//!
//! Walks ancestor processes up to [`MAX_LINEAGE_DEPTH`] while verifying
//! `parent.creation_time <= child.creation_time` at every hop so Windows PID
//! recycling can never spoof a parent-child relationship. Anti-cheat services
//! and crash reporters are excluded by default unless explicitly opted in.

use crate::rules::AppRules;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MAX_LINEAGE_DEPTH: usize = 8;

/// Built-in helper executables excluded from inheriting parent-launcher VPN rules
/// so kernel anti-cheat and crash dumpers stay untouched unless the user opts in.
pub const DEFAULT_EXCLUDED_HELPERS: &[&str] = &[
    "crashpad_handler.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "beservice.exe",
    "vgc.exe",
    "vgtray.exe",
    "werfault.exe",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessNode {
    pub pid: u32,
    pub parent_pid: u32,
    /// Windows `FILETIME` creation timestamp (100-ns ticks since 1601) used to
    /// reject recycled PIDs masquerading as older ancestors.
    pub creation_time: u64,
    pub exe_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineagePolicy {
    pub enabled: bool,
    /// Lower-cased executable file names excluded from inheriting parent rules.
    pub excluded_helpers: Vec<String>,
}

impl Default for LineagePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            excluded_helpers: DEFAULT_EXCLUDED_HELPERS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineageDecision {
    DirectMatch,
    InheritedFrom { ancestor_pid: u32, ancestor_exe: PathBuf, depth: usize },
    ExcludedHelper { helper_name: String },
    Unmatched,
}

impl LineageDecision {
    pub fn is_protected(&self) -> bool {
        matches!(self, LineageDecision::DirectMatch | LineageDecision::InheritedFrom { .. })
    }
}

/// Preview entry shown in the UI so users see exactly which running child
/// processes inherit a launcher rule and which helpers are excluded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineagePreviewItem {
    pub child_name: String,
    pub parent_name: String,
    pub inherited: bool,
    pub reason: String,
}

fn exe_file_name_lower(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Evaluate whether `pid` is protected directly or via a verified ancestor
/// launcher process in `tree`.
pub fn resolve_lineage(
    pid: u32,
    tree: &HashMap<u32, ProcessNode>,
    rules: &AppRules,
    policy: &LineagePolicy,
) -> LineageDecision {
    let Some(start) = tree.get(&pid) else {
        return LineageDecision::Unmatched;
    };
    if rules.matches(&start.exe_path) {
        return LineageDecision::DirectMatch;
    }
    if !policy.enabled {
        return LineageDecision::Unmatched;
    }
    let name_lower = exe_file_name_lower(&start.exe_path);
    if policy.excluded_helpers.iter().any(|ex| ex.eq_ignore_ascii_case(&name_lower)) {
        return LineageDecision::ExcludedHelper { helper_name: name_lower };
    }

    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut cur = start;
    for depth in 1..=MAX_LINEAGE_DEPTH {
        let ppid = cur.parent_pid;
        if ppid == 0 || !visited.insert(ppid) {
            break;
        }
        let Some(parent) = tree.get(&ppid) else {
            break;
        };
        // PID-reuse safety: a true parent MUST have been created no later than its child.
        if parent.creation_time > cur.creation_time {
            break;
        }
        if rules.matches(&parent.exe_path) {
            return LineageDecision::InheritedFrom {
                ancestor_pid: parent.pid,
                ancestor_exe: parent.exe_path.clone(),
                depth,
            };
        }
        cur = parent;
    }
    LineageDecision::Unmatched
}

/// Produce a deterministic list of child processes affected by enabling lineage
/// protection on `tree`.
pub fn preview_lineage(
    tree: &HashMap<u32, ProcessNode>,
    rules: &AppRules,
    policy: &LineagePolicy,
) -> Vec<LineagePreviewItem> {
    let mut active_policy = policy.clone();
    active_policy.enabled = true;
    let mut out = Vec::new();
    for node in tree.values() {
        match resolve_lineage(node.pid, tree, rules, &active_policy) {
            LineageDecision::InheritedFrom { ancestor_exe, depth, .. } => {
                out.push(LineagePreviewItem {
                    child_name: exe_file_name_lower(&node.exe_path),
                    parent_name: exe_file_name_lower(&ancestor_exe),
                    inherited: true,
                    reason: format!("Child process (depth {depth}) inherits launcher rule"),
                });
            }
            LineageDecision::ExcludedHelper { helper_name } => {
                // Only show excluded helper in preview if its parent IS a matched launcher.
                if let Some(parent) = tree.get(&node.parent_pid)
                    && parent.creation_time <= node.creation_time
                    && rules.matches(&parent.exe_path)
                {
                    out.push(LineagePreviewItem {
                        child_name: helper_name,
                        parent_name: exe_file_name_lower(&parent.exe_path),
                        inherited: false,
                        reason: "Excluded by safety list (anti-cheat or crash reporter)".into(),
                    });
                }
            }
            _ => {}
        }
    }
    out.sort_by(|a, b| a.child_name.cmp(&b.child_name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(pid: u32, parent_pid: u32, creation_time: u64, path: &str) -> (u32, ProcessNode) {
        (pid, ProcessNode { pid, parent_pid, creation_time, exe_path: PathBuf::from(path) })
    }

    #[test]
    fn inherits_launcher_rule_excludes_helpers_and_rejects_recycled_parent_pid() {
        let rules = AppRules::new(&[PathBuf::from(r"C:\Apps\Discord\app-1.0.9267\Discord.exe")]);
        let policy = LineagePolicy { enabled: true, ..Default::default() };
        let tree: HashMap<u32, ProcessNode> = [
            node(100, 1, 1000, r"C:\Apps\Discord\app-1.0.9267\Discord.exe"),
            node(200, 100, 1050, r"C:\Apps\Discord\app-1.0.9267\DiscordVoice.exe"),
            node(201, 100, 1060, r"C:\Apps\Discord\app-1.0.9267\crashpad_handler.exe"),
            // PID 300 points to recycled PID 301 whose creation_time (5000) is NEWER than child (1000)!
            node(300, 301, 1000, r"C:\Apps\Unrelated\tool.exe"),
            node(301, 1, 5000, r"C:\Apps\Discord\app-1.0.9267\Discord.exe"),
        ]
        .into_iter()
        .collect();

        assert_eq!(resolve_lineage(100, &tree, &rules, &policy), LineageDecision::DirectMatch);
        assert!(matches!(
            resolve_lineage(200, &tree, &rules, &policy),
            LineageDecision::InheritedFrom { ancestor_pid: 100, depth: 1, .. }
        ));
        assert!(matches!(
            resolve_lineage(201, &tree, &rules, &policy),
            LineageDecision::ExcludedHelper { .. }
        ));
        // Recycled PID 301 created AFTER child 300 MUST NOT grant inheritance!
        assert_eq!(resolve_lineage(300, &tree, &rules, &policy), LineageDecision::Unmatched);

        let preview = preview_lineage(&tree, &rules, &policy);
        assert_eq!(preview.len(), 2);
        assert!(preview.iter().any(|p| p.child_name == "discordvoice.exe" && p.inherited));
        assert!(preview.iter().any(|p| p.child_name == "crashpad_handler.exe" && !p.inherited));
    }
}
