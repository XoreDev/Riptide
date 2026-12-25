//! Content-free routing decision receipts ("Why did this app go direct?") and
//! version-wildcard Update-Rule Preview.
//!
//! Privacy invariant: receipts NEVER store destination IP addresses, domain
//! names, URLs, or packet payloads. They record only rule match class,
//! disposition, protocol family, and relative timestamp.

use crate::rules::{self, AppRules};
use crate::win;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const DEFAULT_RECEIPT_CAPACITY: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Tunnel,
    Direct,
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionReason {
    MatchedRuleTunnel,
    MatchedRuleOutsideAllowedIps,
    MatchedRuleIpv6Blocked,
    LanBypassDirect,
    UnselectedAppDirect,
    AppPausedDirect,
    PreExistingTcpDirect,
    UnknownOwnerDirect,
    DnsRedirectedToTunnel,
    PerAppDnsTunnel,
    DnsAdBlocked,
    DomainBypassDirect,
    ExplicitlyOffDirect,
}

impl DecisionReason {
    /// Human-readable plain explanation (Anti-Slop copywriting: zero em dashes,
    /// zero buzzwords, concrete cause).
    pub fn explain(&self) -> &'static str {
        match self {
            Self::MatchedRuleTunnel => "Sent through the VPN because this app is protected.",
            Self::MatchedRuleOutsideAllowedIps => "Sent over your normal internet because this address is excluded by your VPN profile.",
            Self::MatchedRuleIpv6Blocked => "IPv6 was blocked for this protected app so it stays inside the VPN without leaking.",
            Self::LanBypassDirect => "Stayed on your local network so printers, NAS, Chromecast, and local devices keep working.",
            Self::UnselectedAppDirect => "Used your normal internet because this app is not in your Protected Apps list.",
            Self::AppPausedDirect => "Used your normal internet because VPN protection is temporarily paused for this app.",
            Self::PreExistingTcpDirect => "This connection was already open before SplitVPN connected. Enable instant switch in Settings or restart the app to move it into the VPN.",
            Self::UnknownOwnerDirect => "Windows did not report which app opened this connection, so it stayed on your normal internet.",
            Self::DnsRedirectedToTunnel => "System-wide website address lookup (DNS) was sent through the VPN.",
            Self::PerAppDnsTunnel => "Protected app website lookup (DNS) was sent through the VPN.",
            Self::DnsAdBlocked => "Blocked an ad, tracker, or malware domain locally before it left your PC.",
            Self::DomainBypassDirect => "Stayed on your normal internet because this domain is in your direct-domains bypass list.",
            Self::ExplicitlyOffDirect => "Used your normal internet because SplitVPN is disconnected.",
        }
    }
}

/// Serialized content-free receipt sent to UI / support bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    pub seq: u64,
    pub age_secs: u64,
    pub app_name: String,
    pub proto: String,
    pub disposition: Disposition,
    pub reason: DecisionReason,
    pub explanation: String,
}

struct StoredReceipt {
    seq: u64,
    at: Instant,
    app_name: String,
    proto: &'static str,
    disposition: Disposition,
    reason: DecisionReason,
}

/// Bounded O(1) ring buffer of content-free flow decisions (recorded only on
/// new-flow creation, zero per-packet overhead).
pub struct ReceiptRing {
    cap: usize,
    next_seq: u64,
    items: VecDeque<StoredReceipt>,
}

impl Default for ReceiptRing {
    fn default() -> Self {
        Self::new(DEFAULT_RECEIPT_CAPACITY)
    }
}

impl ReceiptRing {
    pub fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), next_seq: 1, items: VecDeque::with_capacity(cap.min(256)) }
    }

    pub fn record(
        &mut self,
        now: Instant,
        app_name: impl Into<String>,
        proto: &'static str,
        disposition: Disposition,
        reason: DecisionReason,
    ) {
        if self.items.len() == self.cap {
            self.items.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.items.push_back(StoredReceipt {
            seq,
            at: now,
            app_name: app_name.into(),
            proto,
            disposition,
            reason,
        });
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Snapshot newest-first receipts with relative ages (zero wall-clock PII).
    pub fn snapshot(&self, now: Instant) -> Vec<DecisionReceipt> {
        self.items
            .iter()
            .rev()
            .map(|r| DecisionReceipt {
                seq: r.seq,
                age_secs: now.saturating_duration_since(r.at).as_secs(),
                app_name: r.app_name.clone(),
                proto: r.proto.to_string(),
                disposition: r.disposition,
                explanation: r.reason.explain().to_string(),
                reason: r.reason.clone(),
            })
            .collect()
    }
}

/// Preview of which concrete executables on disk an app rule (including
/// update-resilient version folder wildcards) currently matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePreview {
    pub normalized_pattern: String,
    pub survives_updates: bool,
    pub matched_executables: Vec<PathBuf>,
}

/// Inspect `rule_path` and enumerate matching sibling version-folder executables
/// on disk (skipping NTFS reparse points, capped at 64 sibling entries).
pub fn preview_rule_matches(rule_path: &Path) -> RulePreview {
    let normalized_pattern = rules::normalize(rule_path);
    let survives_updates = normalized_pattern.contains('*');
    let rule = AppRules::new(std::slice::from_ref(&rule_path.to_path_buf()));
    let mut matched = Vec::new();
    let mut seen = HashSet::new();

    if !win::is_reparse_point(rule_path)
        && rule_path.is_file()
        && seen.insert(rule_path.to_string_lossy().to_ascii_lowercase())
    {
        matched.push(rule_path.to_path_buf());
    }

    if let (Some(exe_name), Some(parent)) = (rule_path.file_name(), rule_path.parent())
        && let Some(grandparent) = parent.parent()
        && !win::is_reparse_point(grandparent)
        && let Ok(entries) = std::fs::read_dir(grandparent)
    {
        for ent in entries.flatten().take(64) {
            let dir = ent.path();
            if win::is_reparse_point(&dir) || !dir.is_dir() {
                continue;
            }
            let cand = dir.join(exe_name);
            if !win::is_reparse_point(&cand)
                && cand.is_file()
                && rule.matches(&cand)
                && seen.insert(cand.to_string_lossy().to_ascii_lowercase())
            {
                matched.push(cand);
            }
        }
    }
    matched.sort();
    RulePreview { normalized_pattern, survives_updates, matched_executables: matched }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn receipt_ring_bounds_capacity_and_returns_newest_first() {
        let t0 = Instant::now();
        let mut ring = ReceiptRing::new(2);
        ring.record(t0, "curl.exe", "TCP", Disposition::Direct, DecisionReason::UnselectedAppDirect);
        ring.record(
            t0 + Duration::from_secs(2),
            "Discord.exe",
            "TCP",
            Disposition::Direct,
            DecisionReason::PreExistingTcpDirect,
        );
        ring.record(
            t0 + Duration::from_secs(5),
            "Discord.exe",
            "UDP",
            Disposition::Tunnel,
            DecisionReason::MatchedRuleTunnel,
        );
        assert_eq!(ring.len(), 2);
        let snap = ring.snapshot(t0 + Duration::from_secs(10));
        assert_eq!(snap[0].seq, 3);
        assert_eq!(snap[0].age_secs, 5);
        assert_eq!(snap[0].disposition, Disposition::Tunnel);
        assert_eq!(snap[1].seq, 2);
        assert_eq!(snap[1].reason, DecisionReason::PreExistingTcpDirect);
        assert!(snap[1].explanation.contains("already open"));
    }

    #[test]
    fn preview_rule_matches_finds_multiple_version_folders() {
        let dir = std::env::temp_dir().join(format!("splitvpn-preview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let v1 = dir.join("Discord").join("app-1.0.9267");
        let v2 = dir.join("Discord").join("app-1.0.9301");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        let exe1 = v1.join("Discord.exe");
        let exe2 = v2.join("Discord.exe");
        let updater = dir.join("Discord").join("Update.exe");
        std::fs::write(&exe1, b"stub").unwrap();
        std::fs::write(&exe2, b"stub").unwrap();
        std::fs::write(&updater, b"stub").unwrap();

        let preview = preview_rule_matches(&exe1);
        assert!(preview.survives_updates);
        assert!(preview.normalized_pattern.ends_with(r"\discord\app-*\discord.exe"));
        assert_eq!(preview.matched_executables.len(), 2);
        assert!(preview.matched_executables.contains(&exe1));
        assert!(preview.matched_executables.contains(&exe2));
        assert!(!preview.matched_executables.contains(&updater));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
