//! Pure offline "Rehearse a Rule" policy simulator and timed-trial rollback tracker.
//!
//! Guarantees:
//! - Rehearsal sends **0 network packets** and mutates **0 live policy state**.
//! - Unobserved inputs (e.g., unknown socket owner) stay honestly [`RouteOutcome::Unknown`].
//! - Timed trials automatically revert to the exact prior rule set on expiry unless
//!   explicitly committed, and support instant 1-click Undo at any time.

use crate::receipts::DecisionReceipt;
use crate::rules::AppRules;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const MIN_TRIAL_SECS: u64 = 15;
pub const MAX_TRIAL_SECS: u64 = 600;

/// A candidate rule edit that can be rehearsed side-by-side or applied as a timed trial.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposedRuleChange {
    AddApp { path: PathBuf },
    RemoveApp { path: PathBuf },
    SetTunnelDns { enabled: bool },
    SetApps { apps: Vec<PathBuf> },
}

impl ProposedRuleChange {
    /// Apply this change to a cloned `(apps, tunnel_dns)` snapshot without mutating live state.
    pub fn apply_to(&self, current_apps: &[PathBuf], current_dns: bool) -> (Vec<PathBuf>, bool) {
        let mut apps = current_apps.to_vec();
        let mut dns = current_dns;
        match self {
            ProposedRuleChange::AddApp { path } => {
                let norm = crate::rules::normalize(path);
                if !apps.iter().any(|p| crate::rules::normalize(p) == norm) {
                    apps.push(path.clone());
                }
            }
            ProposedRuleChange::RemoveApp { path } => {
                let norm = crate::rules::normalize(path);
                apps.retain(|p| crate::rules::normalize(p) != norm);
            }
            ProposedRuleChange::SetTunnelDns { enabled } => {
                dns = *enabled;
            }
            ProposedRuleChange::SetApps { apps: next } => {
                apps = next.clone();
            }
        }
        (apps, dns)
    }

    pub fn summary(&self) -> String {
        match self {
            ProposedRuleChange::AddApp { path } => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string());
                format!("Add {name} to protected apps")
            }
            ProposedRuleChange::RemoveApp { path } => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string());
                format!("Remove {name} from protected apps")
            }
            ProposedRuleChange::SetTunnelDns { enabled } => {
                if *enabled {
                    "Redirect system DNS through WireGuard peer".into()
                } else {
                    "Keep system DNS on normal network".into()
                }
            }
            ProposedRuleChange::SetApps { apps } => {
                format!("Replace protected app list ({} apps)", apps.len())
            }
        }
    }
}

/// Content-free local traffic event replayed during rehearsal (never stores IPs or URLs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalSample {
    pub label: String,
    pub app_path: Option<PathBuf>,
    pub is_ipv6: bool,
    pub is_dns: bool,
    pub is_pre_existing_tcp: bool,
    pub in_allowed_ips: bool,
}

/// Honest routing outcome produced by evaluating a [`RehearsalSample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteOutcome {
    Tunnel,
    Direct,
    BlockedIpv6,
    Unknown,
}

impl RouteOutcome {
    pub fn label(self) -> &'static str {
        match self {
            RouteOutcome::Tunnel => "Tunnel",
            RouteOutcome::Direct => "Direct",
            RouteOutcome::BlockedIpv6 => "Blocked (IPv6)",
            RouteOutcome::Unknown => "Unknown",
        }
    }
}

/// One side-by-side comparison row between current and proposed policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalRow {
    pub sample_label: String,
    pub current: RouteOutcome,
    pub proposed: RouteOutcome,
    pub changed: bool,
    pub reason: String,
}

/// Complete zero-side-effect diff returned by [`rehearse_policy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalReport {
    pub change_summary: String,
    pub rows: Vec<RehearsalRow>,
    pub changed_count: usize,
    pub first_change_idx: Option<usize>,
    pub network_packets_sent: u32,
    pub unobserved_note: Option<String>,
}

fn evaluate_sample(sample: &RehearsalSample, rules: &AppRules, tunnel_dns: bool) -> (RouteOutcome, &'static str) {
    if sample.is_pre_existing_tcp {
        return (
            RouteOutcome::Direct,
            "Pre-existing TCP connection stays direct until the app opens a new socket.",
        );
    }
    if sample.is_dns {
        return if tunnel_dns {
            (RouteOutcome::Tunnel, "System DNS query redirected to the WireGuard peer DNS resolver.")
        } else {
            (RouteOutcome::Direct, "System DNS stays on your normal ISP resolver while DNS redirect is off.")
        };
    }
    let Some(path) = &sample.app_path else {
        return (
            RouteOutcome::Unknown,
            "Process owner was unobserved in this sample, so routing cannot be predicted.",
        );
    };
    if !sample.in_allowed_ips {
        return (
            RouteOutcome::Direct,
            "Destination is outside AllowedIPs in the active WireGuard profile.",
        );
    }
    let matched = rules.matches(path);
    if !matched {
        return (
            RouteOutcome::Direct,
            "Executable does not match any protected app rule.",
        );
    }
    if sample.is_ipv6 {
        (
            RouteOutcome::BlockedIpv6,
            "Matched app IPv6 traffic is blocked fail-closed because the tunnel carries IPv4.",
        )
    } else {
        (
            RouteOutcome::Tunnel,
            "Matches protected app rule (including update-safe version wildcards).",
        )
    }
}

/// Replay `samples` under current and proposed rules side-by-side without
/// sending packets or changing live state.
pub fn rehearse_policy(
    current_apps: &[PathBuf],
    current_tunnel_dns: bool,
    change: &ProposedRuleChange,
    samples: &[RehearsalSample],
) -> RehearsalReport {
    let (next_apps, next_dns) = change.apply_to(current_apps, current_tunnel_dns);
    let cur_rules = AppRules::new(current_apps);
    let next_rules = AppRules::new(&next_apps);

    let mut rows = Vec::with_capacity(samples.len());
    let mut changed_count = 0usize;
    let mut first_change_idx = None;
    let mut saw_unknown = false;

    for (idx, s) in samples.iter().enumerate() {
        let (cur_out, cur_why) = evaluate_sample(s, &cur_rules, current_tunnel_dns);
        let (prop_out, prop_why) = evaluate_sample(s, &next_rules, next_dns);
        let changed = cur_out != prop_out;
        if changed {
            changed_count += 1;
            if first_change_idx.is_none() {
                first_change_idx = Some(idx);
            }
        }
        if cur_out == RouteOutcome::Unknown || prop_out == RouteOutcome::Unknown {
            saw_unknown = true;
        }
        let reason = if changed {
            format!("Changes from {} to {}: {prop_why}", cur_out.label(), prop_out.label())
        } else {
            format!("Unchanged ({}): {cur_why}", cur_out.label())
        };
        rows.push(RehearsalRow {
            sample_label: s.label.clone(),
            current: cur_out,
            proposed: prop_out,
            changed,
            reason,
        });
    }

    RehearsalReport {
        change_summary: change.summary(),
        rows,
        changed_count,
        first_change_idx,
        network_packets_sent: 0,
        unobserved_note: saw_unknown.then(|| {
            "One or more recent local samples had an unobserved process owner and stay marked Unknown.".into()
        }),
    }
}

/// Build 4 representative, content-free local samples tailored to the proposed change
/// plus any recent unknown-owner receipt observed locally.
pub fn build_local_samples(
    current_apps: &[PathBuf],
    change: &ProposedRuleChange,
    recent_receipts: &[DecisionReceipt],
) -> Vec<RehearsalSample> {
    let target_app = match change {
        ProposedRuleChange::AddApp { path } | ProposedRuleChange::RemoveApp { path } => Some(path.clone()),
        ProposedRuleChange::SetApps { apps } => apps.first().cloned().or_else(|| current_apps.first().cloned()),
        ProposedRuleChange::SetTunnelDns { .. } => current_apps.first().cloned(),
    };

    let mut samples = Vec::new();
    if let Some(app) = target_app {
        let name = app.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Selected app".into());
        samples.push(RehearsalSample {
            label: format!("{name} new IPv4 flow"),
            app_path: Some(app.clone()),
            is_ipv6: false,
            is_dns: false,
            is_pre_existing_tcp: false,
            in_allowed_ips: true,
        });
        samples.push(RehearsalSample {
            label: format!("{name} IPv6 fallback attempt"),
            app_path: Some(app.clone()),
            is_ipv6: true,
            is_dns: false,
            is_pre_existing_tcp: false,
            in_allowed_ips: true,
        });
        samples.push(RehearsalSample {
            label: format!("{name} already-open TCP session"),
            app_path: Some(app),
            is_ipv6: false,
            is_dns: false,
            is_pre_existing_tcp: true,
            in_allowed_ips: true,
        });
    }

    samples.push(RehearsalSample {
        label: "System DNS lookup (UDP/53)".into(),
        app_path: None,
        is_ipv6: false,
        is_dns: true,
        is_pre_existing_tcp: false,
        in_allowed_ips: true,
    });

    if recent_receipts.iter().any(|r| r.app_name.eq_ignore_ascii_case("Unknown")) {
        samples.push(RehearsalSample {
            label: "Recent unobserved socket event".into(),
            app_path: None,
            is_ipv6: false,
            is_dns: false,
            is_pre_existing_tcp: false,
            in_allowed_ips: true,
        });
    }

    samples
}

/// Live metadata surfaced in [`crate::state::ServiceState`] while a timed rule trial runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTrialInfo {
    pub remaining_secs: u64,
    pub summary: String,
}

/// Service-side timed trial state machine supporting instant Undo and automatic expiry rollback.
#[derive(Default)]
pub struct TimedTrialTracker {
    active: Option<ActiveTrial>,
}

struct ActiveTrial {
    previous_apps: Vec<PathBuf>,
    previous_tunnel_dns: bool,
    summary: String,
    expires_at: Instant,
}

impl TimedTrialTracker {
    pub fn start(
        &mut self,
        previous_apps: Vec<PathBuf>,
        previous_tunnel_dns: bool,
        duration_secs: u64,
        summary: String,
        now: Instant,
    ) {
        let clamped = duration_secs.clamp(MIN_TRIAL_SECS, MAX_TRIAL_SECS);
        // If a trial is already active, keep the ORIGINAL pre-trial snapshot so
        // Undo always returns to the last permanently committed policy.
        let (orig_apps, orig_dns) = match self.active.take() {
            Some(prev) => (prev.previous_apps, prev.previous_tunnel_dns),
            None => (previous_apps, previous_tunnel_dns),
        };
        self.active = Some(ActiveTrial {
            previous_apps: orig_apps,
            previous_tunnel_dns: orig_dns,
            summary,
            expires_at: now + Duration::from_secs(clamped),
        });
    }

    pub fn info(&self, now: Instant) -> Option<ActiveTrialInfo> {
        let a = self.active.as_ref()?;
        let rem = a.expires_at.saturating_duration_since(now).as_secs();
        Some(ActiveTrialInfo { remaining_secs: rem, summary: a.summary.clone() })
    }

    /// Returns `Some((previous_apps, previous_tunnel_dns))` if the trial has expired
    /// and should be automatically reverted.
    pub fn poll_expired(&mut self, now: Instant) -> Option<(Vec<PathBuf>, bool)> {
        if self.active.as_ref().is_some_and(|a| now >= a.expires_at) {
            let a = self.active.take()?;
            Some((a.previous_apps, a.previous_tunnel_dns))
        } else {
            None
        }
    }

    /// Immediately undo the active trial and return the saved baseline snapshot.
    pub fn undo(&mut self) -> Option<(Vec<PathBuf>, bool)> {
        self.active.take().map(|a| (a.previous_apps, a.previous_tunnel_dns))
    }

    /// Commit the trial permanently so it will no longer auto-revert.
    pub fn commit(&mut self) -> bool {
        self.active.take().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rehearsal_highlights_first_change_sends_zero_packets_and_keeps_unknown_honest() {
        let discord = PathBuf::from(r"C:\Users\Owner\AppData\Local\Discord\app-1.0.9267\Discord.exe");
        let samples = vec![
            RehearsalSample {
                label: "Discord.exe existing TCP".into(),
                app_path: Some(discord.clone()),
                is_ipv6: false,
                is_dns: false,
                is_pre_existing_tcp: true,
                in_allowed_ips: true,
            },
            RehearsalSample {
                label: "Discord.exe new UDP voice".into(),
                app_path: Some(discord.clone()),
                is_ipv6: false,
                is_dns: false,
                is_pre_existing_tcp: false,
                in_allowed_ips: true,
            },
            RehearsalSample {
                label: "Discord.exe IPv6".into(),
                app_path: Some(discord.clone()),
                is_ipv6: true,
                is_dns: false,
                is_pre_existing_tcp: false,
                in_allowed_ips: true,
            },
            RehearsalSample {
                label: "Unobserved socket".into(),
                app_path: None,
                is_ipv6: false,
                is_dns: false,
                is_pre_existing_tcp: false,
                in_allowed_ips: true,
            },
        ];

        let report = rehearse_policy(&[], false, &ProposedRuleChange::AddApp { path: discord }, &samples);
        assert_eq!(report.network_packets_sent, 0);
        assert_eq!(report.changed_count, 2);
        assert_eq!(report.first_change_idx, Some(1));
        assert_eq!(report.rows[0].current, RouteOutcome::Direct);
        assert_eq!(report.rows[0].proposed, RouteOutcome::Direct);
        assert_eq!(report.rows[1].current, RouteOutcome::Direct);
        assert_eq!(report.rows[1].proposed, RouteOutcome::Tunnel);
        assert_eq!(report.rows[2].proposed, RouteOutcome::BlockedIpv6);
        assert_eq!(report.rows[3].current, RouteOutcome::Unknown);
        assert_eq!(report.rows[3].proposed, RouteOutcome::Unknown);
        assert!(report.unobserved_note.is_some());
    }

    #[test]
    fn timed_trial_reverts_on_expiry_and_preserves_original_snapshot_on_chained_trials() {
        let mut tracker = TimedTrialTracker::default();
        let t0 = Instant::now();
        let orig = vec![PathBuf::from(r"C:\Apps\A.exe")];
        tracker.start(orig.clone(), false, 60, "Add B.exe".into(), t0);
        assert_eq!(tracker.info(t0 + Duration::from_secs(10)).unwrap().remaining_secs, 50);
        assert!(tracker.poll_expired(t0 + Duration::from_secs(59)).is_none());

        // Chaining a second trial before expiry must still remember `orig`.
        tracker.start(vec![PathBuf::from(r"C:\Apps\A.exe"), PathBuf::from(r"C:\Apps\B.exe")], true, 30, "Add C.exe".into(), t0 + Duration::from_secs(20));
        let reverted = tracker.poll_expired(t0 + Duration::from_secs(51)).unwrap();
        assert_eq!(reverted, (orig.clone(), false));
        assert!(tracker.info(t0 + Duration::from_secs(52)).is_none());

        // Immediate 1-click Undo and Commit semantics.
        tracker.start(orig.clone(), false, 60, "Try DNS".into(), t0);
        assert_eq!(tracker.undo(), Some((orig.clone(), false)));
        tracker.start(orig, false, 60, "Try DNS".into(), t0);
        assert!(tracker.commit());
        assert!(tracker.undo().is_none());
    }
}
