//! Redacted offline Failure-Replay bundle exporter and verifier (Ticket 10 / Addendum #8).
//!
//! Exports a deterministic, integrity-checked JSON snapshot of service state,
//! recent content-free routing receipts, and local stutter samples with zero
//! WireGuard keys, zero Bearer tokens, zero Windows usernames/SIDs, and zero
//! raw public or tunnel IPs.

use crate::receipts::DecisionReceipt;
use crate::scheduler::StutterSample;
use crate::state::{DataPathState, EnforcementState, HandshakeState, ServiceState};
use crate::vault;
use crate::win::sha256_hex;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const REPLAY_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureReplayBody {
    pub schema_version: u32,
    pub splitvpn_version: String,
    pub scrubbed_state: ServiceState,
    pub receipts: Vec<DecisionReceipt>,
    pub stutter_samples: Vec<StutterSample>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureReplayBundle {
    pub body: FailureReplayBody,
    pub body_sha256: String,
}

/// Scrub all user-identifying fields (`owner_sid`, usernames in paths, endpoint
/// IPs, `handshake.peer_endpoint`, `enforcement.reason`, `config_name`, exit
/// names, trial summaries, and error messages) before bundling.
pub fn build_redacted_replay(
    splitvpn_version: &str,
    state: &ServiceState,
    receipts: &[DecisionReceipt],
    stutter_samples: &[StutterSample],
) -> Result<FailureReplayBundle> {
    let mut scrubbed = state.clone();
    scrubbed.owner_sid = None;
    scrubbed.verified_exit = None;
    scrubbed.verified_origin = None;
    scrubbed.home_country_conflict = None;
    scrubbed.saved_profiles.clear();
    scrubbed.endpoint = scrubbed.endpoint.as_ref().map(|_| "<ENDPOINT_REDACTED>".into());
    scrubbed.tunnel_ip = scrubbed.tunnel_ip.as_ref().map(|_| "<TUNNEL_IP_REDACTED>".into());
    scrubbed.config_name = scrubbed.config_name.as_ref().map(|_| "<CONFIG_NAME_REDACTED>".into());

    if let HandshakeState::Established { peer_endpoint, .. } = &mut scrubbed.handshake {
        *peer_endpoint = "<ENDPOINT_REDACTED>".into();
    }
    match &mut scrubbed.enforcement {
        EnforcementState::Degraded { reason } => {
            *reason = vault::redact_diagnostics(reason);
        }
        EnforcementState::Capturing { active_apps } => {
            for a in active_apps {
                *a = vault::redact_diagnostics(a);
            }
        }
        _ => {}
    }
    if let DataPathState::Verified { probe_scope, .. } = &mut scrubbed.data_path {
        *probe_scope = vault::redact_diagnostics(probe_scope);
    }
    if let Some(trial) = &mut scrubbed.active_trial {
        trial.summary = vault::redact_diagnostics(&trial.summary);
    }
    scrubbed.apps = scrubbed
        .apps
        .iter()
        .map(|p| std::path::PathBuf::from(vault::redact_diagnostics(&p.display().to_string())))
        .collect();
    scrubbed.voice_priority_apps = scrubbed
        .voice_priority_apps
        .iter()
        .map(|a| vault::redact_diagnostics(a))
        .collect();
    scrubbed.last_error = scrubbed.last_error.as_deref().map(vault::redact_diagnostics);
    scrubbed.preparing_status = scrubbed.preparing_status.as_deref().map(vault::redact_diagnostics);
    for (idx, ex) in scrubbed.exits.iter_mut().enumerate() {
        ex.name = format!("exit-{idx}");
        ex.endpoint = "<ENDPOINT_REDACTED>".into();
        ex.tunnel_ip = "<TUNNEL_IP_REDACTED>".into();
        for a in &mut ex.active_apps {
            *a = vault::redact_diagnostics(a);
        }
    }

    let scrubbed_receipts: Vec<DecisionReceipt> = receipts
        .iter()
        .cloned()
        .map(|mut r| {
            r.app_name = vault::redact_diagnostics(&r.app_name);
            r.explanation = vault::redact_diagnostics(&r.explanation);
            r
        })
        .collect();

    let body = FailureReplayBody {
        schema_version: REPLAY_SCHEMA_VERSION,
        splitvpn_version: splitvpn_version.to_string(),
        scrubbed_state: scrubbed,
        receipts: scrubbed_receipts,
        stutter_samples: stutter_samples.to_vec(),
    };
    let canonical = serde_json::to_string(&body)?;
    assert_no_leaked_secrets(&canonical)?;
    let body_sha256 = sha256_hex(canonical.as_bytes());
    Ok(FailureReplayBundle { body, body_sha256 })
}

/// Fail-closed post-export PII/secret guard (case-insensitive Bearer check,
/// raw 44-char base64 keys, surviving Windows SIDs, and non-loopback IPv4 literals).
fn assert_no_leaked_secrets(canonical: &str) -> Result<()> {
    let lower = canonical.to_ascii_lowercase();
    for (i, _) in lower.match_indices("bearer") {
        let after = &canonical[i + 6..];
        if after.starts_with([' ', '\t']) && !after.trim_start().starts_with("[REDACTED]") {
            bail!("PII safety guard blocked replay export containing unredacted Bearer token");
        }
    }
    if canonical.contains("S-1-5-") || canonical.contains("S-1-12-1-") {
        bail!("PII safety guard blocked replay export containing Windows SID");
    }
    let has_raw_wg_key = canonical
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')))
        .any(|tok| tok.len() == 44 && tok.ends_with('='));
    if has_raw_wg_key {
        bail!("PII safety guard blocked replay export containing raw 44-char key");
    }
    for tok in canonical.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if let Ok(ip) = tok.parse::<std::net::Ipv4Addr>()
            && !ip.is_loopback()
        {
            bail!("PII safety guard blocked replay export containing raw IPv4 address");
        }
    }
    Ok(())
}

/// Parse and integrity-check an offline failure-replay bundle JSON string.
pub fn verify_replay_json(json: &str) -> Result<FailureReplayBundle> {
    let bundle: FailureReplayBundle = serde_json::from_str(json)?;
    if bundle.body.schema_version != REPLAY_SCHEMA_VERSION {
        bail!("unsupported replay schema version {}", bundle.body.schema_version);
    }
    let canonical = serde_json::to_string(&bundle.body)?;
    let actual = sha256_hex(canonical.as_bytes());
    if !actual.eq_ignore_ascii_case(&bundle.body_sha256) {
        bail!("replay bundle integrity hash mismatch");
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn replay_bundle_scrubs_all_pii_endpoints_reasons_and_detects_tampering() {
        let state = ServiceState {
            owner_sid: Some("S-1-5-21-123456789-1001".into()),
            endpoint: Some("185.159.157.2:51820".into()),
            tunnel_ip: Some("10.64.12.7".into()),
            config_name: Some("alice-corp-185.159.157.2.conf".into()),
            handshake: HandshakeState::Established {
                age_secs: 10,
                peer_endpoint: "185.159.157.2:51820".into(),
            },
            enforcement: EnforcementState::Degraded {
                reason: r"WFP guard for C:\Users\Alice\AppData\Discord.exe failed (bearer secret-jwt-123)".into(),
            },
            apps: vec![PathBuf::from(r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9267\Discord.exe")],
            last_error: Some("Engine failed: PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= sid S-1-5-21-999-1".into()),
            ..Default::default()
        };
        let bundle = build_redacted_replay("0.2.0", &state, &[], &[]).unwrap();
        let json = serde_json::to_string_pretty(&bundle).unwrap();
        for forbidden in [
            "S-1-5-21",
            "Alice",
            "alice-corp",
            "185.159.157.2",
            "10.64.12.7",
            "secret-jwt-123",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            assert!(!json.contains(forbidden), "leaked forbidden substring '{forbidden}' in:\n{json}");
        }

        assert!(verify_replay_json(&json).is_ok());
        let tampered = json.replace("0.2.0", "9.9.9");
        assert!(verify_replay_json(&tampered).is_err());
    }
}
