//! Automatic Cloudflare WARP: register a free account once, save it, and pick a
//! WARP server that really passes traffic on this network.
//!
//! The client identifies itself honestly (User-Agent `splitvpn/<version>`); it
//! does not imitate Cloudflare's own app.

use crate::config::WgConfig;
use crate::packet::{self, PROTO_UDP};
use crate::vault;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const API: &str = "https://api.cloudflareclient.com/v0a5641";
pub const TOS_URL: &str = "https://www.cloudflare.com/application/terms/";

const WARP_DPAPI_PURPOSE: &str = "warp-account";

/// WARP ingress addresses across multiple ports. On some networks 162.159.x completes
/// the handshake but drops all data, so every candidate is tested with a real DNS query
/// and ranked by measured round-trip time.
const CANDIDATES: &[&str] = &[
    "188.114.97.1:2408",
    "188.114.96.1:2408",
    "188.114.98.1:2408",
    "188.114.99.1:2408",
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "162.159.195.1:2408",
    "188.114.97.1:854",
    "188.114.97.1:894",
    "188.114.96.1:500",
    "188.114.96.1:1701",
    "162.159.192.1:500",
    "162.159.192.1:1701",
    "162.159.192.1:4500",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointBenchmark {
    pub endpoint: String,
    pub rtt_ms: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub device_id: String,
    pub access_token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub address_v4: String,
    #[serde(default)]
    pub address_v6: String,
    /// Endpoint Cloudflare returned at registration (host:port).
    pub endpoint: String,
    /// Last endpoint that passed traffic here; tried first next time.
    #[serde(default)]
    pub best_endpoint: Option<String>,
}

pub fn account_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("splitvpn").join("warp-account.toml")
}

impl Account {
    pub fn load(path: &Path) -> Result<Option<Account>> {
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Ok(Some(toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }

    /// Load a DPAPI-encrypted WARP account, automatically migrating and zero-wiping
    /// any legacy plaintext `warp-account.toml` file if present.
    pub fn load_protected(dpapi_path: &Path, legacy_toml_path: Option<&Path>) -> Result<Option<Account>> {
        if !dpapi_path.exists()
            && let Some(legacy) = legacy_toml_path
            && legacy.exists()
        {
            let _ = vault::migrate_plaintext_secret(legacy, dpapi_path, WARP_DPAPI_PURPOSE)?;
        }
        let Some(mut raw) = vault::read_protected(dpapi_path, WARP_DPAPI_PURPOSE)? else {
            return Ok(None);
        };
        let parsed = std::str::from_utf8(&raw)
            .context("WARP DPAPI vault is not valid UTF-8")
            .and_then(|s| toml::from_str::<Account>(s).context("parse protected WARP account"));
        vault::zeroize_bytes(&mut raw);
        Ok(Some(parsed?))
    }

    /// Persist the WARP account encrypted via Windows DPAPI with atomic replace.
    pub fn save_protected(&self, dpapi_path: &Path) -> Result<()> {
        let mut text = toml::to_string_pretty(self)?.into_bytes();
        let res = vault::atomic_write_protected(dpapi_path, &text, WARP_DPAPI_PURPOSE);
        vault::zeroize_bytes(&mut text);
        res
    }

    /// A WireGuard config for this account using `endpoint`.
    pub fn to_config(&self, endpoint: &str) -> Result<WgConfig> {
        let v6 = if self.address_v6.is_empty() { String::new() } else { format!(", {}/128", self.address_v6) };
        WgConfig::parse(&format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32{v6}\nDNS = 1.1.1.1, 1.0.0.1\nMTU = 1280\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n",
            self.private_key, self.address_v4, self.peer_public_key
        ))
    }
}

/// Register a new WARP device. Sending `tos` records acceptance of
/// Cloudflare's terms, so only call this after the user agreed to them.
pub fn register() -> Result<Account> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| anyhow!("random key: {e}"))?;
    let public = PublicKey::from(&StaticSecret::from(secret));
    let b64 = base64::engine::general_purpose::STANDARD;

    let body = serde_json::json!({
        "key": b64.encode(public.as_bytes()),
        "install_id": "",
        "fcm_token": "",
        "tos": rfc3339_now(),
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
    });
    let resp = ureq::post(&format!("{API}/reg"))
        .set("User-Agent", concat!("splitvpn/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .send_json(body);
    let json: serde_json::Value = match resp {
        Ok(r) => r.into_json().context("WARP registration: bad JSON")?,
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            bail!("Cloudflare refused the WARP registration (HTTP {code}): {}", text.chars().take(300).collect::<String>())
        }
        Err(e) => bail!("cannot reach Cloudflare to register WARP: {e}"),
    };
    parse_registration(&json, b64.encode(secret))
}

fn parse_registration(j: &serde_json::Value, private_key: String) -> Result<Account> {
    let s = |v: &serde_json::Value, what: &str| -> Result<String> {
        v.as_str().map(str::to_string).with_context(|| format!("WARP registration reply has no {what}"))
    };
    let peer = &j["config"]["peers"][0];
    let ep = &peer["endpoint"];
    let endpoint = match ep["host"].as_str() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            let v4 = s(&ep["v4"], "endpoint")?;
            let host = v4.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(v4);
            let port = ep["ports"][0].as_u64().unwrap_or(2408);
            format!("{host}:{port}")
        }
    };
    let addr = &j["config"]["interface"]["addresses"];
    Ok(Account {
        device_id: s(&j["id"], "id")?,
        access_token: s(&j["token"], "token")?,
        private_key,
        peer_public_key: s(&peer["public_key"], "peer public key")?,
        address_v4: s(&addr["v4"], "IPv4 address")?,
        address_v6: addr["v6"].as_str().unwrap_or_default().to_string(),
        endpoint,
        best_endpoint: None,
    })
}

/// Load the saved account, or register one if allowed; then pick a working
/// endpoint. Returns a config ready for [`crate::engine::Engine::start`].
pub fn prepare(path: &Path, tos_accepted: bool, status: &dyn Fn(&str)) -> Result<WgConfig> {
    let mut account = match Account::load(path)? {
        Some(a) => a,
        None => {
            if !tos_accepted {
                bail!("Agree to Cloudflare's WARP terms first ({TOS_URL})");
            }
            status("Creating your free WARP account…");
            let a = register()?;
            a.save(path)?;
            a
        }
    };
    status("Finding a WARP server that works on this network…");
    let mut order: Vec<String> = Vec::new();
    for c in account.best_endpoint.iter().chain([&account.endpoint]).map(String::as_str).chain(CANDIDATES.iter().copied()) {
        if !order.iter().any(|o| o == c) {
            order.push(c.to_string());
        }
    }
    let base = account.to_config(&account.endpoint)?;
    let ep = pick_endpoint(&base, &order, Duration::from_secs(5))
        .context("no WARP server answered. Is UDP blocked on this network?")?;
    if account.best_endpoint.as_deref() != Some(ep.as_str()) {
        account.best_endpoint = Some(ep.clone());
        account.save(path)?;
    }
    account.to_config(&ep)
}

/// DPAPI-encrypted variant of [`prepare`] used by `splitvpn-svc`: stores WARP
/// private key and access token encrypted under the service DPAPI identity
/// (`warp-account.dpapi`), migrating any legacy plaintext `warp-account.toml`.
pub fn prepare_protected(
    dpapi_path: &Path,
    legacy_toml_path: Option<&Path>,
    tos_accepted: bool,
    status: &dyn Fn(&str),
) -> Result<WgConfig> {
    let mut account = match Account::load_protected(dpapi_path, legacy_toml_path)? {
        Some(a) => a,
        None => {
            if !tos_accepted {
                bail!("Agree to Cloudflare's WARP terms first ({TOS_URL})");
            }
            status("Creating your free WARP account...");
            let a = register()?;
            a.save_protected(dpapi_path)?;
            a
        }
    };
    status("Benchmarking fastest WARP server on this network...");
    let mut order: Vec<String> = Vec::new();
    for c in account
        .best_endpoint
        .iter()
        .chain([&account.endpoint])
        .map(String::as_str)
        .chain(CANDIDATES.iter().copied())
    {
        if !order.iter().any(|o| o == c) {
            order.push(c.to_string());
        }
    }
    let base = account.to_config(&account.endpoint)?;
    let best = pick_fastest_endpoint(&base, &order, Duration::from_secs(5))
        .context("no WARP server answered. Is UDP blocked on this network?")?;
    if account.best_endpoint.as_deref() != Some(best.endpoint.as_str()) {
        account.best_endpoint = Some(best.endpoint.clone());
        account.save_protected(dpapi_path)?;
    }
    account.to_config(&best.endpoint)
}

fn rand_wg_index() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = getrandom::fill(&mut bytes);
    (u32::from_ne_bytes(bytes) >> 8).max(1)
}

/// Test every candidate concurrently with CSPRNG sender indices; return the
/// fastest verified endpoint ranked by actual handshake+DNS round-trip latency.
pub fn pick_fastest_endpoint(
    cfg: &WgConfig,
    candidates: &[String],
    timeout: Duration,
) -> Option<EndpointBenchmark> {
    let (tx, rx) = mpsc::channel();
    for c in candidates {
        let (cfg, c, tx) = (cfg.clone(), c.clone(), tx.clone());
        std::thread::spawn(move || {
            let rtt = c
                .to_socket_addrs()
                .ok()
                .and_then(|mut a| a.find(|a| a.is_ipv4()))
                .and_then(|a| measure_endpoint_rtt_ms(&cfg, a, timeout));
            let _ = tx.send((c, rtt));
        });
    }
    drop(tx);
    let mut best: Option<EndpointBenchmark> = None;
    let mut grace_until: Option<Instant> = None;
    loop {
        let wait = match grace_until {
            Some(t) => t.saturating_duration_since(Instant::now()),
            None => timeout + Duration::from_secs(1),
        };
        if wait.is_zero() && grace_until.is_some() {
            break;
        }
        match rx.recv_timeout(wait) {
            Ok((ep, Some(rtt_ms))) => {
                if best.as_ref().is_none_or(|b| rtt_ms < b.rtt_ms) {
                    best = Some(EndpointBenchmark { endpoint: ep, rtt_ms });
                }
                // Wait a short 250 ms grace window after the first responder so an even
                // faster peer that finished DNS resolution slightly later can win.
                grace_until.get_or_insert(Instant::now() + Duration::from_millis(250));
            }
            Ok((_, None)) => {}
            Err(_) => break,
        }
    }
    best
}

/// Test every candidate at once; return the fastest endpoint that answers a DNS
/// query sent through the tunnel.
pub fn pick_endpoint(cfg: &WgConfig, candidates: &[String], timeout: Duration) -> Option<String> {
    pick_fastest_endpoint(cfg, candidates, timeout).map(|b| b.endpoint)
}

/// Handshake with `ep`, send a DNS query for cloudflare.com to 1.1.1.1 through
/// the tunnel, and return the measured round-trip time in milliseconds on success.
pub fn measure_endpoint_rtt_ms(cfg: &WgConfig, ep: SocketAddr, timeout: Duration) -> Option<u32> {
    let me = cfg.tunnel_ipv4()?;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));
    let mut tunn = Tunn::new(
        StaticSecret::from(cfg.private_key),
        PublicKey::from(cfg.peer_public_key),
        cfg.preshared_key,
        None,
        rand_wg_index(),
        None,
    );
    let mut out = vec![0u8; 2048];
    let mut buf = vec![0u8; 4096];
    let query = dns_query(me, Ipv4Addr::new(1, 1, 1, 1), "cloudflare.com");
    let start = Instant::now();
    if let TunnResult::WriteToNetwork(d) = tunn.encapsulate(&query, &mut out) {
        let _ = sock.send_to(d, ep);
    }
    while start.elapsed() < timeout {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => {
                if let TunnResult::WriteToNetwork(d) = tunn.update_timers(&mut out) {
                    let _ = sock.send_to(d, ep);
                }
                continue;
            }
        };
        let mut first = true;
        loop {
            let r = if first {
                tunn.decapsulate(Some(from.ip()), &buf[..n], &mut out)
            } else {
                tunn.decapsulate(None, &[], &mut out)
            };
            first = false;
            match r {
                TunnResult::WriteToNetwork(d) => {
                    let _ = sock.send_to(d, ep);
                    continue;
                }
                TunnResult::WriteToTunnelV4(..) => {
                    let ms = start.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
                    return Some(ms);
                }
                _ => break,
            }
        }
    }
    None
}

/// Handshake with `ep`, send a DNS query for cloudflare.com to 1.1.1.1 through
/// the tunnel, and report whether any reply comes back.
pub fn passes_traffic(cfg: &WgConfig, ep: SocketAddr, timeout: Duration) -> bool {
    measure_endpoint_rtt_ms(cfg, ep, timeout).is_some()
}

/// IPv4/UDP DNS A query, as a raw packet from `src`.
pub fn dns_query(src: Ipv4Addr, dst: Ipv4Addr, name: &str) -> Vec<u8> {
    let mut q = vec![0x5b, 0x1d, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((28 + q.len()) as u16).to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = PROTO_UDP;
    packet::set_src_v4(&mut p, src);
    packet::set_dst_v4(&mut p, dst);
    p[20..22].copy_from_slice(&40053u16.to_be_bytes());
    p[22..24].copy_from_slice(&53u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + q.len()) as u16).to_be_bytes());
    p.extend_from_slice(&q);
    let _ = packet::fix_checksums_v4(&mut p);
    p
}

/// One-shot user-triggered public IP check over the caller's normal direct route
/// (contacts `https://api.ipify.org` once with a 5-second timeout, never runs automatically).
pub fn fetch_direct_public_ip() -> Result<String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let body = agent
        .get("https://api.ipify.org")
        .call()
        .context("could not reach api.ipify.org")?
        .into_string()
        .context("invalid response from api.ipify.org")?;
    let ip = body.trim().to_string();
    if ip.is_empty() || ip.len() > 64 {
        bail!("unexpected public IP response");
    }
    Ok(ip)
}

/// Current UTC time as RFC 3339 (what the API's `tos` field expects).
fn rfc3339_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    rfc3339(secs)
}

fn rfc3339(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_796_607_045), "2026-12-07T01:30:45Z");
    }

    // Shape of the registration reply (values are made up).
    const REPLY: &str = r#"{
        "id": "dev-123", "token": "tok-456",
        "config": {
            "peers": [{ "public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
                        "endpoint": { "v4": "162.159.192.7:0", "v6": "[2606:4700:d0::a]:0",
                                      "host": "engage.cloudflareclient.com:2408", "ports": [2408, 500] } }],
            "interface": { "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1" } }
        }
    }"#;

    #[test]
    fn parses_registration_and_builds_config() {
        let j: serde_json::Value = serde_json::from_str(REPLY).unwrap();
        let a = parse_registration(&j, "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into()).unwrap();
        assert_eq!(a.endpoint, "engage.cloudflareclient.com:2408");
        assert_eq!(a.address_v4, "172.16.0.2");
        let c = a.to_config("127.0.0.1:2408").unwrap();
        assert_eq!(c.tunnel_ipv4(), Some(Ipv4Addr::new(172, 16, 0, 2)));
        assert_eq!(c.mtu, 1280);
        assert_eq!(c.dns_ipv4(), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(c.allows_v4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn endpoint_from_v4_when_no_host() {
        let mut j: serde_json::Value = serde_json::from_str(REPLY).unwrap();
        j["config"]["peers"][0]["endpoint"]["host"] = "".into();
        let a = parse_registration(&j, "k".into()).unwrap();
        assert_eq!(a.endpoint, "162.159.192.7:2408");
    }

    #[test]
    fn dns_query_is_valid_ipv4_udp() {
        let p = dns_query(Ipv4Addr::new(172, 16, 0, 2), Ipv4Addr::new(1, 1, 1, 1), "cloudflare.com");
        let h = packet::parse_v4(&p).unwrap();
        assert_eq!(h.proto, PROTO_UDP);
        assert_eq!(h.ports, Some((40053, 53)));
        assert_eq!(h.total_len, p.len());
    }

    #[test]
    fn account_round_trip_and_no_tos_no_register() {
        let dir = std::env::temp_dir().join(format!("splitvpn-warp-{}", std::process::id()));
        let path = dir.join("a.toml");
        assert!(prepare(&path, false, &|_| {}).is_err(), "must not register without consent");
        let j: serde_json::Value = serde_json::from_str(REPLY).unwrap();
        let a = parse_registration(&j, "k".into()).unwrap();
        a.save(&path).unwrap();
        assert_eq!(Account::load(&path).unwrap(), Some(a));
        // DPAPI round-trip and automatic legacy plaintext migration.
        let dpapi = dir.join("warp-account.dpapi");
        let loaded = Account::load_protected(&dpapi, Some(&path)).unwrap().unwrap();
        assert_eq!(loaded.device_id, "dev-123");
        assert!(!path.exists(), "legacy plaintext warp-account.toml must be removed after DPAPI migration");
        let raw_on_disk = std::fs::read(&dpapi).unwrap();
        assert!(!String::from_utf8_lossy(&raw_on_disk).contains("tok-456"));
        std::fs::remove_dir_all(dir).ok();
    }
}
