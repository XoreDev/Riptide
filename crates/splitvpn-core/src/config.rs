//! WireGuard `.conf` parser (the format exported by wg-quick and VPN providers).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().with_context(|| format!("bad address '{a}'"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().with_context(|| format!("bad prefix in '{s}'"))?,
            None => max,
        };
        if prefix > max {
            bail!("prefix /{prefix} too long in '{s}'");
        }
        Ok(Cidr { addr, prefix })
    }

    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let IpAddr::V4(net) = self.addr else { return false };
        if self.prefix == 0 {
            return true;
        }
        let mask = u32::MAX << (32 - self.prefix as u32);
        (u32::from(net) & mask) == (u32::from(ip) & mask)
    }
}

#[derive(Clone, Debug)]
pub struct WgConfig {
    pub private_key: [u8; 32],
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub mtu: u16,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    /// Endpoint as written (host:port); resolved with [`WgConfig::resolve_endpoint`].
    pub endpoint: String,
    pub allowed_ips: Vec<Cidr>,
    pub persistent_keepalive: Option<u16>,
}

fn key(s: &str, what: &str) -> Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .with_context(|| format!("{what} is not valid base64"))?;
    bytes.try_into().map_err(|_| anyhow!("{what} must decode to 32 bytes"))
}

fn list(v: &str) -> impl Iterator<Item = &str> {
    v.split(',').map(str::trim).filter(|s| !s.is_empty())
}

impl WgConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let mut section = String::new();
        let mut peers = 0;
        let mut private_key = None;
        let mut addresses = Vec::new();
        let mut dns = Vec::new();
        let mut mtu = None;
        let mut peer_public_key = None;
        let mut preshared_key = None;
        let mut endpoint = None;
        let mut allowed_ips = Vec::new();
        let mut persistent_keepalive = None;

        for (n, raw) in text.lines().enumerate() {
            let line = raw.split(['#', ';']).next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if section == "peer" {
                    peers += 1;
                    if peers > 1 {
                        bail!("only one [Peer] is supported");
                    }
                }
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .with_context(|| format!("line {}: expected 'Key = Value'", n + 1))?;
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match (section.as_str(), k.as_str()) {
                ("interface", "privatekey") => private_key = Some(key(v, "PrivateKey")?),
                ("interface", "address") => {
                    for a in list(v) {
                        addresses.push(Cidr::parse(a)?);
                    }
                }
                ("interface", "dns") => {
                    for d in list(v) {
                        // DNS may also list search domains; keep only IPs.
                        if let Ok(ip) = d.parse() {
                            dns.push(ip);
                        }
                    }
                }
                ("interface", "mtu") => mtu = Some(v.parse().context("bad MTU")?),
                ("peer", "publickey") => peer_public_key = Some(key(v, "PublicKey")?),
                ("peer", "presharedkey") => preshared_key = Some(key(v, "PresharedKey")?),
                ("peer", "endpoint") => endpoint = Some(v.to_string()),
                ("peer", "allowedips") => {
                    for a in list(v) {
                        allowed_ips.push(Cidr::parse(a)?);
                    }
                }
                ("peer", "persistentkeepalive") => {
                    let ka: u16 = v.parse().context("bad PersistentKeepalive")?;
                    persistent_keepalive = (ka > 0).then_some(ka);
                }
                // ListenPort, PostUp, Table, etc. have no meaning here.
                _ => {}
            }
        }

        let cfg = WgConfig {
            private_key: private_key.context("[Interface] PrivateKey missing")?,
            addresses,
            dns,
            mtu: mtu.unwrap_or(1420),
            peer_public_key: peer_public_key.context("[Peer] PublicKey missing")?,
            preshared_key,
            endpoint: endpoint.context("[Peer] Endpoint missing")?,
            allowed_ips,
            persistent_keepalive,
        };
        if cfg.tunnel_ipv4().is_none() {
            bail!("[Interface] Address has no IPv4 address (v1 tunnels IPv4 only)");
        }
        if !(576..=1500).contains(&cfg.mtu) {
            bail!("MTU {} out of range 576-1500", cfg.mtu);
        }
        Ok(cfg)
    }

    pub fn tunnel_ipv4(&self) -> Option<Ipv4Addr> {
        self.addresses.iter().find_map(|c| match c.addr {
            IpAddr::V4(a) => Some(a),
            _ => None,
        })
    }

    pub fn dns_ipv4(&self) -> Option<Ipv4Addr> {
        self.dns.iter().find_map(|d| match d {
            IpAddr::V4(a) => Some(*a),
            _ => None,
        })
    }

    /// True when traffic to `ip` belongs in the tunnel per AllowedIPs.
    pub fn allows_v4(&self, ip: Ipv4Addr) -> bool {
        self.allowed_ips.iter().any(|c| c.contains_v4(ip))
    }

    /// Resolve the endpoint to an IPv4 socket address.
    pub fn resolve_endpoint(&self) -> Result<SocketAddr> {
        self.endpoint
            .to_socket_addrs()
            .with_context(|| format!("cannot resolve endpoint '{}'", self.endpoint))?
            .find(|a| a.is_ipv4())
            .with_context(|| format!("endpoint '{}' has no IPv4 address", self.endpoint))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys generated for tests only.
    const SAMPLE: &str = "\
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.64.12.7/32, fc00:bbbb::7/128
DNS = 10.64.0.1, example.internal
MTU = 1380

[Peer] # provider
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:51820
PersistentKeepalive = 25
";

    #[test]
    fn parses_provider_config() {
        let c = WgConfig::parse(SAMPLE).unwrap();
        assert_eq!(c.tunnel_ipv4(), Some(Ipv4Addr::new(10, 64, 12, 7)));
        assert_eq!(c.dns_ipv4(), Some(Ipv4Addr::new(10, 64, 0, 1)));
        assert_eq!(c.mtu, 1380);
        assert_eq!(c.persistent_keepalive, Some(25));
        assert_eq!(c.addresses.len(), 2);
        assert!(c.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(c.resolve_endpoint().unwrap().port(), 51820);
    }

    #[test]
    fn allowed_ips_subset() {
        let text = SAMPLE.replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        let c = WgConfig::parse(&text).unwrap();
        assert!(c.allows_v4(Ipv4Addr::new(10, 9, 8, 7)));
        assert!(!c.allows_v4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn rejects_missing_key_and_bad_key() {
        assert!(WgConfig::parse(&SAMPLE.replace("PrivateKey", "Nope")).is_err());
        assert!(WgConfig::parse(&SAMPLE.replace("yAnz5TF+", "yA")).is_err());
    }

    #[test]
    fn rejects_v6_only_and_two_peers() {
        let v6 = SAMPLE.replace("10.64.12.7/32, ", "");
        assert!(WgConfig::parse(&v6).is_err());
        let two = format!("{SAMPLE}\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n");
        assert!(WgConfig::parse(&two).is_err());
    }
}
