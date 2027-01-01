use crate::{fields::*, ini::Ini};
use serde_json::{Value, json};
use std::net::IpAddr;

pub(crate) struct WireGuard<'a> {
    data: &'a Value,
    addresses: Vec<String>,
    peers: Vec<Peer<'a>>,
    dns: Vec<&'a str>,
    mtu: u32,
}
struct Peer<'a> {
    host: &'a str,
    port: u32,
    public: &'a str,
    shared: &'a str,
    allowed: Vec<String>,
    reserved: Vec<u8>,
    keepalive: u32,
}
fn safe(value: &str) -> bool {
    !value.is_empty() && scalar(value) && !value.contains(['\'', '(', ')', '{', '}', '[', ']'])
}
fn network(value: &str) -> Option<String> {
    let mut parts = value.split('/');
    let addr = parts.next()?;
    let max = if addr.parse::<IpAddr>().ok()?.is_ipv6() {
        128
    } else {
        32
    };
    if let Some(bits) = parts.next() {
        if !bits.bytes().all(|b| b.is_ascii_digit())
            || bits.parse::<u8>().ok()? > max
            || parts.next().is_some()
        {
            return None;
        }
        Some(value.into())
    } else {
        Some(format!("{addr}/{max}"))
    }
}

impl<'a> Peer<'a> {
    fn parse(p: &'a Value) -> Option<Self> {
        let host = p.first(&["server", "address"]);
        let port = p.number("port").filter(|v| (1..=65535).contains(v))?;
        let public = p.s("public-key");
        let shared = p.first(&["pre-shared-key", "preshared-key"]);
        if !safe(host) || !safe(public) || !shared.is_empty() && !safe(shared) {
            return None;
        }
        let allowed = if p.get("allowed-ips").is_none() {
            vec!["0.0.0.0/0".into(), "::/0".into()]
        } else {
            p.texts("allowed-ips")
                .into_iter()
                .map(network)
                .collect::<Option<Vec<_>>>()?
        };
        if allowed.is_empty() {
            return None;
        }
        let reserved = if let Some(a) = p["reserved"].as_array() {
            a.iter()
                .map(|v| u8::try_from(v.as_u64()?).ok())
                .collect::<Option<_>>()?
        } else if !p.s("reserved").is_empty() {
            p.s("reserved")
                .split([',', '/'])
                .map(|v| v.trim().parse::<u8>().ok())
                .collect::<Option<_>>()?
        } else {
            Vec::new()
        };
        Some(Self {
            host,
            port,
            public,
            shared,
            allowed,
            reserved,
            keepalive: p
                .number("persistent-keepalive")
                .or_else(|| p.number("keepalive"))
                .unwrap_or_default(),
        })
    }
    fn ini(&self, loon: bool) -> String {
        let endpoint = endpoint(self.host, self.port);
        let allowed = self.allowed.join(", ");
        let bytes = self.reserved.iter().map(u8::to_string).collect::<Vec<_>>();
        if loon {
            let mut line = format!("{{public-key=\"{}\"", self.public);
            if !self.shared.is_empty() {
                line += &format!(",preshared-key=\"{}\"", self.shared)
            }
            if !bytes.is_empty() {
                line += &format!(",reserved=[{}]", bytes.join(","))
            }
            line += &format!(",allowed-ips=\"{allowed}\",endpoint={endpoint}}}");
            line
        } else {
            let mut line = format!(
                "(public-key = {}, endpoint = {endpoint}, allowed-ips = \"{allowed}\"",
                self.public
            );
            option(&mut line, ", client-id = ", &bytes.join("/"));
            option(&mut line, ", preshared-key = ", self.shared);
            if self.keepalive > 0 {
                line += &format!(", keepalive = {}", self.keepalive)
            }
            line.push(')');
            line
        }
    }
    fn singbox(&self, new: bool) -> Value {
        let mut peer = if new {
            json!({"address":self.host,"port":self.port})
        } else {
            json!({"server":self.host,"server_port":self.port})
        };
        peer["public_key"] = self.public.into();
        if !self.shared.is_empty() {
            peer["pre_shared_key"] = self.shared.into();
        }
        peer["allowed_ips"] = json!(self.allowed);
        if !self.reserved.is_empty() {
            peer["reserved"] = json!(self.reserved);
        }
        if new && self.keepalive > 0 {
            peer["persistent_keepalive_interval"] = self.keepalive.into();
        }
        peer
    }
}
impl<'a> WireGuard<'a> {
    pub fn parse(n: &'a Value) -> Option<Self> {
        if !safe(n.s("private-key")) {
            return None;
        }
        let mut addrs = n["_sce"].texts("addresses");
        if addrs.is_empty() {
            addrs = [n.s("ip"), n.s("ipv6")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect();
        }
        let addresses = addrs.into_iter().map(network).collect::<Option<Vec<_>>>()?;
        let peers = if let Some(a) = n["peers"].as_array() {
            a.iter().map(Peer::parse).collect::<Option<Vec<_>>>()?
        } else {
            vec![Peer::parse(n)?]
        };
        let dns = n.texts("dns");
        if addresses.is_empty() || peers.is_empty() || dns.iter().any(|s| !safe(s)) {
            return None;
        }
        Some(Self {
            data: n,
            addresses,
            peers,
            dns,
            mtu: n.number("mtu").unwrap_or_default(),
        })
    }
    pub fn surge(&self, ini: &mut Ini) -> String {
        // Assign a fresh section name in document order without overwriting
        // any existing WireGuard keys from the template.
        let mut idx = 1;
        while ini.has_section(&format!("WireGuard {idx:05}")) {
            idx += 1;
        }
        let section = format!("WireGuard {idx:05}");
        ini.set(&section, "private-key", self.data.s("private-key"));
        for address in &self.addresses {
            let bare = address.split('/').next().unwrap_or_default();
            ini.set(
                &section,
                if bare.contains(':') {
                    "self-ip-v6"
                } else {
                    "self-ip"
                },
                bare,
            );
        }
        if !self.dns.is_empty() {
            ini.set(&section, "dns-server", self.dns.join(","));
        }
        if self.mtu > 0 {
            ini.set(&section, "mtu", self.mtu.to_string());
        }
        ini.set(
            &section,
            "peer",
            self.peers
                .iter()
                .map(|p| p.ini(false))
                .collect::<Vec<_>>()
                .join(","),
        );
        let mut line = format!("wireguard, section-name={idx:05}");
        option(&mut line, ", test-url=", self.data.s("test-url"));
        line
    }
    pub fn loon(&self) -> Option<String> {
        let keep = self.peers.first()?.keepalive;
        if self.peers.iter().any(|p| p.keepalive != keep) {
            return None;
        }
        let mut line = "wireguard".to_owned();
        for addr in &self.addresses {
            let bare = addr.split('/').next()?;
            option(
                &mut line,
                if bare.contains(':') {
                    ", interface-ipV6="
                } else {
                    ", interface-ip="
                },
                bare,
            );
        }
        line += &format!(", private-key=\"{}\"", self.data.s("private-key"));
        for d in &self.dns {
            if let Ok(ip) = d.parse::<IpAddr>() {
                option(
                    &mut line,
                    if ip.is_ipv6() { ", dnsV6=" } else { ", dns=" },
                    d,
                );
            }
        }
        if self.mtu > 0 {
            line += &format!(", mtu={}", self.mtu)
        }
        if keep > 0 {
            line += &format!(", keepalive={keep}")
        }
        line += &format!(
            ", peers=[{}]",
            self.peers
                .iter()
                .map(|p| p.ini(true))
                .collect::<Vec<_>>()
                .join(",")
        );
        Some(line)
    }
    pub fn singbox(&self, tag: &str, new: bool) -> Value {
        let n = self.data;
        let mut out = json!({"type":"wireguard","tag":tag});
        let system = |out: &mut Value| {
            if let Some(flag) = n.flag("system").or_else(|| n.flag("system-interface")) {
                out[if new { "system" } else { "system_interface" }] = flag.into();
            }
            let name = n.s("interface-name");
            if !name.is_empty() {
                out[if new { "name" } else { "interface_name" }] = name.into();
            }
        };
        if new {
            system(&mut out);
            if self.mtu > 0 {
                out["mtu"] = self.mtu.into();
            }
        }
        out[if new { "address" } else { "local_address" }] = json!(self.addresses);
        out["private_key"] = n["private-key"].clone();
        if new && let Some(listen) = n.number("listen-port").filter(|p| *p > 0) {
            out["listen_port"] = listen.into();
        }
        out["peers"] = Value::Array(self.peers.iter().map(|p| p.singbox(new)).collect());
        if !new {
            system(&mut out);
        }
        if let Some(workers) = n.number("workers").filter(|v| *v > 0) {
            out["workers"] = workers.into();
        }
        if !new && self.mtu > 0 {
            out["mtu"] = self.mtu.into();
        }
        out
    }
}
