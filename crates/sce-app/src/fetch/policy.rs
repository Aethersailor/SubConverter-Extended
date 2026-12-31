use super::Result;
use ipnet::IpNet;
use std::net::{IpAddr, ToSocketAddrs};
use url::{Host, Position, Url};

fn authority(input: &str) -> Result<&str> {
    let (_, rest) = input.split_once("://").ok_or("missing scheme")?;
    let host_port = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if host_port.is_empty()
        || host_port.ends_with(':')
        || host_port.contains('%')
        || input.contains('\\')
        || input.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err("invalid URL");
    }
    Ok(host_port)
}

pub(super) fn http(input: &str) -> Result<Url> {
    authority(input)?;
    let url = Url::parse(input).map_err(|_| "invalid URL")?;
    if !matches!(url.scheme(), "http" | "https") || url.port() == Some(0) || url.host().is_none() {
        return Err("invalid HTTP target");
    }
    Ok(url)
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn cgnat(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [100, 64..=127, ..]))
}

fn blocked(ip: IpAddr, resolved: bool) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || private(ip)
        || link_local(ip)
        || cgnat(ip)
        || matches!(ip, IpAddr::V4(v4) if
            matches!(v4.octets(), [0 | 240..=255, ..])
                || (!resolved && matches!(v4.octets(), [198, 18..=19, ..])))
}

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|s| s.ends_with('.'))
}

// Settings validation has checked CIDRs, domain names and the 64 rule limit.
fn bypass(url: &Url, rules: &str) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => {
            let host = host.strip_suffix('.').unwrap_or(host);
            if !valid_domain(host) {
                return false;
            }
            matches_domain(host, "localhost")
                || rules.split(',').any(|rule| {
                    let rule = rule.trim().to_ascii_lowercase();
                    if rule == "lan" {
                        return matches_domain(host, "local") || matches_domain(host, "home.arpa");
                    }
                    rule.strip_prefix("domain:")
                        .is_some_and(|d| matches_domain(host, d.trim().trim_matches('.')))
                })
        }
        Some(addr) => {
            let ip = match addr {
                Host::Ipv4(ip) => IpAddr::V4(ip),
                Host::Ipv6(ip) => IpAddr::V6(ip).to_canonical(),
                _ => unreachable!(),
            };
            ip.is_loopback()
                || rules.split(',').any(|rule| {
                    let rule = rule.trim().to_ascii_lowercase();
                    match rule.as_str() {
                        "private" => private(ip),
                        "lan" => private(ip) || link_local(ip),
                        "cgnat" => cgnat(ip),
                        _ => rule
                            .strip_prefix("cidr:")
                            .and_then(|s| s.trim().parse::<IpNet>().ok())
                            .is_some_and(|net| net.contains(&ip)),
                    }
                })
        }
        None => false,
    }
}

#[cfg(not(windows))]
fn system_proxy() -> String {
    [
        "all_proxy",
        "ALL_PROXY",
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
    ]
    .into_iter()
    .find_map(|key| std::env::var(key).ok())
    .unwrap_or_default()
}

#[cfg(windows)]
fn system_proxy() -> String {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    else {
        return String::new();
    };
    if key.get_value::<u32, _>("ProxyEnable").unwrap_or(0) == 0 {
        return String::new();
    }
    key.get_value("ProxyServer").unwrap_or_default()
}

fn normalize_system(raw: &str) -> String {
    let mut endpoint = raw.trim();
    if endpoint
        .split_once('=')
        .is_some_and(|(key, _)| !key.contains("://"))
    {
        let mut entries = endpoint
            .split(';')
            .filter_map(|e| e.split_once('='))
            .filter(|(_, v)| !v.trim().is_empty());
        if let Some((_, value)) = entries
            .clone()
            .find(|(key, _)| {
                key.trim().eq_ignore_ascii_case("http") || key.trim().eq_ignore_ascii_case("https")
            })
            .or_else(|| entries.next())
        {
            endpoint = value.trim();
        }
    }
    if endpoint.is_empty() || endpoint.contains("://") {
        endpoint.to_owned()
    } else {
        format!("http://{endpoint}")
    }
}

fn validate_proxy(endpoint: &str, cors: bool) -> Result<Url> {
    let host = authority(endpoint)?;
    for (i, _) in endpoint.match_indices('%') {
        if !endpoint
            .get(i + 1..i + 3)
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .is_some_and(|b| !b.is_ascii_control())
        {
            return Err("unsafe proxy URI encoding");
        }
    }
    if cors {
        return http(endpoint);
    }
    let url = Url::parse(endpoint).map_err(|_| "invalid proxy URI")?;
    if !matches!(
        url.scheme(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) || !host.rsplit_once(':').is_some_and(|(_, port)| {
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0)
    }) || url.host().is_none()
    {
        return Err("invalid proxy URI");
    }
    Ok(url)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Direct,
    Explicit,
    System,
    Cors,
}

pub(crate) struct Proxy {
    pub mode: Mode,
    pub endpoint: String,
    pub bypass: String,
    relay: Option<Url>,
    local_socks: bool,
    pub(super) remote_socks: Option<Url>,
}

impl Proxy {
    pub(super) fn inspect(&self, url: &Url, restricted: bool) -> Result<Vec<IpAddr>> {
        let route = self.route(url, restricted)?;
        inspect(url, restricted, route.remote_dns(route.relay.is_some()))
    }

    pub fn capture(configured: &str, bypass: &str, restricted: bool) -> Result<Self> {
        let source = configured.trim();
        let (mode, endpoint, bypass) = if source.is_empty() || source.eq_ignore_ascii_case("none") {
            (Mode::Direct, String::new(), String::new())
        } else if source.eq_ignore_ascii_case("system") {
            let endpoint = normalize_system(&system_proxy());
            let bypass = if restricted && !endpoint.is_empty() {
                String::new()
            } else {
                ["no_proxy", "NO_PROXY"]
                    .into_iter()
                    .filter_map(|k| std::env::var(k).ok())
                    .find(|v| !v.is_empty())
                    .unwrap_or_default()
            };
            (Mode::System, endpoint, bypass)
        } else if source
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("cors:"))
        {
            (Mode::Cors, source[5..].to_owned(), String::new())
        } else {
            (Mode::Explicit, source.to_owned(), bypass.to_owned())
        };
        let mut relay = None;
        let mut local_socks = false;
        let mut remote_socks = None;
        if !endpoint.is_empty() || mode == Mode::Cors {
            let url = validate_proxy(&endpoint, mode == Mode::Cors)?;
            if mode == Mode::Cors {
                relay = Some(url);
            } else {
                local_socks = matches!(url.scheme(), "socks4" | "socks5");
                if mode == Mode::Explicit && url.scheme() == "socks5h" && url.domain().is_some() {
                    remote_socks = Some(url);
                }
            }
        }
        Ok(Self {
            mode,
            endpoint,
            bypass,
            relay,
            local_socks,
            remote_socks,
        })
    }

    pub(super) fn route(&self, initial: &Url, restricted: bool) -> Result<Route<'_>> {
        let mut route = Route {
            proxy: "",
            no_proxy: String::new(),
            relay: None,
            local_socks: self.local_socks,
        };
        match self.mode {
            Mode::Direct => (),
            Mode::System => {
                route.proxy = &self.endpoint;
                route.no_proxy.clone_from(&self.bypass);
            }
            Mode::Explicit => {
                route.proxy = &self.endpoint;
                // The bypass decision belongs to the initial URL. A redirect
                // must not introduce a new private or custom bypass rule.
                if !restricted && bypass(initial, &self.bypass) {
                    let host = initial.host_str().ok_or("invalid host")?;
                    route.no_proxy = match initial.host() {
                        Some(Host::Domain(_)) => host.trim_end_matches('.').to_owned(),
                        _ if curl::Version::get().version_num() < 0x075600 => String::new(),
                        Some(Host::Ipv4(_)) => format!("{host}/32"),
                        // Some libcurl releases ignore an IPv6 /128 in
                        // NO_PROXY. A bare IPv6 literal is an exact match.
                        Some(Host::Ipv6(ip)) => ip.to_string(),
                        _ => return Err("invalid host"),
                    };
                }
            }
            Mode::Cors => route.relay = self.relay.as_ref(),
        }
        Ok(route)
    }
}

pub(super) struct Route<'a> {
    pub proxy: &'a str,
    pub no_proxy: String,
    pub relay: Option<&'a Url>,
    local_socks: bool,
}

impl Route<'_> {
    pub fn wire(&self, url: &Url) -> Result<Url> {
        if let Some(relay) = self.relay {
            let wire = http(&format!("{relay}{url}"))?;
            if wire.origin() != relay.origin() || self.upstream(&wire)?.as_ref() != Some(url) {
                return Err("ambiguous relay URL");
            }
            Ok(wire)
        } else {
            Ok(url.clone())
        }
    }

    pub fn upstream(&self, wire: &Url) -> Result<Option<Url>> {
        if let Some(relay) = self.relay
            && relay.origin() == wire.origin()
            && let Some(upstream) =
                wire[Position::BeforePath..].strip_prefix(&relay[Position::BeforePath..])
            && !upstream.is_empty()
        {
            return http(upstream).map(Some);
        }
        Ok(None)
    }

    pub fn remote_dns(&self, relayed: bool) -> bool {
        relayed || (!self.proxy.is_empty() && !self.local_socks)
    }
}

pub(super) fn inspect(url: &Url, restricted: bool, remote_dns: bool) -> Result<Vec<IpAddr>> {
    if !restricted {
        return Ok(Vec::new());
    }
    let ips = match url.host().ok_or("missing host")? {
        Host::Ipv4(ip) => vec![IpAddr::V4(ip)],
        Host::Ipv6(ip) => vec![IpAddr::V6(ip)],
        Host::Domain(host) => {
            let name = host.trim_end_matches('.');
            if !valid_domain(name)
                || host.ends_with("..")
                || matches_domain(name, "localhost")
                || [".local", ".localdomain", ".home.arpa"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
            {
                return Err("local or invalid host");
            }
            let port = url.port_or_known_default().ok_or("invalid port")?;
            let ips: Vec<_> = match (host, port).to_socket_addrs() {
                Ok(addrs) => addrs.map(|addr| addr.ip()).collect(),
                Err(_) if remote_dns => return Ok(Vec::new()),
                Err(_) => return Err("unresolved host"),
            };
            if ips.is_empty() || ips.iter().any(|&ip| blocked(ip, true)) {
                return Err("nonpublic destination");
            }
            return Ok(ips);
        }
    };
    if blocked(ips[0], false) {
        return Err("nonpublic destination");
    }
    Ok(ips)
}
