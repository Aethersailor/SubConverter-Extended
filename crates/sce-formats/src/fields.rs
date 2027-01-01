use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sce_core::{Query, boolean};
use serde_json::Value;

pub trait Fields {
    fn s(&self, key: &str) -> &str;
    fn first(&self, keys: &[&str]) -> &str;
    fn flag(&self, key: &str) -> Option<bool>;
    fn number(&self, key: &str) -> Option<u32>;
    fn texts(&self, key: &str) -> Vec<&str>;
}
impl Fields for Value {
    fn s(&self, key: &str) -> &str {
        self[key].as_str().unwrap_or_default()
    }
    fn first(&self, keys: &[&str]) -> &str {
        keys.iter()
            .map(|k| self.s(k))
            .find(|s| !s.is_empty())
            .unwrap_or_default()
    }
    fn flag(&self, key: &str) -> Option<bool> {
        self[key].as_bool().or_else(|| boolean(self.s(key)))
    }
    fn number(&self, key: &str) -> Option<u32> {
        self[key]
            .as_u64()
            .and_then(|v| v.try_into().ok())
            .or_else(|| self.s(key).parse().ok())
    }
    fn texts(&self, key: &str) -> Vec<&str> {
        if let Some(items) = self[key].as_array() {
            return items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .collect();
        }
        self.s(key)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    }
}

pub(crate) fn or<'a>(s: &'a str, default: &'a str) -> &'a str {
    if s.is_empty() { default } else { s }
}
pub(crate) fn is_url(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}
pub(crate) fn endpoint(host: &str, port: u32) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
pub(crate) fn scalar(s: &str) -> bool {
    !s.contains([',', '"']) && s.trim() == s && !s.chars().any(char::is_control)
}
pub(crate) fn alpn_scalar(s: &str) -> bool {
    scalar(s) || s.bytes().all(|b| b == b' ')
}
pub(crate) fn valid_reality(key: &str, sid: &str) -> bool {
    key.len() == 43
        && URL_SAFE_NO_PAD.decode(key).is_ok_and(|d| d.len() == 32)
        && sid.len() <= 16
        && sid.len().is_multiple_of(2)
        && sid.bytes().all(|c| c.is_ascii_hexdigit())
}
pub(crate) fn option(line: &mut String, key: &str, value: &str) {
    if !value.is_empty() {
        line.push_str(key);
        line.push_str(value);
    }
}
pub(crate) fn boolean_option(line: &mut String, key: &str, value: Option<bool>) {
    if let Some(value) = value {
        option(line, key, if value { "true" } else { "false" })
    }
}

/// A borrowed view of the common Mihomo fields and the original URI metadata.
pub struct Proxy<'a> {
    pub n: &'a Value,
    pub meta: &'a Value,
    pub name: &'a str,
    pub kind: &'a str,
    pub server: &'a str,
    pub port: u32,
    pub user: &'a str,
    pub pass: &'a str,
    pub id: &'a str,
    pub cipher: &'a str,
    pub aid: u32,
    pub net: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub edge: &'a str,
    pub via: &'a str,
    pub tls: bool,
    pub sni: &'a str,
    pub fp: &'a str,
    pub alpn: Vec<&'a str>,
    pub key: &'a str,
    pub sid: &'a str,
    pub scv: Option<bool>,
    pub tls13: Option<bool>,
    pub tfo: Option<bool>,
    pub udp: Option<bool>,
    pub xudp: Option<bool>,
}
impl<'a> Proxy<'a> {
    pub fn new(n: &'a Value, name: &'a str, q: &Query) -> Self {
        let meta = &n["_sce"];
        let kind = n.s("type");
        let net = or(n.s("network"), "tcp");
        let headers = &n["ws-opts"]["headers"];
        let http = &n["http-opts"];
        let host = [
            headers.first(&["Host", "host"]),
            http["headers"]
                .texts("Host")
                .first()
                .copied()
                .unwrap_or_default(),
            n["h2-opts"]
                .texts("host")
                .first()
                .copied()
                .unwrap_or_default(),
            meta.s("host"),
            n.s("host"),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        let path = [
            n["ws-opts"].s("path"),
            http.texts("path").first().copied().unwrap_or_default(),
            n["h2-opts"].s("path"),
            n["grpc-opts"].s("grpc-service-name"),
            meta.s("path"),
            n.s("path"),
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
        let key = n["reality-opts"].s("public-key");
        let tls = n.flag("tls").unwrap_or_else(|| {
            matches!(kind, "https" | "trojan" | "anytls")
                || !key.is_empty()
                || matches!(meta.s("security"), "tls" | "reality")
        });
        Self {
            n,
            meta,
            name,
            kind,
            server: n.s("server"),
            port: n.number("port").unwrap_or_default(),
            user: n.s("username"),
            pass: n.first(&["password", "psk"]),
            id: n.s("uuid"),
            cipher: n.s("cipher"),
            aid: n.number("alterId").unwrap_or_default(),
            net,
            host,
            path,
            edge: or(headers.first(&["Edge", "edge"]), meta.s("edge")),
            via: n.first(&["dialer-proxy", "underlying-proxy"]),
            tls,
            sni: n.first(&["servername", "sni"]),
            fp: n.first(&["client-fingerprint", "fingerprint"]),
            alpn: match n["alpn"].as_array() {
                Some(items) => items.iter().filter_map(Value::as_str).collect(),
                None => n.texts("alpn"),
            },
            key,
            sid: n["reality-opts"].s("short-id"),
            scv: q.flag("scv").or_else(|| n.flag("skip-cert-verify")),
            tls13: q.flag("tls13").or_else(|| n.flag("tls13")),
            tfo: q.flag("tfo").or_else(|| n.flag("tfo")),
            udp: q.flag("udp").or_else(|| n.flag("udp")),
            xudp: q.flag("xudp").or_else(|| n.flag("xudp")),
        }
    }
    pub fn endpoint(&self) -> String {
        endpoint(self.server, self.port)
    }
    pub fn group(&self) -> &str {
        self.meta["group"].as_str().unwrap_or(match self.kind {
            "ss" => "SSProvider",
            "ssr" => "SSRProvider",
            "vmess" => "V2RayProvider",
            "socks5" => "SocksProvider",
            _ => "HTTPProvider",
        })
    }
    pub fn plugin(&self) -> (&str, String) {
        let plugin = or(self.meta.s("plugin"), self.n.s("plugin"));
        let plugin = if plugin == "obfs" {
            "obfs-local"
        } else {
            plugin
        };
        if let Some(raw) = self.meta["plugin-opts"]
            .as_str()
            .or_else(|| self.n["plugin-opts"].as_str())
        {
            return (plugin, raw.into());
        }
        let opts = &self.n["plugin-opts"];
        let mut value = String::new();
        match plugin {
            "simple-obfs" | "obfs-local" => {
                option(&mut value, "obfs=", opts.s("mode"));
                option(&mut value, ";obfs-host=", opts.s("host"));
            }
            "v2ray-plugin" => {
                value = format!("mode={};", opts.s("mode"));
                if opts.flag("tls") == Some(true) {
                    value.push_str("tls;")
                }
                for k in ["host", "path"] {
                    if !opts.s(k).is_empty() {
                        value += &format!("{k}={};", opts.s(k))
                    }
                }
                if opts.flag("mux") == Some(true) {
                    value.push_str("mux=4;")
                }
            }
            _ => {}
        }
        (plugin, value)
    }
    pub fn plain_transport(&self) -> bool {
        self.edge.is_empty()
            && self.via.is_empty()
            && self.n["grpc-opts"].s("grpc-service-name").is_empty()
            && self.n["ws-opts"].flag("v2ray-http-upgrade") != Some(true)
            && self
                .meta
                .first(&[
                    "mode",
                    "authority",
                    "extra",
                    "fm",
                    "ech",
                    "pcs",
                    "vcn",
                    "pqv",
                    "spx",
                ])
                .is_empty()
    }
    pub fn hy2_supported(&self) -> bool {
        self.meta
            .first(&["realm-url", "minPacketSize", "maxPacketSize"])
            .is_empty()
            && self
                .n
                .first(&[
                    "realm-url",
                    "gecko-min-packet-size",
                    "gecko-max-packet-size",
                ])
                .is_empty()
    }
    pub fn mbps(&self, field: &str) -> Option<u32> {
        let raw = self.n.s(field).trim();
        let number = self
            .n
            .number(field)
            .or_else(|| raw.strip_suffix("Mbps")?.trim().parse().ok())?;
        (number <= i32::MAX as u32).then_some(number)
    }
}
