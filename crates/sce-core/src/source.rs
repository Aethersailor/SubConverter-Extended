use crate::{boolean, decode};
use serde_json::Value;

#[derive(Clone)]
pub struct Node {
    pub data: Value,
    pub group: i32,
    pub tag: String,
}
impl Node {
    pub fn name(&self) -> &str {
        self.data["name"].as_str().unwrap_or_default()
    }

    pub fn protocol(&self) -> &str {
        let ty = self.data["type"].as_str().unwrap_or_default();
        // Only the legacy parser distinguishes HTTPS from HTTP. Mihomo
        // represents both as type=http and exposes TLS independently.
        if ty == "http" && self.data["tls"] == true && self.data["_sce"]["group"].is_string() {
            "https"
        } else {
            ty
        }
    }
}

pub struct Provider {
    pub name: String,
    pub source: Source,
    pub group: i32,
    pub interval: u32,
    pub direct: bool,
}

#[derive(Clone, Default)]
pub struct Source {
    pub tag: String,
    pub provider: String,
    pub link: String,
    pub interval: Option<u32>,
    pub direct: Option<bool>,
    pub user_agent: Option<String>,
    pub dialer: Option<String>,
    pub node: bool,
    pub decoded: bool,
}

fn valid_component(v: &str) -> bool {
    let bytes = v.as_bytes();
    bytes.iter().enumerate().all(|(i, &c)| {
        !c.is_ascii_control()
            && (c != b'%'
                || bytes
                    .get(i + 1..i + 3)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)))
    }) && !decode(v).bytes().any(|b| b.is_ascii_control())
}

fn explicit_http(uri: &str) -> bool {
    if uri.contains("!!import:") || !valid_component(uri) {
        return false;
    }
    let Some((_, rest)) = uri.split_once("://") else {
        return false;
    };
    let authority = rest.split('#').next().unwrap_or_default();
    if authority.contains(['@', '%', '/', '?'])
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    let valid_host = if host.starts_with('[') {
        host.len() > 2 && host.find(']') == Some(host.len() - 1)
    } else {
        !host.is_empty() && !host.contains(':')
    };
    valid_host
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

struct PrefixError {
    name: &'static str,
    duplicate: bool,
}

impl PrefixError {
    fn invalid(name: &'static str) -> Self {
        Self {
            name,
            duplicate: false,
        }
    }

    fn duplicate(name: &'static str) -> Self {
        Self {
            name,
            duplicate: true,
        }
    }

    fn message(&self, number: usize) -> String {
        let name = self.name;
        if self.duplicate {
            return format!(
                "Invalid request: {name}: is repeated for URL item #{number}.\n无效请求：第 {number} 个 url 项重复设置了 {name}: 前缀。"
            );
        }
        let (en, zh) = match name {
            "interval" => (
                "must be a decimal integer from 0 to 2147483647.",
                "必须是 0 到 2147483647 之间的十进制整数。",
            ),
            "proxy_direct" => (
                "must be true, false, 1, or 0.",
                "必须是 true、false、1 或 0。",
            ),
            "ua" => (
                "must be a nonempty, percent-encoded printable ASCII component of at most 512 decoded bytes.",
                "必须是合法百分号编码的可打印 ASCII，解码后不得为空或超过 512 字节。",
            ),
            "dialer-proxy" => {
                return format!(
                    "Invalid request: URL item #{number} requires dialer-proxy:<name>, followed by a subscription URL.\n无效请求：第 {number} 个 url 项应使用 dialer-proxy:<名称>, 并在逗号后提供订阅链接。"
                );
            }
            "node" => (
                "requires an HTTP(S) proxy with a host and port, no credentials, path, or query, and no provider-only prefixes.",
                "必须是带主机和端口的 HTTP(S) 代理链接，不得带认证信息、路径、查询参数或 Provider 专用前缀。",
            ),
            _ => unreachable!(),
        };
        format!(
            "Invalid request: {name}: for URL item #{number} {en}\n无效请求：第 {number} 个 url 项的 {name}: {zh}"
        )
    }
}

impl Source {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        Self::parse_prefixes(raw).map_err(|err| err.name)
    }

    pub fn parse_item(raw: &str, number: usize) -> Result<Self, String> {
        Self::parse_prefixes(raw).map_err(|err| err.message(number))
    }

    fn parse_prefixes(raw: &str) -> Result<Self, PrefixError> {
        let mut s = Self::default();
        let mut rest = raw.trim();
        let normalized;
        let lower = rest.to_ascii_lowercase();
        let prefix = lower.strip_prefix("%3c").unwrap_or(&lower);
        let encoded = lower.starts_with("node%3a")
            || [
                "tag",
                "provider",
                "interval",
                "proxy_direct",
                "ua",
                "dialer-proxy",
            ]
            .iter()
            .any(|name| {
                prefix.strip_prefix(name).is_some_and(|tail| {
                    tail.starts_with("%3a")
                        || (tail.starts_with(':')
                            && (lower.starts_with("%3c")
                                || (!tail.contains(',') && tail.contains("%2c"))))
                })
            });
        if encoded {
            normalized = decode(&rest.replace('+', " "));
            rest = &normalized;
            s.decoded = true;
        }
        let mut bracketed = false;
        loop {
            if let Some(node) = rest.strip_prefix("node:") {
                s.node = true;
                rest = node;
                break;
            }
            rest = rest.trim();
            let bracket = rest.starts_with('<');
            let prefix = rest.strip_prefix('<').unwrap_or(rest);
            let Some((item, next)) = prefix.split_once(',') else {
                break;
            };
            let next = if bracket {
                next.strip_prefix('>').unwrap_or(next)
            } else {
                next
            };
            if next.is_empty() {
                break;
            }
            let Some((key, val)) = item.split_once(':') else {
                break;
            };
            match key {
                "tag" => {
                    if s.tag.is_empty() {
                        s.tag = val.to_string()
                    }
                }
                "provider" => {
                    if s.provider.is_empty() {
                        s.provider = val.to_string()
                    }
                }
                "interval" => {
                    if s.interval.is_some() {
                        return Err(PrefixError::duplicate("interval"));
                    }
                    if !val.trim().bytes().all(|b| b.is_ascii_digit()) {
                        return Err(PrefixError::invalid("interval"));
                    }
                    s.interval = Some(
                        val.trim()
                            .parse::<i32>()
                            .map_err(|_| PrefixError::invalid("interval"))?
                            as u32,
                    )
                }
                "proxy_direct" => {
                    if s.direct.is_some() {
                        return Err(PrefixError::duplicate("proxy_direct"));
                    }
                    s.direct =
                        Some(boolean(val.trim()).ok_or(PrefixError::invalid("proxy_direct"))?)
                }
                "ua" => {
                    if s.user_agent.is_some() {
                        return Err(PrefixError::duplicate("ua"));
                    }
                    if val.len() > 512 * 3
                        || !valid_component(val)
                        || encoded && (raw.contains('+') || !valid_component(raw))
                    {
                        return Err(PrefixError::invalid("ua"));
                    }
                    let ua = decode(val);
                    if ua.trim().is_empty()
                        || ua.len() > 512
                        || !ua.bytes().all(|b| (32..=126).contains(&b))
                    {
                        return Err(PrefixError::invalid("ua"));
                    }
                    s.user_agent = Some(ua.trim().to_owned())
                }
                "dialer-proxy" => {
                    if s.dialer.is_some() {
                        return Err(PrefixError::duplicate("dialer-proxy"));
                    }
                    if val.trim().is_empty() {
                        return Err(PrefixError::invalid("dialer-proxy"));
                    }
                    s.dialer = Some(val.to_owned())
                }
                _ => break,
            }
            bracketed |= bracket;
            rest = next;
        }
        let rest = rest.trim();
        if let Some((head, _)) = rest.trim_start_matches('<').split_once(':') {
            for key in ["interval", "proxy_direct", "ua", "dialer-proxy"] {
                if head.eq_ignore_ascii_case(key) {
                    return Err(PrefixError::invalid(key));
                }
            }
        }
        s.link = if bracketed {
            rest.strip_suffix('>').unwrap_or(rest)
        } else {
            rest
        }
        .to_owned();
        if s.node
            && (!s.is_http()
                || !explicit_http(&s.link)
                || !s.provider.is_empty()
                || s.interval.is_some()
                || s.direct.is_some())
        {
            return Err(PrefixError::invalid("node"));
        }
        Ok(s)
    }
    pub fn is_http(&self) -> bool {
        self.link.split_once("://").is_some_and(|(name, _)| {
            name.eq_ignore_ascii_case("https") || name.eq_ignore_ascii_case("http")
        })
    }
    pub fn remote(&self) -> bool {
        !self.node && self.is_http()
    }

    pub fn telegram(&self) -> bool {
        [
            "https://t.me/socks",
            "https://t.me/http",
            "tg://socks",
            "tg://http",
        ]
        .iter()
        .any(|s| self.link.starts_with(s))
    }

    pub fn http_has_path(&self) -> bool {
        self.link.split_once("://").is_some_and(|(_, rest)| {
            rest.find(['/', '?'])
                .is_some_and(|i| rest.as_bytes()[i] == b'?' || i + 1 < rest.len())
        })
    }

    // Old HTTP share links encode the endpoint as Base64. A malformed
    // endpoint with legacy metadata must also stay on the local parser.
    pub fn legacy_http(&self) -> bool {
        let Some(rest) = self
            .link
            .strip_prefix("http://")
            .or_else(|| self.link.strip_prefix("https://"))
        else {
            return false;
        };
        let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
        if rest.contains('#') || authority.is_empty() || authority.contains('/') {
            return false;
        }
        let mut metadata = false;
        for item in query.split('&').filter(|s| !s.is_empty()) {
            if !matches!(item.split('=').next(), Some("remarks" | "group")) {
                return false;
            }
            metadata = true;
        }
        metadata
            || crate::decode_base64(authority).is_some_and(|decoded| {
                std::str::from_utf8(&decoded)
                    .ok()
                    .and_then(|value| value.rsplit_once(':'))
                    .is_some_and(|(host, port)| {
                        !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0)
                    })
            })
    }

    pub fn native_remote(&self) -> bool {
        self.remote()
            && !self.telegram()
            && !self.legacy_http()
            && (!self.provider.is_empty() || self.interval.is_some() || self.http_has_path())
    }
    pub fn explicit_provider_name(&self) -> Option<String> {
        let mut safe = String::new();
        for c in self.provider.trim().chars() {
            if safe.len() + c.len_utf8() > 64 {
                break;
            }
            if c.is_control() || "<>:\"/\\|?*_".contains(c) || (c == '.' && safe.ends_with('.')) {
                if !safe.ends_with('_') {
                    safe.push('_')
                }
            } else {
                safe.push(c)
            }
        }
        let safe = safe.trim_matches('.');
        let stem = safe
            .split('.')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        if !safe.is_empty()
            && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !matches!(
                stem.as_bytes(),
                [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
            )
        {
            return Some(safe.to_owned());
        }
        None
    }
    pub fn provider_name(&self) -> String {
        self.explicit_provider_name().unwrap_or_else(|| {
            format!(
                "Provider_{}",
                &format!(
                    "{:X}",
                    md5::compute(if self.decoded {
                        self.link.clone()
                    } else {
                        decode(&self.link.replace('+', " "))
                    })
                )[..6]
            )
        })
    }
}
