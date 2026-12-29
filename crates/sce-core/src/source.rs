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
}

pub struct Provider {
    pub name: String,
    pub source: Source,
    pub group: i32,
    pub interval: u32,
    pub direct: bool,
}

#[derive(Default)]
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
        host.len() > 2 && host.ends_with(']')
    } else {
        !host.is_empty() && !host.contains(':')
    };
    valid_host
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

impl Source {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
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
            let bracket = rest.starts_with('<');
            let prefix = rest.strip_prefix('<').unwrap_or(rest);
            let Some((item, next)) = prefix.split_once(',') else {
                break;
            };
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
                    if s.interval.is_some() || !val.trim().bytes().all(|b| b.is_ascii_digit()) {
                        return Err("interval");
                    }
                    s.interval = Some(val.trim().parse::<i32>().map_err(|_| "interval")? as u32)
                }
                "proxy_direct" => {
                    if s.direct.is_some() {
                        return Err("proxy_direct");
                    }
                    s.direct = Some(boolean(val.trim()).ok_or("proxy_direct")?)
                }
                "ua" => {
                    if encoded && (raw.contains('+') || !valid_component(raw)) {
                        return Err("ua");
                    }
                    if val.as_bytes().iter().enumerate().any(|(i, b)| {
                        *b == b'%'
                            && !val
                                .as_bytes()
                                .get(i + 1..i + 3)
                                .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
                    }) {
                        return Err("ua");
                    }
                    let ua = decode(val);
                    if s.user_agent.is_some()
                        || ua.trim().is_empty()
                        || ua.len() > 512
                        || !ua.bytes().all(|b| (32..=126).contains(&b))
                    {
                        return Err("ua");
                    }
                    s.user_agent = Some(ua.trim().to_owned())
                }
                "dialer-proxy" => {
                    if s.dialer.is_some() || val.trim().is_empty() {
                        return Err("dialer-proxy");
                    }
                    s.dialer = Some(val.to_owned())
                }
                _ => break,
            }
            rest = if bracket {
                bracketed = true;
                next.strip_prefix('>').unwrap_or(next)
            } else {
                next
            };
        }
        let rest = rest.trim();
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
            return Err("node");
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
