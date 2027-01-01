use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::collections::HashSet;

const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
pub fn encode(text: &str) -> String {
    utf8_percent_encode(text, COMPONENT).to_string()
}

pub fn decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

// Paths also support legacy %uXXXX escapes. Decode only once, so that a
// literal escaped percent never introduces a new escape on a second pass.
fn path_component(path: &str) -> String {
    let mut rest = path;
    let mut out = String::new();
    while let Some((before, after)) = rest.split_once("%u") {
        out.push_str(&decode(before));
        if let Some(ch) = after
            .get(..4)
            .filter(|v| v.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .and_then(char::from_u32)
        {
            out.push(ch);
            rest = &after[4..];
        } else {
            out.push_str("%u");
            rest = after;
        }
    }
    out.push_str(&decode(rest));
    out
}

#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Query(pub Vec<(String, String)>);

impl Query {
    pub fn parse(target: &str) -> (String, Self) {
        let target = target.split('#').next().unwrap_or_default();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut seen = HashSet::new();
        let mut pairs = Vec::new();
        // Only literal plus signs represent spaces. Avoid copying the entire
        // encoded URL first when the client used percent escapes throughout.
        let value = |s: &str| {
            if s.as_bytes().contains(&b'+') {
                decode(&s.replace('+', " "))
            } else {
                decode(s)
            }
        };
        for raw in query.split('&') {
            let raw = raw.trim_matches([' ', '\t']);
            if raw.is_empty() || raw.starts_with('=') || !seen.insert(raw) {
                continue;
            }
            let (name, val) = raw.split_once('=').unwrap_or((raw, ""));
            pairs.push((value(name), value(val)));
        }
        // dev uses a multimap. Equal keys preserve their original wire order.
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        (path_component(path), Self(pairs))
    }
    pub fn find(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn get(&self, name: &str) -> &str {
        self.find(name).unwrap_or_default()
    }
    /// Legacy ver and interval use the leading signed decimal, with the
    /// configured default only when the argument is missing or empty.
    pub fn integer(&self, name: &str, default: i32) -> i32 {
        let text = self.get(name);
        if text.is_empty() {
            return default;
        }
        let raw = text.trim_ascii_start();
        let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
        let count = digits.bytes().take_while(u8::is_ascii_digit).count();
        raw[..raw.len() - digits.len() + count].parse().unwrap_or(0)
    }
    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.get(name) {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            text => {
                let raw = text.trim_ascii_start();
                let digits = raw.strip_prefix('+').unwrap_or(raw);
                let len = digits.bytes().take_while(u8::is_ascii_digit).count();
                digits[..len]
                    .parse::<i32>()
                    .ok()
                    .filter(|n| *n > 1)
                    .map(|_| true)
            }
        }
    }
    pub fn yes(&self, name: &str) -> bool {
        self.flag(name) == Some(true)
    }
    // Diagnostic mode has a broader grammar than tri-state node options.
    // Every side-effect and privacy decision must use this same predicate.
    pub fn explain(&self) -> bool {
        matches!(
            self.get("explain").trim().to_ascii_lowercase().as_str(),
            "yes" | "on" | "true" | "1"
        )
    }
    pub fn encoded(&self) -> String {
        self.0
            .iter()
            .map(|(key, v)| format!("{}={}", encode(key), encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

pub fn boolean(text: &str) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

pub const TARGETS: [&str; 22] = [
    "clash",
    "clashr",
    "surge",
    "quan",
    "quanx",
    "loon",
    "surfboard",
    "stash",
    "mellow",
    "singbox",
    "ss",
    "ssd",
    "ssr",
    "sssub",
    "v2ray",
    "v2rayn",
    "v2rayng",
    "shadowrocket",
    "trojan",
    "vless",
    "hysteria2",
    "mixed",
];

pub fn unsupported_target() -> String {
    format!(
        "Invalid request: unsupported target value.\n无效请求：不支持的 target 参数值。\nSupported targets: {}.\n支持的 target：{}。",
        TARGETS.join(", "),
        TARGETS.join("、")
    )
}
#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub name: &'static str,
    pub new_fields: Option<bool>,
    pub surge_version: i32,
}

impl Target {
    pub fn resolve(query: &Query, ua: &str) -> Option<Self> {
        let mut name = query.get("target");
        let mut new_fields = query.flag("new_name");
        let mut surge_version = query.integer("ver", 3);
        if name == "auto" {
            let ua = ua.to_ascii_lowercase();
            let mut versions = ua.match_indices('/').filter_map(|(at, _)| {
                let suffix = &ua[at + 1..];
                let n = suffix
                    .bytes()
                    .take_while(|b| b.is_ascii_digit() || *b == b'.')
                    .count();
                (n > 0).then(|| suffix.split_at(n))
            });
            let (version, rest) = versions.clone().next().unwrap_or_default();
            let mut parts = version.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
            let major = parts.next().unwrap_or_default();
            let minor = parts.next().unwrap_or_default();
            name = match ua.as_str() {
                s if s.starts_with("clashforandroid") => {
                    let is_r = versions.any(|(_, rest)| {
                        let Some(end) = rest.strip_prefix('r') else {
                            return false;
                        };
                        !end.trim_start_matches(|c: char| c.is_ascii_digit())
                            .starts_with(|c: char| c.is_ascii_alphanumeric())
                    });
                    new_fields = Some(!is_r && major >= 2);
                    if is_r { "clashr" } else { "clash" }
                }
                s if s.starts_with("clashr") => {
                    new_fields = Some(false);
                    "clashr"
                }
                s if ["clash", "flclash", "mihomo", "openclash"]
                    .iter()
                    .any(|x| s.starts_with(x)) =>
                {
                    new_fields = Some(if s.starts_with("clashforwindows") {
                        (major, minor) >= (0, 11)
                    } else if s.starts_with("clashx") && !s.starts_with("clashx pro") {
                        (major, minor) >= (0, 13)
                    } else {
                        true
                    });
                    "clash"
                }
                s if s.starts_with("surge") => {
                    new_fields = Some(false);
                    let (v4, v3) = if rest.contains("x86") {
                        (906, 368)
                    } else {
                        (1419, 900)
                    };
                    surge_version = if major >= v4 {
                        4
                    } else if major >= v3 {
                        3
                    } else {
                        2
                    };
                    "surge"
                }
                s => {
                    new_fields = None;
                    [
                        ("kitsunebi", "v2ray"),
                        ("loon", "loon"),
                        ("pharos", "mixed"),
                        ("potatso", "mixed"),
                        ("quantumult%20x", "quanx"),
                        ("quantumult", "quan"),
                        ("qv2ray", "v2ray"),
                        ("shadowrocket", "shadowrocket"),
                        ("surfboard", "surfboard"),
                        ("trojan-qt5", "trojan"),
                        ("v2rayng", "v2rayng"),
                        ("v2rayn", "v2rayn"),
                        ("v2rayu", "v2ray"),
                        ("v2rayx", "v2ray"),
                    ]
                    .into_iter()
                    .find(|(prefix, _)| s.starts_with(prefix))?
                    .1
                }
            }
        }
        Some(Self {
            name: TARGETS.into_iter().find(|x| *x == name)?,
            new_fields,
            surge_version,
        })
    }
    pub fn mihomo(self) -> bool {
        matches!(self.name, "clash" | "clashr")
    }
    pub fn simple(self) -> bool {
        TARGETS[10..].contains(&self.name)
    }
}
