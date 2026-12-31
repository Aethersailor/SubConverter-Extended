use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Value, json};

const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn encode(s: &str) -> String {
    utf8_percent_encode(s, ESCAPE).to_string()
}

pub fn decode(s: &str, form: bool) -> Option<String> {
    let replaced;
    let raw = if form && s.contains('+') {
        replaced = s.replace('+', " ");
        &replaced
    } else {
        s
    };
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    if decoded.contains('\0') {
        return None;
    }
    Some(decoded.replace(['\r', '\n'], ""))
}

pub fn base64_url(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s)
}

pub fn unbase64(s: &str) -> Option<String> {
    let normalized = s.replace('-', "+").replace('_', "/");
    let engine = if normalized.ends_with('=') {
        STANDARD
    } else {
        STANDARD_NO_PAD
    };
    let out = String::from_utf8(engine.decode(normalized).ok()?).ok()?;
    (!out.is_empty() && !out.contains('\0')).then_some(out)
}

pub fn or<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() { default } else { value }
}

pub fn tri(value: &str) -> Option<bool> {
    match value {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => value.parse::<i32>().ok().filter(|n| *n > 1).map(|_| true),
    }
}

pub fn port(text: &str) -> Option<u16> {
    if text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|p| *p != 0)
}

pub fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

pub fn authority<'a>(
    raw: &'a str,
    default_port: &'a str,
    xray: bool,
) -> Option<(&'a str, &'a str)> {
    let (host, number) = if let Some(bracketed) = raw.strip_prefix('[') {
        let (h, end) = bracketed.split_once(']')?;
        (
            h,
            if end.is_empty() {
                default_port
            } else {
                end.strip_prefix(':')?
            },
        )
    } else if let Some((h, p)) = raw.rsplit_once(':') {
        if !xray && h.contains(':') {
            return None;
        }
        (h, p)
    } else {
        (raw, default_port)
    };
    if host.is_empty()
        || host.contains(['[', ']', '/', '?', '#', '@'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some((host, number))
}

pub fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub fn node(kind: &str, host: &str, number: u16, name: &str) -> Value {
    let group = match kind {
        "ss" => "SS",
        "ssr" => "SSR",
        "vmess" => "V2Ray",
        "socks5" => "Socks",
        "http" => "HTTP",
        "vless" => "XRay",
        "trojan" => "Trojan",
        "wireguard" => "WireGuard",
        "hysteria" => "Hysteria",
        "snell" => "Snell",
        "hysteria2" => "Hysteria2",
        "tuic" => "Tuic",
        "anytls" => "AnyTLS",
        "naive" => "Naive",
        "mieru" => "Mieru",
        _ => "",
    };
    let remark = if name.is_empty() {
        format!("{host}:{number}")
    } else {
        name.to_owned()
    };
    json!({"type":kind,"name":remark,"server":host,"port":number,"_sce":{"group":format!("{group}Provider")}})
}

pub trait Fields {
    fn s(&self, key: &str) -> &str;
    fn flag(&self, key: &str) -> bool;
    fn text(&self, key: &str) -> String;
    fn put(&mut self, key: &str, value: &str);
    fn put_flag(&mut self, key: &str, value: &str);
    fn first<'a>(&'a self, keys: &[&str]) -> &'a str;
}
impl Fields for Value {
    fn s(&self, key: &str) -> &str {
        self[key].as_str().unwrap_or_default()
    }
    fn flag(&self, key: &str) -> bool {
        self[key]
            .as_bool()
            .or_else(|| tri(self.s(key)))
            .unwrap_or(false)
    }
    fn text(&self, key: &str) -> String {
        match &self[key] {
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            _ => self.s(key).to_owned(),
        }
    }
    fn put(&mut self, key: &str, value: &str) {
        if !value.is_empty() {
            self[key] = value.into();
        }
    }
    fn put_flag(&mut self, key: &str, value: &str) {
        if let Some(b) = tri(value) {
            self[key] = b.into()
        }
    }
    fn first<'a>(&'a self, keys: &[&str]) -> &'a str {
        keys.iter()
            .map(|k| self.s(k))
            .find(|v| !v.is_empty())
            .unwrap_or("")
    }
}

pub struct Uri<'a> {
    pub body: &'a str,
    pub query: &'a str,
    pub name: String,
    pub args: Value,
}

impl<'a> Uri<'a> {
    pub fn raw_arg(&self, name: &str) -> &'a str {
        self.query
            .rsplit('&')
            .filter_map(|item| item.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
            .unwrap_or_default()
    }

    // SOCKS only splits off a fragment. HTTP(S) and Telegram only split
    // off the query: a '#' in the Base64 authority must fail decoding.
    pub fn proxy(raw: &'a str, socks: bool) -> Option<Self> {
        if !socks {
            return Self::parse(raw, "", false);
        }
        let (body, fragment) = raw.split_once('#').unwrap_or((raw, ""));
        Some(Self {
            body,
            query: "",
            name: decode(fragment, false)?,
            args: Value::Null,
        })
    }

    pub fn new(raw: &'a str, xray: bool) -> Option<Self> {
        let (address, mut fragment) = raw.split_once('#').unwrap_or((raw, ""));
        if xray {
            fragment = fragment.rsplit('#').next().unwrap_or_default()
        }
        Self::parse(address, fragment, xray)
    }

    fn parse(address: &'a str, fragment: &str, xray: bool) -> Option<Self> {
        let (body, query) = address.split_once('?').unwrap_or((address, ""));
        let mut args = json!({});
        for part in query.split('&').filter(|v| !v.is_empty()) {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            args[decode(key, true)?] = decode(value, true)?.into();
        }
        Some(Self {
            body,
            query,
            name: decode(fragment, xray)?,
            args,
        })
    }

    pub fn endpoint(&self, xray: bool, default_port: &'static str) -> Option<(String, &str, u16)> {
        let body = self.body.strip_suffix('/').unwrap_or(self.body);
        if !xray && body.contains('/') {
            return None;
        }
        let (user, part) = match body.rsplit_once('@') {
            Some(("", _)) => return None,
            Some((u, p)) => (decode(u, false)?, p),
            None => (String::new(), body),
        };
        let (host, number) = authority(part, default_port, xray)?;
        Some((user, host, port(number)?))
    }
}

#[derive(Default)]
pub struct Query(String);
impl Query {
    pub fn add(&mut self, key: &str, value: &str) {
        if !value.is_empty() {
            self.0.push(if self.0.is_empty() { '?' } else { '&' });
            self.0.push_str(key);
            self.0.push('=');
            self.0.push_str(&encode(value));
        }
    }
    pub fn finish(self) -> String {
        self.0
    }
}

pub fn alpn(n: &mut Value, text: &str) {
    // v1's trim() preserves all-space tokens but splitAlpn drops empty ones.
    let items: Vec<_> = text
        .split_terminator(',')
        .filter(|v| !v.is_empty())
        .map(|v| or(v.trim_matches(' '), v))
        .collect();
    if !items.is_empty() {
        n["alpn"] = json!(items)
    }
}

pub fn ss_cipher(method: &str) -> bool {
    matches!(
        method,
        "rc4-md5"
            | "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "camellia-128-cfb"
            | "camellia-192-cfb"
            | "camellia-256-cfb"
            | "bf-cfb"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "salsa20"
            | "chacha20"
            | "chacha20-ietf"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "2022-blake3-chacha12-poly1305"
            | "2022-blake3-chacha8-poly1305"
    )
}
