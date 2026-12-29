//! Redact before truncating. Query values, URI userinfo, paths and header
//! values must never be used as a fallback when parsing a source fails.
use crate::fetch::policy::{Mode, Proxy};
use std::fmt::Write;

pub(super) fn preview(value: &str, sensitive: bool) -> String {
    if value.is_empty() {
        return String::new();
    }
    if sensitive || looks_private(value) {
        return "[redacted]".into();
    }
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02X}", c as u8);
            }
            c => out.push(c),
        }
        if out.len() > 180 {
            out.truncate(out.floor_char_boundary(180));
            out.push_str("...");
            break;
        }
    }
    out
}

// Even public fields such as a filename or group can contain a pasted
// subscription URL, an Authorization header or structured credentials.
pub(super) fn looks_private(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.contains("://")
        || lower.contains("%3a%2f%2f")
        || lower.contains("data:")
        || lower.contains("bearer ")
        || lower.contains("basic ")
        || lower.contains(" with user '")
    {
        return true;
    }
    lower.split_inclusive(['=', ':']).any(|item| {
        let Some(left) = item.strip_suffix(['=', ':']) else {
            return false;
        };
        let key = left
            .trim_end_matches([' ', '\t', '"', '\''])
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .next()
            .unwrap_or_default()
            .replace(['-', '.'], "_");
        matches!(
            key.as_str(),
            "token"
                | "api_key"
                | "apikey"
                | "key"
                | "secret"
                | "password"
                | "passwd"
                | "pass"
                | "authorization"
                | "proxy_authorization"
                | "cookie"
                | "set_cookie"
                | "url"
                | "config"
                | "userinfo"
                | "profile_data"
                | "dev_id"
                | "upload_path"
                | "groups"
                | "ruleset"
                | "rename"
                | "filter_script"
                | "private_key"
                | "pre_shared_key"
                | "privatekey"
                | "presharedkey"
                | "quicsecret"
                | "userid"
                | "auth"
                | "authstr"
                | "auth_str"
                | "psk"
                | "shadowtlspassword"
        ) || [
            "_token",
            "_secret",
            "_password",
            "_api_key",
            "_apikey",
            "_private_key",
        ]
        .iter()
        .any(|suffix| key.ends_with(suffix))
    })
}

fn host_port(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!authority.is_empty()
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
    .then_some(authority)
}

pub(super) fn source(link: &str) -> String {
    let scheme = link
        .split_once(':')
        .filter(|(s, rest)| {
            s.len() <= 32
                && s.starts_with(|c: char| c.is_ascii_alphabetic())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
                && (rest.starts_with("//")
                    || s.eq_ignore_ascii_case("data")
                    || sce_native::is_supported_scheme(s))
        })
        .map_or("opaque", |(scheme, _)| scheme)
        .to_ascii_lowercase();
    let mut summary = format!("scheme={scheme}");
    if matches!(scheme.as_str(), "http" | "https")
        && let Some(host) = host_port(link)
    {
        let _ = write!(summary, " host={host}");
    }
    let _ = write!(summary, " length={}", link.len());
    summary
}

pub(super) fn proxy(value: &str, bypass: &str) -> String {
    let Ok(proxy) = Proxy::capture(value, bypass, false) else {
        let mode = if value.eq_ignore_ascii_case("system") {
            "System"
        } else if value
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("cors:"))
        {
            "Cors"
        } else {
            "Explicit"
        };
        return format!("{mode} (invalid)");
    };
    let mode = match proxy.mode {
        Mode::Direct => return "Direct".into(),
        Mode::System if proxy.endpoint.is_empty() => {
            return "System (no system proxy configured)".into();
        }
        Mode::System => "System",
        Mode::Explicit => "Explicit",
        Mode::Cors => "Cors",
    };
    match (proxy.endpoint.split_once("://"), host_port(&proxy.endpoint)) {
        (Some((scheme, _)), Some(host)) => format!("{mode} {scheme}://{host}"),
        _ => format!("{mode} (invalid)"),
    }
}

pub(super) fn bypass(value: &str) -> String {
    let mut text = "LOOPBACK".to_owned();
    let rules = value.to_ascii_uppercase();
    let entries = || rules.split(',').map(str::trim);
    if entries().any(|s| s == "LAN") {
        text.push_str(",LAN");
    } else if entries().any(|s| s == "PRIVATE") {
        text.push_str(",PRIVATE");
    }
    if entries().any(|s| s == "CGNAT") {
        text.push_str(",CGNAT");
    }
    for key in ["CIDR", "DOMAIN"] {
        let count = entries()
            .filter(|s| s.split_once(':').is_some_and(|(k, _)| k == key))
            .count();
        if count != 0 {
            let _ = write!(text, ",{key}({count})");
        }
    }
    text
}
