use crate::editor::{FIELDS, Kind};
use crate::{INVALID, Result, Values};
use serde_json::Value;
use std::net::IpAddr;

// LuCI numbers must survive both JavaScript and the target's long/size_t.
pub const MAX_DOWNLOAD: u64 = if std::ffi::c_long::BITS == 32 {
    i32::MAX as u64
} else {
    9_007_199_254_740_991
};
pub const MAX_RULESETS: u64 = if usize::BITS == 32 {
    u32::MAX as u64
} else {
    9_007_199_254_740_991
};

fn number(value: &mut String, min: u64, max: u64) -> bool {
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = value.parse::<u64>()
        && (min..=max).contains(&n)
    {
        *value = n.to_string();
        return true;
    }
    false
}

fn http_url(value: &mut str, prefix: bool) -> bool {
    if value.contains([' ', '\\']) || (prefix && value.contains(['?', '#'])) {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty()
        || (prefix && authority.contains('@'))
        || authority.matches('@').count() > 1
    {
        return false;
    }
    if !url::Url::parse(value).is_ok_and(|url| url.has_host()) {
        return false;
    }
    // Preserve path, credentials, port spelling and trailing slash exactly.
    let len = scheme.len();
    value[..len].make_ascii_lowercase();
    true
}

fn valid_proxy(value: &str) -> bool {
    if value.is_empty()
        || value.eq_ignore_ascii_case("none")
        || value.eq_ignore_ascii_case("system")
    {
        return true;
    }
    if value.contains(' ')
        || value.split('%').skip(1).any(|s| {
            s.get(..2)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .is_none_or(|b| b.is_ascii_control())
        })
    {
        return false;
    }
    let cors = value
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("cors:"));
    let endpoint = if cors { &value[5..] } else { value };
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return false;
    };
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => (),
        "socks4" | "socks4a" | "socks5" | "socks5h" if !cors => (),
        _ => return false,
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.is_empty() || host.starts_with(':') {
        return false;
    }
    let port = if host.starts_with('[') {
        let Some((_, suffix)) = host.split_once(']') else {
            return false;
        };
        if suffix.is_empty() {
            return cors;
        }
        suffix.strip_prefix(':')
    } else {
        let Some((_, port)) = host.rsplit_once(':') else {
            return cors;
        };
        Some(port)
    };
    port.is_some_and(|s| {
        s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u16>().is_ok_and(|n| n != 0)
    })
}

pub fn resource(value: &str) -> bool {
    matches!(value, "compat" | "adaptive" | "force_max")
}

fn valid(key: &str, kind: Kind, value: &mut String) -> bool {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    match key {
        "dashboard_auth_username" => !value.contains(':'),
        "dashboard_auth_password" => true,
        "default_external_config" => !value.contains(':') || http_url(value, false),
        "managed_config_prefix" => value.is_empty() || http_url(value, true),
        "proxy_bypass" => sce_config::validate_proxy_bypass(value).is_ok(),
        "proxy_config" | "proxy_ruleset" | "proxy_subscription" => valid_proxy(value),
        "request_deadline_ms" => number(value, 100, 300_000),
        "max_allowed_download_size" => number(value, 0, MAX_DOWNLOAD),
        "max_allowed_rulesets" => number(value, 0, MAX_RULESETS),
        "statistics_flush_interval" => number(value, 1, i32::MAX as u64),
        "cache_subscription" | "cache_config" | "cache_ruleset" => {
            number(value, 0, i32::MAX as u64)
        }
        "listen_address" => value == "localhost" || value.parse::<IpAddr>().is_ok(),
        "listen_port" => number(value, 1, 65535),
        "print_debug_info" => false,
        _ => {
            value.make_ascii_lowercase();
            match key {
                "security_profile" => matches!(value.as_str(), "lan" | "public" | "strict"),
                "resource_control" => resource(value),
                "log_level" => matches!(
                    value.as_str(),
                    "info" | "warn" | "error" | "fatal" | "verbose" | "debug"
                ),
                _ if kind == Kind::Boolean => {
                    *value = match value.as_str() {
                        "true" | "on" | "yes" | "1" => "1",
                        "false" | "off" | "no" | "0" => "0",
                        _ => return false,
                    }
                    .to_owned();
                    true
                }
                _ => false,
            }
        }
    }
}

pub fn changes(input: &str) -> Result<Values> {
    let request = serde_json::from_str::<Value>(input).map_err(|_| INVALID)?;
    let mut changes = Values::new();
    for (key, item) in request.as_object().ok_or("invalid_setting")? {
        let field = FIELDS
            .iter()
            .find(|f| f.name == key)
            .ok_or("invalid_setting")?;
        let mut value = item.as_str().ok_or("invalid_setting")?.to_owned();
        if field.name == "dashboard_auth_password" && value.is_empty() {
            continue;
        }
        if !valid(field.name, field.kind, &mut value) {
            return Err(match field.name {
                "proxy_config" | "proxy_ruleset" | "proxy_subscription" => "invalid_proxy",
                "proxy_bypass" => "invalid_proxy_bypass",
                "managed_config_prefix" => "invalid_managed_prefix",
                _ => "invalid_setting",
            });
        }
        changes.insert(field.name, value);
    }
    Ok(changes)
}

pub fn credentials(values: &Values) -> Result<()> {
    if values["statistics_enabled"] == "1" && values["dashboard_auth_enabled"] == "1" {
        let user = &values["dashboard_auth_username"];
        let password = &values["dashboard_auth_password"];
        if user.is_empty() || password.is_empty() {
            return Err("dashboard_credentials_required");
        }
        // "Basic " plus padded Base64 may occupy at most 1024 bytes.
        if user.contains(':') || user.len() + password.len() + 1 > 762 {
            return Err("invalid_dashboard_credentials");
        }
    }
    Ok(())
}

pub fn sensitive(key: &str, value: &str) -> bool {
    let trimmed = value.trim_ascii();
    match key {
        "dashboard_auth_password" => true,
        "proxy_config" | "proxy_ruleset" | "proxy_subscription" => {
            value.contains(['@', '?', '#'])
                || trimmed
                    .get(..5)
                    .is_some_and(|s| s.eq_ignore_ascii_case("cors:"))
        }
        // An @ after the authority often identifies a jsDelivr revision.
        "default_external_config" | "managed_config_prefix" => {
            value.contains(['?', '#'])
                || trimmed
                    .get(..5)
                    .is_some_and(|s| s.eq_ignore_ascii_case("data:"))
                || value.split_once("://").is_some_and(|(_, rest)| {
                    rest.split('/').next().unwrap_or_default().contains('@')
                })
        }
        _ => false,
    }
}
