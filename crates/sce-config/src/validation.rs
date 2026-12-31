use std::net::IpAddr;

use crate::{ConfigError, Document, Result};

pub(crate) fn boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(crate) fn log_level(value: &str) -> Option<String> {
    let normalized = value.trim().to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "fatal" | "error" | "warn" | "info" | "debug" | "verbose"
    )
    .then_some(normalized)
}

fn cidr(value: &str, canonical: bool) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = value.split_once('/')?;
    let addr = if canonical {
        addr.trim().parse::<IpAddr>().ok()?.to_canonical()
    } else {
        addr.parse().ok()?
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = prefix.parse::<u8>().ok()?;
    (prefix.bytes().all(|b| b.is_ascii_digit()) && (1..=max).contains(&bits))
        .then_some((addr, bits))
}

pub(crate) fn validate_dashboard(header: &str, cidrs: &mut [String]) -> Result<()> {
    if !matches!(
        header,
        "none"
            | "x-forwarded-for"
            | "forwarded"
            | "x-real-ip"
            | "cf-connecting-ip"
            | "true-client-ip"
    ) {
        return Err(ConfigError::Invalid("dashboard client IP header"));
    }
    if cidrs.len() > 64 {
        return Err(ConfigError::LimitExceeded("dashboard trusted proxy CIDRs"));
    }
    // The dashboard compares peers as canonical addresses. v1 applies the
    // prefix to that same family, including for IPv4-mapped IPv6 addresses.
    for item in cidrs {
        let (addr, prefix) =
            cidr(item, true).ok_or(ConfigError::Invalid("dashboard trusted proxy CIDR"))?;
        *item = format!("{addr}/{prefix}");
    }
    Ok(())
}

fn valid_domain(token: &str) -> bool {
    let token = token.strip_prefix('.').unwrap_or(token);
    let token = token.strip_suffix('.').unwrap_or(token);
    token.len() <= 253
        && token.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn validate_proxy_bypass(value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Ok(());
    }
    let mut count = 0;
    for token in value.split(',') {
        let token = token.trim().to_ascii_uppercase();
        if matches!(token.as_str(), "LOOPBACK" | "PRIVATE" | "LAN" | "CGNAT") {
            continue;
        }
        count += 1;
        let valid = match token.split_once(':') {
            Some(("CIDR", value)) => cidr(value.trim(), false).is_some(),
            Some(("DOMAIN", value)) => valid_domain(value.trim()),
            _ => false,
        };
        if !valid || count > 64 {
            return Err(ConfigError::Invalid("proxy_bypass"));
        }
    }
    Ok(())
}

pub(crate) fn provider(doc: &Document) -> Result<(i32, bool, String)> {
    let interval = doc
        .get("proxy_provider", "interval")
        .unwrap_or("3600")
        .trim();
    if !interval.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::Invalid("proxy_provider.interval"));
    }
    let interval = interval
        .parse()
        .map_err(|_| ConfigError::Invalid("proxy_provider.interval"))?;
    let direct = match doc
        .get("proxy_provider", "proxy_direct")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "1" | "true" => true,
        "0" | "false" => false,
        _ => return Err(ConfigError::Invalid("proxy_provider.proxy_direct")),
    };
    let url = doc
        .get("proxy_provider", "health_check_url")
        .unwrap_or_default()
        .trim();
    if !url.is_empty()
        && !url.parse::<http::Uri>().is_ok_and(|uri| {
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri.host().is_some_and(|s| !s.is_empty())
        })
    {
        return Err(ConfigError::Invalid("proxy_provider.health_check_url"));
    }
    Ok((interval, direct, url.to_owned()))
}
