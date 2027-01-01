//! All HTTP(S) reads share the same routing, trust, transfer and cache policy.
//! Local paths and inline data never go through curl or the network cache.
mod cache;
pub(crate) use cache::{ConfigStamp, Pending, admission_snapshot};
pub(crate) mod policy;
mod source;
mod transfer;

use sce_config::{FetchContext, Settings};
use sce_core::decode_base64;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};
use url::Url;

type Result<T> = std::result::Result<T, &'static str>;
type Headers = BTreeMap<String, String>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Kind {
    Config,
    Subscription,
    Rules,
    ExternalRules,
}

/// Reject an unusable template while its external configuration is still
/// a candidate. The transfer itself will check and pin its own peer again.
pub fn allowed_base(s: &Settings, address: &str, context: FetchContext) -> bool {
    if address.starts_with("data:") {
        return !address.chars().any(char::is_control);
    }
    if address.starts_with("http://") || address.starts_with("https://") {
        return policy::http(address).is_ok_and(|url| {
            !s.is_public_fetch_restricted(context)
                || policy::Proxy::capture(&s.proxy_config, &s.proxy_bypass, true).is_ok_and(
                    |proxy| sce_runtime::wait_for_io(|| proxy.inspect(&url, true).is_ok()),
                )
        });
    }
    s.is_trusted_local_path(address) && s.resolve_local(address, context).is_ok()
}
pub const SCRIPT_HOST: sce_script::Host = sce_script::Host {
    load: |s, path, deadline| {
        read(
            s,
            path,
            Kind::Config,
            FetchContext::TrustedConfig,
            deadline,
            None,
        )
        .and_then(Fetched::text)
    },
    route: proxy_route,
};

pub fn proxy_route(
    s: &Settings,
    addr: &str,
    explicit: Option<&str>,
) -> Result<(String, String, String)> {
    let url = policy::http(addr)?;
    let proxy =
        policy::Proxy::capture(explicit.unwrap_or(&s.proxy_config), &s.proxy_bypass, false)?;
    let route = proxy.route(&url, false)?;
    Ok((
        route.wire(&url)?.to_string(),
        route.proxy.to_owned(),
        route.no_proxy,
    ))
}

pub fn preference_import(
    s: &Settings,
    addr: &str,
) -> std::result::Result<String, sce_config::ConfigError> {
    let deadline = Instant::now() + Duration::from_millis(s.request_deadline_ms);
    read(
        s,
        addr,
        Kind::Config,
        FetchContext::TrustedConfig,
        deadline,
        None,
    )
    .and_then(Fetched::text)
    .map_err(|_| sce_config::ConfigError::ImportFailed)
}

#[derive(Clone, Default)]
pub struct Fetched {
    pub bytes: Vec<u8>,
    pub userinfo: String,
    pub config_stamp: Option<Box<ConfigStamp>>,
}

impl Fetched {
    fn checked(bytes: Vec<u8>, max: usize) -> Result<Self> {
        if bytes.len() > max {
            return Err("source too large");
        }
        Ok(Self {
            bytes,
            userinfo: String::new(),
            config_stamp: None,
        })
    }

    pub fn text(self) -> Result<String> {
        String::from_utf8(self.bytes).map_err(|_| "invalid text encoding")
    }
}

struct Request {
    original: Url,
    url: Url,
    proxy: policy::Proxy,
    restricted: bool,
    insecure: bool,
    max: usize,
    headers: Headers,
    agent: String,
    adaptive: bool,
    dedicated: bool,
    cache_dir: PathBuf,
    ttl: Duration,
    max_age: Duration,
    stale: bool,
}

fn inline(data: &str, max: usize) -> Result<Fetched> {
    let (meta, body) = data.split_once(',').ok_or("malformed data URL")?;
    let encoded = meta.ends_with(";base64");
    // dev applies the transfer limit before and after Base64 decoding.
    let limit = max;
    let bytes = percent_encoding::percent_decode_str(body)
        .filter(|b| !encoded || !matches!(*b, b'\n' | b'\r'))
        .take(limit.saturating_add(1))
        .collect::<Vec<_>>();
    if bytes.len() > limit {
        return Err("source too large");
    }
    let bytes = if encoded {
        decode_base64(std::str::from_utf8(&bytes).map_err(|_| "invalid encoding")?)
            .ok_or("invalid base64")?
    } else {
        bytes
    };
    if bytes.is_empty() {
        return Err("empty data URL");
    }
    Fetched::checked(bytes, max)
}

pub fn read(
    s: &Settings,
    addr: &str,
    kind: Kind,
    context: FetchContext,
    deadline: Instant,
    ua: Option<&str>,
) -> Result<Fetched> {
    read_with_headers(s, addr, kind, context, deadline, ua, &Headers::new())
}

pub fn read_with_headers(
    s: &Settings,
    addr: &str,
    kind: Kind,
    context: FetchContext,
    deadline: Instant,
    ua: Option<&str>,
    headers: &Headers,
) -> Result<Fetched> {
    if Instant::now() >= deadline {
        return Err("deadline");
    }
    let max = download_limit(s);
    let restricted = s.is_public_fetch_restricted(context);
    if restricted && (addr.trim_ascii() != addr || addr.chars().any(char::is_control)) {
        return Err("invalid source");
    }
    if let Some(data) = addr.strip_prefix("data:") {
        return inline(data, max);
    }
    if addr.is_empty() || addr.chars().any(char::is_control) {
        return Err("invalid source");
    }
    if !addr.contains("://") {
        if kind == Kind::Subscription && context == FetchContext::PublicRequest {
            return Err("local subscription denied");
        }
        let path = s
            .resolve_local(addr, context)
            .map_err(|_| "local file outside scope")?;
        // The per-download quota applies to transfers, not to files that
        // have already passed the local path and request policy checks.
        let bytes = std::fs::read(path).map_err(|_| "cannot read source")?;
        return Fetched::checked(bytes, usize::MAX);
    }

    let request = remote(s, addr, kind, context, ua, headers)?;
    if kind == Kind::Config
        && context == FetchContext::TrustedConfig
        && let Some(data) = cache::trusted_config(&request, s)
    {
        return Ok(data);
    }
    cache::fetch(request, s, kind, context, deadline, None)?.wait()
}

fn download_limit(s: &Settings) -> usize {
    match s.max_allowed_download_size {
        0 => usize::MAX,
        size => size,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn begin_subscription(
    s: &Settings,
    addr: &str,
    ua: Option<&str>,
    headers: &Headers,
    deadline: Instant,
    controller: &sce_runtime::Controller,
) -> Option<Pending> {
    let context = FetchContext::PublicRequest;
    if !s.is_public_fetch_restricted(context)
        || addr.trim_ascii() != addr
        || addr.chars().any(char::is_control)
        || Instant::now() >= deadline
    {
        return None;
    }
    let request = remote(s, addr, Kind::Subscription, context, ua, headers).ok()?;
    if !request.can_multiplex() {
        return None;
    }
    cache::fetch(
        request,
        s,
        Kind::Subscription,
        context,
        deadline,
        Some(controller),
    )
    .ok()
}

#[cfg(target_os = "linux")]
impl Request {
    fn can_multiplex(&self) -> bool {
        self.dedicated
            && self.url == self.original
            && (self.proxy.remote_socks.is_some() && self.restricted
                || self.proxy.mode == policy::Mode::Direct && self.url.domain().is_none())
    }
}

pub(crate) fn start_rules(
    s: &Settings,
    addr: &str,
    context: FetchContext,
    deadline: Instant,
    controller: Option<&sce_runtime::Controller>,
) -> Result<Pending> {
    if Instant::now() >= deadline {
        return Err("deadline");
    }
    let request = remote(s, addr, Kind::Rules, context, None, &Headers::new())?;
    cache::fetch(request, s, Kind::Rules, context, deadline, controller)
}

fn remote(
    s: &Settings,
    addr: &str,
    kind: Kind,
    context: FetchContext,
    ua: Option<&str>,
    headers: &Headers,
) -> Result<Request> {
    let restricted = s.is_public_fetch_restricted(context);
    let (proxy, ttl) = match kind {
        Kind::Config => (&s.proxy_config, s.cache_config),
        Kind::Subscription => (&s.proxy_subscription, s.cache_subscription),
        Kind::Rules => (&s.proxy_ruleset, s.cache_ruleset),
        Kind::ExternalRules => (&s.proxy_ruleset, 0),
    };
    let original = policy::http(addr)?;
    let url = if s
        .document
        .boolean("custom_openclash_rules", "fallback_enabled", false)
        .map_err(|_| "invalid source switch")?
        && let Some(url) = source::cocr(addr)
    {
        policy::http(&url)?
    } else {
        original.clone()
    };
    let agent = ua.unwrap_or("clash.meta");
    if agent.chars().any(char::is_control) {
        return Err("invalid user agent");
    }
    // The caller has already selected the permitted provider headers.
    // Canonical names make both transport and cache insensitive to casing.
    let mut selected = Headers::new();
    for (name, value) in headers {
        let name = hyper::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "invalid header name")?;
        if hyper::header::HeaderValue::from_bytes(value.as_bytes()).is_err()
            || selected.insert(name.to_string(), value.clone()).is_some()
        {
            return Err("invalid header");
        }
    }
    Ok(Request {
        original,
        url,
        proxy: policy::Proxy::capture(proxy, &s.proxy_bypass, restricted)?,
        restricted,
        insecure: s.allow_insecure_tls,
        max: download_limit(s),
        headers: selected,
        agent: agent.to_owned(),
        adaptive: matches!(s.resource_control.as_str(), "adaptive" | "force_max"),
        dedicated: s.resource_control == "force_max",
        cache_dir: s.root.join("cache").join("rust-fetch-v1"),
        ttl: Duration::from_secs(ttl.max(0) as u64),
        max_age: Duration::from_secs(
            s.cache_subscription
                .max(s.cache_config)
                .max(s.cache_ruleset)
                .max(1) as u64,
        ),
        stale: s.serve_cache_on_fetch_fail,
    })
}
