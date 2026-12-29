use crate::server::{Reply, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::HeaderMap;
use sce_config::Settings;
use sce_statistics::Statistics;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

struct Failure {
    start: Instant,
    until: Instant,
    count: i32,
}
#[derive(Default)]
pub struct Limiter(Mutex<HashMap<Option<IpAddr>, Failure>>);

fn credentials(s: &Settings, h: &HeaderMap) -> bool {
    let raw = header(h, "authorization");
    if raw.len() > 1024 {
        return false;
    }
    let Some((scheme, encoded)) = raw.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let expected = STANDARD.encode(format!(
        "{}:{}",
        s.dashboard_auth_username, s.dashboard_auth_password
    ));
    expected.len() <= 1018 && bool::from(encoded.trim().as_bytes().ct_eq(expected.as_bytes()))
}

fn forwarded(value: &str) -> Option<IpAddr> {
    let mut values = value
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(k, _)| k.eq_ignore_ascii_case("for"));
    let (_, s) = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let s = if let Some(s) = s.strip_prefix('"') {
        s.strip_suffix('"')?
    } else {
        s
    };
    s.trim_matches(['[', ']'])
        .parse()
        .ok()
        .or_else(|| s.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
}

fn client(s: &Settings, h: &HeaderMap, peer: IpAddr) -> Option<IpAddr> {
    let key = s.dashboard_auth_client_ip_header.as_str();
    let trusted = |ip: IpAddr| {
        s.dashboard_auth_trusted_proxy_cidrs
            .iter()
            .filter_map(|entry| entry.parse::<ipnet::IpNet>().ok())
            .any(|range| range.contains(&ip.to_canonical()))
    };
    if key == "none" || !trusted(peer) || h.get_all(key).iter().count() != 1 {
        return None;
    }
    let value = header(h, key);
    if value.len() > 2048 {
        return None;
    }
    if !matches!(key, "forwarded" | "x-forwarded-for") {
        return value.trim().parse().ok();
    }
    let mut chain = Vec::new();
    for piece in value.split(',') {
        if chain.len() == 16 {
            return None;
        }
        let ip = if key == "forwarded" {
            forwarded(piece.trim())?
        } else {
            piece.trim().parse().ok()?
        };
        chain.push(ip.to_canonical());
    }
    chain.into_iter().rev().find(|ip| !trusted(*ip))
}
fn text(code: u16, msg: &'static str) -> Reply {
    Reply::new(code, msg).header("content-type", "text/plain; charset=utf-8")
}

impl Limiter {
    fn reject(&self, s: &Settings, h: &HeaderMap, peer: IpAddr) -> Option<Reply> {
        if !s.dashboard_auth_enabled {
            return None;
        }
        if s.dashboard_auth_username.is_empty() || s.dashboard_auth_password.is_empty() {
            return Some(text(
                503,
                "Dashboard authentication is enabled but not configured.\nDashboard 认证已启用，但用户名或密码未配置。\n",
            ));
        }
        let valid = credentials(s, h);
        let address = client(s, h, peer).unwrap_or(peer).to_canonical();
        let now = Instant::now();
        let window = Duration::from_secs(s.dashboard_auth_window_seconds.max(1) as u64);
        let mut failures = self.0.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, v| v.until > now || now.saturating_duration_since(v.start) <= window);
        let key =
            (failures.len() < 4096 || failures.contains_key(&Some(address))).then_some(address);
        let locked = |until: Instant| {
            text(429,"Too many failed dashboard login attempts. Try again later.\nDashboard 登录失败次数过多，请稍后再试。\n").header("retry-after",&until.saturating_duration_since(now).as_secs().max(1).to_string())
        };
        if let Some(state) = failures.get(&key)
            && state.until > now
        {
            return Some(locked(state.until));
        }
        if valid {
            if key.is_some() {
                failures.remove(&key);
            }
            return None;
        }
        let state = failures.entry(key).or_insert(Failure {
            start: now,
            until: now,
            count: 0,
        });
        state.count = state.count.saturating_add(1);
        if state.count >= s.dashboard_auth_max_failures.max(1) {
            state.until = now + Duration::from_secs(s.dashboard_auth_lock_seconds.max(1) as u64);
            return Some(locked(state.until));
        }
        Some(text(401,"Unauthorized: missing or invalid dashboard credentials.\n未授权：Dashboard 用户名或密码缺失或无效。\n")
            .header("www-authenticate","Basic realm=\"SubConverter-Extended Dashboard\", charset=\"UTF-8\""))
    }

    pub fn handle(
        &self,
        s: &Settings,
        h: &HeaderMap,
        peer: IpAddr,
        stats: Option<&Statistics>,
        path: &str,
        controller: &sce_runtime::Controller,
    ) -> Reply {
        let reply = if let Some(r) = self.reject(s, h, peer) {
            r
        } else if path == "/dashboard" {
            Reply::new(200, include_str!("../../../resources/dashboard/index.html"))
                .header("content-type", "text/html; charset=utf-8")
        } else if let Some(stats) = stats {
            let mut data = stats.dashboard();
            data["resource_control"] = controller.snapshot();
            Reply::new(200, data.to_string())
                .header("content-type", "application/json; charset=utf-8")
        } else {
            text(503, "Statistics unavailable.\n")
        };
        reply
            .header(
                "cache-control",
                "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0, s-maxage=0",
            )
            .header("pragma", "no-cache")
            .header("expires", "0")
            .header("surrogate-control", "no-store")
            .header("x-accel-expires", "0")
            .header(
                "x-robots-tag",
                "noindex, nofollow, noarchive, nosnippet, noimageindex",
            )
    }
}
