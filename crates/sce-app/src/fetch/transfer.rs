use super::{
    Fetched, Request, Result,
    cache::Flight,
    policy::{self, Route},
    source,
};
use curl::easy::{Easy, List};
use std::{net::IpAddr, time::Duration};
use url::{Host, Url};

#[derive(Clone, Copy)]
pub(super) enum Failure {
    Policy(&'static str),
    Transport,
    Retryable,
    Status(u32),
}

impl Failure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Policy(msg) => msg,
            Self::Status(_) => "failed response",
            Self::Retryable | Self::Transport => "fetch failed",
        }
    }

    pub fn allows_stale(self) -> bool {
        !matches!(self, Self::Policy(_))
    }
}

impl From<&'static str> for Failure {
    fn from(msg: &'static str) -> Self {
        Self::Policy(msg)
    }
}

impl From<curl::Error> for Failure {
    fn from(error: curl::Error) -> Self {
        if error.is_unsupported_protocol()
            || error.is_url_malformed()
            || error.is_failed_init()
            || error.is_out_of_memory()
            || error.is_aborted_by_callback()
            || error.is_remote_access_denied()
            || error.is_write_error()
            || error.is_filesize_exceeded()
            || error.is_unknown_option()
            || error.is_bad_function_argument()
        {
            Self::Policy("transfer rejected")
        } else if error.is_couldnt_resolve_proxy()
            || error.is_couldnt_resolve_host()
            || error.is_couldnt_connect()
            || error.is_operation_timedout()
            || error.is_recv_error()
            || error.is_send_error()
            || error.is_got_nothing()
            || error.is_partial_file()
        {
            Self::Retryable
        } else {
            Self::Transport
        }
    }
}

type Transfer<T> = std::result::Result<T, Failure>;

// A fresh handle per hop prevents connection, resolver, authentication and
// cookie state from leaking across origins. Only a same-origin redirect may
// carry the in-memory cookie jar to the next handle.
fn handle(
    request: &Request,
    route: &Route<'_>,
    wire: &Url,
    forward: bool,
    cookies: Option<&List>,
) -> Transfer<Easy> {
    let mut easy = Easy::new();
    easy.url(wire.as_str())?;
    easy.signal(false)?;
    easy.follow_location(false)?;
    easy.proxy(route.proxy)?;
    easy.noproxy(&route.no_proxy)?;
    easy.ssl_verify_peer(!request.insecure)?;
    easy.ssl_verify_host(!request.insecure)?;
    #[cfg(windows)]
    {
        let mut options = curl::easy::SslOpt::new();
        options.native_ca(true);
        easy.ssl_options(&options)?;
        easy.proxy_ssl_options(&options)?;
    }
    easy.accept_encoding("")?;
    easy.useragent(&request.agent)?;
    easy.cookie_file("")?;
    if let Some(cookies) = cookies {
        for line in cookies.iter() {
            easy.cookie_list(std::str::from_utf8(line).map_err(|_| "invalid cookie")?)?;
        }
    }

    let mut headers = List::new();
    if route.relay.is_some() {
        headers.append(&format!(
            "X-Requested-With: SubConverter-Extended {}",
            crate::VERSION
        ))?;
    }
    headers.append("Content-Type: application/json;charset=utf-8")?;
    if forward {
        for (name, value) in &request.headers {
            headers.append(&format!("{name}: {value}"))?;
        }
    }
    easy.http_headers(headers)?;
    Ok(easy)
}

// Pin all validated DNS answers before the socket is opened. CURLOPT_RESOLVE
// is keyed by the exact serialized host and port, including any trailing dot.
// HTTP/SOCKS remote DNS and relay peers identify the configured proxy instead.
fn pin(easy: &mut Easy, url: &Url, ips: &[IpAddr]) -> Transfer<()> {
    if let Some(Host::Domain(host)) = url.host() {
        if ips.is_empty() {
            return Err("unresolved host".into());
        }
        let values = ips
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(_) => ip.to_string(),
                IpAddr::V6(_) => format!("[{ip}]"),
            })
            .collect::<Vec<_>>()
            .join(",");
        let port = url.port_or_known_default().ok_or("invalid port")?;
        let mut list = List::new();
        list.append(&format!("{host}:{port}:{values}"))?;
        easy.resolve(list)?;
    }
    Ok(())
}

fn perform(easy: &mut Easy, flight: &Flight, left: usize) -> Transfer<Fetched> {
    // curl truncates to whole milliseconds and treats zero as unlimited.
    // Round up so the precise request deadline wins over a download error.
    let remaining = flight
        .remaining()?
        .saturating_add(Duration::from_nanos(999_999));
    easy.timeout(remaining)?;
    easy.connect_timeout(remaining.min(Duration::from_secs(10)))?;
    if left <= i64::MAX as usize && left > 0 {
        easy.max_filesize(left as u64)?;
    }
    easy.progress(true)?;
    let mut response = Fetched::default();
    let mut transfer = easy.transfer();
    transfer
        .progress_function(|_, downloaded, _, _| downloaded <= left as f64 && flight.active())?;
    transfer.write_function(|chunk| {
        if chunk.len() > left.saturating_sub(response.bytes.len())
            || flight
                .reserve(response.bytes.len().saturating_add(chunk.len()))
                .is_err()
            || response.bytes.try_reserve(chunk.len()).is_err()
        {
            return Ok(0);
        }
        response.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    })?;
    transfer.header_function(|line| {
        if line.starts_with(b"HTTP/") {
            response.userinfo.clear();
        } else if let Ok(line) = std::str::from_utf8(line)
            && let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("subscription-userinfo")
        {
            response.userinfo = value.trim().to_string();
        }
        true
    })?;
    transfer.perform()?;
    drop(transfer);
    Ok(response)
}

fn attempt(
    req: &Request,
    flight: &Flight,
    initial: &Url,
    first_ips: &[IpAddr],
) -> Transfer<Fetched> {
    let route = req.proxy.route(initial, req.restricted)?;
    let mut wire = route.wire(initial)?;
    let mut logical = initial.clone();
    let mut forward = initial.origin() == req.original.origin();
    let mut cookies = None;
    let mut left = req.max;
    for hop in 0..=20 {
        flight.remaining()?;
        let relayed = route.upstream(&wire)?.is_some();
        let remote_dns = route.remote_dns(relayed);
        let ips = if hop == 0 {
            first_ips.to_vec()
        } else {
            policy::inspect(&logical, req.restricted, remote_dns)?
        };
        let mut easy = handle(req, &route, &wire, forward, cookies.as_ref())?;
        if req.restricted && !remote_dns {
            pin(&mut easy, &logical, &ips)?;
        }
        let response = perform(&mut easy, flight, left)?;
        if req.restricted && !relayed && route.proxy.is_empty() {
            let peer = easy
                .primary_ip()?
                .and_then(|s| s.parse::<IpAddr>().ok())
                .ok_or("invalid peer")?;
            if !ips
                .iter()
                .any(|addr| addr.to_canonical() == peer.to_canonical())
            {
                return Err("unexpected peer".into());
            }
        }
        match easy.response_code()? {
            200 => return Ok(response),
            300..=399 => (),
            status => return Err(Failure::Status(status)),
        }
        if hop == 20 {
            return Err("redirect limit".into());
        }
        left -= response.bytes.len();
        let mut next = policy::http(easy.redirect_url()?.ok_or("missing redirect")?)?;
        let upstream = route.upstream(&next)?;
        let next_logical = upstream.unwrap_or_else(|| next.clone());
        let same = next.origin() == wire.origin() && next_logical.origin() == logical.origin();
        if same {
            cookies = Some(easy.cookies()?);
        } else {
            cookies = None;
            forward = false;
            next.set_password(None).map_err(|_| "invalid credentials")?;
            next.set_username("").map_err(|_| "invalid credentials")?;
        }
        wire = next;
        logical = next_logical;
    }
    Err("redirect limit".into())
}

fn download(req: &Request, flight: &Flight, initial: &Url, ips: &[IpAddr]) -> Transfer<Fetched> {
    let mut result = attempt(req, flight, initial, ips);
    let delays: &[u64] = if req.adaptive {
        &[200, 500, 1000]
    } else {
        &[200]
    };
    for delay in delays {
        if !matches!(result, Err(Failure::Retryable)) {
            break;
        }
        let jitter = if req.adaptive {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos() as u64
                % (delay / 2)
        } else {
            0
        };
        let delay = Duration::from_millis(delay + jitter);
        if delay >= flight.remaining()? {
            break;
        }
        flight.pause(delay)?;
        result = attempt(req, flight, initial, ips);
    }
    result
}

pub(super) fn inspect(req: &Request, url: &Url) -> Result<Vec<IpAddr>> {
    let route = req.proxy.route(url, req.restricted)?;
    policy::inspect(url, req.restricted, route.remote_dns(route.relay.is_some()))
}

pub(super) fn fetch(req: &Request, flight: &Flight, ips: &[IpAddr]) -> Transfer<Fetched> {
    let failure = match download(req, flight, &req.url, ips) {
        Ok(response) => return Ok(response),
        Err(failure) => failure,
    };
    if matches!(
        failure,
        Failure::Transport | Failure::Retryable | Failure::Status(0 | 429 | 500..)
    ) && let Some(fallback) = source::github_fallback(&req.url)
    {
        flight.remaining()?;
        let ips = inspect(req, &fallback)?;
        match download(req, flight, &fallback, &ips) {
            Ok(response) => return Ok(response),
            Err(blocked @ Failure::Policy(_)) => return Err(blocked),
            Err(_) => (),
        }
    }
    flight.remaining()?;
    Err(failure)
}
