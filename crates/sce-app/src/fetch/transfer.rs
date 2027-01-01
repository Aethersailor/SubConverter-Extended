use super::{
    Fetched, Request, Result,
    cache::Flight,
    policy::{self, Route},
    source,
};
use curl::easy::{Easy, List};
use std::{
    net::{IpAddr, ToSocketAddrs},
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};
use url::{Host, Url};

#[cfg(target_os = "linux")]
mod multi;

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

// A fresh handle per hop prevents connection, origin DNS, authentication and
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

// libcurl normally starts a resolver thread for each new handle. Only reuse
// answers for the operator's explicit SOCKS5h server, never for a subscription.
fn pin_proxy(easy: &mut Easy, url: &Url) -> Transfer<()> {
    struct Answers {
        host: String,
        expires: Instant,
        ips: Vec<IpAddr>,
    }
    static LAST: RwLock<Option<Answers>> = RwLock::new(None);
    static REFRESH: Mutex<()> = Mutex::new(());
    let host = url.domain().ok_or("invalid proxy host")?;
    if let Some(entry) = LAST
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|entry| entry.host == host && entry.expires > Instant::now())
    {
        return pin(easy, url, &entry.ips);
    }
    // Refresh on just one transfer worker. Other requests and all retries
    // can still resolve independently through libcurl.
    let Ok(_refresh) = REFRESH.try_lock() else {
        return Ok(());
    };
    let Ok(addrs) = (host, url.port().ok_or("invalid proxy port")?).to_socket_addrs() else {
        return Ok(());
    };
    let ips: Vec<_> = addrs.map(|a| a.ip()).collect();
    if ips.is_empty() {
        return Ok(());
    }
    pin(easy, url, &ips)?;
    *LAST.write().unwrap_or_else(|e| e.into_inner()) = Some(Answers {
        host: host.to_owned(),
        expires: Instant::now() + Duration::from_secs(30),
        ips,
    });
    Ok(())
}

fn limits(easy: &mut Easy, flight: &Flight, left: usize) -> Transfer<()> {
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
    Ok(())
}

fn append(body: &mut Vec<u8>, flight: &Flight, left: usize, chunk: &[u8]) -> usize {
    if chunk.len() > left.saturating_sub(body.len())
        || flight
            .reserve(body.len().saturating_add(chunk.len()))
            .is_err()
        || body.try_reserve(chunk.len()).is_err()
    {
        return 0;
    }
    body.extend_from_slice(chunk);
    chunk.len()
}

// libcurl also reports interim responses and trailers. As in v1, only
// the first field in the final response's header block supplies usage.
fn userinfo(mut set: impl FnMut(&str)) -> impl FnMut(&[u8]) -> bool {
    let mut done = false;
    move |line| {
        if line.starts_with(b"HTTP/") {
            done = false;
            set("");
        } else if !done {
            if matches!(line, b"\r\n" | b"\n") {
                done = true;
            } else if let Some((name, value)) =
                line.split_at_checked(b"subscription-userinfo:".len())
                && name.eq_ignore_ascii_case(b"subscription-userinfo:")
            {
                done = true;
                if let Ok(value) = std::str::from_utf8(value) {
                    set(value.trim_ascii());
                }
            }
        }
        true
    }
}

fn perform(easy: &mut Easy, flight: &Flight, left: usize) -> Transfer<Fetched> {
    limits(easy, flight, left)?;
    let mut response = Fetched::default();
    let mut transfer = easy.transfer();
    transfer
        .progress_function(|_, downloaded, _, _| downloaded <= left as f64 && flight.active())?;
    transfer.write_function(|chunk| Ok(append(&mut response.bytes, flight, left, chunk)))?;
    transfer.header_function(userinfo(|value| value.clone_into(&mut response.userinfo)))?;
    transfer.perform()?;
    drop(transfer);
    Ok(response)
}

pub(super) type First = Transfer<(Easy, Fetched)>;
#[cfg(target_os = "linux")]
pub(super) use multi::{lane, start};

fn attempt(
    req: &Request,
    flight: &Flight,
    initial: &Url,
    first_ips: &[IpAddr],
    retry: bool,
    mut first: Option<First>,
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
        let (mut easy, response) = if let Some(exchange) = first.take() {
            exchange?
        } else {
            let mut easy = handle(req, &route, &wire, forward, cookies.as_ref())?;
            if req.restricted && !remote_dns {
                pin(&mut easy, &logical, &ips)?;
            } else if req.dedicated
                && !retry
                && route.no_proxy.is_empty()
                && let Some(proxy) = &req.proxy.remote_socks
            {
                pin_proxy(&mut easy, proxy)?;
            }
            let response = perform(&mut easy, flight, left)?;
            (easy, response)
        };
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

fn download(
    req: &Request,
    flight: &Flight,
    initial: &Url,
    ips: &[IpAddr],
    first: Option<First>,
) -> Transfer<Fetched> {
    let mut result = attempt(req, flight, initial, ips, false, first);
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
        result = attempt(req, flight, initial, ips, true, None);
    }
    result
}

pub(super) fn inspect(req: &Request, url: &Url) -> Result<Vec<IpAddr>> {
    req.proxy.inspect(url, req.restricted)
}

pub(super) fn fetch(
    req: &Request,
    flight: &Flight,
    ips: &[IpAddr],
    first: Option<First>,
) -> Transfer<Fetched> {
    let failure = match download(req, flight, &req.url, ips, first) {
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
        match download(req, flight, &fallback, &ips, None) {
            Ok(response) => return Ok(response),
            Err(blocked @ Failure::Policy(_)) => return Err(blocked),
            Err(_) => (),
        }
    }
    flight.remaining()?;
    Err(failure)
}
