//! Script fetches use the application's route, deadline and transfer ledger.
//! Unlike subscription reads these calls may send bodies and return non-200s.
//! No response caching, coalescing or retries on a side-effecting request.
use super::{Host, Limits};
use curl::easy::{Easy, List};
use rquickjs::{Ctx, Object, Result as JsResult};
use sce_config::Settings;
use std::{collections::BTreeMap, sync::mpsc, time::Duration};
use url::Url;

type Headers = BTreeMap<String, String>;
pub(super) struct Request {
    method: String,
    url: String,
    proxy: Option<String>,
    data: String,
    headers: Headers,
    cookies: String,
}

#[derive(Default)]
pub(super) struct Response {
    status_code: u32,
    headers: Headers,
    data: Vec<u8>,
    cookies: String,
}

pub(super) type Sender = mpsc::SyncSender<(Request, mpsc::SyncSender<Response>)>;

pub(super) fn fetch<'js>(ctx: Ctx<'js>, obj: Object<'js>, tx: &Sender) -> JsResult<Object<'js>> {
    let req = Request {
        method: obj.get("method")?,
        url: obj.get("url")?,
        proxy: obj.get("proxy")?,
        data: obj.get("data")?,
        headers: obj.get("headers")?,
        cookies: obj.get("cookies")?,
    };
    let (reply, rx) = mpsc::sync_channel(0);
    tx.send((req, reply))
        .map_err(|_| rquickjs::Error::Allocation)?;
    let resp = rx.recv().map_err(|_| rquickjs::Error::Allocation)?;
    let result = Object::new(ctx.clone())?;
    result.set("status_code", resp.status_code)?;
    let headers = Object::new(ctx.clone())?;
    let fields = Object::new_proto(ctx, None)?;
    for (name, value) in resp.headers {
        fields.set(name, value)?;
    }
    headers.set("headers", fields)?;
    result.set("headers", headers)?;
    // v1 exposes the HTTP status but only returns a body for exactly 200,
    // including for POST and PATCH. Legacy scripts test data for success.
    let data = if resp.status_code == 200 {
        resp.data.as_slice()
    } else {
        &[]
    };
    result.set("data", String::from_utf8_lossy(data).as_ref())?;
    result.set("cookies", resp.cookies)?;
    Ok(result)
}

pub(super) fn perform(s: &Settings, host: Host, limits: &Limits, req: Request) -> Response {
    if limits.check().is_err() || req.data.len() > limits.max_transfer {
        return Response::default();
    }
    if !matches!(req.method.as_str(), "GET" | "POST" | "PATCH" | "HEAD") {
        return Response {
            status_code: 200,
            ..Response::default()
        };
    }
    if req.url.starts_with("data:") {
        return (host.load)(s, &req.url, limits.deadline)
            .ok()
            .filter(|text| text.len() <= limits.max_transfer)
            .map(|text| Response {
                status_code: 200,
                data: text.into_bytes(),
                ..Response::default()
            })
            .unwrap_or_default();
    }
    download(s, host, limits, req).unwrap_or_default()
}

fn download(
    s: &Settings,
    host: Host,
    limits: &Limits,
    req: Request,
) -> Result<Response, Box<dyn std::error::Error>> {
    let mut slot = sce_runtime::fetch()?;
    let (wire, proxy, no_proxy) = (host.route)(s, &req.url, req.proxy.as_deref())?;
    let mut url = Url::parse(&wire)?;
    let mut forward = true;
    let mut method = match req.method.as_str() {
        "GET" if !req.data.is_empty() => "POST",
        m => m,
    };
    let mut remaining = limits.max_transfer;
    let mut cookies = req.cookies;
    for _ in 0..=20 {
        if !matches!(url.scheme(), "http" | "https") || limits.check().is_err() {
            return Err("invalid or expired URL".into());
        }
        let mut easy = Easy::new();
        easy.url(url.as_str())?;
        easy.signal(false)?;
        easy.follow_location(false)?;
        easy.proxy(&proxy)?;
        easy.noproxy(&no_proxy)?;
        easy.ssl_verify_peer(!s.allow_insecure_tls)?;
        easy.ssl_verify_host(!s.allow_insecure_tls)?;
        #[cfg(windows)]
        {
            let mut opts = curl::easy::SslOpt::new();
            opts.native_ca(true);
            easy.ssl_options(&opts)?;
            easy.proxy_ssl_options(&opts)?;
        }
        easy.accept_encoding("")?;
        easy.cookie_file("")?;
        let mut headers = List::new();
        headers.append("Content-Type: application/json;charset=utf-8")?;
        if forward {
            for line in cookies.lines() {
                easy.cookie_list(line)?;
            }
            for (name, value) in &req.headers {
                if name.contains(':')
                    || name.chars().any(char::is_control)
                    || value.chars().any(char::is_control)
                {
                    return Err("invalid script header".into());
                }
                headers.append(&format!("{name}: {value}"))?;
            }
        }
        easy.http_headers(headers)?;
        match method {
            "HEAD" => easy.nobody(true)?,
            "PATCH" | "POST" => {
                easy.post_fields_copy(req.data.as_bytes())?;
                if method == "PATCH" {
                    easy.custom_request("PATCH")?;
                }
            }
            _ => easy.get(true)?,
        }
        let timeout = limits
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        if timeout.as_millis() == 0 {
            return Err("deadline".into());
        }
        easy.timeout(timeout)?;
        easy.connect_timeout(timeout.min(Duration::from_secs(10)))?;
        easy.progress(true)?;
        let mut resp = Response::default();
        let mut header_bytes = 0;
        {
            let mut transfer = easy.transfer();
            transfer.progress_function(|_, _, _, _| limits.check().is_ok())?;
            transfer.header_function(|line| {
                header_bytes += line.len();
                if header_bytes > 64 * 1024 || limits.check().is_err() {
                    return false;
                }
                if line.starts_with(b"HTTP/") {
                    resp.headers.clear();
                } else if let Some((k, v)) = String::from_utf8_lossy(line).split_once(':') {
                    resp.headers.insert(k.to_owned(), v.trim().to_owned());
                }
                true
            })?;
            transfer.write_function(|bytes| {
                let total = resp.data.len().saturating_add(bytes.len());
                if total > remaining
                    || limits.check().is_err()
                    || slot.resize(total).is_err()
                    || resp.data.try_reserve(bytes.len()).is_err()
                {
                    return Ok(0);
                }
                resp.data.extend_from_slice(bytes);
                Ok(bytes.len())
            })?;
            transfer.perform()?;
        }
        resp.status_code = easy.response_code()?;
        for line in easy.cookies()?.iter() {
            resp.cookies.push_str(&String::from_utf8_lossy(line));
            resp.cookies.push_str("\r\n");
        }
        if !matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            return Ok(resp);
        }
        let Some(next) = easy.redirect_url()? else {
            return Ok(resp);
        };
        let next = Url::parse(next)?;
        if method != "HEAD"
            && (resp.status_code == 303
                || (method == "POST" && matches!(resp.status_code, 301 | 302)))
        {
            method = "GET";
        }
        if url.origin() != next.origin() {
            if !matches!(method, "GET" | "HEAD")
                || !next.username().is_empty()
                || next.password().is_some()
            {
                return Err("cross-origin request body or credentials".into());
            }
            forward = false;
        }
        cookies = resp.cookies;
        remaining -= resp.data.len();
        url = next;
    }
    Err("too many redirects".into())
}
