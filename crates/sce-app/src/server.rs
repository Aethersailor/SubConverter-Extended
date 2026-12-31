use crate::logging::{self, Level};
use crate::{RuntimeState, convert, pages, rules, telemetry};
use http_body_util::{BodyExt, Either, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use sce_config::Settings;
use sce_core::{Query, Target};
use std::{
    convert::Infallible,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::TcpListener,
    sync::watch,
    task::JoinSet,
    time::timeout,
};

// The v1 limit covers the request line, all fields, and the final CRLF.
// The HTTP/1 parser also checks the actual head size after a read completes.
const MAX_REQUEST_HEAD: usize = hyper::http::uri::MAX_LEN;
static SERIAL: AtomicUsize = AtomicUsize::new(0);

type ResponseBody = Either<Full<Bytes>, StaticBody>;

// Only /sub replies can be shared or cached. A file has a single reader.
#[derive(Clone)]
struct StaticBody(Arc<StaticReader>);

struct StaticReader {
    file: tokio::fs::File,
    buffer: Vec<u8>,
    remaining: u64,
    transfer: Arc<telemetry::FileTransfer>,
}

impl Body for StaticBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.is_end_stream() {
            return Poll::Ready(None);
        }
        let reader = Arc::get_mut(&mut self.0)
            .ok_or_else(|| io::Error::other("shared static file response"))?;
        // Bound each read by the size advertised in Content-Length. A file
        // truncated while in flight must terminate the incomplete response.
        reader
            .buffer
            .resize(reader.remaining.min(64 * 1024) as usize, 0);
        let mut buf = ReadBuf::new(&mut reader.buffer);
        ready!(Pin::new(&mut reader.file).poll_read(cx, &mut buf))?;
        let len = buf.filled().len();
        if len == 0 {
            return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
        }
        reader.remaining -= len as u64;
        if reader.remaining == 0 {
            reader.transfer.last_frame();
        }
        reader.buffer.truncate(len);
        Poll::Ready(Some(Ok(Frame::data(
            std::mem::take(&mut reader.buffer).into(),
        ))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.remaining)
    }
}

#[derive(Clone)]
pub struct Reply {
    pub outcome: telemetry::Outcome,
    pub rules: u64,
    pub code: u16,
    pub body: Bytes,
    pub headers: HeaderMap,
    file: Option<StaticBody>,
}
impl Reply {
    pub fn new(code: u16, body: impl Into<Bytes>) -> Self {
        Self {
            code,
            outcome: Default::default(),
            rules: 0,
            body: body.into(),
            headers: HeaderMap::new(),
            file: None,
        }
    }
    pub fn text(code: u16, body: impl Into<Bytes>) -> Self {
        Self::new(code, body).header("content-type", "text/plain;charset=utf-8")
    }
    pub fn file(
        file: std::fs::File,
        size: usize,
        content_type: &str,
        controller: &sce_runtime::Controller,
    ) -> Self {
        let Ok(permit) = controller.retain(size) else {
            return capacity_error(
                "Service temporarily unavailable: retained byte or execution capacity is full.\n服务暂时不可用：保留字节或执行容量已满。\n",
            );
        };
        let mut reply = Self::new(200, "").header("content-type", content_type);
        reply.file = Some(StaticBody(Arc::new(StaticReader {
            file: tokio::fs::File::from_std(file),
            buffer: Vec::new(),
            remaining: size as u64,
            transfer: telemetry::FileTransfer::new(permit),
        })));
        reply
    }
    pub fn header(mut self, name: &'static str, val: &str) -> Self {
        self.set(name, val);
        self
    }
    pub fn set(&mut self, name: &'static str, val: &str) {
        if let Ok(v) = HeaderValue::from_str(val) {
            self.headers.insert(HeaderName::from_static(name), v);
        }
    }
    fn finish(
        mut self,
        head: bool,
        peer: IpAddr,
        health: bool,
        event: RequestEvent,
    ) -> Response<ResponseBody> {
        if self.code >= 400 && !self.headers.contains_key(header::CACHE_CONTROL) {
            self.set("cache-control", "private, no-store");
        }
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let id = format!("{stamp:016x}{serial:016x}");
        self.set("x-request-id", &id);
        let level = if self.code >= 500 {
            Level::Error
        } else {
            Level::Info
        };
        let size = self
            .file
            .as_ref()
            .map_or(self.body.len() as u64, |f| f.0.remaining);
        if event.path == "/sub" && logging::enabled(Level::Debug) {
            logging::response(
                Level::Debug,
                format!(
                    "request_id={id} SUBSCRIPTION_RESULT status={} rule_conversions={}",
                    self.code, self.rules,
                ),
            );
        }
        if event.path == "/sub" && logging::enabled(Level::Verbose) {
            logging::response(
                Level::Verbose,
                format!(
                    "request_id={id} SUBSCRIPTION_ADMISSION admitted={} coalescing_owner={} capacity_error={}",
                    self.outcome.admitted, self.outcome.owner, self.outcome.capacity,
                ),
            );
        }
        if logging::enabled(level) {
            logging::response(
                level,
                format!(
                    "request_id={id} HTTP_RESPONSE_PREPARED method={} path={} status={} duration_ms={} response_bytes={} response_bytes_known=true",
                    event.method,
                    event.path,
                    self.code,
                    event.start.elapsed().as_millis(),
                    if head { 0 } else { size }
                ),
            );
        }
        self.set("access-control-allow-origin", "*");
        self.set("access-control-expose-headers", "X-Request-ID");
        self.set(
            "server",
            &format!(
                "SubConverter-Extended/{} cURL/{}",
                crate::VERSION,
                curl::Version::get().version()
            ),
        );
        if !health {
            self.set("x-client-ip", &peer.to_string());
        }
        // A static HEAD response supplies its length from file metadata.
        if !head || !self.headers.contains_key(header::CONTENT_LENGTH) {
            self.headers.insert(header::CONTENT_LENGTH, size.into());
        }
        let mut res = Response::new(match self.file {
            Some(file) if !head => Either::Right(file),
            _ => Either::Left(Full::new(if head { Bytes::new() } else { self.body })),
        });
        *res.status_mut() =
            StatusCode::from_u16(self.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        *res.headers_mut() = self.headers;
        res
    }
}
pub fn header<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

struct App {
    responses: crate::shared::Responses,
    statistics: Option<sce_statistics::Statistics>,
    auth: crate::dashboard::Limiter,
    settings: Mutex<Arc<Settings>>,
    cfw: bool,
    controller: sce_runtime::Controller,
    deadline: Duration,
    queue_allowance: Duration,
}

impl App {
    fn snapshot(&self) -> Arc<Settings> {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn route(
        &self,
        method: Method,
        path: String,
        query: Query,
        headers: HeaderMap,
        peer: IpAddr,
        execution: convert::Execution,
    ) -> Reply {
        let deadline = execution.deadline;
        let mut s = self.snapshot();
        if headers.contains_key("subconverter-request") {
            return Reply::new(
                500,
                "Internal error: loop request detected.\n内部错误：检测到循环请求。\n",
            )
            .header("content-type", "text/plain");
        }
        if method == Method::OPTIONS {
            let allowed = match path.as_str() {
                "/sub" => "GET,HEAD",
                "/getruleset"
                | "/version"
                | "/healthz"
                | "/inspect"
                | "/robots.txt"
                | "/version/favicon-light.svg"
                | "/version/favicon-dark.svg" => "GET",
                "/dashboard" | "/dashboard/data" if s.statistics_enabled => "GET",
                _ => return Reply::new(404, ""),
            };
            return Reply::new(200, "")
                .header("access-control-allow-methods", allowed)
                .header("access-control-allow-headers", "Content-Type,Authorization");
        }
        if !matches!(method, Method::HEAD | Method::GET) {
            return Reply::new(404, "");
        }
        let head = method == Method::HEAD;
        match path.as_str() {
            "/sub" => {
                let age = match convert::age_request(&query, &headers) {
                    Ok(recipient) => recipient,
                    Err(reply) => return reply,
                };
                if self.cfw
                    && s.reload_conf_on_request
                    && Target::resolve(&query, header(&headers, "user-agent")).is_some()
                {
                    // Imports can yield the compute permit. Publish under the
                    // lock only if no other request has replaced our snapshot.
                    let candidate = s.reload_with(crate::fetch::preference_import);
                    let mut current = self.settings.lock().unwrap_or_else(|e| e.into_inner());
                    if Arc::ptr_eq(&current, &s)
                        && let Ok(next) = candidate
                        && sce_script::Schedule::validate(&next.tasks)
                        && !sce_runtime::cancelled()
                    {
                        rules::on_reload(&current, &next);
                        logging::on_reload(&current, &next);
                        *current = Arc::new(next);
                    } else if Arc::ptr_eq(&current, &s) && !sce_runtime::cancelled() {
                        logging::response(
                            Level::Error,
                            "PREFERENCE_RELOAD_FAILED action=keep-previous".into(),
                        );
                    }
                    s = current.clone();
                }
                let share = !self.cfw && !head && crate::shared::eligible(&s, &query, &headers);
                convert::subscription(&s, &query, &headers, head, execution, age, share)
            }
            "/dashboard" | "/dashboard/data" if s.statistics_enabled => self.auth.handle(
                &s,
                &headers,
                peer,
                self.statistics.as_ref(),
                &path,
                |data| {
                    self.controller.dashboard(data);
                    telemetry::dashboard(data);
                    self.responses.dashboard(data);
                    data["subscription_cache_admission"] = crate::fetch::admission_snapshot(&s);
                },
            ),
            "/getruleset" => rules::get(&s, &query, deadline),
            "/healthz" => Reply::new(200, "ok").header("content-type", "text/plain; charset=utf-8"),
            _ => pages::get(&s, &path, &query, &headers, head, &self.controller),
        }
    }
}

fn time_limit() -> Reply {
    Reply::text(
        504,
        "Gateway timeout: request deadline exceeded.\n网关超时：请求已超过截止时间。\n",
    )
}
fn busy() -> Reply {
    capacity_error("Service temporarily unavailable.\n")
}
fn capacity_error(message: &'static str) -> Reply {
    let mut reply = Reply::new(503, message)
        .header("content-type", "text/plain; charset=utf-8")
        .header("retry-after", "1");
    reply.outcome.capacity = true;
    reply
}
struct Retained {
    body: Bytes,
    _permit: sce_runtime::Permit,
}
impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        self.body.as_ref()
    }
}

struct RequestEvent {
    start: Instant,
    method: &'static str,
    path: &'static str,
}

async fn request(
    app: Arc<App>,
    peer: IpAddr,
    req: Request<Incoming>,
    mut trace: telemetry::Request,
    overloaded: bool,
    queue_allowance: Duration,
) -> Result<Response<ResponseBody>, Infallible> {
    let (parts, body) = req.into_parts();
    let head = parts.method == Method::HEAD;
    let raw = parts.uri.path_and_query().map_or("/", |v| v.as_str());
    let health = (head || parts.method == Method::GET) && raw.split('?').next() == Some("/healthz");
    let limit = app.deadline;
    // Log only known route names. Neither a subscription URL nor an
    // arbitrary client-provided method or path belongs in a service log.
    let event = RequestEvent {
        start: Instant::now(),
        method: match parts.method {
            Method::GET => "GET",
            Method::HEAD => "HEAD",
            Method::OPTIONS => "OPTIONS",
            _ => "<other>",
        },
        path: match parts.uri.path() {
            "/sub" => "/sub",
            "/version" => "/version",
            "/getruleset" => "/getruleset",
            "/healthz" => "/healthz",
            "/dashboard" => "/dashboard",
            "/dashboard/data" => "/dashboard/data",
            _ => "<redacted>",
        },
    };
    let deadline = event.start + limit;
    if overloaded && !(health && body.size_hint().exact() == Some(0)) {
        trace.admit(event.start);
        let reply = capacity_error(
            "Service temporarily unavailable: connection capacity is outside the hard resource envelope.\n服务暂时不可用：连接容量超出硬资源包络。\n",
        );
        trace.send(reply.code, reply.outcome, None);
        let mut response = reply.finish(head, peer, health, event);
        response
            .headers_mut()
            .remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
        response.headers_mut().remove("x-client-ip");
        response.headers_mut().remove(header::SERVER);
        return Ok(response);
    }
    let admission = &mut trace;
    let started = event.start;
    let job = async move {
        let mut body = Limited::new(body, 100 * 1024 * 1024);
        while let Some(frame) = body.frame().await {
            if frame.is_err() {
                return Reply::text(413, "Payload too large.\n");
            }
        }
        if health {
            admission.admit(started);
            return Reply::new(200, "ok").header("content-type", "text/plain; charset=utf-8");
        }
        let request_bytes = raw.len()
            + parts
                .headers
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 32)
                .sum::<usize>();
        let (path, q) = Query::parse(raw);
        let explain = q.explain();
        let tracked = path == "/sub" && parts.method == Method::GET;
        let owner = tracked || path == "/sub" && head;
        let stats_headers = (tracked && app.statistics.is_some()).then(|| parts.headers.clone());
        let worker = app.clone();
        admission.admit(started);
        // Compute the identity while the request is still borrowed. The worker
        // then owns the only copy of the decoded subscription query.
        // GET bodies have already been drained and do not affect conversion.
        // Each subscriber keeps its own HTTP timeout even when sharing work.
        let context = if tracked && !app.cfw {
            crate::shared::prepare(&app.snapshot(), &q, &parts.headers)
        } else {
            None
        };
        // A body-bearing GET may own work for a later bodyless GET. The
        // shared job gets the normal subscription queue budget regardless
        // of arrival order. Each HTTP request keeps its own outer timeout.
        let work_allowance = if context.is_some() {
            app.queue_allowance
        } else {
            queue_allowance
        };
        // Keep ownership of the slot in the worker through Go and native calls,
        // including after an abandoned request stops awaiting this task.
        let operation = async move {
            let queue_deadline = if work_allowance.is_zero() {
                deadline
            } else {
                // Include time waiting for the shared owner to be polled.
                started + work_allowance
            };
            let cancel = sce_runtime::Cancellation::new(queue_deadline);
            let _on_drop = cancel.cancel_on_drop();
            let mut queued = telemetry::QUEUE.start();
            let mut permit = match worker
                .controller
                .admit_request(request_bytes, &cancel, owner)
                .await
            {
                Ok(job) => job,
                Err(sce_runtime::Error::Deadline) => return time_limit(),
                Err(_) => return busy(),
            };
            if owner {
                telemetry::work_admitted(false);
            }
            let default_config = owner
                && !work_allowance.is_zero()
                && !worker.cfw
                && q.get("config").is_empty()
                && !parts.headers.contains_key("subconverter-request");
            #[cfg(target_os = "linux")]
            let mut download = if default_config
                && tracked
                && !parts.headers.contains_key("x-age-public-key")
                && q.yes("list")
            {
                convert::begin_list(
                    &worker.snapshot(),
                    &q,
                    &parts.headers,
                    Instant::now() + limit,
                    &worker.controller,
                )
            } else {
                None
            };
            #[cfg(not(target_os = "linux"))]
            let mut download: Option<Box<convert::Download>> = None;
            let checked = if default_config && download.is_none() {
                convert::DefaultCheck::join(&worker.snapshot())
            } else {
                None
            };
            let mut start_by = queue_deadline;
            let mut remaining = limit;
            let completion = if let Some(download) = &mut download {
                let until = download.deadline();
                let _suspended = permit.suspend_download();
                let paused = queued.as_mut().map(telemetry::Timer::pause);
                if permit.begin_execution(until).is_err()
                    || tokio::time::timeout_at(until.into(), download.pending.ready())
                        .await
                        .is_err()
                {
                    return time_limit();
                }
                // Charge the transfer to execution, then resume the original
                // queue clock while waiting for the post-download CPU stage.
                drop(paused);
                remaining = until.saturating_duration_since(Instant::now());
                start_by += limit - remaining;
                if permit.begin_execution(start_by).is_err() {
                    return time_limit();
                }
                match tokio::time::timeout_at(start_by.into(), permit.resume_download()).await {
                    Ok(slot) => Some(slot),
                    Err(_) => return time_limit(),
                }
            } else {
                None
            };
            // A worker waiting on a slow download can lend a dispatch slot
            // while still occupying an OS thread. Include the executor's own
            // queue and start the conversion clock on that thread.
            let (begin, started) = if work_allowance.is_zero() {
                (None, None)
            } else {
                let (tx, rx) = tokio::sync::oneshot::channel();
                (
                    Some(tx),
                    Some((rx, start_by.min(Instant::now() + remaining))),
                )
            };
            let mut task = tokio::task::spawn_blocking(move || {
                let _completion = completion;
                drop(queued);
                let deadline = if let Some(begin) = begin {
                    let until = Instant::now() + remaining;
                    if permit.begin_execution(until).is_err() || begin.send(until).is_err() {
                        return time_limit();
                    }
                    if let Some(download) = &mut download {
                        download.resume(until);
                    }
                    until
                } else {
                    deadline
                };
                let mut reply = permit.run(|| {
                    telemetry::run(|| {
                        if sce_runtime::cancelled() {
                            return time_limit();
                        }
                        let mut reply = worker.route(
                            parts.method,
                            path,
                            q,
                            parts.headers,
                            peer,
                            convert::Execution {
                                deadline,
                                download,
                                checked,
                            },
                        );
                        if sce_runtime::cancelled() {
                            return time_limit();
                        }
                        if !reply.body.is_empty() {
                            let Ok(lease) = worker.controller.retain(reply.body.len()) else {
                                return busy();
                            };
                            reply.body = Bytes::from_owner(Retained {
                                body: reply.body,
                                _permit: lease,
                            });
                        }
                        reply
                    })
                });
                reply.outcome.admitted = owner;
                reply
            });
            let deadline = if let Some((started, earliest)) = started {
                // Nothing can expire before the earlier of the queue limit
                // and a full execution budget measured from submission. For
                // short jobs poll only the result, avoiding a second wakeup
                // for each worker start. Slow jobs still use the actual start.
                if let Ok(result) = tokio::time::timeout_at(earliest.into(), &mut task).await {
                    return result.unwrap_or_else(|_| Reply::text(500, "Internal error.\n"));
                }
                match tokio::time::timeout_at(start_by.into(), started).await {
                    Ok(Ok(until)) => until,
                    _ => {
                        task.abort();
                        return time_limit();
                    }
                }
            } else {
                deadline
            };
            match tokio::time::timeout_at(deadline.into(), task).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(_)) => Reply::text(500, "Internal error.\n"),
                Err(_) => time_limit(),
            }
        };
        let mut reply = if let Some(context) = context {
            app.responses.subscribe(context, operation).await
        } else {
            operation.await
        };
        if reply.code == 200
            && let (Some(stats), Some(h)) = (&app.statistics, stats_headers)
        {
            stats.record(&h, reply.rules);
        }
        if explain {
            reply.set("cache-control", "private, no-store, max-age=0");
            reply.set("pragma", "no-cache");
        }
        reply
    };
    let reply = timeout(limit + queue_allowance, job)
        .await
        .unwrap_or_else(|_| time_limit());
    let file = reply.file.as_ref().map(|body| body.0.transfer.clone());
    trace.send(reply.code, reply.outcome, file);
    Ok(reply.finish(head, peer, health, event))
}

#[cfg(unix)]
async fn shutdown() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    tokio::select! {result=tokio::signal::ctrl_c()=>return result,_=term.recv()=>{},_=hup.recv()=>{},_=quit.recv()=>{}}
    Ok(())
}
#[cfg(not(unix))]
async fn shutdown() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

async fn listen(settings: &Settings) -> io::Result<TcpListener> {
    let endpoint = (settings.listen_address.as_str(), settings.listen_port);
    if settings.resource_control != "force_max" {
        return TcpListener::bind(endpoint).await;
    }
    // TcpListener::bind uses a small fixed backlog. Let the kernel select
    // its maximum for bursts, retaining DNS fallback and IPv4/IPv6 support.
    let mut last = None;
    for address in tokio::net::lookup_host(endpoint).await? {
        let bind = || {
            let socket = if address.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            #[cfg(unix)]
            socket.set_reuseaddr(true)?;
            socket.bind(address)?;
            socket.listen(i32::MAX as u32)
        };
        match bind() {
            Ok(listener) => return Ok(listener),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)))
}

pub async fn serve(
    settings: Arc<Settings>,
    cfw: bool,
    controller: sce_runtime::Controller,
) -> io::Result<Duration> {
    let _monitor = controller.monitor()?;
    let listener = listen(&settings).await?;
    let _state = RuntimeState::publish(&settings);
    let limit = Duration::from_millis(settings.request_deadline_ms);
    let app = Arc::new(App {
        responses: Default::default(),
        statistics: if std::env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1") {
            None
        } else {
            sce_statistics::Statistics::start(&settings)
        },
        auth: Default::default(),
        settings: Mutex::new(settings.clone()),
        cfw,
        controller,
        deadline: limit,
        queue_allowance: if settings.resource_control == "force_max" {
            Duration::from_secs(300)
        } else {
            Duration::ZERO
        },
    });
    if app.statistics.is_some() {
        telemetry::enable();
    }
    if logging::enabled(Level::Info) {
        logging::write(Level::Info, &app.controller.log_line());
    }
    let (stop_cron, mut cron_shutdown) = watch::channel(false);
    let cron = if std::env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() != Ok("1")
        && (!settings.tasks.is_empty() || cfw)
    {
        let owner = Arc::clone(&app);
        Some(tokio::spawn(async move {
            let mut schedule = sce_script::Schedule::default();
            loop {
                let current = owner.snapshot();
                if !current.tasks.is_empty() {
                    let cancel = sce_runtime::Cancellation::new(schedule.deadline());
                    let _cancel_on_exit = cancel.cancel_on_drop();
                    let admission = tokio::select! {
                        biased;
                        _=cron_shutdown.changed()=>break,
                        job=owner.controller.admit(0,&cancel)=>job,
                    };
                    if let Ok(job) = admission {
                        let mut task = tokio::task::spawn_blocking(move || {
                            job.run(|| {
                                schedule.tick(&current, crate::fetch::SCRIPT_HOST);
                                schedule
                            })
                        });
                        tokio::select! {
                            _=cron_shutdown.changed()=>{cancel.cancel();let _=task.await;break},
                            result=&mut task=>schedule=result.unwrap_or_default(),
                        }
                    }
                } else {
                    schedule = sce_script::Schedule::default()
                }
                tokio::select! {_=cron_shutdown.changed()=>break,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
            }
        }))
    } else {
        None
    };
    let mut tasks = JoinSet::new();
    let static_files =
        !settings.serve_file_root.is_empty() || (cfw && settings.reload_conf_on_request);
    // Allow one extra socket to answer health checks or send a terminal 503.
    // At that point leave later arrivals in the kernel's listen backlog.
    let capacity = app.controller.accepted_connections().unwrap_or(usize::MAX);
    let (drain, stop) = watch::channel(false);
    let signal = shutdown();
    tokio::pin!(signal);
    loop {
        tokio::select! {
            result=&mut signal=>{result?;break}
            Some(_)=tasks.join_next()=>{}
            incoming=listener.accept(), if tasks.len() <= capacity => {
                let (stream,addr)=match incoming {
                    Ok(pair)=>pair,
                    Err(error)=>{
                        if !matches!(error.kind(),io::ErrorKind::ConnectionAborted |io::ErrorKind::Interrupted) {
                            logging::response(Level::Error, "LISTENER_ACCEPT_FAILED action=retry".into());
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        continue;
                    }
                };
                let slot=app.controller.connection().ok();
                let overloaded=slot.is_none();
                let app=app.clone();
                let mut stop=stop.clone();
                tasks.spawn(async move{
                    let _slot=slot;
                    // Hyper's header timer does not bound response writes.
                    // HTTP/1 polls the service on this very connection task.
                    // Share its deadline directly instead of waking ourselves
                    // through a watch channel at each request and response.
                    let initial = tokio::time::Instant::now() + limit;
                    let expiry = Mutex::new(initial);
                    let started = &expiry;
                    let (stream, trace) = telemetry::Socket::new(stream, static_files);
                    let dedicated = !app.queue_allowance.is_zero();
                    let service=service_fn(move |req: Request<Incoming>|{
                        let extra = if req.uri().path() == "/sub"
                            && matches!(*req.method(), Method::GET | Method::HEAD)
                            && req.body().size_hint().exact() == Some(0)
                        {
                            app.queue_allowance
                        } else {
                            Duration::ZERO
                        };
                        let write_limit = limit + Duration::from_millis(250);
                        *started.lock().unwrap_or_else(|e| e.into_inner()) =
                            tokio::time::Instant::now() + write_limit + extra;
                        let response = request(app.clone(),addr.ip(),req,trace(),overloaded,extra);
                        async move {
                            let result = response.await;
                            if !extra.is_zero() {
                                // A slow reader cannot spend the unused queue allowance.
                                *started.lock().unwrap_or_else(|e| e.into_inner()) =
                                    tokio::time::Instant::now() + write_limit;
                            }
                            result
                        }
                    });
                    let conn=http1::Builder::new().title_case_headers(true).timer(TokioTimer::new()).header_read_timeout(limit)
                        .keep_alive(!overloaded)
                        .small_initial_buffers(dedicated)
                        .max_buf_size(MAX_REQUEST_HEAD)
                        .serve_connection(TokioIo::new(stream),service);
                    tokio::pin!(conn);
                    let alarm = tokio::time::sleep_until(initial);
                    tokio::pin!(alarm);
                    let deadline = || *expiry.lock().unwrap_or_else(|e| e.into_inner());
                    let serving = std::future::poll_fn(|cx| {
                        if conn.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                        // Only a new request or a conversion finishing can
                        // change this value. A partial write never extends it.
                        let until = deadline();
                        if until != alarm.deadline() {
                            alarm.as_mut().reset(until);
                        }
                        alarm.as_mut().poll(cx)
                    });
                    tokio::select! {
                        _ = serving => (),
                        _ = stop.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout_at(deadline(), conn).await;
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    let shutdown_ms = std::env::var("SUBCONVERTER_SHUTDOWN_DEADLINE_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(4500)
        .clamp(1000, 60000);
    let grace = Duration::from_millis(shutdown_ms);
    let until = Instant::now() + grace;
    let _ = stop_cron.send(true);
    let _ = drain.send(true);
    let drain = async {
        while tasks.join_next().await.is_some() {}
        if let Some(cron) = cron {
            let _ = cron.await;
        }
        logging::drain().await;
    };
    if timeout(grace, drain).await.is_err() {
        logging::response(Level::Warn, "SHUTDOWN_DEADLINE_EXCEEDED".into());
    }
    Ok(until.saturating_duration_since(Instant::now()))
}
