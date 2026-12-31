//! Dedicated subscription downloads. Each thread owns its Multi and all
//! attached easy handles. The wake socket interrupts curl_multi_wait even
//! when the other subscriptions are waiting on distant servers.
use super::{Failure, First, Flight, Request, Transfer, append, handle, limits, userinfo};
use curl::{
    easy::Easy,
    multi::{EasyHandle, Multi, WaitFd},
};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

type Complete = Box<dyn FnOnce(Transfer<Easy>) + Send>;
pub(in crate::fetch) struct Lane {
    tx: mpsc::Sender<(Easy, Complete)>,
    wake: UnixStream,
    thread: thread::JoinHandle<()>,
}

impl Lane {
    fn new() -> io::Result<Self> {
        let (wake, reader) = UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        reader.set_nonblocking(true)?;
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("sce-curl".into())
            .spawn(move || run(rx, reader))?;
        Ok(Self { tx, wake, thread })
    }
}

fn run(rx: mpsc::Receiver<(Easy, Complete)>, mut wake: UnixStream) {
    let mut multi = Multi::new();
    let mut active: HashMap<usize, (EasyHandle, Complete)> = HashMap::new();
    let mut token = 0usize;
    let mut fd = WaitFd::new();
    fd.set_fd(wake.as_raw_fd());
    fd.poll_on_read(true);
    let mut done = Vec::new();
    loop {
        let _ = wake.read(&mut [0; 1024]);
        for (easy, complete) in rx.try_iter() {
            token = token.wrapping_add(1);
            if let Ok(mut h) = multi.add(easy)
                && h.set_token(token).is_ok()
            {
                active.insert(token, (h, complete));
            } else {
                complete(Err(Failure::Transport));
            }
        }
        if multi.perform().is_ok() {
            multi.messages(|message| {
                if let (Ok(id), Some(result)) = (message.token(), message.result()) {
                    done.push((id, result));
                }
            });
            for (id, result) in done.drain(..) {
                if let Some((h, complete)) = active.remove(&id) {
                    let easy = multi.remove(h).map_err(|_| Failure::Transport);
                    complete(easy.and_then(|easy| result.map(|_| easy).map_err(Failure::from)));
                }
            }
            if multi
                .wait(std::slice::from_mut(&mut fd), Duration::from_millis(100))
                .is_ok()
            {
                continue;
            }
        }
        for (_, (_, complete)) in active.drain() {
            complete(Err(Failure::Transport));
        }
        multi = Multi::new();
    }
}

pub(in crate::fetch) fn lane() -> Option<Arc<Lane>> {
    // Do not permanently disable fetching if socketpair or thread creation
    // fails during a burst. Fall back to the ordinary path and retry later.
    type Slot = Mutex<Option<Arc<Lane>>>;
    static LANES: OnceLock<Vec<Slot>> = OnceLock::new();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let lanes = LANES.get_or_init(|| {
        let count = thread::available_parallelism()
            .map_or(1, usize::from)
            .div_ceil(3);
        (0..count).map(|_| Mutex::new(None)).collect()
    });
    let index = NEXT.fetch_add(1, Ordering::Relaxed) % lanes.len();
    let mut slot = lanes[index].lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_none_or(|lane| lane.thread.is_finished()) {
        *slot = Lane::new().ok().map(Arc::new);
    }
    slot.clone()
}

// Share the poller, never authentication, connections, cookie jars or TLS
// sessions. Keep locally pinned domain lookups off the shared DNS cache.
pub(in crate::fetch) fn start(
    lane: &Lane,
    req: Request,
    flight: &Arc<Flight>,
    finish: impl FnOnce(Request, First) + Send + 'static,
) -> Transfer<()> {
    let route = req.proxy.route(&req.url, req.restricted)?;
    let mut easy = handle(&req, &route, &req.url, true, None)?;
    easy.fresh_connect(true)?;
    easy.forbid_reuse(true)?;
    easy.ssl_sessionid_cache(false)?;
    easy.dns_cache_timeout(Duration::from_secs(30))?;
    let left = req.max;
    limits(&mut easy, flight, left)?;
    let progress = flight.clone();
    easy.progress_function(move |_, n, _, _| n <= left as f64 && progress.active())?;
    let output = Arc::new(Mutex::new(super::Fetched::default()));
    let writer = output.clone();
    let charge = flight.clone();
    easy.write_function(move |chunk| {
        let mut data = writer.lock().unwrap_or_else(|e| e.into_inner());
        Ok(append(&mut data.bytes, &charge, left, chunk))
    })?;
    let headers = output.clone();
    easy.header_function(move |line| {
        userinfo(
            &mut headers.lock().unwrap_or_else(|e| e.into_inner()).userinfo,
            line,
        );
        true
    })?;
    lane.tx
        .send((
            easy,
            Box::new(move |result| {
                finish(
                    req,
                    result.map(|easy| {
                        (
                            easy,
                            std::mem::take(&mut *output.lock().unwrap_or_else(|e| e.into_inner())),
                        )
                    }),
                )
            }),
        ))
        .map_err(|_| Failure::Transport)?;
    // A full nonblocking socket already has an outstanding wakeup.
    let _ = (&lane.wake).write(&[1]);
    Ok(())
}
