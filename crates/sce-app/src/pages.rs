use crate::{
    BUILD_ID, VERSION,
    server::{Reply, header},
};
use hyper::HeaderMap;
use sce_config::Settings;
use sce_core::Query;
use std::{fs, io::Read};

const VERSION_PAGE: &str = include_str!("../../../resources/version/index.html");
const INSPECT: &str = include_str!("../../../resources/inspect/index.html");
const DASHBOARD_LINK: &str = include_str!("../../../resources/dashboard/link.html");
const DARK: &str = include_str!("../../../resources/version/favicon-dark.svg");
const LIGHT: &str = include_str!("../../../resources/version/favicon-light.svg");

fn html(text: &str, show_dashboard: bool) -> Reply {
    Reply::new(
        200,
        text.replace("@SCE_VERSION@", VERSION).replace(
            "@DASHBOARD_LINK@",
            if show_dashboard { DASHBOARD_LINK } else { "" },
        ),
    )
    .header("content-type", "text/html; charset=utf-8")
    .header(
        "x-robots-tag",
        "noindex, nofollow, noarchive, nosnippet, noimageindex",
    )
}

fn version(s: &Settings, h: &HeaderMap) -> Reply {
    let mode = header(h, "sec-fetch-mode");
    let dest = header(h, "sec-fetch-dest");
    let mut r = if (mode.eq_ignore_ascii_case("cors") && dest.eq_ignore_ascii_case("empty"))
        || (mode.is_empty() && dest.is_empty() && !header(h, "origin").is_empty())
    {
        let suffix = if BUILD_ID.is_empty() {
            String::new()
        } else {
            format!("-{BUILD_ID}")
        };
        Reply::new(
            200,
            format!("SubConverter-Extended {VERSION}{suffix} backend\n"),
        )
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
    } else {
        let link = if BUILD_ID.is_empty() {
            String::new()
        } else {
            format!(
                r#"<a href="https://github.com/Aethersailor/SubConverter-Extended/commit/{BUILD_ID}" target="_blank" rel="noopener noreferrer">{BUILD_ID}</a>"#
            )
        };
        let date = option_env!("SCE_BUILD_DATE")
            .and_then(|date| date.get(..10))
            .unwrap_or(r#"<span data-lang="en">unknown</span><span data-lang="zh">未知</span>"#);
        html(
            &VERSION_PAGE
                .replace("@COMMIT_LINK@", &link)
                .replace("@BUILD_DATE@", date),
            s.statistics_enabled,
        )
    };
    r.set("vary", "Sec-Fetch-Mode, Sec-Fetch-Dest, Origin");
    r.set(
        "x-robots-tag",
        "noindex, nofollow, noarchive, nosnippet, noimageindex",
    );
    r
}
pub fn get(
    s: &Settings,
    path: &str,
    q: &Query,
    h: &HeaderMap,
    head: bool,
    controller: &sce_runtime::Controller,
) -> Reply {
    match path{
        "/version"=>version(s,h),
        "/inspect"=>html(INSPECT,s.statistics_enabled),
        "/version/favicon-dark.svg"|"/version/favicon-light.svg"=>Reply::new(200,if path.ends_with("dark.svg"){DARK}else{LIGHT}).header("content-type","image/svg+xml; charset=utf-8").header("cache-control","public, max-age=86400"),
        "/robots.txt"=>Reply::new(200,"User-agent: *\nDisallow: /version\nDisallow: /inspect\nDisallow: /dashboard\nDisallow: /v\n").header("content-type","text/plain; charset=utf-8"),
        _=>{
            if !head && let Some(target)=s.aliases.get(path){
                let mut location=target.to_string();
                if !q.0.is_empty(){
                    let at=location.find('#').unwrap_or(location.len());
                    let base=&location[..at];
                    let sep=match base.split_once('?') {
                        None => "?",
                        Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
                        Some(_) => "&",
                    };
                    location.insert_str(at,&format!("{}{}",sep,q.encoded()));
                }
                return Reply::new(302,"").header("location",&location)
            }
            file(s,path,head,controller).unwrap_or_else(||Reply::new(404,""))
        }
    }
}

fn file(
    s: &Settings,
    path: &str,
    head: bool,
    controller: &sce_runtime::Controller,
) -> Option<Reply> {
    if s.serve_file_root.is_empty() {
        return None;
    }
    let root = s.root.join(&s.serve_file_root).canonicalize().ok()?;
    let mut wanted = root.join(path.trim_start_matches('/'));
    if path.ends_with('/') {
        wanted.push("index.html");
    }
    let real = wanted.canonicalize().ok()?;
    if !real.starts_with(root) {
        return Some(Reply::new(403, ""));
    }
    if real.is_dir() {
        return Some(Reply::new(301, "").header("location", &format!("{path}/")));
    }
    if !real.is_file() {
        return None;
    }
    let mut file = fs::File::open(&real).ok()?;
    let size = file.metadata().ok()?.len();
    let content_type = static_content_type(&real);
    if head {
        return Some(
            Reply::new(200, "")
                .header("content-type", content_type)
                .header("content-length", &size.to_string()),
        );
    }
    let Ok(size) = usize::try_from(size) else {
        return Some(Reply::new(503, "").header("retry-after", "1"));
    };
    if size > 64 * 1024 {
        return Some(Reply::file(file, size, content_type, controller));
    }
    let mut data = vec![0; size];
    file.read_exact(&mut data).ok()?;
    Some(Reply::new(200, data).header("content-type", content_type))
}

fn static_content_type(path: &std::path::Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    match ext.to_ascii_lowercase().as_str() {
        "7z" => "application/x-7z-compressed",
        "apng" => "image/apng",
        "atom" => "application/atom+xml",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "css" => "text/css",
        "csv" => "text/csv",
        "gif" => "image/gif",
        "gz" => "application/gzip",
        "htm" | "html" => "text/html",
        "ico" => "image/x-icon",
        "jpeg" | "jpg" => "image/jpeg",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "mp3" => "audio/mp3",
        "mp4" => "video/mp4",
        "mpeg" => "video/mpeg",
        "mpga" => "audio/mpeg",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "rss" => "application/rss+xml",
        "svg" => "image/svg+xml",
        "tar" => "application/x-tar",
        "tif" | "tiff" => "image/tiff",
        "ttf" => "font/ttf",
        "txt" => "text/plain",
        "vtt" => "text/vtt",
        "wasm" => "application/wasm",
        "wav" => "audio/wave",
        "weba" => "audio/webm",
        "webm" => "video/webm",
        "webp" => "image/webp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "xht" | "xhtml" => "application/xhtml+xml",
        "xml" => "application/xml",
        "xslt" => "application/xslt+xml",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}
