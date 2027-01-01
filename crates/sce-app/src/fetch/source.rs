//! Rewrite only canonical paths *before* the URL library can collapse dot segments.
use url::Url;

fn strip_prefix_ascii<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, tail) = s.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

pub(super) fn cocr(input: &str) -> Option<String> {
    let (scheme, rest) = input.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let (authority, path) = rest.split_once('/')?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?.to_ascii_lowercase();
    let (path, suffix) = path.split_at(path.find(['?', '#']).unwrap_or(path.len()));
    if path.contains(['\\', '%', ':'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return None;
    }

    let file = match host.as_str() {
        "raw.githubusercontent.com" | "github.com" => {
            let path = strip_prefix_ascii(path, "Aethersailor/Custom_OpenClash_Rules/")?;
            let path = if host == "github.com" {
                strip_prefix_ascii(path, "raw/").or_else(|| strip_prefix_ascii(path, "blob/"))?
            } else {
                path
            };
            strip_prefix_ascii(path, "main/")
                .or_else(|| strip_prefix_ascii(path, "refs/heads/main/"))?
        }
        "jsdelivr.net" => jsdelivr_path(path)?,
        host if host.ends_with(".jsdelivr.net") => jsdelivr_path(path)?,
        _ => return None,
    };
    Some(format!(
        "https://git.asailor.org/Custom_OpenClash_Rules/main/{file}{suffix}"
    ))
}

fn jsdelivr_path(path: &str) -> Option<&str> {
    let path = strip_prefix_ascii(path, "gh/Aethersailor/Custom_OpenClash_Rules@")?;
    strip_prefix_ascii(path, "main/").or_else(|| strip_prefix_ascii(path, "refs/heads/main/"))
}

// The generic GitHub retry is separate from COCR. A query, user info or a
// non-default port must never be passed on to a different content host.
pub(super) fn github_fallback(url: &Url) -> Option<Url> {
    if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
        return None;
    }
    let mut parts = url.path_segments()?;
    let owner = parts.next()?;
    let repo = parts.next()?;
    match url.host_str()? {
        "github.com" if matches!(parts.next()?, "blob" | "raw") => (),
        "raw.githubusercontent.com" => (),
        _ => return None,
    }
    let reference = parts.next()?;
    let path = parts.collect::<Vec<_>>().join("/");
    if owner.is_empty() || repo.is_empty() || reference.is_empty() || path.is_empty() {
        return None;
    }
    if reference == "refs"
        && (path.starts_with("heads/") || path.starts_with("tags/"))
        && path.split('/').count() < 3
    {
        return None;
    }
    Url::parse(&format!(
        "{}://cdn.jsdelivr.net/gh/{owner}/{repo}@{reference}/{path}",
        url.scheme()
    ))
    .ok()
}
