//! Optional Gist publication. Never retry a write after an ambiguous result.
use crate::convert::Plan;
use curl::easy::{Easy, List};
use sce_config::Document;
use serde_json::{Value, json};
use std::{
    fs,
    sync::Mutex,
    time::{Duration, Instant},
};

static UPLOAD: Mutex<()> = Mutex::new(());
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn destination(p: &Plan) -> String {
    match p.target.name {
        "mixed" => "sub".to_owned(),
        "shadowrocket" if p.q.get("target") == "auto" => "sub".to_owned(),
        "surge" => format!(
            "surge{}{}",
            p.q.get("ver"),
            if p.q.yes("list") { "list" } else { "" }
        ),
        name => name.to_owned(),
    }
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
pub fn publish(p: &Plan, body: &str) -> Result<()> {
    let _lock = UPLOAD.lock().unwrap_or_else(|e| e.into_inner());
    let path = p.settings.root.join("gistconf.ini");
    let resolved = path.canonicalize()?;
    let destination_file = crate::output_file::Destination::capture(&resolved)?;
    let original = fs::read_to_string(&resolved)?;
    let doc = Document::parse_preference(&path, &original)?;
    let token = doc
        .get("common", "token")
        .filter(|s| !s.is_empty() && !s.contains(char::is_control))
        .ok_or("missing token")?;
    let id = doc.get("common", "id").unwrap_or_default();
    let owner = doc.get("common", "username").unwrap_or_default();
    let name = destination(p);
    let file =
        p.q.find("upload_path")
            .filter(|s| !s.is_empty())
            .or_else(|| {
                doc.get("common", "path")
                    .and_then(|_| doc.get(&name, "path"))
            })
            .unwrap_or(&name);
    if file.is_empty()
        || file.eq_ignore_ascii_case("common")
        || file.contains(['[', ']', '\r', '\n', '\0'])
        || file.contains(char::is_control)
        || !component(&name)
        || (!id.is_empty() && !component(id))
    {
        return Err("invalid destination".into());
    }
    let mut base = sce_config::environment("SCE_GIST_API_BASE").unwrap_or_default();
    if base.trim().is_empty() {
        base = "https://api.github.com".to_owned()
    }
    let endpoint = url::Url::parse(&format!(
        "{}/gists{}",
        base.trim().trim_end_matches('/'),
        if id.is_empty() {
            String::new()
        } else {
            format!("/{id}")
        }
    ))?;
    if !matches!(endpoint.scheme(), "http" | "https") {
        return Err("invalid upstream".into());
    }
    let mut req = Easy::new();
    let (wire, proxy, bypass) = crate::fetch::proxy_route(p.settings, endpoint.as_str(), None)?;
    req.url(&wire)?;
    req.useragent("SubConverter-Extended")?;
    req.proxy(&proxy)?;
    req.noproxy(&bypass)?;
    let mut headers = List::new();
    headers.append(&format!("Authorization: token {token}"))?;
    headers.append("Content-Type: application/json")?;
    req.http_headers(headers)?;
    let mut payload = String::new();
    if !id.is_empty() && matches!(p.target.name, "surge" | "surfboard" | "mellow") {
        payload =
            format!("#!MANAGED-CONFIG https://gist.githubusercontent.com/{owner}/{id}/raw/{file}\n")
    }
    payload.push_str(body);
    let data = serde_json::to_vec(
        &json!({"description":"SubConverter-Extended","public":false,"files":{(file):{"content":payload}}}),
    )?;
    req.post_fields_copy(&data)?;
    if !id.is_empty() {
        req.custom_request("PATCH")?
    }
    let remaining = p.deadline.saturating_duration_since(Instant::now());
    if remaining < Duration::from_millis(1) || sce_runtime::cancelled() {
        return Err("upload cancelled".into());
    }
    req.timeout(remaining)?;
    let mut reply = Vec::new();
    {
        let mut transfer = req.transfer();
        transfer.write_function(|block| {
            if reply.len() + block.len() > 1024 * 1024 {
                return Ok(0);
            }
            reply.extend_from_slice(block);
            Ok(block.len())
        })?;
        transfer.perform()?;
    }
    if req.response_code()? != if id.is_empty() { 201 } else { 200 } {
        return Err("upload failed".into());
    }
    let record: Value = serde_json::from_slice(&reply)?;
    let new_id = record["id"].as_str().unwrap_or(id);
    let username = record["owner"]["login"].as_str().unwrap_or(owner);
    if !component(new_id) || !component(username) {
        return Err("invalid upstream state".into());
    }
    // Keep unrelated user sections. Fail closed if edited while the upload ran.
    let mut updated = String::new();
    let mut common = Some(format!(
        "[common]\nid={new_id}\ntoken={token}\nusername={username}\n\n"
    ));
    let mut target = Some(format!(
        "[{file}]\ntype={name}\nurl=https://gist.githubusercontent.com/{username}/{new_id}/raw/{file}\n\n"
    ));
    let mut skip = false;
    let text = original.trim_start_matches('\u{feff}');
    let separator = if text.contains('\n') { '\n' } else { '\r' };
    for raw in text.split_terminator(separator) {
        let line = raw.trim_end_matches('\r');
        if let Some(section) = line
            .trim_ascii_end()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            skip = section == "common" || section == file;
            if skip {
                let replacement = if section == "common" {
                    common.take()
                } else {
                    target.take()
                };
                if let Some(text) = replacement {
                    if !updated.is_empty() && !updated.ends_with("\n\n") {
                        updated.push('\n');
                    }
                    updated.push_str(&text);
                }
            }
        }
        if !skip {
            updated.push_str(line);
            updated.push('\n')
        }
    }
    if let Some(text) = target {
        if !updated.ends_with("\n\n") {
            updated.push('\n');
        }
        updated.push_str(&text);
    }
    if path.canonicalize()? != resolved || fs::read_to_string(&resolved)? != original {
        return Err("local state changed".into());
    }
    destination_file.write(updated.as_bytes(), false)
}
