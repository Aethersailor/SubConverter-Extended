use crate::{
    convert,
    fetch::{self, Kind},
};
use sce_config::{Document, FetchContext, Settings};
use sce_core::Query;
use std::{
    fs,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read(path: &Path) -> Result<Document> {
    Ok(Document::parse_preference(
        "generate.ini",
        &fs::read_to_string(path)?,
    )?)
}

fn arguments(doc: &Document, name: &str) -> Query {
    Query(
        doc.entries
            .iter()
            .filter(|item| item.section == name && item.key != "path" && item.key != "token")
            .map(|item| (item.key.clone(), item.value.clone()))
            .collect(),
    )
}

fn profiles(settings: &Settings, input: &str) -> Result<Query> {
    let mut args = Query::default();
    for (index, path) in input.split('|').enumerate() {
        let doc = settings
            .resolve_local(path, FetchContext::TrustedConfig)
            .ok()
            .and_then(|path| read(&path).ok());
        let Some(doc) = doc.filter(|d| d.has_section("Profile")) else {
            if index == 0 {
                return Err("first generator profile is missing".into());
            }
            continue;
        };
        if index == 0 {
            args = arguments(&doc, "Profile");
            continue;
        }
        if let Some(url) = doc.get("Profile", "url").filter(|s| !s.is_empty()) {
            if let Some((_, v)) = args.0.iter_mut().find(|(k, _)| k == "url") {
                if !v.is_empty() {
                    v.push('|')
                }
                v.push_str(url);
            } else {
                args.0.push(("url".into(), url.into()))
            }
        }
    }
    Ok(args)
}

fn generate(settings: &Settings, doc: &Document, name: &str) -> Result<()> {
    let path = settings.root.join(
        doc.get(name, "path")
            .filter(|s| !s.is_empty())
            .ok_or("missing artifact path")?,
    );
    let deadline = Instant::now() + Duration::from_millis(settings.request_deadline_ms);
    let profile = doc.get(name, "profile");
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("invalid output location")?)?;
    if profile.is_none() && doc.boolean(name, "direct", false)? {
        let address = doc.get(name, "url").ok_or("missing url")?;
        let data = fetch::read(
            settings,
            address,
            Kind::Subscription,
            FetchContext::TrustedConfig,
            deadline,
            None,
        )?;
        if data.bytes.is_empty() {
            return Err("empty artifact".into());
        }
        file.write_all(b"\xef\xbb\xbf")?;
        file.write_all(&data.bytes)?;
    } else {
        let mut args = if let Some(paths) = profile {
            profiles(settings, paths)?
        } else {
            arguments(doc, name)
        };
        args.0.push(("expand".to_owned(), "true".to_owned()));
        let response = convert::subscription(settings, &args, &Default::default(), false, deadline);
        if response.code != 200 {
            return Err("artifact conversion failed".into());
        }
        file.write_all(&response.body)?;
    }
    file.as_file().sync_all()?;
    file.persist(&path)?;
    #[cfg(unix)]
    if fs::File::open(path.parent().unwrap())
        .and_then(|d| d.sync_all())
        .is_err()
    {
        crate::log("ARTIFACT_WRITE_VISIBLE durability=unconfirmed");
    }
    Ok(())
}

pub fn run(settings: &Settings, selection: Option<&str>) -> i32 {
    let path = settings.root.join("generate.ini");
    if fs::metadata(&path).is_err() {
        return -1;
    }
    let Ok(doc) = read(&path) else { return -2 };
    let mut names = Vec::new();
    if let Some(selection) = selection.filter(|s| !s.is_empty()) {
        for name in selection.split(',').map(str::trim) {
            if !doc.has_section(name) {
                return -3;
            }
            names.push(name)
        }
    } else {
        for item in &doc.entries {
            if !names.contains(&item.section.as_str()) {
                names.push(item.section.as_str())
            }
        }
    }
    let mut status = 0;
    for name in names {
        if generate(settings, &doc, name).is_err() {
            crate::log("ARTIFACT_GENERATION_FAILED");
            status = -1
        }
    }
    status
}
