//! OpenWrt launcher helper. Only the LuCI request/response goes to stdout.
//! In particular, parser errors can contain credentials and entire input lines.
#![forbid(unsafe_code)]

mod editor;
mod storage;
mod validation;

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use validation::{MAX_DOWNLOAD, MAX_RULESETS};

type Result<T> = std::result::Result<T, &'static str>;
type Values = BTreeMap<&'static str, String>;
const INVALID: &str = "invalid_preferences";

enum Action<'a> {
    Read,
    Save(&'a str, String),
    Migrate(&'a str),
}

fn request() -> Result<Value> {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "invalid_request"))
        .collect::<Result<Vec<_>>>()?;
    let (action, file) = match args.as_slice() {
        [cmd, file] if cmd == "read" => (Action::Read, file),
        [cmd, file, revision] if cmd == "save" => {
            // rpcd passes secrets on stdin. Read before acquiring the write lock.
            let mut input = String::new();
            std::io::stdin()
                .read_line(&mut input)
                .map_err(|_| INVALID)?;
            (Action::Save(revision, input), file)
        }
        [cmd, file, input] if cmd == "migrate" => (Action::Migrate(input), file),
        _ => return Err("invalid_request"),
    };
    let path = Path::new(file);
    let source = storage::Source::open(path, !matches!(action, Action::Read))?;
    let mut revision = storage::revision(&source.text);
    if source.missing() {
        revision.insert_str(0, "template-");
    }
    let changes = match &action {
        Action::Read => Values::new(),
        Action::Save(expected, _) if *expected != revision => return Err("preferences_changed"),
        Action::Save(_, input) => validation::changes(input)?,
        Action::Migrate(input) => validation::changes(input)?,
    };
    let (text, mut document) = editor::edit(path, &source.text, changes)?;
    if !matches!(action, Action::Read)
        && !validation::resource(&document.values["resource_control"])
    {
        return Err("invalid_setting");
    }
    if matches!(action, Action::Save(..)) {
        validation::credentials(&document.values)?;
    }
    if matches!(action, Action::Migrate(_)) {
        source.backup()?;
    }

    let mut redacted = Vec::new();
    for (&key, value) in &mut document.values {
        if !value.is_empty() && validation::sensitive(key, value) {
            redacted.push(key);
            value.clear();
        }
    }
    let write = !matches!(action, Action::Read) && (source.missing() || text != source.text);
    if write {
        source.write(&text, !redacted.is_empty())?;
        revision = storage::revision(text.as_bytes());
    }
    Ok(json!({
        "ok": true, "revision": revision, "missing": source.missing() && !write,
        "values": document.values, "debug_forced": document.debug_forced, "redacted": redacted,
        "max_download_bytes": MAX_DOWNLOAD, "max_rulesets": MAX_RULESETS,
    }))
}

fn main() -> ExitCode {
    match request() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(code) => {
            println!("{}", json!({"ok": false, "error_code": code}));
            ExitCode::FAILURE
        }
    }
}
