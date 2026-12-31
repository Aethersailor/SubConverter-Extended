//! Read typed settings, retaining source ranges instead of reserializing the
//! file. Never commit an edit unless a second parse yields the requested values.
mod layout;

use crate::{INVALID, Result, Values};
use layout::{Layout, Section};
use sce_config::Format;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Text,
    Integer,
    Boolean,
}
use Kind::*;

pub struct Field {
    pub name: &'static str,
    section: &'static str,
    key: &'static str,
    fallback: &'static str,
    pub kind: Kind,
}

const AUTH: &str = "statistics.dashboard_auth";
const STATS: &str = "statistics";

impl Field {
    fn location(&self, format: Format) -> (&'static str, &'static str) {
        if format == Format::Ini && self.section == AUTH {
            (STATS, self.name)
        } else {
            (self.section, self.key)
        }
    }

    fn render(&self, value: &str, format: Format, original: &str) -> Result<String> {
        match self.kind {
            Boolean => Ok((value == "1").to_string()),
            Integer => Ok(value.to_owned()),
            Text if format == Format::Ini => Ok(value.to_owned()),
            Text if original.starts_with('\'') && !value.contains('\'') => Ok(format!("'{value}'")),
            Text => serde_json::to_string(value).map_err(|_| INVALID),
        }
    }
}

const fn field(
    name: &'static str,
    section: &'static str,
    key: &'static str,
    fallback: &'static str,
    kind: Kind,
) -> Field {
    Field {
        name,
        section,
        key,
        fallback,
        kind,
    }
}

// Declaration order is also the insertion order for missing preferences.
#[rustfmt::skip]
pub const FIELDS: &[Field] = &[
    field("listen_address", "server", "listen", "127.0.0.1", Text),
    field("listen_port", "server", "port", "25500", Integer),
    field("security_profile", "security", "profile", "lan", Text),
    field("allow_public_upload", "security", "allow_public_upload", "0", Boolean),
    field("resource_control", "advanced", "resource_control", "compat", Text),
    field("log_level", "advanced", "log_level", "info", Text),
    field("print_debug_info", "advanced", "print_debug_info", "0", Boolean),
    field("default_external_config", "common", "default_external_config", "", Text),
    field("fallback_to_default_external_config", "common", "fallback_to_default_external_config", "0", Boolean),
    field("skip_failed_links", "advanced", "skip_failed_links", "0", Boolean),
    field("managed_config_prefix", "managed_config", "managed_config_prefix", "", Text),
    field("proxy_config", "common", "proxy_config", "", Text),
    field("proxy_ruleset", "common", "proxy_ruleset", "", Text),
    field("proxy_subscription", "common", "proxy_subscription", "", Text),
    field("proxy_bypass", "common", "proxy_bypass", "PRIVATE", Text),
    field("enable_cache", "advanced", "enable_cache", "1", Boolean),
    field("cache_subscription", "advanced", "cache_subscription", "60", Integer),
    field("cache_config", "advanced", "cache_config", "300", Integer),
    field("cache_ruleset", "advanced", "cache_ruleset", "21600", Integer),
    field("serve_cache_on_fetch_fail", "advanced", "serve_cache_on_fetch_fail", "0", Boolean),
    field("request_deadline_ms", "advanced", "request_deadline_ms", "15000", Integer),
    field("max_allowed_download_size", "advanced", "max_allowed_download_size", "1048576", Integer),
    field("max_allowed_rulesets", "advanced", "max_allowed_rulesets", "256", Integer),
    field("async_fetch_ruleset", "advanced", "async_fetch_ruleset", "0", Boolean),
    field("enable_request_coalescing", "advanced", "enable_request_coalescing", "1", Boolean),
    field("statistics_enabled", STATS, "enabled", "0", Boolean),
    field("statistics_flush_interval", STATS, "flush_interval", "5", Integer),
    field("dashboard_auth_enabled", AUTH, "enabled", "0", Boolean),
    field("dashboard_auth_username", AUTH, "username", "", Text),
    field("dashboard_auth_password", AUTH, "password", "", Text),
];

pub struct Document {
    pub values: Values,
    pub debug_forced: bool,
}

impl Document {
    fn from_values(mut values: Values) -> Self {
        for key in ["security_profile", "resource_control", "log_level"] {
            values.insert(key, values[key].trim_ascii().to_ascii_lowercase());
        }
        if !matches!(values["security_profile"].as_str(), "strict" | "public") {
            values.insert("security_profile", "lan".to_owned());
        }
        let debug_forced = values.remove("print_debug_info").is_some_and(|v| v == "1");
        if debug_forced {
            values.insert("log_level", "verbose".to_owned());
        } else if !matches!(
            values["log_level"].as_str(),
            "fatal" | "error" | "warn" | "debug" | "verbose"
        ) {
            values.insert("log_level", "info".to_owned());
        }
        Self {
            values,
            debug_forced,
        }
    }
}

#[derive(Default)]
struct Edits {
    replacements: BTreeMap<usize, (usize, String)>,
    additions: BTreeMap<&'static str, String>,
}

impl Edits {
    fn insert(&mut self, layout: &Layout, section: &'static str, entry: &str) {
        let nl = layout.newline;
        match layout.sections.get(section) {
            None => {
                let indent = if layout.format == Format::Yaml {
                    "  "
                } else {
                    ""
                };
                self.additions
                    .entry(section)
                    .or_default()
                    .push_str(&format!("{nl}{indent}{entry}"));
            }
            Some(Section {
                pos,
                prefix,
                inline,
            }) => {
                let (_, text) = self.replacements.entry(*pos).or_default();
                match inline {
                    None => text.push_str(&format!("{nl}{prefix}{entry}")),
                    Some(empty) => {
                        if *empty && !text.is_empty() {
                            text.push_str(", ");
                        }
                        text.push_str(prefix);
                        text.push_str(entry);
                        if !empty {
                            text.push_str(", ");
                        }
                    }
                }
            }
        }
    }

    fn apply(self, content: &str, layout: &Layout) -> Result<String> {
        let mut result = content.to_owned();
        for (pos, (len, text)) in self.replacements.into_iter().rev() {
            result.get(pos..pos + len).ok_or(INVALID)?;
            result.replace_range(pos..pos + len, &text);
        }
        let nl = layout.newline;
        let final_newline = !self.additions.is_empty() && content.ends_with(nl);
        for (section, entries) in self.additions {
            if !result.ends_with(nl) {
                result.push_str(nl);
            }
            if layout.format == Format::Yaml {
                result.push_str(&format!("{section}:{entries}"));
            } else {
                result.push_str(&format!("[{section}]{entries}"));
            }
        }
        if final_newline {
            result.push_str(nl);
        }
        Ok(result)
    }
}

fn patch(content: &str, layout: &Layout, changes: &Values) -> Result<String> {
    let mut edits = Edits::default();
    let mut auth = Vec::new();
    let format = layout.format;
    let separator = match format {
        Format::Ini => "=",
        Format::Yaml => ": ",
        Format::Toml => " = ",
    };
    for field in FIELDS {
        let Some(value) = changes.get(field.name) else {
            continue;
        };
        if let Some(span) = layout.spans.get(field.name) {
            let range = span.as_ref().ok_or(INVALID)?;
            let original = content.get(range.clone()).ok_or(INVALID)?;
            let mut replacement = field.render(value, format, original)?;
            if format == Format::Yaml && original.is_empty() {
                replacement.insert(0, ' ');
            }
            edits
                .replacements
                .insert(range.start, (range.len(), replacement));
            continue;
        }
        let (path, key) = field.location(format);
        let entry = format!("{key}{separator}{}", field.render(value, format, "")?);
        if path == AUTH && !layout.sections.contains_key(AUTH) {
            if format == Format::Yaml {
                auth.push(entry);
                continue;
            }
            if layout.sections.contains_key(STATS) {
                edits.insert(layout, STATS, &format!("dashboard_auth.{entry}"));
                continue;
            }
        }
        edits.insert(layout, path, &entry);
    }
    if !auth.is_empty() {
        let stats = layout.sections.get(STATS);
        let block = if stats.is_some_and(|s| s.inline.is_some()) {
            format!("dashboard_auth: {{{}}}", auth.join(", "))
        } else {
            let indent = stats.map_or("  ", |s| &s.prefix);
            let prefix = format!("{}{indent}  ", layout.newline);
            format!("dashboard_auth:{prefix}{}", auth.join(&prefix))
        };
        edits.insert(layout, STATS, &block);
    }
    edits.apply(content, layout)
}

pub fn edit<'a>(
    path: &Path,
    text: &'a str,
    mut changes: Values,
) -> Result<(Cow<'a, str>, Document)> {
    let content = text.strip_prefix('\u{feff}').unwrap_or(text);
    let layout = Layout::parse(path, content)?;
    if changes.is_empty() {
        return Ok((Cow::Borrowed(text), layout.document));
    }
    let mut expected = layout.document.values.clone();
    expected.extend(changes.clone());
    let level_changed = changes.contains_key("log_level");
    if level_changed && layout.document.debug_forced {
        changes.insert("print_debug_info", "0".to_owned());
    }
    // INI and YAML load cache options only when enable_cache is present.
    if layout.format != Format::Toml
        && !layout.spans.contains_key("enable_cache")
        && [
            "cache_subscription",
            "cache_config",
            "cache_ruleset",
            "serve_cache_on_fetch_fail",
        ]
        .iter()
        .any(|key| changes.contains_key(key))
    {
        changes
            .entry("enable_cache")
            .or_insert_with(|| "1".to_owned());
    }
    let mut result = patch(content, &layout, &changes)?;
    let verified = Layout::parse(path, &result)?.document;
    if verified.values != expected || (level_changed && verified.debug_forced) {
        return Err(INVALID);
    }
    if content.len() != text.len() {
        result.insert(0, '\u{feff}');
    }
    Ok((Cow::Owned(result), verified))
}
