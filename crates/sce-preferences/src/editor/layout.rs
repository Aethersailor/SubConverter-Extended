use super::{AUTH, Document, FIELDS, Field, Kind, STATS};
use crate::{INVALID, Result};
use saphyr::{MarkedYaml, ScalarStyle, YamlData, YamlLoader};
use saphyr_parser::{ParseOptions, Parser};
use sce_config::Format;
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::Path;
use toml::de::DeTable;

#[derive(Clone)]
pub(super) struct Section {
    pub pos: usize,
    pub prefix: String,
    // None for a line-based section, Some(is_empty) for a flow/inline table.
    pub inline: Option<bool>,
}

impl Section {
    fn block(pos: usize, prefix: String) -> Self {
        Self {
            pos,
            prefix,
            inline: None,
        }
    }
    fn flow(pos: usize, empty: bool) -> Self {
        Self {
            pos: pos + 1,
            prefix: String::new(),
            inline: Some(empty),
        }
    }
}

pub(super) struct Layout {
    pub document: Document,
    pub format: Format,
    pub newline: &'static str,
    pub sections: BTreeMap<&'static str, Section>,
    // Present with no range means readable, but unsafe to edit in place.
    pub spans: BTreeMap<&'static str, Option<Range<usize>>>,
}

fn line_end(text: &str, start: usize) -> usize {
    text[start..]
        .find(['\r', '\n'])
        .map_or(text.len(), |n| start + n)
}

impl Layout {
    pub fn parse(path: &Path, text: &str) -> Result<Self> {
        let format = match path.extension().and_then(|ext| ext.to_str()) {
            Some("toml") => Format::Toml,
            Some("ini") => Format::Ini,
            Some("yml" | "yaml") => Format::Yaml,
            _ => return Err(INVALID),
        };
        let newline = if text.contains("\r\n") {
            "\r\n"
        } else if !text.contains('\n') && text.contains('\r') {
            "\r"
        } else {
            "\n"
        };
        let mut layout = Self {
            format,
            newline,
            document: Document {
                values: FIELDS
                    .iter()
                    .map(|f| (f.name, f.fallback.to_owned()))
                    .collect(),
                debug_forced: false,
            },
            sections: BTreeMap::new(),
            spans: BTreeMap::new(),
        };
        match format {
            Format::Ini => layout.ini(path, text)?,
            Format::Toml => layout.toml(text)?,
            Format::Yaml => layout.yaml(text)?,
        }
        layout.document = Document::from_values(layout.document.values);
        Ok(layout)
    }

    fn record(&mut self, field: &Field, value: String, span: Option<Range<usize>>) -> Result<()> {
        if self.spans.insert(field.name, span).is_some() {
            return Err(INVALID);
        }
        self.document.values.insert(field.name, value);
        Ok(())
    }

    fn ini(&mut self, _path: &Path, text: &str) -> Result<()> {
        // Format selection already happened in parse(). Keep the service's
        // generic TOML/YAML normalization out of the OpenWrt editor.
        #[cfg(all(feature = "openwrt", target_os = "linux", target_env = "musl"))]
        let doc = sce_config::Document::parse_preference_ini(text).map_err(|_| INVALID)?;
        #[cfg(not(all(feature = "openwrt", target_os = "linux", target_env = "musl")))]
        let doc = sce_config::Document::parse_preference(_path, text).map_err(|_| INVALID)?;
        let delimiter = if text.contains('\n') { '\n' } else { '\r' };
        let mut lines = Vec::new();
        let mut offset = 0;
        let mut has_section = false;
        for raw in text.split(delimiter) {
            let line = raw.trim_ascii_end();
            if let Some(section) = line.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
                has_section = true;
                if let Some(field) = FIELDS
                    .iter()
                    .find(|f| f.section == section && section != AUTH)
                {
                    self.sections.insert(
                        field.section,
                        Section::block(line_end(text, offset), String::new()),
                    );
                }
            }
            lines.push((offset, line));
            offset += raw.len() + 1;
        }
        if !has_section {
            return Err(INVALID);
        }
        for entry in doc.entries {
            let Some(field) = FIELDS
                .iter()
                .find(|f| f.location(Format::Ini) == (entry.section.as_str(), entry.key.as_str()))
            else {
                continue;
            };
            let (start, line) = lines[entry.line.ok_or(INVALID)? - 1];
            let end = start + line.len();
            let raw = line
                .split_once('=')
                .ok_or(INVALID)?
                .1
                .trim_start_matches(' ');
            let mut span = Some(end - raw.len()..end);
            let value = entry.value;
            if field.kind != Kind::Text && (value.contains([';', '#']) || value.contains("//")) {
                span = None;
            }
            let value = match field.kind {
                Kind::Text => value,
                Kind::Boolean if value.is_empty() && field.name != "enable_cache" => {
                    field.fallback.to_owned()
                }
                Kind::Boolean => u8::from(value == "true").to_string(),
                Kind::Integer => {
                    let n = value.trim_ascii();
                    match field.name {
                        "max_allowed_download_size" => {
                            n.parse::<std::ffi::c_long>().ok().map(|v| v.to_string())
                        }
                        "max_allowed_rulesets" => n.parse::<usize>().ok().map(|v| v.to_string()),
                        _ => n.parse::<i32>().ok().map(|v| v.to_string()),
                    }
                    .unwrap_or_else(|| field.fallback.to_owned())
                }
            };
            self.record(field, value, span)?;
        }
        Ok(())
    }

    fn toml(&mut self, text: &str) -> Result<()> {
        let root = DeTable::parse(text).map_err(|_| INVALID)?.into_inner();
        let version = root
            .get("version")
            .and_then(|v| v.get_ref().as_integer())
            .ok_or(INVALID)?;
        if i32::from_str_radix(version.as_str(), version.radix()).map_err(|_| INVALID)? == 0 {
            return Err(INVALID);
        }
        for name in [
            "common",
            "advanced",
            "node_pref",
            "managed_config",
            "surge_external_proxy",
            "emojis",
            "ruleset",
            "template",
            "server",
        ] {
            if !root.get(name).is_some_and(|v| v.get_ref().is_table()) {
                return Err(INVALID);
            }
        }
        for field in FIELDS {
            let mut table = &root;
            for part in field.section.split('.') {
                let Some(node) = table.get(part) else { break };
                table = node.get_ref().as_table().ok_or(INVALID)?;
                if field.section != part && part == STATS {
                    continue;
                }
                let start = node.span().start;
                let section = match text.as_bytes()[start] {
                    b'[' => Section::block(line_end(text, start), String::new()),
                    b'{' => Section::flow(start, table.is_empty()),
                    _ if text[..start]
                        .rsplit(['\r', '\n'])
                        .next()
                        .is_some_and(|v| v.trim_start().starts_with('[')) =>
                    {
                        // An implicit parent (e.g. [statistics.dashboard_auth])
                        // must get a separate header when new keys are added.
                        continue;
                    }
                    _ if field.section == AUTH => {
                        let mut parent = self.sections.get(STATS).ok_or(INVALID)?.clone();
                        parent.prefix.push_str("dashboard_auth.");
                        parent
                    }
                    _ => Section::block(line_end(text, start), format!("{}.", field.section)),
                };
                self.sections.insert(field.section, section);
                let Some(node) = table.get(field.key) else {
                    continue;
                };
                let data = node.get_ref();
                let value = match field.kind {
                    Kind::Text => data.as_str().ok_or(INVALID)?.to_owned(),
                    Kind::Integer => {
                        let n = data.as_integer().ok_or(INVALID)?;
                        i64::from_str_radix(n.as_str(), n.radix())
                            .map_err(|_| INVALID)?
                            .to_string()
                    }
                    Kind::Boolean => u8::from(data.as_bool().ok_or(INVALID)?).to_string(),
                };
                self.record(field, value, Some(node.span()))?;
            }
        }
        Ok(())
    }

    fn yaml(&mut self, text: &str) -> Result<()> {
        let mut loader = YamlLoader::<MarkedYaml<'_>>::default();
        loader.early_parse(false);
        loader.alias_depth_limit(64);
        Parser::new_from_str_with_options(text, ParseOptions::default().max_block_depth(64))
            .load(&mut loader, true)
            .map_err(|_| INVALID)?;
        if loader.error().is_some() {
            return Err(INVALID);
        }
        let documents = loader.into_documents();
        let [root] = documents.as_slice() else {
            return Err(INVALID);
        };
        if member(root, "common")?.is_none() {
            return Err(INVALID);
        }
        // saphyr counts Unicode scalar values, while replace_range uses bytes.
        let offsets: Vec<_> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain([text.len()])
            .collect();
        let offset = |i: usize| offsets.get(i).copied().ok_or(INVALID);
        for field in FIELDS {
            let mut parent = root;
            for part in field.section.split('.') {
                let Some((header, section)) = member(parent, part)? else {
                    break;
                };
                if field.section != part && part == STATS {
                    if null(section) {
                        break;
                    }
                    parent = section;
                    continue;
                }
                let end = line_end(text, offset(header.span.start.index())?);
                if null(section) {
                    self.sections.insert(
                        field.section,
                        Section::block(end, " ".repeat(header.span.start.col() + 2)),
                    );
                    break;
                }
                let YamlData::Mapping(items) = &section.data else {
                    return Err(INVALID);
                };
                let start = offset(section.span.start.index())?;
                let section_layout = match text.as_bytes().get(start) {
                    Some(b'&' | b'!' | b'*') | None => return Err(INVALID),
                    Some(b'{') => Section::flow(start, items.is_empty()),
                    _ => Section::block(end, " ".repeat(section.span.start.col())),
                };
                self.sections.insert(field.section, section_layout);
                let Some((key, node)) = member(section, field.key)? else {
                    break;
                };
                let YamlData::Representation(raw, style, _) = &node.data else {
                    return Err(INVALID);
                };
                let pos = offset(node.span.start.index())?;
                let span = if null(node) && raw.is_empty() {
                    let start = offset(key.span.end.index())?;
                    let colon = start
                        + text[start..line_end(text, start)]
                            .find(':')
                            .ok_or(INVALID)?
                        + 1;
                    Some(colon..colon)
                } else {
                    yaml_span(text, pos, raw, *style)
                };
                let value = if null(node) {
                    if field.name == "enable_cache" {
                        "0"
                    } else {
                        field.fallback
                    }
                    .to_owned()
                } else {
                    match field.kind {
                        Kind::Text => raw.to_string(),
                        Kind::Boolean => match raw.to_ascii_lowercase().as_str() {
                            "true" | "on" | "yes" | "y" => "1".to_owned(),
                            "false" | "off" | "no" | "n" => "0".to_owned(),
                            _ => return Err(INVALID),
                        },
                        Kind::Integer => yaml_integer(raw)?.to_string(),
                    }
                };
                self.record(field, value, span)?;
            }
        }
        Ok(())
    }
}

// A quoted scalar's parser span can include the trailing comment. Restrict
// replacement to the token, leaving spaces, comments and flow separators intact.
fn yaml_span(text: &str, start: usize, scalar: &str, style: ScalarStyle) -> Option<Range<usize>> {
    let line = &text[start..line_end(text, start)];
    let quote = *line.as_bytes().first()?;
    if matches!(quote, b'&' | b'!' | b'*' | b'|' | b'>') {
        return None;
    }
    if style == ScalarStyle::Plain {
        return line
            .starts_with(scalar)
            .then_some(start..start + scalar.len());
    }
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    let bytes = line.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        if (quote == b'"' && bytes[i] == b'\\') || (quote == b'\'' && bytes[i..].starts_with(b"''"))
        {
            i += 2;
        } else if bytes[i] == quote {
            return Some(start..start + i + 1);
        } else {
            i += 1;
        }
    }
    None
}

fn yaml_integer(s: &str) -> Result<i64> {
    let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
    let (digits, base) = if let Some(digits) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        (digits, 16)
    } else if unsigned.starts_with('0') {
        (unsigned, 8)
    } else {
        (unsigned, 10)
    };
    let sign = if s.starts_with('-') { "-" } else { "" };
    i64::from_str_radix(&format!("{sign}{digits}"), base).map_err(|_| INVALID)
}

fn null(node: &MarkedYaml<'_>) -> bool {
    matches!(&node.data, YamlData::Representation(v, ScalarStyle::Plain, None)
        if matches!(v.as_ref(), "" | "~" | "null" | "Null" | "NULL"))
}

type Member<'a, 's> = (&'a MarkedYaml<'s>, &'a MarkedYaml<'s>);

fn member<'a, 's>(node: &'a MarkedYaml<'s>, name: &str) -> Result<Option<Member<'a, 's>>> {
    let YamlData::Mapping(map) = &node.data else {
        return Err(INVALID);
    };
    let mut found = None;
    for (key, value) in map {
        if matches!(&key.data, YamlData::Representation(s, ..) if s == name)
            && found.replace((key, value)).is_some()
        {
            return Err(INVALID);
        }
    }
    Ok(found)
}
