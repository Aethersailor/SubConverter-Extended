use std::collections::BTreeMap;
use std::path::Path;

use crate::structured;
use crate::{ConfigError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Ini,
    Toml,
    Yaml,
}

#[derive(PartialEq, Eq)]
enum IniMode {
    Preference,
    External,
    Generator,
}

/// A key in the normalized INI vocabulary. Repeated keys retain their order.
#[derive(Clone)]
pub struct Entry {
    pub section: String,
    pub key: String,
    pub value: String,
    pub line: Option<usize>,
}

#[derive(Clone)]
pub struct Document {
    pub format: Format,
    pub group_options: BTreeMap<String, BTreeMap<String, String>>,
    pub entries: Vec<Entry>,
    pub(crate) sections: Vec<String>,
}

impl Document {
    #[cfg(all(feature = "openwrt", target_os = "linux", target_env = "musl"))]
    pub fn parse_preference_ini(text: &str) -> Result<Self> {
        Self::ini(text.trim_start_matches('\u{feff}'), IniMode::Preference)
    }

    pub fn parse_preference(path: impl AsRef<Path>, text: &str) -> Result<Self> {
        let extension = path
            .as_ref()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let text = text.trim_start_matches('\u{feff}');
        if extension == "ini" {
            return Self::ini(text, IniMode::Preference);
        }
        if matches!(extension.as_str(), "yml" | "yaml")
            || (extension != "toml" && text.contains("common:"))
        {
            let table = structured::yaml(text)?;
            return structured::normalize(table, Format::Yaml, false);
        }
        if let Some(table) = structured::toml(text) {
            return structured::normalize(table, Format::Toml, false);
        }
        if extension == "toml" {
            return Err(ConfigError::Invalid("TOML preferences or version"));
        }
        Self::ini(text, IniMode::Preference)
    }

    /// generate.ini and generator profiles require unique nonempty sections.
    pub fn parse_generator(text: &str) -> Result<Self> {
        Self::ini(text.trim_start_matches('\u{feff}'), IniMode::Generator)
    }

    /// The caller renders templates before parsing. Format detection is based
    /// on content. Invalid values in a recognized format cannot fall back.
    pub fn parse_external(text: &str) -> Result<Self> {
        let text = text.trim_start_matches('\u{feff}');
        if let Ok(table) = structured::yaml(text)
            && table.contains_key("custom")
        {
            return structured::normalize(table, Format::Yaml, true);
        }
        if let Some(table) = structured::toml(text) {
            return structured::normalize(table, Format::Toml, true);
        }
        Self::ini(text, IniMode::External)
    }

    pub(crate) fn new(format: Format) -> Self {
        Self {
            group_options: BTreeMap::new(),
            format,
            entries: Vec::new(),
            sections: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, section: &str, key: &str, value: String) {
        self.entries.push(Entry {
            section: section.to_owned(),
            key: key.to_owned(),
            value,
            line: None,
        });
    }

    pub fn has_section(&self, name: &str) -> bool {
        self.sections.iter().any(|section| section == name)
    }

    pub fn section_names(&self) -> impl Iterator<Item = &str> {
        self.sections.iter().map(String::as_str)
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.section == section && e.key == key)
            .map(|e| e.value.as_str())
    }

    pub fn values<'a>(&'a self, section: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.entries
            .iter()
            .filter(move |e| e.section == section && e.key == key)
            .map(|e| e.value.as_str())
    }

    /// The legacy multimap orders numbered INI keys lexically, and preserves
    /// insertion order for identical keys. Structured arrays are already ordered.
    pub(crate) fn list(&self, section: &str, prefix: &str) -> Vec<String> {
        let mut items: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                e.section == section
                    && (e.key == prefix
                        || (self.format == Format::Ini && e.key.starts_with(prefix)))
            })
            .collect();
        if self.format == Format::Ini {
            items.sort_by(|a, b| a.key.cmp(&b.key));
        }
        items.into_iter().map(|e| e.value.clone()).collect()
    }

    pub(crate) fn map(&self, section: &str) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .filter(|e| e.section == section)
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect()
    }

    pub fn string(&self, section: &str, key: &str, default: &str) -> String {
        self.get(section, key).unwrap_or(default).to_owned()
    }

    pub fn boolean(&self, section: &str, key: &str, default: bool) -> Result<bool> {
        let Some(value) = self.get(section, key) else {
            return Ok(default);
        };
        Self::parse_boolean(self.format, value, default)
    }

    fn parse_boolean(format: Format, value: &str, default: bool) -> Result<bool> {
        if format == Format::Ini {
            return Ok(if value.is_empty() {
                default
            } else {
                value == "true"
            });
        }
        match value {
            "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" | "y" | "Y" => {
                Ok(true)
            }
            "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" | "n"
            | "N" => Ok(false),
            _ => Err(ConfigError::Invalid("boolean setting")),
        }
    }

    /// Request switches accept tri-state overrides, but their configured
    /// defaults are ordinary booleans. Bind those once for conversion and
    /// diagnostics. Preserve empty INI entries as unspecified.
    pub(crate) fn bind_switches(&mut self) -> Result<()> {
        for entry in &mut self.entries {
            if is_boolean_switch(&entry.section, &entry.key)
                && !(self.format == Format::Ini && entry.value.is_empty())
            {
                entry.value = Self::parse_boolean(self.format, &entry.value, false)?.to_string();
            }
        }
        Ok(())
    }

    pub fn tribool(&self, section: &str, key: &str) -> Option<bool> {
        match self.get(section, key)? {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            v => v.parse::<i32>().ok().filter(|n| *n > 1).map(|_| true),
        }
    }

    pub(crate) fn number<T: TryFrom<i128>>(
        &self,
        section: &str,
        key: &str,
        default: T,
    ) -> Result<T> {
        let Some(text) = self.get(section, key) else {
            return Ok(default);
        };
        // yaml-cpp uses C integer notation only for numeric bindings. Keep
        // the original text for names, IDs, regular expressions and globals.
        let number = if self.format == Format::Yaml {
            let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
            let (digits, radix) = match digits
                .strip_prefix("0x")
                .or_else(|| digits.strip_prefix("0X"))
            {
                Some(hex) => (hex, 16),
                None if digits.starts_with('0') => (digits, 8),
                None => (digits, 10),
            };
            i128::from_str_radix(digits, radix)
                .ok()
                .filter(|n| *n >= 0 && !digits.starts_with(['+', '-']))
                .map(|n| if text.starts_with('-') { -n } else { n })
        } else {
            text.parse::<i128>().ok()
        };
        // v1 used a signed download limit and converted TOML rule counts
        // to size_t. Their negative values imposed no effective upper bound.
        let unlimited = section == "advanced"
            && (key == "max_allowed_download_size"
                || (self.format == Format::Toml
                    && matches!(key, "max_allowed_rules" | "max_allowed_rulesets")));
        let value = number.map(|n| {
            if unlimited && (i64::MIN as i128..0).contains(&n) {
                0
            } else {
                n
            }
        });
        match value.and_then(|n| T::try_from(n).ok()) {
            Some(n) => Ok(n),
            None if self.format == Format::Ini => Ok(default),
            None => Err(ConfigError::Invalid("numeric setting")),
        }
    }

    fn ini(text: &str, mode: IniMode) -> Result<Self> {
        if text.is_empty() {
            return Err(ConfigError::Invalid("empty INI document"));
        }
        let mut doc = Self::new(Format::Ini);
        let external = mode == IniMode::External;
        let mut section = if external { "custom" } else { "" };
        let mut has_content = false;
        let separator = if text.contains('\n') { '\n' } else { '\r' };
        for (i, raw) in text.split(separator).enumerate() {
            let line = raw.trim_ascii_end();
            if line.is_empty() || is_comment(line) {
                continue;
            }
            has_content |= !is_comment(line.trim_ascii_start());
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if external && doc.sections.is_empty() && name == "custom" {
                    // The first explicit [custom] replaces an isolated preamble.
                    doc.entries.clear();
                } else if mode != IniMode::Preference
                    && doc.has_section(name)
                    && !(external && name == "custom")
                    && doc.entries.iter().any(|e| e.section == name)
                {
                    return Err(ConfigError::InvalidIni(i + 1));
                }
                section = name;
                if !section.is_empty() && (mode != IniMode::Generator || !doc.has_section(name)) {
                    doc.sections.push(name.to_owned());
                }
            } else if let Some((key, value)) = line.split_once('=') {
                if section.is_empty() {
                    return Err(ConfigError::InvalidIni(i + 1));
                }
                doc.entries.push(Entry {
                    section: section.to_owned(),
                    key: key.trim_matches(' ').to_owned(),
                    value: value
                        .trim_start_matches(' ')
                        .replace("\\n", "\n")
                        .replace("\\r", "\r")
                        .replace("\\t", "\t"),
                    line: Some(i + 1),
                });
            }
        }
        if external && !doc.has_section("custom") {
            doc.sections.push("custom".to_owned());
        }
        if mode != IniMode::Generator && doc.sections.is_empty() && has_content {
            return Err(ConfigError::Invalid("INI preferences without a section"));
        }
        Ok(doc)
    }
}

pub(crate) fn is_boolean_switch(section: &str, key: &str) -> bool {
    matches!(
        (section, key),
        ("common", "append_proxy_type" | "enable_filter")
            | (
                "node_pref",
                "sort_flag"
                    | "filter_deprecated_nodes"
                    | "append_sub_userinfo"
                    | "clash_use_new_field_name"
                    | "singbox_add_clash_modes"
            )
            | ("emojis", "enabled" | "add_emoji" | "remove_old_emoji")
            | (
                "remote_subscription",
                "surge_policy_path" | "surfboard_policy_path" | "loon_remote_proxy"
            )
            | ("singbox", "wireguard_endpoint" | "snell_outbound")
            | ("surge_external_proxy", "resolve_hostname")
    )
}

pub(crate) fn is_comment(line: &str) -> bool {
    line.starts_with(';') || line.starts_with('#') || line.starts_with("//")
}
