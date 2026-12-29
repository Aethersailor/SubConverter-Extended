use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::document::is_comment;
use crate::{
    ConfigError, Document, ExternalConfig, FetchContext, Format, Result, SecurityProfile, Settings,
    structured,
};

impl Settings {
    pub fn is_public_fetch_restricted(&self, context: FetchContext) -> bool {
        context == FetchContext::PublicRequest && self.security_profile != SecurityProfile::Lan
    }

    pub fn is_public_upload_allowed(&self) -> bool {
        match self.security_profile {
            SecurityProfile::Lan => true,
            SecurityProfile::Public => self.allow_public_upload,
            SecurityProfile::Strict => false,
        }
    }

    /// Resolve both sides before comparison. A symlink inside an allowed root
    /// is not a capability to read a different directory.
    pub fn resolve_local(&self, path: impl AsRef<Path>, context: FetchContext) -> Result<PathBuf> {
        let target = self.root.join(path).canonicalize()?;
        let in_scope = !self.is_public_fetch_restricted(context) && target.starts_with(&self.root);
        if !in_scope && !self.is_trusted_local_path(&target) {
            return Err(ConfigError::OutsideScope);
        }
        if !target.is_file() {
            return Err(ConfigError::Invalid("local file"));
        }
        Ok(target)
    }

    pub fn is_trusted_local_path(&self, path: impl AsRef<Path>) -> bool {
        let Ok(target) = self.root.join(path).canonicalize() else {
            return false;
        };
        [
            self.base_path.as_str(),
            self.template_path.as_str(),
            "Custom_OpenClash_Rules",
            "base/Custom_OpenClash_Rules",
        ]
        .into_iter()
        .filter(|root| !root.is_empty())
        .any(|root| {
            self.root
                .join(root)
                .canonicalize()
                .is_ok_and(|root| target.starts_with(root))
        })
    }

    pub fn load_external(
        &self,
        path: impl AsRef<Path>,
        context: FetchContext,
    ) -> Result<ExternalConfig> {
        let path = self.resolve_local(path, context)?;
        self.parse_external(&read_file(&path, self.max_allowed_download_size)?, context)
    }

    pub fn parse_external(&self, content: &str, context: FetchContext) -> Result<ExternalConfig> {
        self.parse_external_with(content, context, |_, _| Err(ConfigError::ImportFailed))
    }

    /// Remote imports are resolved by the application under the caller's
    /// original fetch policy. Local paths never reach that callback.
    pub fn parse_external_with(
        &self,
        content: &str,
        context: FetchContext,
        mut remote: impl FnMut(&str, FetchContext) -> Result<String>,
    ) -> Result<ExternalConfig> {
        let limit = self.max_allowed_download_size;
        check_size(content.len(), limit)?;
        let mut doc = Document::parse_external(content)?;
        let mut options = structured::GroupOptions::new();
        let mut imports = std::collections::HashMap::<String, String>::new();
        let mut load = |key: &str, fallback: &str| {
            let mut items = doc.list("custom", key);
            if items.is_empty() && !fallback.is_empty() {
                items = doc.list("custom", fallback);
            }
            let mut result = Vec::new();
            for item in items {
                let lines = expand(vec![item], key, doc.format, limit, &mut options, |path| {
                    if let Some(text) = imports.get(path) {
                        return Ok(text.clone());
                    }
                    if self.max_allowed_rulesets != 0 && imports.len() >= self.max_allowed_rulesets
                    {
                        return Err(ConfigError::LimitExceeded("external imports"));
                    }
                    let text = if is_remote(path) {
                        remote(path, context)
                    } else {
                        read_file(&self.resolve_local(path, context)?, limit)
                    }?;
                    check_size(text.len(), limit)?;
                    imports.insert(path.to_owned(), text.clone());
                    Ok(text)
                })?;
                if key == "ruleset"
                    && self.max_allowed_rulesets != 0
                    && result.len() + lines.len() > self.max_allowed_rulesets
                {
                    return Err(ConfigError::LimitExceeded("max_allowed_rulesets"));
                }
                result.extend(lines);
            }
            Ok(result)
        };
        let rulesets = load("ruleset", "surge_ruleset")?;
        if self.max_allowed_rulesets != 0 && rulesets.len() > self.max_allowed_rulesets {
            return Err(ConfigError::LimitExceeded("max_allowed_rulesets"));
        }
        Ok(ExternalConfig {
            context,
            rulesets,
            custom_proxy_groups: load("custom_proxy_group", "")?,
            rename: load("rename", "")?,
            emoji: load("emoji", "")?,
            rule_prepend_sources: doc.list("custom", "ruleprepend"),
            rule_append_sources: doc.list("custom", "ruleappend"),
            include_remarks: doc.list("custom", "include_remarks"),
            exclude_remarks: doc.list("custom", "exclude_remarks"),
            enable_rule_generator: doc.boolean("custom", "enable_rule_generator", true)?,
            overwrite_original_rules: doc.boolean("custom", "overwrite_original_rules", false)?,
            add_emoji: doc.tribool("custom", "add_emoji"),
            remove_old_emoji: doc.tribool("custom", "remove_old_emoji"),
            template_vars: doc.map("template"),
            document: {
                doc.group_options.extend(options);
                doc
            },
        })
    }

    pub(crate) fn preference_imports(
        &mut self,
        active_limit: usize,
        mut fetch: impl FnMut(&Settings, &str) -> Result<String>,
    ) -> Result<()> {
        let limit = match (self.max_allowed_download_size, active_limit) {
            (0, old) => old,
            (new, 0) => new,
            (new, old) => new.min(old),
        };
        let mut policy = self.clone();
        policy.max_allowed_download_size = limit;
        let doc = &self.document;
        let mut options = structured::GroupOptions::new();
        let mut load = |section: &str, key: &str| {
            let items = doc.list(section, key);
            if !items.iter().any(|s| s.contains("!!import:")) {
                return Ok(items);
            }
            let mut output = Vec::new();
            for item in items {
                let expanded = expand(vec![item], key, doc.format, limit, &mut options, |path| {
                    if is_remote(path) {
                        fetch(&policy, path)
                    } else {
                        // The administrator may explicitly reference resources
                        // outside the application root in local preferences.
                        read_file(&self.root.join(path), limit)
                    }
                });
                match expanded {
                    Ok(lines) => output.extend(lines),
                    Err(_) if self.generation == 1 => {
                        self.warnings.push("preference import failed")
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(output)
        };
        let rules = rules_section(doc);
        if self.enable_rule_generator || doc.format != Format::Ini {
            let prefix = if doc.format == Format::Ini && doc.list(rules, "ruleset").is_empty() {
                "surge_ruleset"
            } else {
                "ruleset"
            };
            self.rulesets = load(rules, prefix)?;
        }
        let groups = if doc.has_section("proxy_groups") || doc.format != Format::Ini {
            "proxy_groups"
        } else {
            "clash_proxy_group"
        };
        self.custom_proxy_groups = load(groups, "custom_proxy_group")?;
        self.rename = load("node_pref", "rename_node")?;
        self.emoji = load("emojis", "rule")?;
        self.stream_rules = load("userinfo", "stream_rule")?;
        self.time_rules = load("userinfo", "time_rule")?;
        self.tasks = load("tasks", "task")?;
        self.document.group_options.extend(options);
        Ok(())
    }
}

pub(crate) fn rules_section(doc: &Document) -> &'static str {
    if doc.format == Format::Ini && !doc.has_section("rulesets") {
        "ruleset"
    } else {
        "rulesets"
    }
}

fn is_remote(path: &str) -> bool {
    path.split_once(':').is_some_and(|(scheme, _)| {
        matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "data"
        )
    })
}

fn check_size(length: usize, limit: usize) -> Result<()> {
    if limit != 0 && length > limit {
        return Err(ConfigError::LimitExceeded("max_allowed_download_size"));
    }
    Ok(())
}

fn read_file(path: &Path, limit: usize) -> Result<String> {
    if !fs::metadata(path)?.is_file() {
        return Err(ConfigError::Invalid("local file"));
    }
    let mut buffer = String::new();
    let bytes = if limit == 0 {
        u64::MAX
    } else {
        (limit as u64).saturating_add(1)
    };
    File::open(path)?.take(bytes).read_to_string(&mut buffer)?;
    check_size(buffer.len(), limit)?;
    Ok(buffer)
}

fn expand(
    items: Vec<String>,
    key: &str,
    format: Format,
    limit: usize,
    options: &mut structured::GroupOptions,
    mut read: impl FnMut(&str) -> Result<String>,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for item in items {
        if !item.contains("!!import:") {
            lines.push(item);
            continue;
        }
        // Tagged INI entries historically use the first colon.
        let (_, path) = item.split_once(':').ok_or(ConfigError::ImportFailed)?;
        let content = read(path)?;
        if content.is_empty() {
            return Err(ConfigError::ImportFailed);
        }
        check_size(content.len(), limit)?;
        if format == Format::Toml {
            lines.extend(structured::toml_import(&content, key, options)?);
        } else {
            let separator = if content.contains('\n') { '\n' } else { '\r' };
            lines.extend(
                content
                    .split(separator)
                    .map(|s| s.trim_end_matches('\r'))
                    .filter(|s| !s.is_empty() && !is_comment(s))
                    .map(str::to_owned),
            );
        }
    }
    Ok(lines)
}
