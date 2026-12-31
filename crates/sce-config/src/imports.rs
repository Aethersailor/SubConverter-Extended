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
        let target = self.local_path(path.as_ref())?;
        let in_scope = !self.is_public_fetch_restricted(context) && target.starts_with(&self.root);
        if !in_scope && !self.is_trusted_local_path(&target) {
            return Err(ConfigError::OutsideScope);
        }
        if let Some(factory) = self.factory_copy(&target) {
            return Ok(factory);
        }
        if !target.is_file() {
            return Err(ConfigError::Invalid("local file"));
        }
        Ok(target)
    }

    fn local_path(&self, path: &Path) -> Result<PathBuf> {
        let path = self.root.join(path);
        if let Err(err) = path.symlink_metadata()
            && err.kind() == std::io::ErrorKind::NotFound
        {
            let parent = path
                .parent()
                .ok_or(ConfigError::OutsideScope)?
                .canonicalize()?;
            return Ok(parent.join(path.file_name().ok_or(ConfigError::OutsideScope)?));
        }
        Ok(path.canonicalize()?)
    }

    /// A newer factory template can shadow only an unchanged factory copy
    /// from the original installation. Changed, unrecognized and external
    /// user resources keep priority. Never create or replace a file here.
    fn factory_copy(&self, target: &Path) -> Option<PathBuf> {
        use sha2::{Digest, Sha256};
        if std::env::var("SUBCONVERTER_PORTABLE_RUNTIME").as_deref() != Ok("1") {
            return None;
        }
        // v1.16.2 specifies only the data working directory. With an explicit
        // ELF loader current_exe() can identify the loader, under lib*/.
        let root = std::env::current_dir().ok()?.canonicalize().ok()?;
        let executable = std::env::current_exe().ok()?;
        let program = executable
            .ancestors()
            .skip(1)
            .take(4)
            .find(|dir| dir.join("PORTABLE-LAYOUT").is_file())?
            .canonicalize()
            .ok()?;
        if self.root != root.join("base") || root == program || program == root.join("SCE-RUNTIME")
        {
            return None;
        }
        let relative = target.strip_prefix(&self.root).ok()?;
        if !(relative.starts_with("base") || relative.starts_with("snippets")) {
            return None;
        }
        let key = relative.to_str()?.replace('\\', "/");
        let manifest = |path: PathBuf| -> Option<serde_json::Value> {
            let file = File::open(path).ok()?;
            serde_json::from_reader(file.take(1 << 20)).ok()
        };
        let current = manifest(program.join("BASE-RESOURCES.json"))?;
        let replacement = current.get(&key)?.as_str()?;
        let previous = manifest(root.join("BASE-RESOURCES.json"));
        let legacy = previous.is_none();
        let previous = previous.or_else(|| {
            let build = manifest(root.join("BUILD-INFO.json"))?;
            if build["version"] != "v1.16.1"
                || build["revision"] != "cc86ec5413c78220c5fc42ed395f056519cb66cf"
            {
                return None;
            }
            manifest(program.join("BASE-V1.16.1.json"))
        })?;
        if let Some(old) = previous.as_object()?.get(&key) {
            let original = old.as_str()?;
            let meta = target.symlink_metadata().ok()?;
            if original == replacement || !meta.is_file() || meta.len() > 1 << 20 {
                return None;
            }
            let mut data = Vec::new();
            File::open(target)
                .ok()?
                .take((1 << 20) + 1)
                .read_to_end(&mut data)
                .ok()?;
            if legacy {
                data = String::from_utf8(data)
                    .ok()?
                    .replace("\r\n", "\n")
                    .into_bytes();
            }
            if format!("{:x}", Sha256::digest(data)) != original {
                return None;
            }
        } else if !target
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return None;
        }
        let base = program.join("base");
        let path = base.join(relative).canonicalize().ok()?;
        (path.starts_with(base) && path.is_file()).then_some(path)
    }

    pub fn is_trusted_local_path(&self, path: impl AsRef<Path>) -> bool {
        let Ok(target) = self.local_path(path.as_ref()) else {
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
        self.parse_external(&read_file(&path)?, context)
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
        // Enforce transfer size at fetch time, before template rendering.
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
                let lines = expand(vec![item], key, &doc, limit, &mut options, |path| {
                    if let Some(text) = imports.get(path) {
                        return Ok(text.clone());
                    }
                    // The ruleset quota counts expanded ruleset entries below.
                    // Rename, emoji and group imports do not consume it.
                    let text = if is_remote(path) {
                        remote(path, context)?
                    } else {
                        read_file(&self.resolve_local(path, context)?)?
                    };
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
            if !items.iter().any(|s| is_import(s, doc.format)) {
                return Ok(items);
            }
            let mut output = Vec::new();
            let mut read = |path: &str| {
                if is_remote(path) {
                    fetch(&policy, path)
                } else {
                    // The administrator may explicitly reference resources
                    // outside the application root in local preferences.
                    let local = policy.local_path(Path::new(path))?;
                    read_file(&policy.factory_copy(&local).unwrap_or(local))
                }
            };
            // INI and YAML only replace the original list on complete success.
            // TOML imports are independent tables and can fail individually
            // on first startup. A reload always requires a complete snapshot.
            if doc.format != Format::Toml {
                return match expand(items, key, doc, limit, &mut options, read) {
                    Err(_) if self.generation == 1 => {
                        self.warnings.push("preference import failed");
                        Ok(doc.list(section, key))
                    }
                    result => result,
                };
            }
            for item in items {
                // A missing/unreadable import or an unparseable TOML document
                // is optional on startup. Once the requested array is found,
                // its records are bound just like inline entries.
                let expanded = expand(vec![item], key, doc, limit, &mut options, |path| {
                    read(path).map_err(|_| ConfigError::ImportFailed)
                });
                match expanded {
                    Ok(lines) => output.extend(lines),
                    Err(ConfigError::ImportFailed) if self.generation == 1 => {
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
        // Old INI/YAML examples counted the colon as the year. Only replace
        // that exact broken rule in memory. For the old TOML ASCII-only
        // example, let any explicit full-width rule take precedence.
        let mut full_width = false;
        for rule in &mut self.time_rules {
            match structured::split_replacement(rule, '|') {
                Some((r"^到期时间(:|：)(\d+)-(\d+)-(\d+)$", "$1:$2:$3:0:0:0")) => {
                    *rule = r"^到期时间[:：](\d+)-(\d+)-(\d+)$|$1:$2:$3:0:0:0".into();
                }
                Some((r"^到期时间:(\d+)-(\d+)-(\d+)$", "$1:$2:$3:0:0:0"))
                    if doc.format == Format::Toml =>
                {
                    full_width = true;
                }
                _ => {}
            }
        }
        if full_width {
            self.time_rules
                .push(r"^到期时间：(\d+)-(\d+)-(\d+)$|$1:$2:$3:0:0:0".into());
        }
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

fn is_import(item: &str, format: Format) -> bool {
    if format == Format::Toml {
        item.starts_with("!!import:")
    } else {
        item.contains("!!import:")
    }
}

fn read_file(path: &Path) -> Result<String> {
    if !fs::metadata(path)?.is_file() {
        return Err(ConfigError::Invalid("local file"));
    }
    Ok(fs::read_to_string(path)?)
}

fn expand(
    items: Vec<String>,
    key: &str,
    doc: &Document,
    limit: usize,
    options: &mut structured::GroupOptions,
    mut read: impl FnMut(&str) -> Result<String>,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for item in items {
        if !is_import(&item, doc.format) {
            if key == "custom_proxy_group"
                && let Some(inline) = doc.group_options.get(&item)
            {
                options
                    .entry(item.clone())
                    .or_insert_with(|| inline.clone());
            }
            lines.push(item);
            continue;
        }
        // Tagged INI entries historically use the first colon.
        let (_, path) = item.split_once(':').ok_or(ConfigError::ImportFailed)?;
        let content = read(path)?;
        if content.is_empty() {
            return Err(ConfigError::ImportFailed);
        }
        if is_remote(path) {
            check_size(content.len(), limit)?;
        }
        if doc.format == Format::Toml {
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
