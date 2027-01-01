use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use crate::imports::rules_section;
use crate::validation::{boolean, log_level, provider, validate_dashboard, validate_proxy_bypass};
use crate::{ConfigError, Document, Format, Result, SecurityProfile, Settings, Source};

const EXTERNAL_DEFAULT: &str = "https://gcore.jsdelivr.net/gh/Aethersailor/Custom_OpenClash_Rules@refs/heads/main/cfg/Custom_Clash.ini";
const DOWNLOAD_DEFAULT: usize = 1024 * 1024;

/// Prefer nonempty SCE settings, then accept their v1 equivalents.
/// Paths may contain non-UTF-8 bytes. Unprefixed settings (e.g. PORT) have no alias.
pub fn environment_os(name: &str) -> Option<std::ffi::OsString> {
    env::var_os(name).filter(|v| !v.is_empty()).or_else(|| {
        let suffix = name.strip_prefix("SCE_")?;
        env::var_os(format!("SUBCONVERTER_{suffix}")).filter(|v| !v.is_empty())
    })
}

pub fn environment(name: &str) -> Option<String> {
    environment_os(name)?.into_string().ok()
}

fn env_number(name: &str, fallback: i32) -> i32 {
    environment(name)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(fallback)
}

fn split_list(value: &str) -> Vec<String> {
    trim_list(value.split(','))
}

fn trim_list<'a>(items: impl Iterator<Item = &'a str>) -> Vec<String> {
    items
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn normalize_prefix(value: &str) -> String {
    let mut value = value.trim();
    while value.len() > 1 && value.ends_with('/') && !value.ends_with("://") {
        value = &value[..value.len() - 1];
    }
    value.to_owned()
}

/// Use the same discovery order for the live files and for first-run examples.
/// No existing preference is replaced, even if multiple processes start together.
pub fn prepare_default_preference(dir: impl AsRef<Path>) -> Result<PathBuf> {
    let dir = dir.as_ref();
    let extensions = ["toml", "yml", "ini"];
    for ext in extensions {
        let path = dir.join(format!("pref.{ext}"));
        if path.is_file() {
            return Ok(path);
        }
    }
    for ext in extensions {
        let example = dir.join(format!("pref.example.{ext}"));
        if !example.is_file() {
            continue;
        }
        let path = dir.join(format!("pref.{ext}"));
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        io::copy(&mut File::open(example)?, &mut temp)?;
        temp.as_file().sync_all()?;
        if let Err(err) = temp.persist_noclobber(&path)
            && (err.error.kind() != io::ErrorKind::AlreadyExists || !path.is_file())
        {
            return Err(err.error.into());
        }
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        return Ok(path);
    }
    Ok(dir.join("pref.ini"))
}

impl Settings {
    pub fn discover(dir: impl AsRef<Path>, explicit: Option<&Path>) -> Result<Self> {
        Self::discover_with(dir, explicit, |_, _| Err(ConfigError::ImportFailed))
    }

    pub fn discover_with(
        dir: impl AsRef<Path>,
        explicit: Option<&Path>,
        fetch: impl FnMut(&Settings, &str) -> Result<String>,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        let default = prepare_default_preference(dir);
        match explicit {
            Some(path) => Self::read(&dir.join(path), None, fetch),
            None => Self::read(&default?, None, fetch),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::read(path.as_ref(), None, |_, _| Err(ConfigError::ImportFailed))
    }

    /// Build the next generation in isolation. The application publishes only
    /// a successful result, keeping in-flight readers on the original snapshot.
    pub fn reload(&self) -> Result<Self> {
        self.reload_with(|_, _| Err(ConfigError::ImportFailed))
    }

    pub fn reload_with(
        &self,
        fetch: impl FnMut(&Settings, &str) -> Result<String>,
    ) -> Result<Self> {
        Self::read(&self.pref_path, Some(self), fetch)
    }

    fn read(
        path: &Path,
        previous: Option<&Self>,
        fetch: impl FnMut(&Settings, &str) -> Result<String>,
    ) -> Result<Self> {
        // On Unix the legacy launcher resolved the whole preference path
        // before selecting its working directory, including a final symlink.
        #[cfg(unix)]
        let pref_path = path.canonicalize()?;
        #[cfg(not(unix))]
        let pref_path = std::path::absolute(path)?;
        let root = pref_path
            .parent()
            .ok_or(ConfigError::Invalid("preference path"))?
            .canonicalize()?;
        let mut doc = Document::parse_preference(&pref_path, &fs::read_to_string(&pref_path)?)?;
        doc.bind_switches()?;
        if previous.is_some() && doc.sections.is_empty() {
            return Err(ConfigError::Invalid("empty preferences during reload"));
        }
        let mut warnings = Vec::new();
        let source = |section, key| {
            if doc.get(section, key).is_some() {
                Source::File(doc.format)
            } else {
                Source::Default
            }
        };

        let mut listen_address = doc.string("server", "listen", "127.0.0.1");
        if let Some(address) = environment("SCE_LISTEN_ADDRESS") {
            listen_address = address.trim().to_owned();
            if listen_address.is_empty() {
                return Err(ConfigError::Invalid("SCE_LISTEN_ADDRESS"));
            }
        }
        let port = doc.number("server", "port", 25500)?;
        let port = match environment("SCE_LISTEN_PORT") {
            Some(value) => value
                .trim()
                .parse::<i32>()
                .map_err(|_| ConfigError::Invalid("SCE_LISTEN_PORT"))?,
            None => env_number("PORT", port),
        };
        let listen_port = u16::try_from(port)
            .ok()
            .filter(|n| *n > 0)
            .ok_or(ConfigError::Invalid("listen port"))?;
        let level = if let Some(value) = environment("SCE_LOG_LEVEL") {
            log_level(&value).ok_or(ConfigError::Invalid("SCE_LOG_LEVEL"))?
        } else if doc.boolean("advanced", "print_debug_info", false)? {
            "verbose".to_owned()
        } else {
            log_level(doc.get("advanced", "log_level").unwrap_or("info"))
                .unwrap_or_else(|| "info".to_owned())
        };
        let parse_profile = |value: &str| match value.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(SecurityProfile::Strict),
            "public" => Some(SecurityProfile::Public),
            "lan" => Some(SecurityProfile::Lan),
            _ => None,
        };
        let modern = env::var_os("SCE_SECURITY_PROFILE").filter(|s| !s.is_empty());
        let legacy = environment("SUBCONVERTER_SECURITY_PROFILE");
        let old_profile = legacy.as_deref().and_then(parse_profile);
        let (security_profile, security_profile_source) = if let Some(value) = modern {
            // An invalid override must never turn a protected listener into a LAN listener.
            let profile = match value.to_str().and_then(parse_profile) {
                Some(profile) => profile,
                None => {
                    warnings.push("SECURITY_PROFILE_INVALID_FALLBACK");
                    old_profile.ok_or(ConfigError::Invalid("SCE_SECURITY_PROFILE"))?
                }
            };
            (profile, Source::Environment)
        } else if let Some(profile) = old_profile {
            (profile, Source::Environment)
        } else {
            if legacy.is_some() {
                warnings.push("SECURITY_PROFILE_INVALID_FALLBACK");
            }
            if let Some(value) = doc.get("security", "profile") {
                let profile = parse_profile(value).unwrap_or_else(|| {
                    warnings.push("SECURITY_PROFILE_INVALID_FALLBACK");
                    previous.map_or(SecurityProfile::Lan, |old| old.security_profile)
                });
                (profile, Source::File(doc.format))
            } else if let Some(old) = previous {
                (old.security_profile, Source::ReloadRetained)
            } else {
                (SecurityProfile::Lan, Source::Default)
            }
        };
        let mut allow_public_upload = doc.boolean("security", "allow_public_upload", false)?;
        if let Some(value) = environment("SCE_ALLOW_PUBLIC_UPLOAD") {
            allow_public_upload = boolean(&value).unwrap_or_else(|| {
                warnings.push("SECURITY_UPLOAD_VALUE_INVALID");
                false
            });
        } else if doc.format == Format::Ini
            && doc
                .get("security", "allow_public_upload")
                .is_some_and(|s| !matches!(s, "true" | "false"))
        {
            warnings.push("SECURITY_UPLOAD_VALUE_INVALID");
        }

        let advanced = |key, default| doc.number::<i32>("advanced", key, default);
        let (resource_control, resource_control_source) = match environment("SCE_RESOURCE_CONTROL")
        {
            Some(value) => (value, Source::Environment),
            None => (
                doc.string("advanced", "resource_control", "compat"),
                source("advanced", "resource_control"),
            ),
        };
        let resource_control = resource_control.trim().to_ascii_lowercase();
        if !matches!(
            resource_control.as_str(),
            "compat" | "adaptive" | "force_max"
        ) {
            return Err(ConfigError::Invalid("advanced.resource_control"));
        }
        let force_max_curve_fingerprint = environment("SCE_FORCE_MAX_CURVE_FINGERPRINT")
            .map(|value| value.trim().to_owned())
            .unwrap_or_else(|| doc.string("advanced", "force_max_curve_fingerprint", ""));
        let threads = env_number(
            "SCE_MAX_CONCURRENT_THREADS",
            advanced("max_concurrent_threads", 16)?,
        );
        let deadline = env_number(
            "SCE_REQUEST_DEADLINE_MS",
            advanced("request_deadline_ms", 15000)?,
        );
        let ttl = env_number("SCE_RESPONSE_CACHE_TTL", advanced("response_cache_ttl", 0)?);
        let coalescing_disabled = environment("SCE_DISABLE_COALESCING")
            .and_then(|s| boolean(&s))
            .unwrap_or(false);
        let retry = match environment("SCE_COALESCE_RETRY_ON_5XX") {
            Some(value) => boolean(&value).unwrap_or(false),
            None => doc.boolean("advanced", "coalesce_retry_on_5xx", true)?,
        };
        let cache_enabled = doc.boolean("advanced", "enable_cache", doc.format == Format::Toml)?;
        let cache_ttl = |key, default| {
            if cache_enabled {
                advanced(key, default)
            } else if doc.get("advanced", "enable_cache").is_some() {
                Ok(0)
            } else {
                Ok(default)
            }
        };

        let statistics_enabled = match environment("SCE_STATISTICS_ENABLED") {
            Some(value) => boolean(&value).ok_or(ConfigError::Invalid("SCE_STATISTICS_ENABLED"))?,
            None => doc.boolean("statistics", "enabled", false)?,
        };
        let list = |key: &str, defaults: &str| {
            let items = if doc.format == Format::Ini {
                split_list(doc.get("statistics", key).unwrap_or_default())
            } else {
                doc.list("statistics", key)
            };
            if items.is_empty() {
                split_list(defaults)
            } else {
                items
            }
        };
        let mut header = environment("SCE_DASHBOARD_CLIENT_IP_HEADER")
            .unwrap_or_else(|| doc.string("statistics", "dashboard_auth_client_ip_header", "none"))
            .trim()
            .to_ascii_lowercase();
        if header.is_empty() {
            header = "none".to_owned();
        }
        let cidr_key = if doc.format == Format::Ini {
            "dashboard_auth_trusted_proxy_cidrs"
        } else {
            "dashboard_auth_client_ip_trusted_proxy_cidrs"
        };
        let mut cidrs = environment("SCE_DASHBOARD_TRUSTED_PROXY_CIDRS")
            .map(|s| split_list(&s))
            .unwrap_or_else(|| {
                if doc.format == Format::Ini {
                    list(cidr_key, "")
                } else {
                    trim_list(doc.values("statistics", cidr_key))
                }
            });
        validate_dashboard(&header, &mut cidrs)?;
        if (header == "none") != cidrs.is_empty() {
            warnings.push("incomplete dashboard client IP policy, use socket peer");
        }

        let managed_config_prefix = ["MANAGED_CONFIG_PREFIX", "MANAGED_PREFIX"]
            .into_iter()
            .filter_map(environment)
            .map(|v| normalize_prefix(&v))
            .find(|v| !v.is_empty())
            .unwrap_or_else(|| {
                normalize_prefix(
                    doc.get("managed_config", "managed_config_prefix")
                        .unwrap_or_default(),
                )
            });
        let mut template_vars = if doc.format == Format::Ini {
            let mut vars = doc.map("template");
            vars.remove("template_path");
            vars
        } else {
            doc.map("template.globals")
        };
        template_vars.insert(
            "managed_config_prefix".to_owned(),
            managed_config_prefix.clone(),
        );
        let template_default = if doc.format == Format::Toml {
            "template"
        } else {
            "templates"
        };
        let urls = |key| {
            if doc.format == Format::Ini {
                doc.string("common", key, "")
            } else {
                doc.values("common", key).collect::<Vec<_>>().join("|")
            }
        };
        let proxy_bypass = doc.string("common", "proxy_bypass", "PRIVATE");
        validate_proxy_bypass(&proxy_bypass)?;
        let (proxy_provider_interval, proxy_provider_direct, proxy_provider_health_check_url) =
            provider(&doc)?;
        let rules = rules_section(&doc);
        let enable_rule_generator = doc.boolean(rules, "enabled", doc.format != Format::Ini)?;
        let read_rules = enable_rule_generator || doc.format == Format::Toml;

        // Explicit per-source validation settings remain portable. A
        // dedicated server does not inherit implicit size/count quotas.
        let dedicated = resource_control == "force_max";
        let mut next = Self {
            factory: Default::default(),
            generation: previous.map_or(1, |p| p.generation + 1),
            pref_path,
            root,
            warnings,
            listen_address,
            listen_port,
            serve_file_root: doc.string("server", "serve_file_root", ""),
            aliases: doc.map("aliases"),
            security_profile,
            security_profile_source,
            allow_public_upload,
            allow_insecure_tls: doc.boolean("advanced", "allow_insecure_tls", false)?,
            reload_conf_on_request: doc.boolean("common", "reload_conf_on_request", false)?,
            resource_control,
            resource_control_source,
            force_max_curve_fingerprint,
            log_level: level,
            max_pending_connections: advanced("max_pending_connections", 10)?.max(1) as usize,
            max_concurrent_threads: threads.max(1) as usize,
            request_deadline_ms: deadline.clamp(100, 300000) as u64,
            max_allowed_download_size: doc.number(
                "advanced",
                "max_allowed_download_size",
                if dedicated { 0 } else { DOWNLOAD_DEFAULT },
            )?,
            max_allowed_rulesets: doc.number(
                "advanced",
                "max_allowed_rulesets",
                if dedicated { 0 } else { 256 },
            )?,
            max_allowed_rules: doc.number(
                "advanced",
                "max_allowed_rules",
                if dedicated { 0 } else { 32768 },
            )?,
            enable_request_coalescing: !coalescing_disabled
                && doc.boolean("advanced", "enable_request_coalescing", true)?,
            coalesce_retry_on_5xx: retry,
            response_cache_ttl: ttl.clamp(0, 5) as u64,
            cache_subscription: cache_ttl("cache_subscription", 60)?,
            cache_config: cache_ttl("cache_config", 300)?,
            cache_ruleset: cache_ttl("cache_ruleset", 21600)?,
            serve_cache_on_fetch_fail: cache_enabled
                && doc.boolean("advanced", "serve_cache_on_fetch_fail", false)?,
            statistics_enabled,
            statistics_data_dir: doc.string("statistics", "data_dir", "stats"),
            statistics_flush_interval: doc.number("statistics", "flush_interval", 5)?,
            statistics_geo_provider: doc.string("statistics", "geo_provider", "header"),
            statistics_country_headers: list(
                "country_headers",
                "CF-IPCountry,X-Geo-Country,X-Vercel-IP-Country,CloudFront-Viewer-Country",
            ),
            statistics_china_region_headers: list(
                "china_region_headers",
                "CF-Region-Code,cf-region-code,X-Geo-Subdivision",
            ),
            dashboard_auth_enabled: doc.boolean("statistics", "dashboard_auth_enabled", false)?,
            dashboard_auth_username: doc.string("statistics", "dashboard_auth_username", ""),
            dashboard_auth_password: doc.string("statistics", "dashboard_auth_password", ""),
            dashboard_auth_client_ip_header: header,
            dashboard_auth_trusted_proxy_cidrs: cidrs,
            dashboard_auth_max_failures: doc
                .number("statistics", "dashboard_auth_max_failures", 5)?
                .max(1),
            dashboard_auth_window_seconds: doc
                .number("statistics", "dashboard_auth_window_seconds", 300)?
                .max(1),
            dashboard_auth_lock_seconds: doc
                .number("statistics", "dashboard_auth_lock_seconds", 900)?
                .max(1),
            default_url: urls("default_url"),
            insert_url: urls("insert_url"),
            enable_insert: doc.tribool("common", "enable_insert"),
            prepend_insert_url: doc.boolean("common", "prepend_insert_url", true)?,
            default_external_config: doc
                .get("common", "default_external_config")
                .filter(|s| !s.is_empty())
                .unwrap_or(EXTERNAL_DEFAULT)
                .to_owned(),
            fallback_to_default_external_config: doc.boolean(
                "common",
                "fallback_to_default_external_config",
                false,
            )?,
            base_path: doc.string("common", "base_path", "base"),
            template_path: doc.string("template", "template_path", template_default),
            template_vars,
            managed_config_prefix,
            write_managed_config: doc.boolean("managed_config", "write_managed_config", false)?,
            config_update_interval: doc.number("managed_config", "config_update_interval", 0)?,
            config_update_strict: doc.boolean("managed_config", "config_update_strict", false)?,
            proxy_config: doc.string("common", "proxy_config", ""),
            proxy_ruleset: doc.string("common", "proxy_ruleset", ""),
            proxy_subscription: doc.string("common", "proxy_subscription", ""),
            proxy_bypass,
            proxy_provider_interval,
            proxy_provider_direct,
            proxy_provider_health_check_url,
            skip_failed_links: doc.boolean("advanced", "skip_failed_links", false)?,
            enable_rule_generator,
            overwrite_original_rules: read_rules
                && doc.boolean(rules, "overwrite_original_rules", true)?,
            update_ruleset_on_request: read_rules
                && doc.boolean(rules, "update_ruleset_on_request", false)?,
            include_remarks: doc.list("common", "include_remarks"),
            exclude_remarks: doc.list("common", "exclude_remarks"),
            rulesets: Vec::new(),
            custom_proxy_groups: Vec::new(),
            rename: Vec::new(),
            emoji: Vec::new(),
            stream_rules: Vec::new(),
            time_rules: Vec::new(),
            tasks: Vec::new(),
            document: doc,
        };
        if let Some(old) = previous {
            next.validate_reload(old)?;
        }
        next.preference_imports(
            previous.map_or(if dedicated { 0 } else { DOWNLOAD_DEFAULT }, |p| {
                p.max_allowed_download_size
            }),
            fetch,
        )?;
        Ok(next)
    }

    fn validate_reload(&self, old: &Self) -> Result<()> {
        if self.listen_address != old.listen_address || self.listen_port != old.listen_port {
            return Err(ConfigError::RestartRequired("listener"));
        }
        if self.statistics_enabled != old.statistics_enabled
            || self.statistics_enabled
                && (self.statistics_data_dir != old.statistics_data_dir
                    || self.statistics_flush_interval != old.statistics_flush_interval
                    || self.statistics_geo_provider != old.statistics_geo_provider
                    || self.statistics_country_headers != old.statistics_country_headers
                    || self.statistics_china_region_headers != old.statistics_china_region_headers)
        {
            return Err(ConfigError::RestartRequired("statistics"));
        }
        if self.resource_control != old.resource_control
            || self.force_max_curve_fingerprint != old.force_max_curve_fingerprint
            || self.max_concurrent_threads != old.max_concurrent_threads
            || self.max_pending_connections != old.max_pending_connections
            || self.request_deadline_ms != old.request_deadline_ms
        {
            return Err(ConfigError::RestartRequired("resource capacity"));
        }
        Ok(())
    }

    pub fn rule_base(&self, target: &str) -> &str {
        let default = if target == "stash" {
            "base/stash.yaml"
        } else {
            ""
        };
        self.document
            .get("common", &format!("{target}_rule_base"))
            .unwrap_or(default)
    }
}
