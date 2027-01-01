//! Preference snapshots and rendered external configurations. This crate never
//! changes the process working directory or opens a network connection.
#![forbid(unsafe_code)]

mod document;
mod factory;
mod imports;
mod settings;
mod structured;
mod validation;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::PathBuf;

pub use document::{Document, Entry, Format};
pub use settings::{environment, environment_os, prepare_default_preference};
pub use structured::split_replacement;
pub use validation::validate_proxy_bypass;

type Result<T> = std::result::Result<T, ConfigError>;

/// Errors deliberately contain no source lines, URLs or credential values.
#[derive(Debug)]
pub enum ConfigError {
    Io(io::Error),
    Invalid(&'static str),
    InvalidIni(usize),
    OutsideScope,
    ImportFailed,
    LimitExceeded(&'static str),
    RestartRequired(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Invalid(field) => write!(f, "invalid {field}"),
            Self::InvalidIni(line) => write!(f, "invalid INI at line {line}"),
            Self::OutsideScope => f.write_str("local file outside permitted roots"),
            Self::ImportFailed => f.write_str("configuration import failed"),
            Self::LimitExceeded(limit) => write!(f, "exceeded {limit}"),
            Self::RestartRequired(field) => write!(f, "changes to {field} require a restart"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<io::Error> for ConfigError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchContext {
    TrustedConfig,
    PublicRequest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityProfile {
    Lan,
    Public,
    Strict,
}

impl SecurityProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Public => "public",
            Self::Strict => "strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Default,
    File(Format),
    Environment,
    ReloadRetained,
}

#[derive(Clone)]
pub struct Settings {
    factory: std::sync::Arc<std::sync::OnceLock<Option<factory::Factory>>>,
    pub generation: u64,
    pub pref_path: PathBuf,
    pub root: PathBuf,
    pub document: Document,
    pub warnings: Vec<&'static str>,

    pub listen_address: String,
    pub listen_port: u16,
    pub serve_file_root: String,
    pub aliases: BTreeMap<String, String>,
    pub security_profile: SecurityProfile,
    pub security_profile_source: Source,
    pub allow_public_upload: bool,
    pub allow_insecure_tls: bool,
    pub reload_conf_on_request: bool,
    pub resource_control: String,
    pub resource_control_source: Source,
    pub force_max_curve_fingerprint: String,
    pub log_level: String,
    pub max_pending_connections: usize,
    pub max_concurrent_threads: usize,
    pub request_deadline_ms: u64,
    pub max_allowed_download_size: usize,
    pub max_allowed_rulesets: usize,
    pub max_allowed_rules: usize,
    pub enable_request_coalescing: bool,
    pub coalesce_retry_on_5xx: bool,
    pub response_cache_ttl: u64,
    pub cache_subscription: i32,
    pub cache_config: i32,
    pub cache_ruleset: i32,
    pub serve_cache_on_fetch_fail: bool,

    pub statistics_enabled: bool,
    pub statistics_data_dir: String,
    pub statistics_flush_interval: i32,
    pub statistics_geo_provider: String,
    pub statistics_country_headers: Vec<String>,
    pub statistics_china_region_headers: Vec<String>,
    pub dashboard_auth_enabled: bool,
    pub dashboard_auth_username: String,
    pub dashboard_auth_password: String,
    pub dashboard_auth_client_ip_header: String,
    pub dashboard_auth_trusted_proxy_cidrs: Vec<String>,
    pub dashboard_auth_max_failures: i32,
    pub dashboard_auth_window_seconds: i32,
    pub dashboard_auth_lock_seconds: i32,

    pub default_url: String,
    pub insert_url: String,
    pub enable_insert: Option<bool>,
    pub prepend_insert_url: bool,
    pub default_external_config: String,
    pub fallback_to_default_external_config: bool,
    pub base_path: String,
    pub template_path: String,
    pub template_vars: BTreeMap<String, String>,
    pub managed_config_prefix: String,
    pub write_managed_config: bool,
    pub config_update_interval: i32,
    pub config_update_strict: bool,

    pub proxy_config: String,
    pub proxy_ruleset: String,
    pub proxy_subscription: String,
    pub proxy_bypass: String,
    pub proxy_provider_interval: i32,
    pub proxy_provider_direct: bool,
    pub proxy_provider_health_check_url: String,
    pub skip_failed_links: bool,
    pub enable_rule_generator: bool,
    pub overwrite_original_rules: bool,
    pub update_ruleset_on_request: bool,
    pub rulesets: Vec<String>,
    pub custom_proxy_groups: Vec<String>,
    pub rename: Vec<String>,
    pub emoji: Vec<String>,
    pub include_remarks: Vec<String>,
    pub exclude_remarks: Vec<String>,
    pub stream_rules: Vec<String>,
    pub time_rules: Vec<String>,
    pub tasks: Vec<String>,
}

#[derive(Clone)]
pub struct ExternalConfig {
    pub document: Document,
    pub context: FetchContext,
    pub enable_rule_generator: bool,
    pub overwrite_original_rules: bool,
    pub rulesets: Vec<String>,
    pub custom_proxy_groups: Vec<String>,
    pub rule_prepend_sources: Vec<String>,
    pub rule_append_sources: Vec<String>,
    pub rename: Vec<String>,
    pub emoji: Vec<String>,
    pub add_emoji: Option<bool>,
    pub remove_old_emoji: Option<bool>,
    pub include_remarks: Vec<String>,
    pub exclude_remarks: Vec<String>,
    pub template_vars: BTreeMap<String, String>,
}
