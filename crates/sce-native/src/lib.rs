//! Synchronous bindings to the locked Mihomo bridge. Callers own scheduling
//! and request budgets. No borrowed Go or C allocation escapes this crate.

mod ffi;

#[cfg(all(target_os = "linux", target_env = "musl"))]
use sce_platform as _;

use serde_json::Value;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InteriorNul,
    InvalidResponse,
    InvalidSubscription,
    InvalidAgeKey,
    AgeEncryption,
    MrsInvalid,
    MrsOutputLimit,
    MrsDecodeLimit,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The bridge's parser diagnostics can contain parts of a subscription.
        f.write_str(match self {
            Self::InteriorNul => "NUL in Mihomo text input",
            Self::InvalidResponse => "invalid Mihomo bridge response",
            Self::InvalidSubscription => "invalid Mihomo subscription",
            Self::InvalidAgeKey => "invalid age key",
            Self::AgeEncryption => "age encryption failed",
            Self::MrsInvalid => "invalid MRS ruleset or mismatched behavior",
            Self::MrsOutputLimit => "MRS expansion exceeds output limit",
            Self::MrsDecodeLimit => "MRS exceeds decoder memory budget",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
pub struct ParamInfo {
    pub kind: &'static str,
    pub required: bool,
    pub hardcoded: bool,
}

include!(concat!(env!("OUT_DIR"), "/capabilities.rs"));

/// Scheme name without the URI delimiter. The standard mieru extension
/// is provided by the bridge in addition to Mihomo's own list.
pub fn is_supported_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("mieru") || SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme))
}

pub fn param_info(protocol: &str, field: &str) -> Option<&'static ParamInfo> {
    let index = PROXY_TYPES.binary_search_by_key(&protocol, |p| p.0).ok()?;
    let fields = PROXY_TYPES[index].1;
    let index = fields.binary_search_by_key(&field, |p| p.0).ok()?;
    Some(&fields[index].1)
}

pub fn is_param_supported(protocol: &str, field: &str) -> bool {
    param_info(protocol, field).is_some()
}

pub fn is_param_hardcoded(protocol: &str, field: &str) -> bool {
    param_info(protocol, field).is_some_and(|p| p.hardcoded)
}

pub use ffi::{configure_conversion_runtime, release_unused_memory};

// Match the existing large-parse reclamation policy on success and failure.
fn after_parse(size: usize) {
    static LAST_RELEASE: Mutex<Option<Instant>> = Mutex::new(None);
    if size >= 256 * 1024
        && let Ok(mut last) = LAST_RELEASE.try_lock()
        && last.is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
    {
        release_unused_memory();
        *last = Some(Instant::now());
    }
}

/// Preserve the complete proxy mappings, including nested options and numbers.
pub fn parse_subscription(data: &str) -> Result<Vec<Value>, Error> {
    let response = ffi::convert_subscription(data);
    after_parse(data.len());
    match response? {
        Value::Array(nodes) if !nodes.is_empty() && nodes.iter().all(Value::is_object) => Ok(nodes),
        Value::Object(obj) if obj.contains_key("error") => Err(Error::InvalidSubscription),
        _ => Err(Error::InvalidResponse),
    }
}

#[derive(Debug)]
pub struct AgeRecipient {
    pub recipient: String,
    pub fingerprint: String,
    pub source: String,
}

pub fn resolve_age_recipient(key: &str) -> Result<AgeRecipient, Error> {
    let response = ffi::resolve_recipient(key)?;
    if response.get("error").is_some() {
        return Err(Error::InvalidAgeKey);
    }
    let field = |name: &str| response[name].as_str().ok_or(Error::InvalidResponse);
    let recipient = field("recipient")?;
    let fingerprint = field("fingerprint")?;
    let source = field("source")?;
    if recipient.is_empty()
        || fingerprint.len() != 64
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        || !matches!(source, "public" | "secret")
    {
        return Err(Error::InvalidResponse);
    }
    Ok(AgeRecipient {
        recipient: recipient.to_owned(),
        fingerprint: fingerprint.to_owned(),
        source: source.to_owned(),
    })
}

pub use ffi::encrypt_age_armored;

/// Expand binary MRS with independent byte limits for text and the decoder.
pub fn decode_mrs_ruleset(
    data: &[u8],
    ipcidr: bool,
    text_limit: usize,
    decode_limit: usize,
) -> Result<String, Error> {
    let result = ffi::decode_mrs(data, ipcidr, text_limit, Some(decode_limit));
    after_parse(data.len());
    result
}

/// Legacy single-limit ABI. Go maps both limit failures to MrsOutputLimit.
pub fn decode_mrs_ruleset_legacy(data: &[u8], ipcidr: bool, limit: usize) -> Result<String, Error> {
    let result = ffi::decode_mrs(data, ipcidr, limit, None);
    after_parse(data.len());
    result
}
