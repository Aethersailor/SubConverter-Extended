#![forbid(unsafe_code)]
//! Legacy URI subscriptions and share-link exporters.
//!
//! Nodes use Mihomo field names. The private "_sce" object carries information
//! needed for formats with additional fields, including original URI groups.
mod common;
mod export;
mod mieru;
mod modern;
mod parse;
mod profile;
mod structured;
mod xray;

use serde_json::Value;

pub use export::{export_counted, export_with_options};
pub use parse::{parse_subscription, parse_with_target};

#[derive(Default, Clone)]
pub struct ExportOptions {
    pub list: bool,
    pub group: String,
    pub userinfo: String,
    pub skip_cert_verify: Option<bool>,
    pub sssub_base: Option<String>,
    /// Limit applies to the final representation, including Base64. Zero disables it.
    pub max_output_bytes: usize,
}

pub fn export(target: &str, nodes: &[Value], list: bool) -> Result<String, String> {
    export_with_options(
        target,
        nodes,
        &ExportOptions {
            list,
            ..Default::default()
        },
    )
}
