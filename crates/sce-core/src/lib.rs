#![forbid(unsafe_code)]
pub mod group;

mod request;
mod source;
pub mod yaml;

pub use request::{Query, TARGETS, Target, boolean, decode, encode, unsupported_target};
pub use source::{Node, Provider, Source};

use base64::{Engine as _, engine::general_purpose::*};

pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .ok()
}
