use super::Error;
use serde_json::Value;
use std::ffi::{CStr, CString, c_char, c_int};
use std::{ptr, slice, str};

// abi.c checks the target's freshly generated cgo declarations and statuses.
unsafe extern "C" {
    fn ConfigureConversionRuntime(dedicated: c_int);
    fn ReleaseUnusedMemory();
    fn ResolveAgeRecipient(key: *mut c_char) -> *mut c_char;
    fn EncryptAgeArmored(data: *mut c_char, recipient: *mut c_char) -> *mut c_char;
    fn ConvertSubscription(data: *mut c_char) -> *mut c_char;
    fn DecodeMrsRuleset(
        data: *mut c_char,
        size: usize,
        ipcidr: c_int,
        limit: usize,
        result: *mut *mut c_char,
        result_size: *mut usize,
    ) -> c_int;
    fn DecodeMrsRulesetWithBudget(
        data: *mut c_char,
        size: usize,
        ipcidr: c_int,
        text_limit: usize,
        decode_limit: usize,
        result: *mut *mut c_char,
        result_size: *mut usize,
    ) -> c_int;
    fn FreeString(data: *mut c_char);
}

/// A single allocation from C.CString or C.CBytes, owned until Drop.
struct Buffer(*mut c_char);

impl Drop for Buffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: This is the only owner. Use the exporting library's allocator.
            unsafe { FreeString(self.0) }
        }
    }
}

impl Buffer {
    /// SAFETY: The allocation must be a C.CString, never a binary MRS result.
    unsafe fn text(&self) -> Result<&str, Error> {
        if self.0.is_null() {
            return Err(Error::InvalidResponse);
        }
        // SAFETY: The caller guarantees a terminator. The borrow ends before Drop.
        unsafe { CStr::from_ptr(self.0) }
            .to_str()
            .map_err(|_| Error::InvalidResponse)
    }
}

fn input(text: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| Error::InteriorNul)
}

pub fn configure_conversion_runtime(dedicated: bool) {
    // SAFETY: Only a C int is passed by value, once at startup.
    unsafe { ConfigureConversionRuntime(dedicated.into()) }
}

pub fn release_unused_memory() {
    // SAFETY: No arguments or caller-owned resources.
    unsafe { ReleaseUnusedMemory() }
}

pub(super) fn convert_subscription(data: &str) -> Result<Value, Error> {
    let data = input(data)?;
    // SAFETY: Go copies the string synchronously and returns a fresh C.CString.
    let result = Buffer(unsafe { ConvertSubscription(data.as_ptr().cast_mut()) });
    serde_json::from_str(unsafe { result.text()? }).map_err(|_| Error::InvalidResponse)
}

pub(super) fn resolve_recipient(key: &str) -> Result<Value, Error> {
    let key = input(key)?;
    // SAFETY: Go copies the string synchronously and returns a fresh C.CString.
    let result = Buffer(unsafe { ResolveAgeRecipient(key.as_ptr().cast_mut()) });
    serde_json::from_str(unsafe { result.text()? }).map_err(|_| Error::InvalidResponse)
}

pub fn encrypt_age_armored(data: &str, recipient: &str) -> Result<String, Error> {
    let data = input(data)?;
    let recipient = input(recipient)?;
    // SAFETY: Go copies both strings synchronously and returns a fresh C.CString.
    let result = Buffer(unsafe {
        EncryptAgeArmored(data.as_ptr().cast_mut(), recipient.as_ptr().cast_mut())
    });
    let text = unsafe { result.text()? };
    if text.starts_with("ERROR\n") {
        return Err(Error::AgeEncryption);
    }
    text.strip_prefix("OK\n")
        .map(str::to_owned)
        .ok_or(Error::InvalidResponse)
}

pub(super) fn decode_mrs(
    data: &[u8],
    ipcidr: bool,
    text_limit: usize,
    decode_limit: Option<usize>,
) -> Result<String, Error> {
    let mut result = Buffer(ptr::null_mut());
    let mut len = 0;
    let raw = data.as_ptr().cast::<c_char>().cast_mut();
    // SAFETY: Go reads data only during this call and initializes the out
    // parameters with a new C.CBytes allocation and its exact length on success.
    let status = unsafe {
        match decode_limit {
            Some(limit) => DecodeMrsRulesetWithBudget(
                raw,
                data.len(),
                ipcidr.into(),
                text_limit,
                limit,
                &mut result.0,
                &mut len,
            ),
            None => DecodeMrsRuleset(
                raw,
                data.len(),
                ipcidr.into(),
                text_limit,
                &mut result.0,
                &mut len,
            ),
        }
    };
    match status {
        0 if !result.0.is_null() && len <= text_limit && len <= isize::MAX as usize => {
            // SAFETY: C.CBytes provides len initialized bytes, without a terminator.
            let bytes = unsafe { slice::from_raw_parts(result.0.cast::<u8>(), len) };
            str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| Error::InvalidResponse)
        }
        1 => Err(Error::MrsInvalid),
        2 => Err(Error::MrsOutputLimit),
        3 => Err(Error::MrsDecodeLimit),
        _ => Err(Error::InvalidResponse),
    }
}
