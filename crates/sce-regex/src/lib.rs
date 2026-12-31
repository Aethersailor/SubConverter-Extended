//! The two PCRE2 compile modes and extended substitution used by v1.
//! Each matcher owns its mutable scratch space and stays on its calling thread.

use pcre2_sys::*;
use std::ptr::{NonNull, null_mut};

pub struct Regex {
    code: NonNull<pcre2_code_8>,
    data: NonNull<pcre2_match_data_8>,
}

impl Regex {
    pub fn search(expr: &str) -> Option<Self> {
        Self::compile(expr, PCRE2_ALT_BSUX)
    }

    pub fn full(expr: &str) -> Option<Self> {
        Self::compile(expr, PCRE2_ANCHORED | PCRE2_ENDANCHORED)
    }

    /// For repeatedly matched operator rules only. PCRE2 keeps the
    /// interpreter available on platforms without JIT support.
    pub fn prepare_reuse(&mut self) {
        // SAFETY: This pattern is exclusively owned and fully compiled.
        // PCRE2 releases any generated code with the original pattern.
        unsafe { pcre2_jit_compile_8(self.code.as_ptr(), PCRE2_JIT_COMPLETE) };
    }

    fn compile(expr: &str, flags: u32) -> Option<Self> {
        // SAFETY: PCRE2 copies the length-delimited expression. Both error
        // outputs live through the call. Only successfully allocated, matching
        // code/data pairs escape and both use PCRE2's default allocator.
        unsafe {
            let code = NonNull::new(pcre2_compile_8(
                expr.as_ptr(),
                expr.len(),
                PCRE2_UTF | PCRE2_MULTILINE | flags,
                &mut 0,
                &mut 0,
                null_mut(),
            ))?;
            let data = pcre2_match_data_create_from_pattern_8(code.as_ptr(), null_mut());
            let Some(data) = NonNull::new(data) else {
                pcre2_code_free_8(code.as_ptr());
                return None;
            };
            Some(Self { code, data })
        }
    }

    pub fn is_match(&self, input: &[u8]) -> Result<bool, i32> {
        // SAFETY: PCRE2 checks UTF-8 and gets exactly the borrowed slice.
        // No concurrent access or callback can reuse the non-Sync scratch
        // data. We never read captured pointers after this call.
        let run = |flags| unsafe {
            pcre2_match_8(
                self.code.as_ptr(),
                input.as_ptr(),
                input.len(),
                0,
                flags,
                self.data.as_ptr(),
                null_mut(),
            )
        };
        let result = match run(0) {
            PCRE2_ERROR_JIT_STACKLIMIT => run(PCRE2_NO_JIT),
            result => result,
        };
        match result {
            PCRE2_ERROR_NOMATCH => Ok(false),
            0.. => Ok(true),
            code => Err(code),
        }
    }

    /// Return a changed value only if the entire substitution succeeded.
    pub fn replace(&self, input: &str, replacement: &str) -> Option<String> {
        // Reusable patterns may use JIT to reject nonmatches. Substitution
        // must retain the interpreter's stack and backtracking semantics.
        const FLAGS: u32 = PCRE2_NO_JIT
            | PCRE2_SUBSTITUTE_GLOBAL
            | PCRE2_SUBSTITUTE_EXTENDED
            | PCRE2_SUBSTITUTE_UNKNOWN_UNSET
            | PCRE2_SUBSTITUTE_UNSET_EMPTY
            | PCRE2_SUBSTITUTE_OVERFLOW_LENGTH;
        // Keep the existing 1 MiB output ceiling, plus PCRE2's terminator.
        const CAP: usize = 1024 * 1024 + 1;
        let mut buf = vec![0; (input.len() + replacement.len() + 1).clamp(64, CAP)];
        loop {
            let mut len = buf.len();
            // SAFETY: both inputs are live for their explicit byte lengths,
            // and the exclusive output buffer has exactly len writable bytes.
            // Neither partial output nor pointers in scratch space escape.
            let rc = unsafe {
                pcre2_substitute_8(
                    self.code.as_ptr(),
                    input.as_ptr(),
                    input.len(),
                    0,
                    FLAGS,
                    self.data.as_ptr(),
                    null_mut(),
                    replacement.as_ptr(),
                    replacement.len(),
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            if rc == PCRE2_ERROR_NOMEMORY && len > buf.len() && len <= CAP {
                buf.resize(len, 0);
                continue;
            }
            if rc <= 0 || len >= buf.len() {
                return None;
            }
            buf.truncate(len);
            return String::from_utf8(buf).ok();
        }
    }
}

impl Drop for Regex {
    fn drop(&mut self) {
        // SAFETY: both allocations belong exclusively to this instance.
        unsafe {
            pcre2_match_data_free_8(self.data.as_ptr());
            pcre2_code_free_8(self.code.as_ptr());
        }
    }
}
