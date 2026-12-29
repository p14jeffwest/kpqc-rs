//! AIMer C reference code (v3.0, commit 1453a7c, ADR-0024) through FFI. Verification only.
//!
//! `unsafe` is confined to this crate. There is one C entry point per parameter set and form
//! (`csrc/shim_param.c`); it takes a function name and canonical input bytes, checks every length
//! and the input domain itself, and writes at most [`OUT_CAP`] bytes. All state in C is
//! thread-local, so calls from several threads are fine.

use std::ffi::{c_char, CString};

type Entry = unsafe extern "C" fn(*const c_char, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

macro_rules! entries {
    ($($f:ident),*) => {
        unsafe extern "C" { $(fn $f(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;)* }
    };
}
entries!(
    aimer_ref_call_128f, aimer_ref_call_128s, aimer_ref_call_192f, aimer_ref_call_192s, aimer_ref_call_256f, aimer_ref_call_256s,
    aimer_ref_call_alt_128f, aimer_ref_call_alt_128s, aimer_ref_call_alt_192f, aimer_ref_call_alt_192s, aimer_ref_call_alt_256f,
    aimer_ref_call_alt_256s
);

/// Larger than any output (generate_linear of the 256 sets writes 6 matrices of 8 KiB).
pub const OUT_CAP: usize = 128 * 1024;

/// Which build of the C code is called
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// the main build; the baseline comes from it
    Main,
    /// another compiler and optimisation level (`AIMER_REF_ALT_CC`)
    Alt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// malformed input, or outside the domain of the function
    BadInput,
    UnknownFunction,
    /// two C paths that must agree did not (a finding about the C code)
    SelfMismatch,
}

/// Calls a C function by its catalog name. `param` is the index 0..6 of
/// 128f, 128s, 192f, 192s, 256f, 256s.
pub fn call(param: usize, form: Form, name: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
    let main: [Entry; 6] = [aimer_ref_call_128f, aimer_ref_call_128s, aimer_ref_call_192f, aimer_ref_call_192s, aimer_ref_call_256f, aimer_ref_call_256s];
    let alt: [Entry; 6] = [
        aimer_ref_call_alt_128f,
        aimer_ref_call_alt_128s,
        aimer_ref_call_alt_192f,
        aimer_ref_call_alt_192s,
        aimer_ref_call_alt_256f,
        aimer_ref_call_alt_256s,
    ];
    let f = if form == Form::Main { main[param] } else { alt[param] };
    let name = CString::new(name).map_err(|_| Error::UnknownFunction)?;
    let mut out = vec![0u8; OUT_CAP];
    let mut len = 0usize;
    // SAFETY: the pointers and lengths come from live buffers; C bounds-checks reads against
    // `input.len()` and writes against `OUT_CAP`, and keeps no pointer after it returns.
    let r = unsafe { f(name.as_ptr(), input.as_ptr(), input.len(), out.as_mut_ptr(), OUT_CAP, &mut len) };
    match r {
        0 => {
            out.truncate(len);
            Ok(out)
        }
        1 => Err(Error::BadInput),
        3 => Err(Error::SelfMismatch),
        _ => Err(Error::UnknownFunction),
    }
}
