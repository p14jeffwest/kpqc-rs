//! HAETAE C reference code (1.2.1, ADR-0019) through FFI. Verification only.
//!
//! `unsafe` is confined to this crate. There is one C entry point per mode and form
//! (`csrc/shim_mode.c`); it takes a function name and canonical input bytes, checks every length
//! and the input domain itself, and writes at most [`OUT_CAP`] bytes. All state in C is
//! thread-local, so calls from several threads are fine.

use std::ffi::{c_char, CString};

type Entry = unsafe extern "C" fn(*const c_char, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

unsafe extern "C" {
    fn haetae_ref_call_2(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
    fn haetae_ref_call_3(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
    fn haetae_ref_call_5(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
    fn haetae_ref_call_2w32(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
    fn haetae_ref_call_3w32(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
    fn haetae_ref_call_5w32(n: *const c_char, i: *const u8, il: usize, o: *mut u8, c: usize, ol: *mut usize) -> i32;
}

/// Larger than any output (unpack_vk of mode 5 writes 28 polynomials).
pub const OUT_CAP: usize = 64 * 1024;

/// Which C code paths are used
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// as built for this machine (`__int128`, 64-bit CDT comparison)
    Native,
    /// the paths of 32-bit targets (limb CDT, split multiplications)
    Word32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// malformed input, or outside the domain where the C code is defined
    BadInput,
    UnknownFunction,
}

/// Calls a C function by its catalog name. `mode` is 2, 3 or 5.
pub fn call(mode: u8, form: Form, name: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
    let f: Entry = match (mode, form) {
        (2, Form::Native) => haetae_ref_call_2,
        (3, Form::Native) => haetae_ref_call_3,
        (5, Form::Native) => haetae_ref_call_5,
        (2, Form::Word32) => haetae_ref_call_2w32,
        (3, Form::Word32) => haetae_ref_call_3w32,
        (5, Form::Word32) => haetae_ref_call_5w32,
        _ => panic!("unknown HAETAE mode {mode}"),
    };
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
        _ => Err(Error::UnknownFunction),
    }
}
