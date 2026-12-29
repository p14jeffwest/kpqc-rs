//! One symbol per secret-handling operation of `crates/aimer-sig`, for each parameter set.
#![no_std]
#![allow(clippy::missing_safety_doc)]

use aimer_sig::hazmat::{self as h, Internals};
use aimer_sig::{Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, ParameterSet, SigningKey};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

macro_rules! sets {
    ($($f:ident $args:tt -> $r:ty: $($sym:ident $p:ty),*;)*) => {$($( one!($sym $p, $f $args -> $r); )*)*};
}
macro_rules! one {
    ($sym:ident $p:ty, $f:ident ($($a:ident: $t:ty),*) -> $r:ty) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $sym($($a: $t),*) -> $r { $f::<$p>($($a),*) }
    };
}
sets! {
    sign(sk: *const u8, rnd: *const u8, mu: *const u8, out: *mut u8) -> ():
        a_sign_128f Aimer128f, a_sign_128s Aimer128s, a_sign_192f Aimer192f, a_sign_192s Aimer192s, a_sign_256f Aimer256f, a_sign_256s Aimer256s;
    keygen(pt: *const u8, iv: *const u8, out: *mut u8) -> bool:
        a_keygen_128f Aimer128f, a_keygen_128s Aimer128s, a_keygen_192f Aimer192f, a_keygen_192s Aimer192s, a_keygen_256f Aimer256f, a_keygen_256s Aimer256s;
    load(sk: *const u8) -> bool:
        a_load_128f Aimer128f, a_load_128s Aimer128s, a_load_192f Aimer192f, a_load_192s Aimer192s, a_load_256f Aimer256f, a_load_256s Aimer256s;
    gf_mul(a: *const u64, b: *const u64, out: *mut u64) -> ():
        a_gf_mul_128 Aimer128f, a_gf_mul_192 Aimer192f, a_gf_mul_256 Aimer256f;
    gf_inv(a: *const u64, out: *mut u64) -> ():
        a_gf_inv_128 Aimer128f, a_gf_inv_192 Aimer192f, a_gf_inv_256 Aimer256f;
    mat_vec_mul(v: *const u64, m: *const u64, out: *mut u64) -> ():
        a_mat_vec_mul_128 Aimer128f, a_mat_vec_mul_192 Aimer192f, a_mat_vec_mul_256 Aimer256f;
}

/// Reads a value of type `T` (an array of plain integers). Never executed: only the machine
/// code is looked at.
fn read<T>(p: *const u8) -> T {
    unsafe { core::ptr::read_unaligned(p.cast::<T>()) }
}
fn put(out: *mut u8, b: &[u8]) {
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) }
}
fn sign<P: ParameterSet>(sk: *const u8, rnd: *const u8, mu: *const u8, out: *mut u8) {
    let s = h::sign_mu::<P>(&read(sk), &read(rnd), &read(mu));
    put(out, s.as_ref());
}
fn keygen<P: ParameterSet>(pt: *const u8, iv: *const u8, out: *mut u8) -> bool {
    h::keypair_internal::<P>(&read(pt), &read(iv)).map(|ct| put(out, ct.as_ref())).is_some()
}
fn load<P: ParameterSet>(sk: *const u8) -> bool {
    SigningKey::<P>::from_bytes(&read(sk)).is_ok()
}
fn gf_mul<P: ParameterSet>(a: *const u64, b: *const u64, out: *mut u64) {
    let r: <P as Internals>::Gf = h::gf_mul::<P>(&read(a.cast()), &read(b.cast()));
    put(out.cast(), bytes(r.as_ref()));
}
fn gf_inv<P: ParameterSet>(a: *const u64, out: *mut u64) {
    let r = h::gf_inv::<P>(&read(a.cast()));
    put(out.cast(), bytes(r.as_ref()));
}
fn mat_vec_mul<P: ParameterSet>(v: *const u64, m: *const u64, out: *mut u64) {
    let r = h::mat_vec_mul::<P>(&read(v.cast()), &read(m.cast()));
    put(out.cast(), bytes(r.as_ref()));
}
fn bytes(w: &[u64]) -> &[u8] {
    unsafe { core::slice::from_raw_parts(w.as_ptr().cast(), w.len() * 8) }
}

#[unsafe(no_mangle)]
pub extern "C" fn a_mul64(x: u64, y: u64, out: &mut [u64; 2]) {
    let (hi, lo) = h::mul64(x, y);
    *out = [hi, lo];
}
#[unsafe(no_mangle)]
pub extern "C" fn a_parity64(s: &[u64; 64]) -> u64 {
    h::parity64(s)
}
