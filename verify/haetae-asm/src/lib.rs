//! One symbol per grade C function (and the functions around them) of `crates/haetae-sig`.
#![no_std]
#![allow(clippy::missing_safety_doc)]

use haetae_sig::hazmat::{self as h, Fp96_76, ParameterSet, Poly, PolyVec};
use haetae_sig::{Haetae2, Haetae3, Haetae5};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

macro_rules! modes {
    ($($sym2:ident $sym3:ident $sym5:ident: $f:ident($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $sym2($($a: $t),*) $(-> $r)? { $f::<Haetae2>($($a),*) }
        #[unsafe(no_mangle)]
        pub extern "C" fn $sym3($($a: $t),*) $(-> $r)? { $f::<Haetae3>($($a),*) }
        #[unsafe(no_mangle)]
        pub extern "C" fn $sym5($($a: $t),*) $(-> $r)? { $f::<Haetae5>($($a),*) }
    )*};
}
modes! {
    a_sign_2 a_sign_3 a_sign_5: sign(sk: *const u8, rnd: &[u8; 32], mu: &[u8; 64], out: *mut u8) -> bool;
    a_keygen_2 a_keygen_3 a_keygen_5: keygen(seed: &[u8; 32], out: *mut u8);
    a_load_2 a_load_3 a_load_5: load(sk: *const u8) -> bool;
    a_sv_2 a_sv_3 a_sv_5: sv(s0: *const Poly, s1: *const Poly) -> i64;
    a_accept_2 a_accept_3 a_accept_5: accept(n1: u64, n2: u64, b: u8) -> bool;
    a_challenge_2 a_challenge_3 a_challenge_5: challenge(c: &mut Poly, x: *const u8, mu: &[u8; 64]);
}

fn array<T: Clone, S: h_array::ArraySize>(p: *const T) -> h_array::Array<T, S> {
    // SAFETY: never executed; only the machine code is looked at
    unsafe { h_array::Array::from_fn(|i| (*p.add(i)).clone()) }
}
fn put(out: *mut u8, b: &[u8]) {
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) }
}
fn sign<P: ParameterSet>(sk: *const u8, rnd: &[u8; 32], mu: &[u8; 64], out: *mut u8) -> bool {
    h::sign_mu::<P>(&array(sk), rnd, mu).map(|s| put(out, s.as_ref())).is_ok()
}
fn keygen<P: ParameterSet>(seed: &[u8; 32], out: *mut u8) {
    put(out, &h::keypair_internal::<P>(seed));
}
fn load<P: ParameterSet>(sk: *const u8) -> bool {
    haetae_sig::ExpandedSigningKey::<P>::from_expanded_bytes(&array(sk)).is_ok()
}
fn sv<P: ParameterSet>(s0: *const Poly, s1: *const Poly) -> i64 {
    let (a, b): (PolyVec<P::M>, PolyVec<P::K>) = (array(s0), array(s1));
    h::sk_singular_value::<P>(&a, &b)
}
fn accept<P: ParameterSet>(n1: u64, n2: u64, b: u8) -> bool {
    h::sign_accept::<P>(n1, n2, b)
}
fn challenge<P: ParameterSet>(c: &mut Poly, x: *const u8, mu: &[u8; 64]) {
    *c = h::poly_challenge::<P>(unsafe { core::slice::from_raw_parts(x, h::challenge_input_len::<P>()) }, mu);
}

#[unsafe(no_mangle)]
pub extern "C" fn a_gauss83(lo: u64, hi: u32) -> u64 {
    h::sample_gauss83(lo, hi)
}
#[unsafe(no_mangle)]
pub extern "C" fn a_gauss83_limb32(lo: u64, hi: u32) -> u64 {
    h::sample_gauss83_limb32(lo, hi)
}
#[unsafe(no_mangle)]
pub extern "C" fn a_approx_exp(x: u64) -> u64 {
    h::approx_exp(x)
}
#[unsafe(no_mangle)]
pub extern "C" fn a_sigma76(r: &[u8; 26], out: &mut [Fp96_76; 2]) -> u8 {
    let (a, x, y) = h::sample_gauss_sigma76(r);
    *out = [x, y];
    a
}
#[unsafe(no_mangle)]
pub extern "C" fn a_mul_rnd13(x: &Fp96_76, y: &Fp96_76, s: u8) -> i32 {
    h::fixpoint_mul_rnd13(x, y, s)
}
#[unsafe(no_mangle)]
pub extern "C" fn a_cneg(a: &mut Poly, b: u8) {
    h::poly_cneg(a, b);
}
#[unsafe(no_mangle)]
pub extern "C" fn a_freeze(a: &mut Poly) {
    *a = h::poly_freeze(a);
}
#[unsafe(no_mangle)]
pub extern "C" fn a_freeze2q(a: &mut Poly) {
    *a = h::poly_freeze2q(a);
}
#[unsafe(no_mangle)]
pub extern "C" fn a_fromcrt(a: &mut Poly, b: &Poly) {
    *a = h::poly_fromcrt(a, b);
}
