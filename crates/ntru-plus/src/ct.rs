//! Value barriers for code that must not branch on secret data (common-design 6.2).
//!
//! Copied from the `smaug-t` crate (ADR-0015 decision 4). The NTRU+ C reference has one
//! barrier, the `volatile` mask of `poly_sotp_decode`; the other masks (`crypto_kem_dec`
//! shared key, `poly_crepmod3`, `poly_tobytes`, `baseinv` zero test) are plain arithmetic in
//! C. This crate passes all of them through these functions (2-conversion-design section 7).
//! Rust has no safe equivalent of the C `volatile` idiom; this crate uses
//! [`core::hint::black_box`], which is documented as best effort. This module is the only
//! place where the barrier is defined, so that the ct-study can swap the implementation.

use core::hint::black_box;

/// Value barrier for `u32`.
#[inline(always)]
pub(crate) fn value_barrier_u32(x: u32) -> u32 {
    black_box(x)
}

/// Value barrier for `i32`.
#[inline(always)]
pub(crate) fn value_barrier_i32(x: i32) -> i32 {
    black_box(x)
}

/// Value barrier for `u8`.
#[inline(always)]
pub(crate) fn value_barrier_u8(x: u8) -> u8 {
    black_box(x)
}
