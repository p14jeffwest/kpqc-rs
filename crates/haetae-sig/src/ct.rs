//! Value barriers and masks for code that must not branch on secret data
//! (common-design 6.2, 2-conversion-design 3.1; C: `ct.h`).
//!
//! The barrier functions are copied from the `smaug-t` and `ntru-plus` crates (ADR-0022
//! decision 2) and extended with `u64` and `i64`. Rust has no safe equivalent of the C
//! `volatile` idiom; this crate uses [`core::hint::black_box`], which is documented as best
//! effort. This module is the only place where the barrier is defined, so that the ct-study
//! can swap the implementation.
//!
//! Rule: the barrier is on the secret flag itself, and no operation that shows the compiler
//! the range of the flag again (`& 1`, `>> 31`, a comparison) follows it.

use core::hint::black_box;

/// Value barrier for `i32`.
#[inline(always)]
pub(crate) fn value_barrier_i32(x: i32) -> i32 {
    black_box(x)
}

/// Value barrier for `u64`.
#[inline(always)]
pub(crate) fn value_barrier_u64(x: u64) -> u64 {
    black_box(x)
}

/// Value barrier for `i64`.
#[inline(always)]
pub(crate) fn value_barrier_i64(x: i64) -> i64 {
    black_box(x)
}

/// All ones if `x < 0`, else zero.
#[inline(always)]
pub(crate) fn mask_neg_i32(x: i32) -> i32 {
    value_barrier_i32(x >> 31)
}

/// All ones if `x < 0`, else zero.
#[inline(always)]
pub(crate) fn mask_neg_i64(x: i64) -> i64 {
    value_barrier_i64(x >> 63)
}

/// All ones if `bit` is 1, zero if it is 0.
#[inline(always)]
pub(crate) fn mask_bit_i32(bit: i32) -> i32 {
    value_barrier_i32(bit).wrapping_neg()
}

/// All ones if `bit` is 1, zero if it is 0.
#[inline(always)]
pub(crate) fn mask_bit_u64(bit: u64) -> u64 {
    value_barrier_u64(bit).wrapping_neg()
}

/// A secret sign `(-1)^bit`. It can only be made through the value barrier, so the functions
/// that take it never see a bit whose range the compiler knows (2-conversion-design 3.1).
#[derive(Clone, Copy)]
pub(crate) struct Sign(i32);

impl Sign {
    /// `bit` must be 0 or 1.
    #[inline(always)]
    pub(crate) fn from_bit(bit: u8) -> Self {
        Self(value_barrier_i32(bit as i32))
    }

    /// `x * (1 - 2 * bit)`.
    #[inline(always)]
    pub(crate) fn apply(self, x: i32) -> i32 {
        x.wrapping_mul(1i32.wrapping_sub(self.0.wrapping_mul(2)))
    }
}
