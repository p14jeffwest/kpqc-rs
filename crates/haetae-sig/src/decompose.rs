//! High and low bits (C: `decompose.c`).

use crate::ct::mask_neg_i32;
use crate::params::{Derived, ParameterSet};

/// `HighBits(r)` for `alpha = 256`. C: `decompose_z1`.
#[inline(always)]
pub(crate) fn highbits_z1(r: i32) -> i32 {
    r.wrapping_add(128) >> 8
}

/// `LowBits(r)` in `[-128, 128)` for `alpha = 256`. C: `decompose_z1`.
#[inline(always)]
pub(crate) fn lowbits_z1(r: i32) -> i32 {
    (r.wrapping_add(128) & 0xff) - 128
}

/// High bits of `r mod 2q` for the hint, in `[0, (2q - 2) / alpha_h)`. C: `decompose_hint`.
///
/// `r` is secret when signing, also for rejected attempts: the mask of the edge case passes
/// through the value barrier, as in C.
#[inline(always)]
pub(crate) fn decompose_hint<P: ParameterSet>(r: i32) -> i32 {
    let hb = r.wrapping_add(P::ALPHA_H / 2) >> P::LOG_ALPHA_H;
    let edge = mask_neg_i32(P::W1_COUNT - (hb + 1)); // hb >= W1_COUNT
    hb - (P::W1_COUNT & edge)
}

/// `(a1, a0)` with `a = 2 a1 + a0` and `a0` in `{-1, 0, 1}`. C: `decompose_vk`.
#[inline(always)]
pub(crate) fn decompose_vk(a: i32) -> (i32, i32) {
    let odd = a & 1;
    let a0 = odd - (((a >> 1) & odd) << 1);
    (a.wrapping_sub(a0) >> 1, a0)
}
