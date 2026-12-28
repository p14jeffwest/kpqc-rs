//! Modular reduction (C: `reduce.c`). The inputs can be secret, so every mask passes through
//! the value barrier (2-conversion-design 3.1).

use crate::ct::mask_neg_i32;
use crate::params::{DQ, Q};

/// `2^32 mod q`.
pub(crate) const MONT: i32 = 14321;
/// `2^64 mod q`.
pub(crate) const MONTSQ: i32 = 4214;
/// `q^-1 mod 2^32`.
const QINV: i32 = 940_508_161;
/// `2^32 / q` for the Barrett reduction.
const QREC: i64 = 66575;
/// `2^32 / 2q` for the Barrett reduction.
const DQREC: i64 = 33287;

/// `a * 2^-32 mod q`, in `(-q, q)` for `|a| <= 2^31 q`.
#[inline(always)]
pub(crate) fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    (a.wrapping_sub(t as i64 * Q as i64) >> 32) as i32
}

/// Adds `q` if `a` is negative.
#[inline(always)]
pub(crate) fn caddq(a: i32) -> i32 {
    a.wrapping_add(mask_neg_i32(a) & Q)
}

/// `a - floor(a * rec / 2^32) * m`, which fits in an `i32` for every `a`.
#[inline(always)]
fn barrett(a: i32, rec: i64, m: i32) -> i32 {
    let t = ((a as i64 * rec) >> 32) as i32;
    a.wrapping_sub(t.wrapping_mul(m))
}

/// Subtracts `m` if `t >= bound`.
#[inline(always)]
fn csub(t: i32, bound: i32, m: i32) -> i32 {
    t - (!mask_neg_i32(t - bound) & m)
}

/// Standard representative `a mod q` in `[0, q)`.
#[inline(always)]
pub(crate) fn freeze(a: i32) -> i32 {
    let mut t = barrett(a, QREC, Q); // -2q < t < 2q
    t += mask_neg_i32(t) & DQ; //        0 <= t < 2q
    csub(t, Q, Q)
}

/// Standard representative `a mod 2q` in `[0, 2q)`.
#[inline(always)]
pub(crate) fn freeze2q(a: i32) -> i32 {
    let mut t = barrett(a, DQREC, DQ); // -4q < t < 4q
    t += mask_neg_i32(t) & (2 * DQ); //    0 <= t < 4q
    csub(t, DQ, DQ)
}

/// Centered representative `a mod 2q` in `[-q, q)`.
#[inline(always)]
pub(crate) fn reduce32_2q(a: i32) -> i32 {
    csub(freeze2q(a), Q, DQ)
}
