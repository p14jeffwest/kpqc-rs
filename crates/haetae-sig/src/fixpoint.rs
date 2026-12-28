//! Fixed-point numbers with 96 integer and fraction bits, 76 of them fraction bits, in two
//! 48-bit limbs (spec 261204 Section 5.2.2; C: `fixpoint.c`, `fixpoint.h`).
//!
//! The truncating and rounding shifts are part of the output of the sampler, so they follow C
//! bit by bit. The 128-bit products use `u128` on 64-bit targets. On 32-bit targets they are
//! built from 32-bit halves, so that no compiler runtime function with unknown timing is
//! called (2-conversion-design 3.3). The split form is correct for all `u64` operands; the C
//! one loses a carry for operands of `2^63` and more (BUG-HAETAE-006).

use crate::ct::{Sign, mask_bit_u64, mask_neg_i64};
use crate::params::ParameterSet;
use zeroize::Zeroize;

/// The lower 48 bits.
const M48: u64 = (1 << 48) - 1;

/// Fixed-point number `(limb48[0] + limb48[1] 2^48) / 2^76`. The upper limb keeps 16 bits for
/// carries; negative numbers are in two's complement. C: `fp96_76`.
#[derive(Clone, Copy, Default)]
pub struct Fp96_76 {
    /// Limbs, low limb first.
    pub limb48: [u64; 2],
}

/// Shows no value: the numbers are secret.
impl core::fmt::Debug for Fp96_76 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fp96_76").finish_non_exhaustive()
    }
}

impl Zeroize for Fp96_76 {
    fn zeroize(&mut self) {
        self.limb48.zeroize();
    }
}

impl Fp96_76 {
    pub(crate) const ZERO: Self = Self { limb48: [0; 2] };

    /// Moves the carries of the low limb up. C: `renormalize`.
    #[inline(always)]
    pub(crate) fn renormalize(&mut self) {
        self.limb48[1] = self.limb48[1].wrapping_add(self.limb48[0] >> 48);
        self.limb48[0] &= M48;
    }

    /// Negates if `mask` is all ones, keeps the value if it is zero. C: `__cneg`,
    /// `__copy_cneg`.
    #[inline(always)]
    fn cneg(self, mask: u64) -> Self {
        let mut r = Self {
            limb48: [
                (self.limb48[0] ^ (mask & M48)).wrapping_sub(mask),
                self.limb48[1] ^ mask,
            ],
        };
        r.renormalize();
        r
    }
}

// ---------------------------------------------------------------------------------------
// 128-bit products
// ---------------------------------------------------------------------------------------

/// `a * b` as (low, high) words. C: `mul64`.
#[inline(always)]
pub(crate) fn mul64(a: u64, b: u64) -> [u64; 2] {
    #[cfg(target_pointer_width = "64")]
    {
        let r = a as u128 * b as u128;
        [r as u64, (r >> 64) as u64]
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        mul64_split32(a, b)
    }
}

/// `a * a` as (low, high) words. C: `sq64`.
#[inline(always)]
pub(crate) fn sq64(a: u64) -> [u64; 2] {
    #[cfg(target_pointer_width = "64")]
    {
        mul64(a, a)
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        sq64_split32(a)
    }
}

/// `ceil(a * b / 2^48)` for a signed `a` and `b < 2^48`. C: `smulh48`.
#[inline(always)]
pub(crate) fn smulh48(a: i64, b: u64) -> i64 {
    #[cfg(target_pointer_width = "64")]
    {
        ((a as i128 * b as i128 + M48 as i128) >> 48) as i64
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        smulh48_split32(a, b)
    }
}

/// Adds the four partial products of a 64 x 64 bit multiplication.
#[inline(always)]
fn join32(ll: u64, lh: u64, hl: u64, hh: u64) -> [u64; 2] {
    const M32: u64 = 0xffff_ffff;
    // at most 3 (2^32 - 1): the carry is kept
    let mid = (ll >> 32) + (lh & M32) + (hl & M32);
    [
        (mid << 32) | (ll & M32),
        hh + (lh >> 32) + (hl >> 32) + (mid >> 32),
    ]
}

/// [`mul64`] with 32-bit factors only. Compiled on every target, for the comparison.
#[inline(always)]
pub(crate) fn mul64_split32(a: u64, b: u64) -> [u64; 2] {
    let (al, ah) = (a as u32 as u64, a >> 32);
    let (bl, bh) = (b as u32 as u64, b >> 32);
    join32(al * bl, al * bh, ah * bl, ah * bh)
}

/// [`sq64`] with 32-bit factors only.
#[inline(always)]
pub(crate) fn sq64_split32(a: u64) -> [u64; 2] {
    let (al, ah) = (a as u32 as u64, a >> 32);
    let cross = al * ah;
    join32(al * al, cross, cross, ah * ah)
}

/// [`smulh48`] with 32-bit factors only.
#[inline(always)]
pub(crate) fn smulh48_split32(a: i64, b: u64) -> i64 {
    let [lo, hi] = mul64_split32(a as u64, b);
    // the product of the two's complement value is too large by b 2^64 for a negative a
    let hi = hi.wrapping_sub(mask_neg_i64(a) as u64 & b);
    let ceil = ((lo & M48) + M48) >> 48; // 1 if bits are cut off
    (hi << 16 | lo >> 48).wrapping_add(ceil) as i64
}

/// Splits a 128-bit product after 48 bits.
#[inline(always)]
fn split48(r: [u64; 2]) -> [u64; 2] {
    [r[0] & M48, (r[1] << 16) ^ (r[0] >> 48)]
}

/// `a * b` as (low 48 bits, rest). C: `mul48`.
#[inline(always)]
fn mul48(a: u64, b: u64) -> [u64; 2] {
    split48(mul64(a, b))
}

// ---------------------------------------------------------------------------------------
// Fixed-point operations
// ---------------------------------------------------------------------------------------

/// Shifts `lo + hi 2^48` right by 28 after adding `round` to `lo`.
#[inline(always)]
fn shift28(lo: u64, hi: u64, round: u64) -> [u64; 2] {
    let lo = (lo.wrapping_add(round) >> 28).wrapping_add((hi << 20) & M48);
    [lo, hi >> 28]
}

/// Adds the product of the upper limbs, `t 2^20` in units of the low limb.
#[inline(always)]
fn add_high_product(r: [u64; 2], t: [u64; 2]) -> Fp96_76 {
    let mut r = Fp96_76 {
        limb48: [
            r[0].wrapping_add((t[0] << 20) & M48),
            r[1].wrapping_add((t[0] >> 28).wrapping_add(t[1] << 36)),
        ],
    };
    r.renormalize();
    r
}

/// `x * y`, with both intermediate shifts rounded. C: `fixpoint_mul`.
#[inline(always)]
pub(crate) fn fixpoint_mul(x: &Fp96_76, y: &Fp96_76) -> Fp96_76 {
    let [x0, x1] = x.limb48;
    let [y0, y1] = y.limb48;
    let ll = mul48(x0, y0);
    // shift right by 48, rounding
    let mut lo = ll[1].wrapping_add(((ll[0] >> 47) + 1) >> 1);
    let a = mul48(x0, y1);
    let b = mul48(x1, y0);
    lo = lo.wrapping_add(a[0]).wrapping_add(b[0]);
    let hi = a[1].wrapping_add(b[1]);
    add_high_product(shift28(lo, hi, 1 << 27), mul64(x1, y1))
}

/// `x * x`, adding `round48` and `round28` before the two shifts.
#[inline(always)]
fn square(x: &Fp96_76, round48: u64, round28: u64) -> Fp96_76 {
    let [x0, x1] = x.limb48;
    let ll = split48(sq64(x0));
    let lo = ((ll[0] + round48) >> 48).wrapping_add(ll[1]);
    let a = mul48(x0, x1);
    let lo = lo.wrapping_add(a[0] << 1);
    let hi = a[1] << 1;
    add_high_product(shift28(lo, hi, round28), sq64(x1))
}

/// `x * x`, truncating. The squares of the Gaussian samples use this form, so rounding here
/// would change the signatures. C: `fixpoint_square`.
#[inline(always)]
pub(crate) fn fixpoint_square(x: &Fp96_76) -> Fp96_76 {
    square(x, 0, 0)
}

/// `x * x`, rounding. Used by the Newton iteration only. C: `fixpoint_square_rnd`.
#[inline(always)]
pub(crate) fn fixpoint_square_rnd(x: &Fp96_76) -> Fp96_76 {
    square(x, 1 << 47, 1 << 27)
}

/// `x * y` for `y = y_int 2^48 / 2^76`. C: `fixpoint_mul_high`.
pub(crate) fn fixpoint_mul_high(x: &Fp96_76, y: u64) -> Fp96_76 {
    let a = mul48(x.limb48[0], y); // implicitly shifted right by 48
    let b = mul48(x.limb48[1], y);
    let [lo, hi] = shift28(a[0], a[1].wrapping_add(b[0]), 1 << 27);
    let mut r = Fp96_76 {
        limb48: [lo, hi.wrapping_add(b[1] << 20)],
    };
    r.renormalize();
    r
}

/// `x * y` for a signed `y` and `x >= 0`. C: `fixpoint_unsigned_signed_mul`.
fn unsigned_signed_mul(x: &Fp96_76, y: &Fp96_76) -> Fp96_76 {
    let mask = mask_bit_u64(y.limb48[1] >> 63);
    fixpoint_mul(&y.cneg(mask), x).cneg(mask)
}

/// `3/2 - x`. C: `fixpoint_sub_from_threehalves`.
fn sub_from_threehalves(x: &Fp96_76) -> Fp96_76 {
    let mut r = x.cneg(u64::MAX);
    r.limb48[1] = r.limb48[1].wrapping_add(3 << 27);
    r.renormalize();
    r
}

/// `2^(s/2) / sqrt(x)` with `s = INVSQRT_SHIFT`, by seven Newton steps on `x / 2^(s+1)`.
/// C: `fixpoint_newton_invsqrt_scaled`.
pub(crate) fn fixpoint_newton_invsqrt_scaled<P: ParameterSet>(x: &Fp96_76) -> Fp96_76 {
    let s = P::INVSQRT_SHIFT + 1;
    let mut xs = Fp96_76 {
        limb48: [
            (x.limb48[0].wrapping_add(1 << (s - 1)) >> s)
                .wrapping_add((x.limb48[1] << (48 - s)) & M48),
            x.limb48[1] >> s,
        ],
    };
    xs.renormalize();
    let mut w = Fp96_76 {
        limb48: P::INVSQRT_START,
    };
    for _ in 0..7 {
        let t = fixpoint_mul(&xs, &fixpoint_square_rnd(&w)); // xs w^2
        w = unsigned_signed_mul(&w, &sub_from_threehalves(&t)); // w (3/2 - xs w^2)
    }
    xs.zeroize();
    w
}

/// `(-1)^sign x y`, rounded to 13 fraction bits. C: `fixpoint_mul_rnd13`. **Grade C.**
#[inline(always)]
pub(crate) fn fixpoint_mul_rnd13(x: &Fp96_76, y: &Fp96_76, sign: Sign) -> i32 {
    let t = fixpoint_mul(x, y);
    let r = t.limb48[1].wrapping_add(1 << 14) >> 15;
    sign.apply(r as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The split products are exact on the whole range, also where the C form loses a carry
    /// (BUG-HAETAE-006).
    #[test]
    fn split_products_match_u128() {
        let mut words = std::vec![0, 1, 2, M48, 1 << 48, 1 << 63, (1 << 63) - 1, u64::MAX];
        words.extend([0xffff_ffff, 1 << 32, 0xffff_ffff_0000_0000, u64::MAX - 1]);
        let mut s = 1u64;
        for _ in 0..500 {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            words.push(s ^ (s >> 29));
        }
        for &a in &words {
            let r = a as u128 * a as u128;
            assert_eq!(sq64_split32(a), [r as u64, (r >> 64) as u64]);
            for &b in &words {
                let r = a as u128 * b as u128;
                assert_eq!(mul64_split32(a, b), [r as u64, (r >> 64) as u64]);
                assert_eq!(mul64(a, b), mul64_split32(a, b));
                let (a, b) = (a as i64, b & M48);
                let r = (a as i128 * b as i128 + M48 as i128) >> 48;
                assert_eq!(smulh48_split32(a, b), r as i64);
                assert_eq!(smulh48(a, b), r as i64);
            }
        }
    }
}
