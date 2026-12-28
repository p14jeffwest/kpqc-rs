//! Uniform sampling from the hyperball and fixed-point polynomials (spec 261204 Figure 16;
//! C: `polyfix.c`). Coefficients are scaled by `2^13`.

use crate::ct::Sign;
use crate::fixpoint::{
    Fp96_76, fixpoint_mul_high, fixpoint_mul_rnd13, fixpoint_newton_invsqrt_scaled,
};
use crate::hash::shake256;
use crate::params::{CRH_BYTES, Derived, LN_BITS, N, ParameterSet, Poly};
use crate::poly::sqnorm2;
use crate::sampler::sample_gauss_n;
use hybrid_array::Array;
use zeroize::Zeroizing;

/// Rounds a fixed-point coefficient to an integer, halves up. C: `fix_round`.
#[inline(always)]
pub(crate) fn fix_round(x: i32) -> i32 {
    x.wrapping_add(1 << (LN_BITS - 1)) >> LN_BITS
}

/// `a = round(b)`. C: `polyfixvecl_round`, `polyfixveck_round`.
pub(crate) fn polyfix_round(a: &mut [Poly], b: &[Poly]) {
    for (x, y) in a.as_flattened_mut().iter_mut().zip(b.as_flattened()) {
        *x = fix_round(*y);
    }
}

/// `c = a + b` for a fixed-point `a` and an integer `b`. C: `polyfix_add`.
pub(crate) fn polyfix_add(c: &mut Poly, a: &Poly, b: &Poly) {
    for ((z, x), y) in c.iter_mut().zip(a).zip(b) {
        *z = x.wrapping_add(y.wrapping_mul(1 << LN_BITS));
    }
}

/// `||(a, b)||^2`, scaled by `2^26`. C: `polyfixveclk_sqnorm2`.
pub(crate) fn polyfix_sqnorm2(a: &[Poly], b: &[Poly]) -> u64 {
    sqnorm2(a).wrapping_add(sqnorm2(b))
}

/// `||2 z - y||^2`, scaled by `2^26`. C: `polyfixvecl_double`, `polyfixfixvecl_sub` and
/// `polyfixveclk_sqnorm2`, without the temporary vectors of C.
pub(crate) fn sqnorm2_2z_minus_y(z: &[Poly], y: &[Poly]) -> u64 {
    z.as_flattened()
        .iter()
        .zip(y.as_flattened())
        .fold(0u64, |s, (z, y)| {
            let d = z.wrapping_mul(2).wrapping_sub(*y) as i64;
            s.wrapping_add((d * d) as u64)
        })
}

/// Whether the sampler keeps a candidate of this squared norm (scaled by `2^26`): the ball is
/// closed. C: loop condition of `polyfixveclk_sample_hyperball`.
pub(crate) fn hyperball_accept<P: ParameterSet>(sqnorm: u64) -> bool {
    sqnorm <= P::B0SQ_LN
}

/// Samples `(y1, y2)` uniformly from the hyperball of radius `B` and the byte `b`, and returns
/// `b` and the next nonce. C: `polyfixveclk_sample_hyperball`.
///
/// Every stream uses its own nonce, also the one of `b` (BUG-HAETAE-003 b). The number of
/// candidates is public (2-conversion-design 3.2).
pub(crate) fn sample_hyperball<P: ParameterSet>(
    y1: &mut [Poly],
    y2: &mut [Poly],
    seed: &[u8; CRH_BYTES],
    nonce: u16,
) -> (Zeroizing<[u8; 1]>, u16) {
    let mut ni = nonce;
    let mut samples = Zeroizing::new(Array::<[Fp96_76; N], P::Kl>::from_fn(|_| {
        [Fp96_76::ZERO; N]
    }));
    let mut signs = Zeroizing::new(Array::<[u8; N / 8], P::Kl>::default());
    loop {
        let mut sqsum = Zeroizing::new(Fp96_76::ZERO);
        for (i, (r, s)) in samples.iter_mut().zip(signs.iter_mut()).enumerate() {
            // two more samples than coordinates: one in each of the first two streams
            sample_gauss_n(r, s, &mut sqsum, seed, ni, i < 2);
            ni = ni.wrapping_add(1);
        }

        // radius / sqrt(sqsum); the scale 2^(INVSQRT_SHIFT / 2) of the root is undone by the
        // shift in RADIUS_SCALED
        let invsqrt = Zeroizing::new(fixpoint_newton_invsqrt_scaled::<P>(&sqsum));
        let factor = Zeroizing::new(fixpoint_mul_high(&invsqrt, P::RADIUS_SCALED));

        let polys = y1.iter_mut().chain(y2.iter_mut());
        for ((y, r), s) in polys.zip(samples.iter()).zip(signs.iter()) {
            for (j, (y, r)) in y.iter_mut().zip(r).enumerate() {
                let sign = Sign::from_bit((s[j / 8] >> (j % 8)) & 1);
                *y = fixpoint_mul_rnd13(r, &factor, sign);
            }
        }
        if hyperball_accept::<P>(polyfix_sqnorm2(y1, y2)) {
            break;
        }
    }
    let mut b = Zeroizing::new([0u8; 1]);
    shake256(&mut b[..], &[seed, &ni.to_le_bytes()]);
    (b, ni.wrapping_add(1))
}
