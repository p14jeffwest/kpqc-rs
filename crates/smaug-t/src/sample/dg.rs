//! Discrete Gaussian sampler for the key generation error (spec Figure 5; C: `dg.c`).
//!
//! Bit-sliced Boolean formulas after Karmakar, Roy, Reparaz, Vercauteren and
//! Verbauwhede, IEEE TC 2018. No table lookup and no branch.

use crate::hash::shake256;
use crate::params::{N, ParameterSet};
use crate::poly::{Poly, PolyVec, zero_vec};
use zeroize::Zeroize;

/// Random bits per coefficient (C: `SMAUGT_DG_RAND_BITS`).
const DG_RAND_BITS: usize = 10;
/// 64-bit words of randomness per polynomial (C: `SMAUGT_DG_SMAUGT_SEED_LEN`).
pub const DG_SEED_WORDS: usize = DG_RAND_BITS * N / 64;

/// Loads the 320-byte XOF output into 40 words: word `10 i + j` takes bytes
/// `80 i + j + 10 b` for `b = 0..8` (byte `b` in bits `8b..8b+8`).
///
/// C: `dg.c` `load64_littleendian` (v1.2.0+, BUG-SMAUG-002 fixed).
#[must_use]
pub fn load64_le(input: &[u8; DG_SEED_WORDS * 8]) -> [u64; DG_SEED_WORDS] {
    let mut out = [0u64; DG_SEED_WORDS];
    for (o, blk) in out.chunks_exact_mut(10).zip(input.chunks_exact(80)) {
        for (j, w) in o.iter_mut().enumerate() {
            let mut v = 0u64;
            for b in 0..8 {
                v |= u64::from(blk[j + 10 * b]) << (8 * b);
            }
            *w = v;
        }
    }
    out
}

/// One error polynomial from a 33-byte seed, scaled by `2^(16 - log q)`.
///
/// Spec: Figure 5 (dGaussian). C: `dg.c` `d_gaussian_poly`. The scaling is a
/// wrapping multiplication (C v1.2.1 multiplies to avoid the left shift of a
/// negative value, BUG-SMAUG-001).
#[must_use]
pub fn d_gaussian_poly<P: ParameterSet>(seed: &[u8; 33]) -> Poly {
    let mut buf = [0u8; DG_SEED_WORDS * 8];
    shake256(&mut buf, seed);
    let mut seed_temp = load64_le(&buf);
    let mut s = [0u64; 2];
    let scale = 1u16 << (16 - P::LOG_Q);
    let mut op = [0i16; N];

    for (c, x) in op.chunks_exact_mut(64).zip(seed_temp.chunks_exact(DG_RAND_BITS)) {
        s[0] = (x[0] & x[1] & x[2] & x[3] & x[4] & x[5] & x[7] & !x[8])
            | (x[0] & x[3] & x[4] & x[5] & x[6] & x[8])
            | (x[1] & x[3] & x[4] & x[5] & x[6] & x[8])
            | (x[2] & x[3] & x[4] & x[5] & x[6] & x[8])
            | (!x[2] & !x[3] & !x[6] & x[8])
            | (!x[1] & !x[3] & !x[6] & x[8])
            | (x[6] & x[7] & !x[8])
            | (!x[5] & !x[6] & x[8])
            | (!x[4] & !x[6] & x[8])
            | (!x[7] & x[8]);
        s[1] = (x[1] & x[2] & x[4] & x[5] & x[7] & x[8])
            | (x[3] & x[4] & x[5] & x[7] & x[8])
            | (x[6] & x[7] & x[8]);
        for (k, v) in c.iter_mut().enumerate() {
            let mag = (((s[0] >> k) & 1) | (((s[1] >> k) & 1) << 1)) as u16;
            let sign = ((x[9] >> k) & 1) as u16;
            // conditional negation: (-sign ^ mag) + sign
            *v = (sign.wrapping_neg() ^ mag).wrapping_add(sign).wrapping_mul(scale) as i16;
        }
    }
    seed_temp.zeroize();
    buf.zeroize();
    s.zeroize();
    op
}

/// The error vector `e` from a 32-byte seed (`seed || k*i` for polynomial `i`).
///
/// Spec: Figure 5. C: `dg.c` `d_gaussian`.
#[must_use]
pub fn d_gaussian<P: ParameterSet>(seed: &[u8; 32]) -> PolyVec<P> {
    let mut e = zero_vec::<P>();
    let mut ext = [0u8; 33];
    ext[..32].copy_from_slice(seed);
    for (i, p) in e.iter_mut().enumerate() {
        ext[32] = (P::K * i) as u8;
        *p = d_gaussian_poly::<P>(&ext);
    }
    ext.zeroize();
    e
}
