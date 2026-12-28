//! Operations on polynomials and vectors of polynomials, uniform sampling and the challenge
//! (C: `poly.c`, `polyvec.c`, `polymat.c`, and `rej_uniform`, `rej_eta` of `sampler.c`).
//!
//! Vectors are slices `&[Poly]`. The additions wrap: the values stay far below `2^31` for
//! every input that the library produces.

use crate::ct::{Sign, mask_bit_i32, mask_bit_u64, mask_neg_i32, value_barrier_u64};
use crate::decompose::decompose_hint;
use crate::hash::{RATE128, RATE256, stream128, stream256, xof256};
use crate::params::{ChallengeKind, Derived, N, ParameterSet, Poly, Q, SEED_BYTES};
use crate::reduce::{freeze2q, montgomery_reduce};
use hybrid_array::{Array, ArraySize};
use shake::XofReader;
use zeroize::Zeroizing;

/// Vector of polynomials.
pub(crate) type PolyVec<S> = Array<Poly, S>;

/// The zero vector.
pub(crate) fn zero_vec<S: ArraySize>() -> PolyVec<S> {
    Array::from_fn(|_| [0; N])
}

/// Applies `f` to every coefficient of a vector.
#[inline(always)]
pub(crate) fn map_vec(v: &mut [Poly], f: impl Fn(i32) -> i32) {
    for x in v.as_flattened_mut() {
        *x = f(*x);
    }
}

/// `a += b` without reduction. C: `poly_add`, `polyveck_add`.
pub(crate) fn add_assign(a: &mut [Poly], b: &[Poly]) {
    for (x, y) in a.as_flattened_mut().iter_mut().zip(b.as_flattened()) {
        *x = x.wrapping_add(*y);
    }
}

/// `a * b * 2^-32` coefficient by coefficient. C: `poly_pointwise_montgomery`.
pub(crate) fn pointwise_montgomery(c: &mut Poly, a: &Poly, b: &Poly) {
    for ((z, x), y) in c.iter_mut().zip(a).zip(b) {
        *z = montgomery_reduce(*x as i64 * *y as i64);
    }
}

/// `sum_j u_j * v_j * 2^-32` in the NTT domain. C: `polyvecl_pointwise_acc_montgomery`,
/// `polyvecm_pointwise_acc_montgomery` (without the temporary polynomial of C).
pub(crate) fn pointwise_acc_montgomery(w: &mut Poly, u: &[Poly], v: &[Poly]) {
    w.fill(0);
    for (a, b) in u.iter().zip(v) {
        for ((z, x), y) in w.iter_mut().zip(a).zip(b) {
            *z = z.wrapping_add(montgomery_reduce(*x as i64 * *y as i64));
        }
    }
}

/// Coefficient of the inverse CRT: `xq` if its lowest bit equals that of `x2`, else
/// `xq + q`. C: `poly_fromcrt`.
#[inline(always)]
pub(crate) fn fromcrt(xq: i32, x2: i32) -> i32 {
    xq.wrapping_add(mask_bit_i32((xq ^ x2) & 1) & Q)
}

/// Recovers a vector modulo `2q` from its value modulo `q` (`w`) and modulo 2 (`v` for the
/// first polynomial, zero for the others), reduced to `[0, 2q)`.
/// C: `polyveck_poly_fromcrt` and `polyveck_freeze2q`.
pub(crate) fn vec_fromcrt_freeze2q(w: &mut [Poly], v: &Poly) {
    if let Some((first, rest)) = w.split_first_mut() {
        for (x, x2) in first.iter_mut().zip(v) {
            *x = freeze2q(fromcrt(*x, *x2));
        }
        map_vec(rest, |x| freeze2q(fromcrt(x, 0)));
    }
}

/// High bits of every coefficient for the hint. C: `polyveck_highbits_hint`.
pub(crate) fn vec_highbits_hint<P: ParameterSet>(w: &mut [Poly], v: &[Poly]) {
    for (x, y) in w.as_flattened_mut().iter_mut().zip(v.as_flattened()) {
        *x = decompose_hint::<P>(*y);
    }
}

/// Adds `(2q - 2) / alpha_h` if `x` is negative. C: `polyveck_caddDQ2ALPHA`.
#[inline(always)]
pub(crate) fn cadd_dq2alpha<P: ParameterSet>(x: i32) -> i32 {
    x.wrapping_add(mask_neg_i32(x) & P::W1_COUNT)
}

/// Subtracts `(2q - 2) / alpha_h` if `x` is not smaller. C: `polyveck_csubDQ2ALPHA`.
#[inline(always)]
pub(crate) fn csub_dq2alpha<P: ParameterSet>(x: i32) -> i32 {
    x.wrapping_sub(!mask_neg_i32(x.wrapping_sub(P::W1_COUNT)) & P::W1_COUNT)
}

/// Multiplies by the secret sign. C: `polyvecl_cneg`, `polyveck_cneg`. **Grade C.**
///
/// [`Sign`] is made only through the value barrier, so the compiler cannot see that there are
/// just two cases.
pub(crate) fn poly_cneg(a: &mut Poly, sign: Sign) {
    for x in a {
        *x = sign.apply(*x);
    }
}

/// Squared Euclidean norm. C: `polyvecl_sqnorm2`, `polyveck_sqnorm2`.
pub(crate) fn sqnorm2(v: &[Poly]) -> u64 {
    v.as_flattened()
        .iter()
        .fold(0u64, |s, &x| s.wrapping_add((x as i64 * x as i64) as u64))
}

// ---------------------------------------------------------------------------------------
// Uniform sampling
// ---------------------------------------------------------------------------------------

/// Fills `a` with uniform values below `q` from pairs of bytes; returns how many were
/// written. C: `sampler.c` `rej_uniform`. Public data.
pub(crate) fn rej_uniform(a: &mut [i32], buf: &[u8]) -> usize {
    let mut ctr = 0;
    for b in buf.chunks_exact(2) {
        if ctr == a.len() {
            break;
        }
        let t = u16::from_le_bytes([b[0], b[1]]) as i32;
        if t < Q {
            a[ctr] = t;
            ctr += 1;
        }
    }
    ctr
}

/// `t mod 3` for a byte, without a division. C: `sampler.c` `mod3` (`mod3_leq26` and
/// `mod3_leq8` are shorter forms for small inputs with the same result).
#[inline(always)]
fn mod3(t: u32) -> i32 {
    let mut r = (t >> 4) + (t & 0xf);
    r = (r >> 2) + (r & 3);
    r = (r >> 2) + (r & 3);
    r = (r >> 2) + (r & 3);
    // r is 0..=3 with r = 3 for multiples of 3; the C code maps 2 to -1 and 3 to 0
    r as i32 - 3 * (r >> 1) as i32
}

/// Fills `a` with uniform values in `{-1, 0, 1}`, five from each byte below 243; returns how
/// many were written. C: `sampler.c` `rej_eta`. Which bytes are rejected is public, the
/// values are not (2-conversion-design 3.2).
pub(crate) fn rej_eta(a: &mut [i32], buf: &[u8]) -> usize {
    let mut ctr = 0;
    for &b in buf {
        if ctr == a.len() {
            break;
        }
        if b < 243 {
            let mut t = b as u32;
            for _ in 0..5 {
                if ctr == a.len() {
                    break;
                }
                a[ctr] = mod3(t);
                ctr += 1;
                t = (t * 171) >> 9; // t / 3 for t < 243
            }
        }
    }
    ctr
}

/// Uniform polynomial modulo `q` from `SHAKE128(seed || nonce)`. C: `poly_uniform`.
pub(crate) fn poly_uniform(a: &mut Poly, seed: &[u8; SEED_BYTES], nonce: u16) {
    let mut xof = stream128(seed, nonce);
    // 4 blocks, then one at a time. All lengths are even, so no byte is carried over.
    let mut buf = [0u8; 4 * RATE128];
    xof.read(&mut buf);
    let mut ctr = rej_uniform(a, &buf);
    while ctr < N {
        xof.read(&mut buf[..RATE128]);
        ctr += rej_uniform(&mut a[ctr..], &buf[..RATE128]);
    }
}

/// Uniform polynomial with coefficients in `{-1, 0, 1}` from `SHAKE256(seed || nonce)`.
/// C: `poly_uniform_eta`.
pub(crate) fn poly_uniform_eta(a: &mut Poly, seed: &[u8; 64], nonce: u16) {
    let mut xof = stream256(seed, nonce);
    let mut buf = Zeroizing::new([0u8; RATE256]);
    let mut ctr = 0;
    while ctr < N {
        xof.read(&mut buf[..]);
        ctr += rej_eta(&mut a[ctr..], &buf[..]);
    }
}

/// Entry `(i, j)` of the matrix `A0`. C: `polymatkm_expand_matA`, `polymatkl_expand_matA`.
pub(crate) fn expand_a_entry(a: &mut Poly, seed: &[u8; SEED_BYTES], i: usize, j: usize) {
    poly_uniform(a, seed, ((i << 8) + j) as u16);
}

/// Entry `i` of the vector `a` (modes 2 and 3). C: `polyveck_expand_vecA`.
pub(crate) fn expand_veca_entry<P: ParameterSet>(a: &mut Poly, seed: &[u8; SEED_BYTES], i: usize) {
    poly_uniform(a, seed, ((P::K << 8) + P::M + i) as u16);
}

// ---------------------------------------------------------------------------------------
// Challenge
// ---------------------------------------------------------------------------------------

/// Challenge polynomial from the packed high bits and LSBs of `w` and from `mu`.
/// C: `poly_challenge`. **Grade C.**
///
/// The challenge of a rejected attempt is not published, so this runs in constant time. Only
/// whether another XOF block is needed shows (modes 2 and 3; probability about `2^-112` and
/// `2^-35`, as noted in C).
pub(crate) fn poly_challenge<P: ParameterSet>(c: &mut Poly, highbits_lsb: &[u8], mu: &[u8; 64]) {
    let mut xof = xof256(&[highbits_lsb, mu]);
    match P::CHALLENGE {
        ChallengeKind::FixedWeight => challenge_fixed_weight(c, &mut xof, P::TAU),
        ChallengeKind::HammingWeight => challenge_hamming(c, &mut xof),
    }
}

/// All ones if `a == b`, else zero, for `a, b < 2^31`. C: `ct_mask_eq`.
#[inline(always)]
fn mask_eq(a: u32, b: u32) -> u64 {
    mask_bit_u64(((a ^ b).wrapping_sub(1) >> 31) as u64)
}

/// `1 << (k mod 64)` without a variable 64-bit shift, which is a branch on some 32-bit
/// targets. C: `ct_bit64`.
#[inline(always)]
fn bit64(k: u32) -> u64 {
    let lo = (1u32 << (k & 31)) as u64;
    let hi = mask_bit_u64(((k >> 5) & 1) as u64);
    (lo & !hi) | ((lo << 32) & hi)
}

/// For `i = n - tau, ..., n - 1`: takes the next byte `b <= i` of the stream and sets
/// `c[i] = c[b]`, `c[b] = 1`. `c` is a bit mask, and every byte of a block is processed with
/// masks: `accept` is 0 for a byte `b > i` and once all positions are set.
fn challenge_fixed_weight(c: &mut Poly, xof: &mut impl XofReader, tau: usize) {
    const WORDS: usize = N / 64;
    let mut i = (N - tau) as u32;
    let mut cbits = Zeroizing::new([0u64; WORDS]);
    let mut buf = Zeroizing::new([0u8; RATE256]);
    while i < N as u32 {
        xof.read(&mut buf[..]);
        for &byte in buf.iter() {
            let b = byte as u32;
            // i < n and b <= i. The barrier is on the flag, and both the mask and the step of
            // i are computed from the barrier's output.
            let flag = (i.wrapping_sub(N as u32) >> 31) & ((i.wrapping_sub(b) >> 31) ^ 1);
            let accept = value_barrier_u64(flag as u64);
            let accept_mask = accept.wrapping_neg();
            let (bit_i, bit_b) = (bit64(i), bit64(b));

            let mut word = 0; // t = c[b]
            for w in 0..WORDS {
                word |= cbits[w] & mask_eq(w as u32, b >> 6);
            }
            word &= bit_b;
            let half = word as u32 | (word >> 32) as u32;
            let t = mask_bit_u64(((half | half.wrapping_neg()) >> 31) as u64);
            for w in 0..WORDS {
                let mask_i = mask_eq(w as u32, i >> 6) & accept_mask;
                let mask_b = mask_eq(w as u32, b >> 6) & accept_mask;
                cbits[w] = (cbits[w] & !(bit_i & mask_i)) | (t & bit_i & mask_i);
                cbits[w] |= bit_b & mask_b;
            }
            i = i.wrapping_add(accept as u32);
        }
    }
    for (pos, x) in c.iter_mut().enumerate() {
        *x = ((cbits[pos / 64] >> (pos % 64)) & 1) as i32;
    }
}

/// C: `hammingWeight_8`.
#[inline(always)]
fn hamming_weight(x: u8) -> u32 {
    let x = (x & 0x55) + ((x >> 1) & 0x55);
    let x = (x & 0x33) + ((x >> 2) & 0x33);
    ((x & 0x0f) + (x >> 4)) as u32
}

/// 256 bits of the stream, complemented if more than 128 are set, or if exactly 128 are set
/// and the first bit is 1. The result can have fewer than `tau = 128` ones.
fn challenge_hamming(c: &mut Poly, xof: &mut impl XofReader) {
    let mut buf = Zeroizing::new([0u8; N / 8]);
    xof.read(&mut buf[..]);
    let weight: u32 = buf.iter().map(|&b| hamming_weight(b)).sum();
    let diff = 128u32.wrapping_sub(weight);
    let greater = mask_bit_i32((diff >> 31) as i32); // weight > 128
    let first = mask_bit_i32((buf[0] & 1) as i32);
    // the weight is secret for a rejected attempt; C has its barrier here
    let differs = mask_bit_i32(((diff | diff.wrapping_neg()) >> 31) as i32); // weight != 128
    let mask = (first ^ (differs & (greater ^ first))) as u8;
    for (bits, b) in c.chunks_exact_mut(8).zip(buf.iter()) {
        let b = b ^ mask;
        for (k, x) in bits.iter_mut().enumerate() {
            *x = ((b >> k) & 1) as i32;
        }
    }
}
