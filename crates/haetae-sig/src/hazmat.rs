//! Deterministic and internal functions, for known-answer and function-level tests.
//!
//! **No semver guarantees.** Misuse (unchecked keys, repeated or biased randomness) breaks
//! security. The names are those of the test catalog (`docs/haetae/3-test-design.md` 10.1);
//! the table in `docs/haetae/4-intervention-log.md` maps them to the C functions.
//!
//! The functions give the same bits as C over the input range where C has no undefined
//! behavior (ADR-0023). Outside that range the result is unspecified, and some functions can
//! panic in builds with overflow checks.

use crate::params::{CRH_BYTES, Derived, HIGHBITS_BYTES, SEED_BYTES};
use crate::{ct::Sign, decompose, hash, hyperball, keyrej, ntt, pack, poly, reduce, sampler, sign};
use hybrid_array::Array;
use shake::XofReader;
use signature::Error;

pub use crate::fixpoint::Fp96_76;
pub use crate::params::{ChallengeKind, ParameterSet, Poly};

/// Vector of polynomials.
pub type PolyVec<S> = Array<Poly, S>;
/// The matrix `A1` in the NTT domain, `k` rows of `l` polynomials.
pub type MatrixKl<P> = Array<PolyVec<<P as ParameterSet>::L>, <P as ParameterSet>::K>;
/// `(c, LowBits(z1), HighBits(z1), h)`.
pub type SigParts<P> = (
    Poly,
    PolyVec<<P as ParameterSet>::L>,
    PolyVec<<P as ParameterSet>::L>,
    PolyVec<<P as ParameterSet>::K>,
);
/// `(s0, s1, K)`.
pub type SkParts<P> = (
    PolyVec<<P as ParameterSet>::M>,
    PolyVec<<P as ParameterSet>::K>,
    [u8; SEED_BYTES],
);

/// The constants of the parameter set in the order of the catalog: `K, L, M, TAU, ALPHA_H,
/// B0SQ, B1SQ, B2SQ, B0SQ 2^26, B1SQ 2^26, SV_BOUND, SV_MARGIN`, radius, scaled radius,
/// `INVSQRT_SHIFT`, first Newton iterate (2 words), `VK_COEFF_MAX`, base lengths of the codes of
/// `HighBits(z1)` and `h`, alphabet size and offset of `HighBits(z1)` and of `h`, sizes of the
/// verification key, signing key and signature.
#[must_use]
pub fn constants<P: ParameterSet>() -> [i64; 27] {
    [
        P::K as i64,
        P::L as i64,
        P::M as i64,
        P::TAU as i64,
        P::ALPHA_H as i64,
        P::B0SQ as i64,
        P::B1SQ as i64,
        P::B2SQ as i64,
        P::B0SQ_LN as i64,
        P::B1SQ_LN as i64,
        P::SV_BOUND,
        P::SV_MARGIN,
        P::RADIUS as i64,
        P::RADIUS_SCALED as i64,
        P::INVSQRT_SHIFT as i64,
        P::INVSQRT_START[0] as i64,
        P::INVSQRT_START[1] as i64,
        P::VK_COEFF_MAX as i64,
        P::BASE_HB as i64,
        P::BASE_H as i64,
        P::RANS_HB.count as i64,
        P::RANS_HB.offset as i64,
        P::RANS_H.count as i64,
        P::RANS_H.offset as i64,
        P::VK_BYTES as i64,
        P::SK_BYTES as i64,
        P::SIG_BYTES as i64,
    ]
}

// ---- hash and streams

/// SHAKE128.
pub fn shake128(out: &mut [u8], input: &[u8]) {
    hash::shake128(out, &[input]);
}

/// SHAKE256.
pub fn shake256(out: &mut [u8], input: &[u8]) {
    hash::shake256(out, &[input]);
}

/// First two blocks of `SHAKE128(seed || nonce)`.
#[must_use]
pub fn stream128(seed: &[u8; SEED_BYTES], nonce: u16) -> [u8; 2 * hash::RATE128] {
    let mut out = [0; 2 * hash::RATE128];
    hash::stream128(seed, nonce).read(&mut out);
    out
}

/// First two blocks of `SHAKE256(seed || nonce)`.
#[must_use]
pub fn stream256(seed: &[u8; CRH_BYTES], nonce: u16) -> [u8; 2 * hash::RATE256] {
    let mut out = [0; 2 * hash::RATE256];
    hash::stream256(seed, nonce).read(&mut out);
    out
}

/// `SHAKE256(vk || |ctx| || ctx || msg)`. `None` if `ctx` is longer than 255 bytes.
#[must_use]
pub fn mu<P: ParameterSet>(
    vk: &Array<u8, P::VkSize>,
    ctx: &[u8],
    msg: &[u8],
) -> Option<[u8; CRH_BYTES]> {
    (ctx.len() <= 255).then(|| hash::mu(vk, ctx, &[msg]))
}

/// `SHAKE256(K || rnd || mu)`.
#[must_use]
pub fn seed_ybb(
    key: &[u8; SEED_BYTES],
    rnd: &[u8; SEED_BYTES],
    mu: &[u8; CRH_BYTES],
) -> [u8; CRH_BYTES] {
    let mut out = [0; CRH_BYTES];
    hash::seed_ybb(&mut out, key, rnd, mu);
    out
}

// ---- reduction, NTT, decomposition

/// `a 2^-32 mod q`, signed.
#[must_use]
pub fn montgomery_reduce(a: i64) -> i32 {
    reduce::montgomery_reduce(a)
}

/// Adds `q` to negative coefficients.
#[must_use]
pub fn poly_caddq(a: &Poly) -> Poly {
    a.map(reduce::caddq)
}

/// Coefficients modulo `q` in `[0, q)`.
#[must_use]
pub fn poly_freeze(a: &Poly) -> Poly {
    a.map(reduce::freeze)
}

/// Coefficients modulo `2q` in `[0, 2q)`.
#[must_use]
pub fn poly_freeze2q(a: &Poly) -> Poly {
    a.map(reduce::freeze2q)
}

/// Coefficients modulo `2q` in `[-q, q)`.
#[must_use]
pub fn poly_reduce2q(a: &Poly) -> Poly {
    a.map(reduce::reduce32_2q)
}

/// Forward NTT.
pub fn poly_ntt(a: &mut Poly) {
    ntt::ntt(a);
}

/// Inverse NTT and multiplication by `2^32`.
pub fn poly_invntt_tomont(a: &mut Poly) {
    ntt::invntt_tomont(a);
}

/// Products of the coefficients times `2^-32`.
#[must_use]
pub fn poly_pointwise_montgomery(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0; 256];
    poly::pointwise_montgomery(&mut c, a, b);
    c
}

/// `HighBits` for `alpha = 256`.
#[must_use]
pub fn poly_highbits(a: &Poly) -> Poly {
    a.map(decompose::highbits_z1)
}

/// `LowBits` for `alpha = 256`.
#[must_use]
pub fn poly_lowbits(a: &Poly) -> Poly {
    a.map(decompose::lowbits_z1)
}

/// High bits for the hint.
#[must_use]
pub fn poly_highbits_hint<P: ParameterSet>(a: &Poly) -> Poly {
    a.map(decompose::decompose_hint::<P>)
}

/// Lowest bits.
#[must_use]
pub fn poly_lsb(a: &Poly) -> Poly {
    a.map(|x| x & 1)
}

/// Inverse CRT with zero modulo 2.
#[must_use]
pub fn poly_fromcrt0(a: &Poly) -> Poly {
    a.map(|x| poly::fromcrt(x, 0))
}

/// Inverse CRT: `a` modulo `q` and `v` modulo 2.
#[must_use]
pub fn poly_fromcrt(a: &Poly, v: &Poly) -> Poly {
    core::array::from_fn(|i| poly::fromcrt(a[i], v[i]))
}

/// `(high, low)` with `a = 2 high + low`.
#[must_use]
pub fn poly_decompose_vk(a: &Poly) -> (Poly, Poly) {
    let t = a.map(decompose::decompose_vk);
    (t.map(|x| x.0), t.map(|x| x.1))
}

/// `256 high + low`.
#[must_use]
pub fn poly_compose(high: &Poly, low: &Poly) -> Poly {
    core::array::from_fn(|i| high[i].wrapping_mul(256).wrapping_add(low[i]))
}

/// Adds `(2q - 2) / alpha_h` to negative coefficients.
#[must_use]
pub fn poly_cadd_dq2alpha<P: ParameterSet>(a: &Poly) -> Poly {
    a.map(poly::cadd_dq2alpha::<P>)
}

/// Subtracts `(2q - 2) / alpha_h` from coefficients that are not smaller.
#[must_use]
pub fn poly_csub_dq2alpha<P: ParameterSet>(a: &Poly) -> Poly {
    a.map(poly::csub_dq2alpha::<P>)
}

/// `(-1)^b a`; only bit 0 of `b` is used.
pub fn poly_cneg(a: &mut Poly, b: u8) {
    poly::poly_cneg(a, Sign::from_bit(b & 1));
}

// ---- uniform sampling, challenge

/// Uniform values below `q` from `buf`; returns how many were written to `a`.
pub fn rej_uniform(a: &mut [i32], buf: &[u8]) -> usize {
    poly::rej_uniform(a, buf)
}

/// Values in `{-1, 0, 1}` from `buf`; returns how many were written to `a`.
pub fn rej_eta(a: &mut [i32], buf: &[u8]) -> usize {
    poly::rej_eta(a, buf)
}

/// Uniform polynomial modulo `q`.
#[must_use]
pub fn poly_uniform(seed: &[u8; SEED_BYTES], nonce: u16) -> Poly {
    let mut a = [0; 256];
    poly::poly_uniform(&mut a, seed, nonce);
    a
}

/// Uniform polynomial with coefficients in `{-1, 0, 1}`.
#[must_use]
pub fn poly_uniform_eta(seed: &[u8; CRH_BYTES], nonce: u16) -> Poly {
    let mut a = [0; 256];
    poly::poly_uniform_eta(&mut a, seed, nonce);
    a
}

/// Challenge polynomial from the packed high bits and LSBs (`288 K + 32` bytes) and `mu`.
#[must_use]
pub fn poly_challenge<P: ParameterSet>(highbits_lsb: &[u8], mu: &[u8; CRH_BYTES]) -> Poly {
    let mut c = [0; 256];
    poly::poly_challenge::<P>(&mut c, highbits_lsb, mu);
    c
}

/// Length of the challenge input, `288 K + 32`.
#[must_use]
pub const fn challenge_input_len<P: ParameterSet>() -> usize {
    HIGHBITS_BYTES * P::K + 32
}

/// Writes the challenge input to `out`, which must have [`challenge_input_len`] bytes.
pub fn pack_challenge_input<P: ParameterSet>(out: &mut [u8], w1: &PolyVec<P::K>, lsb: &Poly) {
    out.fill(0);
    pack::pack_challenge_input::<P>(out, w1, lsb);
}

// ---- fixed point

/// `x y`, rounded.
#[must_use]
pub fn fixpoint_mul(x: &Fp96_76, y: &Fp96_76) -> Fp96_76 {
    crate::fixpoint::fixpoint_mul(x, y)
}

/// `x^2`, truncated.
#[must_use]
pub fn fixpoint_square(x: &Fp96_76) -> Fp96_76 {
    crate::fixpoint::fixpoint_square(x)
}

/// `x^2`, rounded.
#[must_use]
pub fn fixpoint_square_rnd(x: &Fp96_76) -> Fp96_76 {
    crate::fixpoint::fixpoint_square_rnd(x)
}

/// `x y` for `y = y_int 2^48 / 2^76`.
#[must_use]
pub fn fixpoint_mul_high(x: &Fp96_76, y: u64) -> Fp96_76 {
    crate::fixpoint::fixpoint_mul_high(x, y)
}

/// Scaled inverse square root.
#[must_use]
pub fn fixpoint_newton_invsqrt_scaled<P: ParameterSet>(x: &Fp96_76) -> Fp96_76 {
    crate::fixpoint::fixpoint_newton_invsqrt_scaled::<P>(x)
}

/// `(-1)^sign x y`, rounded to 13 fraction bits; only bit 0 of `sign` is used.
#[must_use]
pub fn fixpoint_mul_rnd13(x: &Fp96_76, y: &Fp96_76, sign: u8) -> i32 {
    crate::fixpoint::fixpoint_mul_rnd13(x, y, Sign::from_bit(sign & 1))
}

/// `ceil(a b / 2^48)`, in the form for this target.
#[must_use]
pub fn smulh48(a: i64, b: u64) -> i64 {
    crate::fixpoint::smulh48(a, b)
}

/// `a b` as (low, high), in the form for this target.
#[must_use]
pub fn mul64(a: u64, b: u64) -> [u64; 2] {
    crate::fixpoint::mul64(a, b)
}

/// `a^2` as (low, high), in the form for this target.
#[must_use]
pub fn sq64(a: u64) -> [u64; 2] {
    crate::fixpoint::sq64(a)
}

/// [`smulh48`] in the form for 32-bit targets.
#[must_use]
pub fn smulh48_split32(a: i64, b: u64) -> i64 {
    crate::fixpoint::smulh48_split32(a, b)
}

/// [`mul64`] in the form for 32-bit targets.
#[must_use]
pub fn mul64_split32(a: u64, b: u64) -> [u64; 2] {
    crate::fixpoint::mul64_split32(a, b)
}

/// [`sq64`] in the form for 32-bit targets.
#[must_use]
pub fn sq64_split32(a: u64) -> [u64; 2] {
    crate::fixpoint::sq64_split32(a)
}

// ---- Gaussian and hyperball samplers

/// Table lookup for an 83-bit input.
#[must_use]
pub fn sample_gauss83(rand_lo: u64, rand_hi: u32) -> u64 {
    sampler::sample_gauss83(rand_lo, rand_hi)
}

/// [`sample_gauss83`] on 28-bit limbs. The library does not use this form.
#[must_use]
pub fn sample_gauss83_limb32(rand_lo: u64, rand_hi: u32) -> u64 {
    sampler::sample_gauss83_limb32(rand_lo, rand_hi)
}

/// `exp(-x / 2^48) 2^48`.
#[must_use]
pub fn approx_exp(x: u64) -> u64 {
    sampler::approx_exp(x)
}

/// One candidate: `(accepted, r, r^2)`.
#[must_use]
pub fn sample_gauss_sigma76(rand: &[u8; sampler::GAUSS_RAND_BYTES]) -> (u8, Fp96_76, Fp96_76) {
    let (mut r, mut sqr) = (Fp96_76::ZERO, Fp96_76::ZERO);
    let accepted = sampler::sample_gauss_sigma76(&mut r, &mut sqr, rand);
    (accepted as u8, r, sqr)
}

/// Samples from the candidates in `buf`; returns the number of accepted ones. `r` needs `len`
/// places, or `len - 1` with `dont_write_last`.
pub fn sample_gauss(
    r: &mut [Fp96_76],
    sqsum: &mut Fp96_76,
    buf: &[u8],
    len: usize,
    dont_write_last: bool,
) -> usize {
    sampler::sample_gauss(r, sqsum, buf, len, dont_write_last)
}

/// 256 samples, their signs and the sum of squares; `extra` is `len = 257` in C.
pub fn sample_gauss_n(
    r: &mut [Fp96_76; 256],
    signs: &mut [u8; 32],
    sqsum: &mut Fp96_76,
    seed: &[u8; CRH_BYTES],
    nonce: u16,
    extra: bool,
) {
    sampler::sample_gauss_n(r, signs, sqsum, seed, nonce, extra);
}

/// `(y1, y2, b, next nonce)`.
#[must_use]
pub fn sample_hyperball<P: ParameterSet>(
    seed: &[u8; CRH_BYTES],
    nonce: u16,
) -> (PolyVec<P::L>, PolyVec<P::K>, u8, u16) {
    let (mut y1, mut y2) = (poly::zero_vec(), poly::zero_vec());
    let (b, next) = hyperball::sample_hyperball::<P>(&mut y1, &mut y2, seed, nonce);
    (y1, y2, b[0], next)
}

/// Rounds the coefficients to integers.
#[must_use]
pub fn polyfix_round(a: &Poly) -> Poly {
    a.map(hyperball::fix_round)
}

/// `a + 2^13 b`.
#[must_use]
pub fn polyfix_add(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0; 256];
    hyperball::polyfix_add(&mut c, a, b);
    c
}

/// Squared norm of `(a, b)`, scaled by `2^26`.
#[must_use]
pub fn polyfix_sqnorm2<P: ParameterSet>(a: &PolyVec<P::L>, b: &PolyVec<P::K>) -> u64 {
    hyperball::polyfix_sqnorm2(a, b)
}

/// Whether the hyperball sampler keeps a candidate of this squared norm, scaled by `2^26`.
#[must_use]
pub fn hyperball_accept<P: ParameterSet>(sqnorm: u64) -> bool {
    hyperball::hyperball_accept::<P>(sqnorm)
}

/// Whether a signing attempt with `||z||^2 = n1`, `||2z - y||^2 = n2` (scaled by `2^26`) and the
/// random byte `b` passes both norm tests.
#[must_use]
pub fn sign_accept<P: ParameterSet>(n1: u64, n2: u64, b: u8) -> bool {
    sign::sign_accept::<P>(n1, n2, b)
}

// ---- key rejection

/// FFT of a polynomial, (real, imaginary) with 16 fraction bits.
#[must_use]
pub fn fft(a: &Poly) -> [(i32, i32); 256] {
    let mut r = [(0, 0); 256];
    keyrej::fft(&mut r, a);
    r
}

/// Bound of the squared singular value of `(s0, s1)`.
#[must_use]
pub fn sk_singular_value<P: ParameterSet>(s0: &PolyVec<P::M>, s1: &PolyVec<P::K>) -> i64 {
    keyrej::sk_singular_value::<P>(s0, s1)
}

// ---- encoding

/// Encodes `h` into `buf` (`256 K` bytes) and returns the length.
pub fn encode_h<P: ParameterSet>(buf: &mut [u8], h: &PolyVec<P::K>) -> Option<usize> {
    crate::encoding::encode_h::<P>(buf, h)
}

/// Encodes `HighBits(z1)` into `buf` (`256 L` bytes) and returns the length.
pub fn encode_hb_z1<P: ParameterSet>(buf: &mut [u8], hb: &PolyVec<P::L>) -> Option<usize> {
    crate::encoding::encode_hb_z1::<P>(buf, hb)
}

/// Decodes `h`; `None` unless `buf` is one canonical code.
#[must_use]
pub fn decode_h<P: ParameterSet>(buf: &[u8]) -> Option<PolyVec<P::K>> {
    let mut h = poly::zero_vec();
    crate::encoding::decode_h::<P>(&mut h, buf).map(|()| h)
}

/// Decodes `HighBits(z1)`; `None` unless `buf` is one canonical code.
#[must_use]
pub fn decode_hb_z1<P: ParameterSet>(buf: &[u8]) -> Option<PolyVec<P::L>> {
    let mut hb = poly::zero_vec();
    crate::encoding::decode_hb_z1::<P>(&mut hb, buf).map(|()| hb)
}

/// `seed || b`.
#[must_use]
pub fn pack_vk<P: ParameterSet>(
    b: &PolyVec<P::K>,
    seed: &[u8; SEED_BYTES],
) -> Array<u8, P::VkSize> {
    let mut vk = Array::default();
    pack::pack_vk::<P>(&mut vk, b, seed);
    vk
}

/// The matrix `A1` in the NTT domain; `None` if a coefficient of `b` is out of range.
#[must_use]
pub fn unpack_vk<P: ParameterSet>(vk: &Array<u8, P::VkSize>) -> Option<MatrixKl<P>> {
    if !pack::vk_in_range::<P>(vk) {
        return None;
    }
    let mut a1 = Array::from_fn(|_| poly::zero_vec());
    pack::unpack_vk::<P>(&mut a1, vk);
    Some(a1)
}

/// `vk || s0 || s1 || key`.
#[must_use]
pub fn pack_sk<P: ParameterSet>(
    vk: &Array<u8, P::VkSize>,
    s0: &PolyVec<P::M>,
    s1: &PolyVec<P::K>,
    key: &[u8; SEED_BYTES],
) -> Array<u8, P::SkSize> {
    let mut sk: Array<u8, P::SkSize> = Array::default();
    sk[..P::VK_BYTES].copy_from_slice(vk);
    pack::pack_sk_secrets::<P>(&mut sk, s0, s1, key);
    sk
}

/// Secret part of a signing key, not checked.
#[must_use]
pub fn unpack_sk<P: ParameterSet>(sk: &Array<u8, P::SkSize>) -> SkParts<P> {
    let (mut s0, mut s1, mut key) = (poly::zero_vec(), poly::zero_vec(), [0; SEED_BYTES]);
    pack::unpack_sk_secrets::<P>(&mut s0, &mut s1, &mut key, sk);
    (s0, s1, key)
}

/// Packs a signature; `None` if the codes do not fit.
#[must_use]
pub fn pack_sig<P: ParameterSet>(
    c: &Poly,
    lb_z1: &PolyVec<P::L>,
    hb_z1: &PolyVec<P::L>,
    h: &PolyVec<P::K>,
) -> Option<P::SigBytes> {
    let mut sig = P::ZERO_SIG;
    pack::pack_sig::<P>(AsMut::<[u8]>::as_mut(&mut sig), c, lb_z1, hb_z1, h).map(|()| sig)
}

/// Unpacks a signature; `None` if it is malformed or has a wrong length.
#[must_use]
pub fn unpack_sig<P: ParameterSet>(sig: &[u8]) -> Option<SigParts<P>> {
    if sig.len() != P::SIG_BYTES {
        return None;
    }
    let mut c = [0; 256];
    let (mut lb, mut hb, mut h) = (poly::zero_vec(), poly::zero_vec(), poly::zero_vec());
    pack::unpack_sig::<P>(&mut c, &mut lb, &mut hb, &mut h, sig).map(|()| (c, lb, hb, h))
}

// ---- key generation, signing, verification

/// Signing key in the C and KAT format from a seed. Its first `VK_BYTES` bytes are the
/// verification key.
#[must_use]
pub fn keypair_internal<P: ParameterSet>(seed: &[u8; SEED_BYTES]) -> Array<u8, P::SkSize> {
    let mut sk = Array::default();
    sign::keypair_internal::<P>(&mut sk, seed);
    sk
}

/// Signs with the given randomness. The signing key is **not** checked (ADR-0023 D-2).
///
/// # Errors
/// If `ctx` is longer than 255 bytes, or after 2^16 nonces.
pub fn sign_internal<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    rnd: &[u8; SEED_BYTES],
    ctx: &[u8],
    msg: &[u8],
) -> Result<P::SigBytes, Error> {
    if ctx.len() > 255 {
        return Err(Error::new());
    }
    sign_mu::<P>(sk, rnd, &hash::mu(&sk[..P::VK_BYTES], ctx, &[msg]))
}

/// [`sign_internal`] from `mu`.
///
/// # Errors
/// After 2^16 nonces.
pub fn sign_mu<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    rnd: &[u8; SEED_BYTES],
    mu: &[u8; CRH_BYTES],
) -> Result<P::SigBytes, Error> {
    let mut sig = P::ZERO_SIG;
    sign::sign_mu::<P>(AsMut::<[u8]>::as_mut(&mut sig), sk, mu, rnd)?;
    Ok(sig)
}

/// Verifies a signature. As in C, a verification key with a coefficient out of range is an
/// error.
///
/// # Errors
/// If the signature is not valid, the key is out of range or `ctx` is longer than 255 bytes.
pub fn verify_internal<P: ParameterSet>(
    vk: &Array<u8, P::VkSize>,
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    if ctx.len() > 255 || !pack::vk_in_range::<P>(vk) {
        return Err(Error::new());
    }
    sign::verify_mu::<P>(vk, &hash::mu(vk, ctx, &[msg]), sig)
}
