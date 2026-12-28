//! Key generation, signing and verification (spec 261204 Figures 13 to 15; C: `sign.c`).

use crate::ct::{Sign, value_barrier_u64};
use crate::decompose::{decompose_vk, highbits_z1, lowbits_z1};
use crate::hash::{seed_ybb, shake256};
use crate::hyperball::{
    polyfix_add, polyfix_round, polyfix_sqnorm2, sample_hyperball, sqnorm2_2z_minus_y,
};
use crate::keyrej::sk_singular_value;
use crate::ntt::{invntt_tomont, ntt};
use crate::pack::{
    MatrixKl, pack_challenge_input, pack_sig, pack_sk_secrets, pack_vk, unpack_sig,
    unpack_sk_secrets, unpack_vk, vk_in_range, vk_seed,
};
use crate::params::{
    CHALLENGE_INPUT_MAX, CRH_BYTES, DQ, Derived, N, ParameterSet, Poly, SEED_BYTES,
};
use crate::poly::{
    PolyVec, add_assign, cadd_dq2alpha, csub_dq2alpha, expand_a_entry, expand_veca_entry, map_vec,
    pointwise_acc_montgomery, pointwise_montgomery, poly_challenge, poly_cneg, poly_uniform_eta,
    sqnorm2, vec_fromcrt_freeze2q, vec_highbits_hint, zero_vec,
};
use crate::reduce::{MONT, MONTSQ, caddq, freeze, freeze2q, montgomery_reduce, reduce32_2q};
use hybrid_array::Array;
use signature::Error;
use zeroize::Zeroizing;

/// The matrix `A0` in the NTT domain, `k` rows of `m` polynomials.
type MatrixKm<P> = Array<PolyVec<<P as ParameterSet>::M>, <P as ParameterSet>::K>;

/// C: `polymatkm_expand_matA`.
fn expand_a0<P: ParameterSet>(a0: &mut MatrixKm<P>, seed: &[u8; SEED_BYTES]) {
    for (i, row) in a0.iter_mut().enumerate() {
        for (j, p) in row.iter_mut().enumerate() {
            expand_a_entry(p, seed, i, j);
        }
    }
}

/// `b = A0 s0 + s1 (+ a)`, in the form that key generation and the key check use: modulo `q`
/// in `[0, q)` with the vector `a` added (modes 2 and 3), or as `NTT(-2b)` (mode 5).
/// C: `crypto_sign_keypair_internal`.
fn compute_b<P: ParameterSet>(
    b: &mut PolyVec<P::K>,
    a0: &MatrixKm<P>,
    veca: &PolyVec<P::K>,
    s0: &PolyVec<P::M>,
    s1: &PolyVec<P::K>,
) {
    let mut s0hat = Zeroizing::new(s0.clone());
    s0hat.iter_mut().for_each(ntt);
    for (w, row) in b.iter_mut().zip(a0) {
        pointwise_acc_montgomery(w, row, &s0hat);
    }
    if P::D == 0 {
        let mut s1hat = Zeroizing::new(s1.clone());
        s1hat.iter_mut().for_each(ntt);
        map_vec(b, |x| montgomery_reduce(x as i64 * MONTSQ as i64)); // C: polyveck_frommont
        add_assign(b, &s1hat);
        // C: polyveck_double_negate, polyveck_caddq
        map_vec(b, |x| caddq(montgomery_reduce(x as i64 * MONT as i64 * -2)));
    } else {
        b.iter_mut().for_each(invntt_tomont);
        add_assign(b, s1);
        add_assign(b, veca);
        map_vec(b, freeze);
    }
}

/// Makes the signing key (C and KAT format, starts with the verification key) from a seed.
/// C: `crypto_sign_keypair_internal`.
///
/// The number of rejected candidates is public: it depends on the discarded ones only
/// (2-conversion-design 3.2).
pub(crate) fn keypair_internal<P: ParameterSet>(sk: &mut [u8], seed: &[u8; SEED_BYTES]) {
    let mut seedbuf = Zeroizing::new([0u8; 2 * SEED_BYTES + CRH_BYTES]);
    shake256(&mut seedbuf[..], &[seed]);
    let rho = vk_seed(&seedbuf[..]);
    let (sigma_key, _) = seedbuf[SEED_BYTES..].split_at(CRH_BYTES + SEED_BYTES);
    let (sigma_bytes, key) = sigma_key.split_at(CRH_BYTES);
    let mut sigma = Zeroizing::new([0u8; CRH_BYTES]);
    sigma.copy_from_slice(sigma_bytes);

    let mut a0: MatrixKm<P> = Array::from_fn(|_| zero_vec());
    expand_a0::<P>(&mut a0, &rho);
    let mut veca = zero_vec::<P::K>();
    if P::D != 0 {
        for (i, p) in veca.iter_mut().enumerate() {
            expand_veca_entry::<P>(p, &rho, i);
        }
    }

    let mut s0 = Zeroizing::new(zero_vec::<P::M>());
    let mut s1 = Zeroizing::new(zero_vec::<P::K>());
    let mut b = Zeroizing::new(zero_vec::<P::K>());
    let mut counter = 0u16;
    loop {
        for p in s0.iter_mut().chain(s1.iter_mut()) {
            poly_uniform_eta(p, &sigma, counter);
            counter = counter.wrapping_add(1);
        }
        if P::D != 0 {
            // b = 2 b1 + b0: b1 goes into the verification key, b0 is taken from s1
            compute_b::<P>(&mut b, &a0, &veca, &s0, &s1);
            for (x, s) in b.iter_mut().flatten().zip(s1.iter_mut().flatten()) {
                let (b1, b0) = decompose_vk(*x);
                *x = b1;
                *s -= b0;
            }
        }
        if sk_singular_value::<P>(&s0, &s1) <= P::SV_BOUND {
            break;
        }
    }
    if P::D == 0 {
        compute_b::<P>(&mut b, &a0, &veca, &s0, &s1);
    }
    pack_vk::<P>(&mut sk[..P::VK_BYTES], &b, &rho);
    pack_sk_secrets::<P>(sk, &s0, &s1, key);
}

/// Checks a signing key in the C and KAT format: the range of the verification key and of the
/// secret coefficients, and that the verification key belongs to them. The result is public.
///
/// Not in C, which trusts the signing key. In modes 2 and 3 key generation stores
/// `s1 = s1' - b0`, so `a + A0 s0 + s1 = 2 b1` modulo `q`, and `2 b1` is in `[0, q - 1]`.
pub(crate) fn check_sk<P: ParameterSet>(sk: &[u8]) -> bool {
    if !vk_in_range::<P>(sk) {
        return false;
    }
    let mut s0 = Zeroizing::new(zero_vec::<P::M>());
    let mut s1 = Zeroizing::new(zero_vec::<P::K>());
    let mut key = Zeroizing::new([0u8; SEED_BYTES]);
    unpack_sk_secrets::<P>(&mut s0, &mut s1, &mut key, sk);

    // `bad` is negative if a coefficient is below its range. The packing has no values above.
    let mut bad = 0i32;
    for x in s0.iter().flatten() {
        bad |= x + 1;
    }
    let bound = 1 + P::D as i32;
    for x in s1.iter().flatten() {
        bad |= x + bound;
    }
    if value_barrier_u64((bad as u32 >> 31) as u64) != 0 {
        return false;
    }

    let seed = vk_seed(sk);
    let mut a0: MatrixKm<P> = Array::from_fn(|_| zero_vec());
    expand_a0::<P>(&mut a0, &seed);
    let mut b = Zeroizing::new(zero_vec::<P::K>());
    let mut veca = zero_vec::<P::K>();
    if P::D != 0 {
        for (i, p) in veca.iter_mut().enumerate() {
            expand_veca_entry::<P>(p, &seed, i);
        }
    }
    compute_b::<P>(&mut b, &a0, &veca, &s0, &s1);
    let mut diff = 0i32;
    if P::D != 0 {
        map_vec(&mut b, |x| x.rotate_right(1)); // an odd value becomes negative
        for x in b.iter().flatten() {
            diff |= x >> 31;
        }
    }
    let mut vk = Zeroizing::new(Array::<u8, P::VkSize>::default());
    pack_vk::<P>(&mut vk, &b, &seed);
    for (x, y) in vk.iter().zip(sk) {
        diff |= (x ^ y) as i32;
    }
    value_barrier_u64(diff as u32 as u64) == 0
}

/// Whether an attempt passes both norm tests, for `n1 = ||z||^2`, `n2 = ||2z - y||^2` (scaled
/// by `2^26`) and the random byte `b`: rejects if `||z|| > B'`, or if `||2z - y|| <= B` and bit
/// 1 of `b` is set. C: `reject1`, `reject2` in `crypto_sign_signature_internal`. **Grade C.**
///
/// Each flag passes through the value barrier; the only branch is on their combination, so it
/// does not show which test failed.
pub(crate) fn sign_accept<P: ParameterSet>(n1: u64, n2: u64, b: u8) -> bool {
    let reject1 = value_barrier_u64(P::B1SQ_LN.wrapping_sub(n1) >> 63);
    let inside = value_barrier_u64(n2.wrapping_sub(P::B0SQ_LN).wrapping_sub(1) >> 63);
    let coin = value_barrier_u64(((b >> 1) & 1) as u64);
    value_barrier_u64(reject1 | (inside & coin)) == 0
}

/// Signing key, ready for signing.
struct Prepared<P: ParameterSet> {
    a1: MatrixKl<P>,
    /// `NTT(s0)`, `NTT(s1)`
    s0: Zeroizing<PolyVec<P::M>>,
    s1: Zeroizing<PolyVec<P::K>>,
}

/// Signs `mu` with the randomness `rnd`. The signing key is not checked. C:
/// `crypto_sign_signature_internal` after the computation of `mu`. **Grade C.**
///
/// # Errors
/// After 2^16 nonces, as in C. With a valid key this has negligible probability.
pub(crate) fn sign_mu<P: ParameterSet>(
    sig: &mut [u8],
    sk: &[u8],
    mu: &[u8; CRH_BYTES],
    rnd: &[u8; SEED_BYTES],
) -> Result<(), Error> {
    let mut key = Zeroizing::new([0u8; SEED_BYTES]);
    let mut prepared = Prepared::<P> {
        a1: Array::from_fn(|_| zero_vec()),
        s0: Zeroizing::new(zero_vec()),
        s1: Zeroizing::new(zero_vec()),
    };
    unpack_vk::<P>(&mut prepared.a1, sk);
    unpack_sk_secrets::<P>(&mut prepared.s0, &mut prepared.s1, &mut key, sk);
    prepared
        .s0
        .iter_mut()
        .chain(prepared.s1.iter_mut())
        .for_each(ntt);

    let mut seed = Zeroizing::new([0u8; CRH_BYTES]);
    seed_ybb(&mut seed, &key, rnd, mu);

    let mut nonce = 0u16;
    let mut used = 0u32;
    loop {
        let start = nonce;
        let done = attempt(sig, &prepared, mu, &seed, &mut nonce);
        // Past 2^16 nonces the counter wraps around and the attempts repeat. C makes this
        // check before the attempt is finished; the result is the same.
        used += nonce.wrapping_sub(start) as u32;
        if used > 1 << 16 {
            sig.fill(0);
            return Err(Error::new());
        }
        if done.is_some() {
            return Ok(());
        }
    }
}

/// One signing attempt. `None` if it is rejected, which is public (2-conversion-design 3.2).
///
/// Everything that depends on `y` or on the secret key lives in this function and is zeroized
/// at its end, also for a rejected attempt: C keeps values of the last rejected attempt when
/// the nonces run out (BUG-HAETAE-004).
fn attempt<P: ParameterSet>(
    sig: &mut [u8],
    key: &Prepared<P>,
    mu: &[u8; CRH_BYTES],
    seed: &[u8; CRH_BYTES],
    nonce: &mut u16,
) -> Option<()> {
    // 1. Sample y = (y1, y2) from the hyperball
    let mut y1 = Zeroizing::new(zero_vec::<P::L>());
    let mut y2 = Zeroizing::new(zero_vec::<P::K>());
    let (b, next) = sample_hyperball::<P>(&mut y1, &mut y2, seed, *nonce);
    *nonce = next;

    // 2. w = A round(y) mod 2q, and the challenge from its high bits and the LSB of round(y)[0]
    let mut z1rnd = Zeroizing::new(zero_vec::<P::L>());
    let mut z2rnd = Zeroizing::new(zero_vec::<P::K>());
    polyfix_round(&mut z1rnd, &y1);
    polyfix_round(&mut z2rnd, &y2);
    let mut lsb = Zeroizing::new([0; N]);
    lsb.copy_from_slice(&z1rnd[0]);
    z1rnd.iter_mut().for_each(ntt);
    let mut ay = Zeroizing::new(zero_vec::<P::K>());
    for ((w, row), y) in ay.iter_mut().zip(&key.a1).zip(z2rnd.iter()) {
        pointwise_acc_montgomery(w, row, &z1rnd);
        invntt_tomont(w);
        for (x, y) in w.iter_mut().zip(y) {
            *x = x.wrapping_add(y.wrapping_mul(2));
        }
    }
    vec_fromcrt_freeze2q(&mut ay, &lsb);
    let mut highbits = Zeroizing::new(zero_vec::<P::K>());
    vec_highbits_hint::<P>(&mut highbits, &ay);

    let mut c = Zeroizing::new([0; N]);
    {
        let mut buf = Zeroizing::new([0u8; CHALLENGE_INPUT_MAX]);
        let buf = &mut buf[..P::CHALLENGE_INPUT];
        pack_challenge_input::<P>(buf, &highbits, &lsb);
        poly_challenge::<P>(&mut c, buf, mu);
    }

    // 3. z = y + (-1)^b c s for s = (1, s0, s1)
    let mut z1 = Zeroizing::new(zero_vec::<P::L>());
    let mut z2 = Zeroizing::new(zero_vec::<P::K>());
    {
        let sign = Sign::from_bit(b[0] & 1);
        let mut chat = Zeroizing::new([0; N]);
        chat.copy_from_slice(&c[..]);
        ntt(&mut chat);
        let mut cs = Zeroizing::new([0; N]);
        cs.copy_from_slice(&c[..]);
        poly_cneg(&mut cs, sign);
        polyfix_add(&mut z1[0], &y1[0], &cs);
        let ys = y1[1..].iter().chain(y2.iter());
        let zs = z1[1..].iter_mut().chain(z2.iter_mut());
        for ((z, y), s) in zs.zip(ys).zip(key.s0.iter().chain(key.s1.iter())) {
            pointwise_montgomery(&mut cs, &chat, s);
            invntt_tomont(&mut cs);
            poly_cneg(&mut cs, sign);
            polyfix_add(z, y, &cs);
        }
    }
    let n1 = polyfix_sqnorm2(&z1, &z2);
    let n2 = sqnorm2_2z_minus_y(&z1, &y1).wrapping_add(sqnorm2_2z_minus_y(&z2, &y2));
    if !sign_accept::<P>(n1, n2, b[0]) {
        return None;
    }

    // 4. Hint: difference of the high bits of w and of w - 2 round(z2)
    polyfix_round(&mut z1rnd, &z1);
    polyfix_round(&mut z2rnd, &z2);
    let mut h = Zeroizing::new(zero_vec::<P::K>());
    for (x, z) in ay.iter_mut().flatten().zip(z2rnd.iter().flatten()) {
        *x = freeze2q(x.wrapping_sub(z.wrapping_mul(2)));
    }
    vec_highbits_hint::<P>(&mut h, &ay);
    for (x, w1) in h.iter_mut().flatten().zip(highbits.iter().flatten()) {
        *x = cadd_dq2alpha::<P>(w1 - *x);
    }

    // 5. Pack. An attempt whose code does not fit is dropped like a rejected one.
    let mut lb = Zeroizing::new(zero_vec::<P::L>());
    for (l, z) in lb.iter_mut().flatten().zip(z1rnd.iter_mut().flatten()) {
        *l = lowbits_z1(*z);
        *z = highbits_z1(*z);
    }
    pack_sig::<P>(sig, &c, &lb, &z1rnd, &h)
}

/// Verifies a signature. Public data only. The range of `vk` is not checked here.
/// C: `crypto_sign_verify_internal`.
pub(crate) fn verify_mu<P: ParameterSet>(
    vk: &[u8],
    mu: &[u8; CRH_BYTES],
    sig: &[u8],
) -> Result<(), Error> {
    if sig.len() != P::SIG_BYTES {
        return Err(Error::new());
    }
    let mut c = [0; N];
    let mut z1 = zero_vec::<P::L>();
    let mut h = zero_vec::<P::K>();
    {
        let mut hb = zero_vec::<P::L>();
        unpack_sig::<P>(&mut c, &mut z1, &mut hb, &mut h, sig).ok_or_else(Error::new)?;
        for (l, h) in z1.iter_mut().flatten().zip(hb.iter().flatten()) {
            *l += h * 256;
        }
    }
    let norm1 = sqnorm2(&z1);
    let mut wprime = [0; N];
    for ((w, z), c) in wprime.iter_mut().zip(&z1[0]).zip(&c) {
        *w = (z - c) & 1;
    }

    // w = A1 round(z1) - q c j mod 2q
    let mut w = zero_vec::<P::K>();
    {
        let mut a1: MatrixKl<P> = Array::from_fn(|_| zero_vec());
        unpack_vk::<P>(&mut a1, vk);
        z1.iter_mut().for_each(ntt);
        for (w, row) in w.iter_mut().zip(&a1) {
            pointwise_acc_montgomery(w, row, &z1);
            invntt_tomont(w);
        }
    }
    vec_fromcrt_freeze2q(&mut w, &wprime);

    // w1 from the hint, and z2 from w1
    let mut w1 = zero_vec::<P::K>();
    vec_highbits_hint::<P>(&mut w1, &w);
    add_assign(&mut w1, &h);
    map_vec(&mut w1, csub_dq2alpha::<P>);
    let z2 = &mut w;
    for (x, w1) in z2.iter_mut().flatten().zip(w1.iter().flatten()) {
        *x = w1 * P::ALPHA_H - *x;
    }
    for (x, l) in z2[0].iter_mut().zip(&wprime) {
        *x += l;
    }
    map_vec(z2, |x| reduce32_2q(x) >> 1);

    // floor(B''^2) as in C: the closed ball (BUG-HAETAE-002)
    if norm1.wrapping_add(sqnorm2(z2)) > P::B2SQ {
        return Err(Error::new());
    }

    let mut buf = [0u8; CHALLENGE_INPUT_MAX];
    let buf = &mut buf[..P::CHALLENGE_INPUT];
    pack_challenge_input::<P>(buf, &w1, &wprime);
    let mut c2: Poly = [0; N];
    poly_challenge::<P>(&mut c2, buf, mu);
    if c == c2 { Ok(()) } else { Err(Error::new()) }
}

const _: () = assert!(DQ == 129_026);
