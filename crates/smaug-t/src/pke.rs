//! The IND-CPA public key encryption (spec Figures 1 and 7; C: `key.c`, `indcpa.c`,
//! `ciphertext.c`).

use crate::d2::{d2_dcd, d2_ecd};
use crate::hash::{sha3_512, shake128, shake256};
use crate::pack::{
    pack_ring, pack_ring_p, pack_ring_p_prime, pack_s_poly, unpack_ring, unpack_ring_p,
    unpack_ring_p_prime, unpack_ring_vec, unpack_s_poly,
};
use crate::params::{N, ParameterSet};
use crate::mul::{MulScratch, poly_mul_acc_with};
use crate::poly::{
    Matrix, Poly, PolyVec, matrix_vec_mult_add, matrix_vec_mult_sub, sar, shl16,
    vec_vec_mult_add_with, zero_mat, zero_vec,
};
use crate::sample::{
    cbd::sp_cbd,
    dg::{d_gaussian, d_gaussian_poly},
    hwt::hwt,
};
use hybrid_array::Array;
use zeroize::Zeroize;

/// The public matrix `A`: entry `A[i][j]` is `SHAKE128(seed || i || j)` read as an
/// element of `R_q` (no rejection: `q` is a power of two).
///
/// Spec: Figure 1 (expandA, A.3). C: `key.c` `expand_A`.
#[must_use]
pub fn expand_a<P: ParameterSet>(seed: &[u8; 32]) -> Matrix<P> {
    let mut a = zero_mat::<P>();
    for (i, row) in a.iter_mut().enumerate() {
        for (j, e) in row.iter_mut().enumerate() {
            a_entry::<P>(seed, i, j, e);
        }
    }
    a
}

/// One entry `A[i][j]` of [`expand_a`], so that the KEM never holds the whole matrix.
fn a_entry<P: ParameterSet>(seed: &[u8; 32], i: usize, j: usize, out: &mut Poly) {
    let mut ext = [0u8; 34];
    ext[..32].copy_from_slice(seed);
    ext[32] = i as u8;
    ext[33] = j as u8;
    let mut buf = [0u8; 11 * N / 8];
    let buf = &mut buf[..P::PKPOLY_BYTES];
    shake128(buf, &ext);
    *out = unpack_ring::<P>(buf);
}

/// The secret vector `s`: polynomial `i` is `HWT(seed || i*k || j)` for the first
/// retry counter `j = 0, 1, ...` that succeeds.
///
/// Spec: Figures 3 and 7 (A.3: per-polynomial HWT with weight `h_s/k`).
/// C: `key.c` `expand_s`.
#[must_use]
pub fn expand_s<P: ParameterSet>(seed: &[u8; 32]) -> PolyVec<P> {
    expand_s_with::<P>(seed, hwt::<P>)
}

/// [`expand_s`] with the HWT sampler passed in, so that tests can inject failures
/// (3-test-design 10.4 H-4).
///
/// The retry counter is one byte and wraps after 256 failures, as in C (ADR-0008
/// C-3); the loop has no other bound. A failure happens with negligible probability
/// and only depends on public-length randomness (2-conversion-design section 4).
pub fn expand_s_with<P: ParameterSet>(
    seed: &[u8; 32],
    mut hwt_fn: impl FnMut(&[u8; 34]) -> Option<Poly>,
) -> PolyVec<P> {
    let mut s = zero_vec::<P>();
    for (i, p) in s.iter_mut().enumerate() {
        *p = s_poly::<P>(seed, i, &mut hwt_fn);
    }
    s
}

/// Polynomial `i` of [`expand_s_with`].
fn s_poly<P: ParameterSet>(
    seed: &[u8; 32],
    i: usize,
    hwt_fn: &mut impl FnMut(&[u8; 34]) -> Option<Poly>,
) -> Poly {
    let mut ext = [0u8; 34];
    ext[..32].copy_from_slice(seed);
    ext[32] = (i * P::K) as u8;
    let mut j: u8 = 0;
    let p = loop {
        ext[33] = j;
        j = j.wrapping_add(1);
        if let Some(q) = hwt_fn(&ext) {
            break q;
        }
    };
    ext.zeroize();
    p
}

/// `b = e - A s`, with `e` the discrete Gaussian error from `e_seed`.
///
/// Spec: Figure 7. C: `key.c` `expand_b`.
#[must_use]
pub fn expand_b<P: ParameterSet>(a: &Matrix<P>, s: &PolyVec<P>, e_seed: &[u8; 32]) -> PolyVec<P> {
    let mut b = d_gaussian::<P>(e_seed);
    matrix_vec_mult_sub::<P>(&mut b, a, s);
    b
}

/// `(A, b)` from the public seed, the secret `s` and the error seed.
///
/// Spec: Figure 7. C: `key.c` `gen_pub_key`.
#[must_use]
pub fn gen_pub_key<P: ParameterSet>(
    pk_seed: &[u8; 32],
    s: &PolyVec<P>,
    err_seed: &[u8; 32],
) -> (Matrix<P>, PolyVec<P>) {
    let a = expand_a::<P>(pk_seed);
    let b = expand_b::<P>(&a, s, err_seed);
    (a, b)
}

/// The ephemeral vector `r`: polynomial `i` is the `r` sampler applied to
/// `SHAKE256(seed || i)`.
///
/// Spec: Figures 4 and 7. C: `indcpa.c` `expand_r`.
#[must_use]
pub fn expand_r<P: ParameterSet>(seed: &[u8; 32]) -> PolyVec<P> {
    let mut r = zero_vec::<P>();
    let mut ext = [0u8; 33];
    ext[..32].copy_from_slice(seed);
    let mut buf = [0u8; 4 * N / 8];
    let b = &mut buf[..P::CBDSEED_BYTES];
    for (i, p) in r.iter_mut().enumerate() {
        ext[32] = i as u8;
        shake256(b, &ext);
        *p = sp_cbd::<P>(b);
    }
    ext.zeroize();
    buf.zeroize();
    r
}

/// Rounding from `q` to `p`: `((x + 2^(15 - log p)) & ~(2^(16 - log p) - 1)) >> (16 - log p)`.
///
/// Spec: Figure 7 (A.3: rounding is `floor(x + 1/2)`). C: `ciphertext.c` `round1`.
pub fn round1<P: ParameterSet>(a: &mut PolyVec<P>) {
    for p in a.iter_mut() {
        round_poly(p, P::LOG_P);
    }
}

/// Rounding from `q` to `p'`. Spec: Figure 7. C: `ciphertext.c` `round2`.
pub fn round2<P: ParameterSet>(a: &mut Poly) {
    round_poly(a, P::LOG_P_PRIME);
}

fn round_poly(a: &mut Poly, log: u32) {
    let add = 1u16 << (15 - log);
    let and = !((1u16 << (16 - log)) - 1);
    for c in a.iter_mut() {
        *c = (((*c as u16).wrapping_add(add) & and) >> (16 - log)) as i16;
    }
}

/// `c1 = round_p(A r)` (C's transposed storage, see [`matrix_vec_mult_add`]).
///
/// Spec: Figure 7. C: `ciphertext.c` `computeC1`.
#[must_use]
pub fn compute_c1<P: ParameterSet>(a: &Matrix<P>, r: &PolyVec<P>) -> PolyVec<P> {
    let mut c1 = zero_vec::<P>();
    matrix_vec_mult_add::<P>(&mut c1, a, r);
    round1::<P>(&mut c1);
    c1
}

/// Message encoding: `q/2 * mu` (one bit per coefficient), or D2 for TiMER.
fn encode_msg<P: ParameterSet>(mu: &[u8]) -> Poly {
    if P::TIMER {
        let mut m = [0u8; 16];
        for (d, s) in m.iter_mut().zip(mu) {
            *d = *s;
        }
        let r = d2_ecd(&m);
        m.zeroize();
        r
    } else {
        let mut c2 = [0i16; N];
        for (c, m) in c2.chunks_exact_mut(8).zip(mu) {
            for (j, v) in c.iter_mut().enumerate() {
                *v = (u16::from((m >> j) & 1) << 15) as i16;
            }
        }
        c2
    }
}

/// `c2 = round_p'(encode(mu) + b^T r)`.
///
/// Spec: Figure 7 (Figure 6 for TiMER). C: `ciphertext.c` `computeC2`.
#[must_use]
pub fn compute_c2<P: ParameterSet>(mu: &[u8], b: &PolyVec<P>, r: &PolyVec<P>) -> Poly {
    let mut c2 = [0i16; N];
    compute_c2_with::<P>(&mut c2, mu, b, r, &mut MulScratch::new());
    c2
}

fn compute_c2_with<P: ParameterSet>(
    c2: &mut Poly,
    mu: &[u8],
    b: &PolyVec<P>,
    r: &PolyVec<P>,
    s: &mut MulScratch,
) {
    *c2 = encode_msg::<P>(mu);
    vec_vec_mult_add_with::<P>(c2, b, r, 16 - P::LOG_Q, s);
    round2::<P>(c2);
}

/// PKE key generation from a 32-byte seed into the encoded keys `pk` (`seed_A || b`)
/// and `sk` (packed `s`): `(seed_s || seed_A) = SHA3-512(seed)`, `s = expand_s(seed_s)`,
/// `b = e(seed_s) - A(seed_A) s`.
///
/// To keep the stack small, `b` is computed and packed one polynomial at a time, the
/// entries of `A` are generated when used and `s` is read back from `sk`. The sums are
/// those of C (the additions are mod 2^16, so their order is free).
///
/// Spec: Figure 7 (A.3: SHA3-512 seed expansion). C: `indcpa.c` `indcpa_keypair`
/// (`expand_s`, `gen_pub_key`, `pack_enck`, `pack_deck`).
pub(crate) fn keypair_into<P: ParameterSet>(seed: &[u8; 32], pk: &mut [u8], sk: &mut [u8]) {
    let mut ext = sha3_512(seed);
    let mut seed_s = [0u8; 32];
    let mut seed_a = [0u8; 32];
    seed_s.copy_from_slice(&ext[..32]);
    seed_a.copy_from_slice(&ext[32..]);
    // two phases in their own frames, so that their stack use does not add up
    gen_s_packed::<P>(&seed_s, sk);
    gen_b_packed::<P>(&seed_s, &seed_a, sk, pk);
    ext.zeroize();
    seed_s.zeroize();
}

/// `s = expand_s(seed_s)`, packed into `sk` as it is produced.
#[inline(never)]
fn gen_s_packed<P: ParameterSet>(seed_s: &[u8; 32], sk: &mut [u8]) {
    for (i, o) in sk.chunks_exact_mut(N / 4).take(P::K).enumerate() {
        let mut p = s_poly::<P>(seed_s, i, &mut hwt::<P>);
        if let Ok(o) = <&mut [u8; N / 4]>::try_from(o) {
            pack_s_poly(o, &p);
        }
        p.zeroize();
    }
}

/// `pk = seed_A || pack(b)`, `b[i] = e[i] - ((A[i] >> m)^T s) << m` with `s` read
/// from `sk` (C: `gen_pub_key`: `expand_A`, `expand_B`, `matrix_vec_mult_sub`).
#[inline(never)]
fn gen_b_packed<P: ParameterSet>(seed_s: &[u8; 32], seed_a: &[u8; 32], sk: &[u8], pk: &mut [u8]) {
    let m = 16 - P::LOG_Q;
    let (pk_seed, pk_b) = pk.split_at_mut(32);
    pk_seed.copy_from_slice(seed_a);
    let mut ms = MulScratch::new();
    let mut e_ext = [0u8; 33];
    e_ext[..32].copy_from_slice(seed_s);
    let mut t = [0i16; N];
    let mut sj = [0i16; N];
    let mut res = [0i16; N];
    for (i, o) in pk_b.chunks_exact_mut(P::PKPOLY_BYTES).take(P::K).enumerate() {
        // C: `d_gaussian`, polynomial i
        e_ext[32] = (P::K * i) as u8;
        let mut bi = d_gaussian_poly::<P>(&e_ext);
        res = [0; N];
        for (j, sk_j) in sk.chunks_exact(N / 4).take(P::K).enumerate() {
            a_entry::<P>(seed_a, i, j, &mut t);
            for c in &mut t {
                *c = sar(*c, m);
            }
            if let Ok(sk_j) = <&[u8; N / 4]>::try_from(sk_j) {
                sj = unpack_s_poly(sk_j);
            }
            poly_mul_acc_with(&t, &sj, &mut res, &mut ms);
        }
        for (c, x) in bi.iter_mut().zip(res.iter()) {
            *c = c.wrapping_sub(shl16(*x, m));
        }
        pack_ring::<P>(o, &bi);
    }
    e_ext.zeroize();
    sj.zeroize();
    res.zeroize();
    // `ms` is zeroized on drop
}

/// PKE key generation, encoded: `(pk, sk)`.
///
/// Spec: Figure 7. C: `indcpa.c` `indcpa_keypair`.
#[must_use]
pub fn indcpa_keypair<P: ParameterSet>(
    seed: &[u8; 32],
) -> (Array<u8, P::PublicKeySize>, Array<u8, P::PkeSecretKeySize>) {
    let mut pk = Array::<u8, P::PublicKeySize>::default();
    let mut sk = Array::<u8, P::PkeSecretKeySize>::default();
    keypair_into::<P>(seed, &mut pk, &mut sk);
    (pk, sk)
}

/// Encryption with an encoded public key `pk = seed_A || b` into `ct`:
/// `c1 = round(A r)`, `c2 = round(encode(mu) + b^T r)`, `r = expand_r(seed)`.
///
/// To keep the stack small, `c1` is computed and packed one polynomial at a time, the
/// entries of `A` are generated when used and `b` is read from `pk` per polynomial.
///
/// Spec: Figure 7. C: `indcpa.c` `indcpa_enc` (`computeC1`, `computeC2`, `pack_ct`;
/// the `seed == NULL` branch is not ported: randomness comes from the KEM layer).
pub(crate) fn encrypt_into<P: ParameterSet>(ct: &mut [u8], pk: &[u8], mu: &[u8], seed: &[u8; 32]) {
    let m = 16 - P::LOG_Q;
    let (seed_a, pk_b) = pk.split_at(32);
    let mut sa = [0u8; 32];
    sa.copy_from_slice(seed_a);
    let mut r = expand_r::<P>(seed);
    let mut ms = MulScratch::new();
    let mut t = [0i16; N];
    let (ct1, ct2) = ct.split_at_mut(P::K * P::CTPOLY1_BYTES);

    // c1[i] = round_p(((A^T)[i] >> m)^T r << m)   (C: `computeC1`, `matrix_vec_mult_add`)
    let mut ci = [0i16; N];
    for (i, o) in ct1.chunks_exact_mut(P::CTPOLY1_BYTES).enumerate() {
        ci = [0; N];
        for (j, rj) in r.iter().enumerate() {
            a_entry::<P>(&sa, j, i, &mut t);
            for c in &mut t {
                *c = sar(*c, m);
            }
            poly_mul_acc_with(&t, rj, &mut ci, &mut ms);
        }
        for c in &mut ci {
            *c = shl16(*c, m);
        }
        round_poly(&mut ci, P::LOG_P);
        pack_ring_p::<P>(o, &ci);
    }

    // c2 = round_p'(encode(mu) + ((b >> m)^T r) << m)   (C: `computeC2`, `vec_vec_mult_add`)
    let mut c2 = encode_msg::<P>(mu);
    let mut res = [0i16; N];
    for (bj, rj) in pk_b.chunks_exact(P::PKPOLY_BYTES).zip(r.iter()) {
        t = unpack_ring::<P>(bj);
        for c in &mut t {
            *c = sar(*c, m);
        }
        poly_mul_acc_with(&t, rj, &mut res, &mut ms);
    }
    for (c, x) in c2.iter_mut().zip(res.iter()) {
        *c = c.wrapping_add(shl16(*x, m));
    }
    round_poly(&mut c2, P::LOG_P_PRIME);
    pack_ring_p_prime::<P>(ct2, &c2);

    // in decapsulation this is the re-encryption, whose comparison is secret
    ci.zeroize();
    c2.zeroize();
    res.zeroize();
    r.zeroize();
    // `ms` is zeroized on drop
}

/// Encryption with an encoded public key. C: `indcpa.c` `indcpa_enc`.
#[must_use]
pub fn indcpa_enc<P: ParameterSet>(
    pk: &Array<u8, P::PublicKeySize>,
    mu: &Array<u8, P::MsgSize>,
    seed: &[u8; 32],
) -> Array<u8, P::CiphertextSize> {
    let mut ct = Array::<u8, P::CiphertextSize>::default();
    encrypt_into::<P>(&mut ct, pk, mu, seed);
    ct
}

/// Decryption with the packed secret `sk_s` (`P::PKE_SK_BYTES` bytes):
/// `delta = (c2 << (16 - log p')) + ((c1 << (16 - log p))^T s)`, then the top bit of
/// each coefficient (or D2 decoding for TiMER). `c1` and `s` are unpacked one
/// polynomial at a time.
///
/// Spec: Figure 7 (Figure 6 for TiMER). C: `indcpa.c` `indcpa_dec`.
#[must_use]
pub(crate) fn decrypt<P: ParameterSet>(sk_s: &[u8], ct: &[u8]) -> Array<u8, P::MsgSize> {
    let m = 16 - P::LOG_P;
    let (ct1, ct2) = ct.split_at(P::K * P::CTPOLY1_BYTES);
    let mut delta = unpack_ring_p_prime::<P>(ct2);
    for c in &mut delta {
        *c = ((*c as u16) << (16 - P::LOG_P_PRIME)) as i16;
    }

    // C: `vec_vec_mult_add(delta, c1 << (16 - log p), s, 16 - log p)`
    let mut ms = MulScratch::new();
    let mut sj = [0i16; N];
    let mut res = [0i16; N];
    for (cj, sk_j) in ct1.chunks_exact(P::CTPOLY1_BYTES).zip(sk_s.chunks_exact(N / 4)) {
        let mut t = unpack_ring_p::<P>(cj);
        for c in &mut t {
            *c = sar(((*c as u16) << m) as i16, m);
        }
        if let Ok(sk_j) = <&[u8; N / 4]>::try_from(sk_j) {
            sj = unpack_s_poly(sk_j);
        }
        poly_mul_acc_with(&t, &sj, &mut res, &mut ms);
    }
    for (d, x) in delta.iter_mut().zip(res.iter()) {
        *d = d.wrapping_add(shl16(*x, m));
    }

    let mut mu = Array::<u8, P::MsgSize>::default();
    if P::TIMER {
        let mut dm = d2_dcd(&delta);
        for (d, x) in mu.iter_mut().zip(dm.iter()) {
            *d = *x;
        }
        dm.zeroize();
    } else {
        for (o, c) in mu.iter_mut().zip(delta.chunks_exact(8)) {
            let mut v = 0u8;
            for (j, x) in c.iter().enumerate() {
                // top bit of x + 2^14 (C: SMAUGT_DEC_ADD, then >> 15 and & 1)
                v ^= ((((*x as u16).wrapping_add(0x4000)) >> 15) as u8) << j;
            }
            *o = v;
        }
    }
    delta.zeroize();
    sj.zeroize();
    res.zeroize();
    mu
    // `ms` is zeroized on drop
}

/// Decryption with an encoded PKE secret key (accepts the pattern `11` as C).
/// C: `indcpa.c` `indcpa_dec`.
#[must_use]
pub fn indcpa_dec<P: ParameterSet>(
    sk: &Array<u8, P::PkeSecretKeySize>,
    ct: &Array<u8, P::CiphertextSize>,
) -> Array<u8, P::MsgSize> {
    decrypt::<P>(sk, ct)
}

/// Unpacks a public key into `(seed_A, A, b)`. Every byte string is a valid key
/// (`q` is a power of two). C: `pack.c` `unpack_enck`.
#[must_use]
pub fn unpack_enck<P: ParameterSet>(pk: &[u8]) -> ([u8; 32], Matrix<P>, PolyVec<P>) {
    let mut seed = [0u8; 32];
    let (s, rest) = pk.split_at(32.min(pk.len()));
    seed[..s.len()].copy_from_slice(s);
    let a = expand_a::<P>(&seed);
    let b = unpack_ring_vec::<P>(rest);
    (seed, a, b)
}
