//! The IND-CPA public key encryption (spec Figures 1 and 7; C: `key.c`, `indcpa.c`,
//! `ciphertext.c`).

use crate::d2::{d2_dcd, d2_ecd};
use crate::hash::{sha3_512, shake128, shake256};
use crate::pack::{pack_ct, pack_deck, pack_enck, unpack_ct, unpack_deck, unpack_ring, unpack_ring_vec};
use crate::params::{N, ParameterSet};
use crate::poly::{
    Matrix, Poly, PolyVec, matrix_vec_mult_add, matrix_vec_mult_sub, vec_vec_mult_add, zero_mat,
    zero_vec,
};
use crate::sample::{cbd::sp_cbd, dg::d_gaussian, hwt::hwt};
use hybrid_array::Array;
use zeroize::Zeroize;

/// The public matrix `A`: entry `A[i][j]` is `SHAKE128(seed || i || j)` read as an
/// element of `R_q` (no rejection: `q` is a power of two).
///
/// Spec: Figure 1 (expandA, A.3). C: `key.c` `expand_A`.
#[must_use]
pub fn expand_a<P: ParameterSet>(seed: &[u8; 32]) -> Matrix<P> {
    let mut a = zero_mat::<P>();
    let mut ext = [0u8; 34];
    ext[..32].copy_from_slice(seed);
    let mut buf = [0u8; 11 * N / 8];
    let buf = &mut buf[..P::PKPOLY_BYTES];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, e) in row.iter_mut().enumerate() {
            ext[32] = i as u8;
            ext[33] = j as u8;
            shake128(buf, &ext);
            *e = unpack_ring::<P>(buf);
        }
    }
    a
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
/// (3-테스트설계서 10.4 H-4).
///
/// The retry counter is one byte and wraps after 256 failures, as in C (ADR-0008
/// C-3); the loop has no other bound. A failure happens with negligible probability
/// and only depends on public-length randomness (2-변환설계서 4절).
pub fn expand_s_with<P: ParameterSet>(
    seed: &[u8; 32],
    mut hwt_fn: impl FnMut(&[u8; 34]) -> Option<Poly>,
) -> PolyVec<P> {
    let mut s = zero_vec::<P>();
    let mut ext = [0u8; 34];
    ext[..32].copy_from_slice(seed);
    for (i, p) in s.iter_mut().enumerate() {
        ext[32] = (i * P::K) as u8;
        let mut j: u8 = 0;
        loop {
            ext[33] = j;
            j = j.wrapping_add(1);
            if let Some(q) = hwt_fn(&ext) {
                *p = q;
                break;
            }
        }
    }
    ext.zeroize();
    s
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
    let mut c2 = encode_msg::<P>(mu);
    vec_vec_mult_add::<P>(&mut c2, b, r, 16 - P::LOG_Q);
    round2::<P>(&mut c2);
    c2
}

/// PKE key generation from a 32-byte seed: `(seed_s || seed_A) = SHA3-512(seed)`,
/// `s = expand_s(seed_s)`, `b = e(seed_s) - A(seed_A) s`.
/// Returns the unpacked key `(seed_A, A, b, s)`.
///
/// Spec: Figure 7 (A.3: SHA3-512 seed expansion). C: `indcpa.c` `indcpa_keypair`.
pub(crate) fn keypair<P: ParameterSet>(seed: &[u8; 32]) -> ([u8; 32], Matrix<P>, PolyVec<P>, PolyVec<P>) {
    let mut ext = sha3_512(seed);
    let mut seed_s = [0u8; 32];
    let mut seed_a = [0u8; 32];
    seed_s.copy_from_slice(&ext[..32]);
    seed_a.copy_from_slice(&ext[32..]);
    let s = expand_s::<P>(&seed_s);
    let (a, b) = gen_pub_key::<P>(&seed_a, &s, &seed_s);
    ext.zeroize();
    seed_s.zeroize();
    (seed_a, a, b, s)
}

/// PKE key generation, encoded: `(pk, sk)`.
///
/// Spec: Figure 7. C: `indcpa.c` `indcpa_keypair`.
#[must_use]
pub fn indcpa_keypair<P: ParameterSet>(
    seed: &[u8; 32],
) -> (Array<u8, P::PublicKeySize>, Array<u8, P::PkeSecretKeySize>) {
    let (seed_a, _a, b, mut s) = keypair::<P>(seed);
    let mut pk = Array::<u8, P::PublicKeySize>::default();
    let mut sk = Array::<u8, P::PkeSecretKeySize>::default();
    pack_enck::<P>(&mut pk, &seed_a, &b);
    pack_deck::<P>(&mut sk, &s);
    s.zeroize();
    (pk, sk)
}

/// Encryption with the expanded public key: `c1 = round(A r)`,
/// `c2 = round(encode(mu) + b^T r)`, `r = expand_r(seed)`.
///
/// Spec: Figure 7. C: `indcpa.c` `indcpa_enc` (the `seed == NULL` branch is not
/// ported: randomness comes from the KEM layer).
#[must_use]
pub(crate) fn encrypt<P: ParameterSet>(
    a: &Matrix<P>,
    b: &PolyVec<P>,
    mu: &[u8],
    seed: &[u8; 32],
) -> Array<u8, P::CiphertextSize> {
    let mut r = expand_r::<P>(seed);
    let mut c1 = compute_c1::<P>(a, &r);
    let mut c2 = compute_c2::<P>(mu, b, &r);
    let mut ct = Array::<u8, P::CiphertextSize>::default();
    pack_ct::<P>(&mut ct, &c1, &c2);
    // in decapsulation this is the re-encryption, whose comparison is secret
    c1.zeroize();
    c2.zeroize();
    r.zeroize();
    ct
}

/// Encryption with an encoded public key. C: `indcpa.c` `indcpa_enc`.
#[must_use]
pub fn indcpa_enc<P: ParameterSet>(
    pk: &Array<u8, P::PublicKeySize>,
    mu: &Array<u8, P::MsgSize>,
    seed: &[u8; 32],
) -> Array<u8, P::CiphertextSize> {
    let (_, a, b) = unpack_enck::<P>(pk);
    encrypt::<P>(&a, &b, mu, seed)
}

/// Decryption: `delta = (c2 << (16 - log p')) + ((c1 << (16 - log p))^T s)`, then the
/// top bit of each coefficient (or D2 decoding for TiMER).
///
/// Spec: Figure 7 (Figure 6 for TiMER). C: `indcpa.c` `indcpa_dec`.
#[must_use]
pub(crate) fn decrypt<P: ParameterSet>(s: &PolyVec<P>, ct: &[u8]) -> Array<u8, P::MsgSize> {
    let (mut c1, c2) = unpack_ct::<P>(ct);
    let mut delta = c2;
    for c in &mut delta {
        *c = ((*c as u16) << (16 - P::LOG_P_PRIME)) as i16;
    }
    for p in &mut c1 {
        for c in p.iter_mut() {
            *c = ((*c as u16) << (16 - P::LOG_P)) as i16;
        }
    }
    vec_vec_mult_add::<P>(&mut delta, &c1, s, 16 - P::LOG_P);

    let mut mu = Array::<u8, P::MsgSize>::default();
    if P::TIMER {
        let mut m = d2_dcd(&delta);
        for (d, x) in mu.iter_mut().zip(m.iter()) {
            *d = *x;
        }
        m.zeroize();
    } else {
        for (m, c) in mu.iter_mut().zip(delta.chunks_exact(8)) {
            let mut v = 0u8;
            for (j, x) in c.iter().enumerate() {
                // top bit of x + 2^14 (C: SMAUGT_DEC_ADD, then >> 15 and & 1)
                v ^= ((((*x as u16).wrapping_add(0x4000)) >> 15) as u8) << j;
            }
            *m = v;
        }
    }
    delta.zeroize();
    c1.zeroize();
    mu
}

/// Decryption with an encoded PKE secret key (accepts the pattern `11` as C).
/// C: `indcpa.c` `indcpa_dec`.
#[must_use]
pub fn indcpa_dec<P: ParameterSet>(
    sk: &Array<u8, P::PkeSecretKeySize>,
    ct: &Array<u8, P::CiphertextSize>,
) -> Array<u8, P::MsgSize> {
    let mut s = unpack_deck::<P>(sk);
    let mu = decrypt::<P>(&s, ct);
    s.zeroize();
    mu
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
