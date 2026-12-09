//! Serialization of ring elements, keys and ciphertexts (C: `pack.c`, `packring.c`).
//!
//! The 16 C functions `pack_R2_{3,4,5,7,8,9,10,11}` / `unpack_R2_*` are one generic
//! little-endian bit packer here: each coefficient contributes `bits` bits, the
//! first coefficient in the least significant bits. Elements of `R_q` are stored
//! scaled by `2^(16 - log q)` and are shifted down before packing (`pack_R2_10`,
//! `pack_R2_11`); elements of `R_p` and `R_p'` are not.

use crate::params::{N, ParameterSet};
use crate::poly::{Matrix, Poly, PolyVec, zero_vec};

/// Packs `bits` bits of `(coeff >> shift)` of each coefficient, little-endian.
/// Writes `32 * bits` bytes of `out` (or fewer if `out` is shorter).
///
/// Spec: none (byte encoding). C: `packring.c` `pack_R2_<bits>` with `shift` = 6
/// for 10 bits, 5 for 11 bits and 0 otherwise.
#[inline(always)]
pub fn pack_bits(out: &mut [u8], p: &Poly, bits: u32, shift: u32) {
    // 8 coefficients fill exactly `bits` bytes (at most 16 for bits <= 16)
    let mask = (1u32 << bits) - 1;
    let step = bits as usize;
    for (k, c) in p.chunks_exact(8).enumerate() {
        let mut v: u128 = 0;
        for (j, x) in c.iter().enumerate() {
            v |= u128::from((u32::from(*x as u16) >> shift) & mask) << (bits as usize * j);
        }
        let start = k * step;
        if start >= out.len() {
            break;
        }
        let end = (start + step).min(out.len());
        out[start..end].copy_from_slice(&v.to_le_bytes()[..end - start]);
    }
}

/// Inverse of [`pack_bits`]: reads `32 * bits` bytes, each coefficient is
/// `value << shift`. Missing input bytes read as zero.
///
/// C: `packring.c` `unpack_R2_<bits>`.
#[must_use]
#[inline(always)]
pub fn unpack_bits(input: &[u8], bits: u32, shift: u32) -> Poly {
    let mask = (1u128 << bits) - 1;
    let step = bits as usize;
    let mut p = [0i16; N];
    for (k, c) in p.chunks_exact_mut(8).enumerate() {
        let mut b = [0u8; 16];
        let start = (k * step).min(input.len());
        let end = (k * step + step).min(input.len());
        b[..end - start].copy_from_slice(&input[start..end]);
        let v = u128::from_le_bytes(b);
        for (j, x) in c.iter_mut().enumerate() {
            *x = ((((v >> (bits as usize * j)) & mask) as u32) << shift) as u16 as i16;
        }
    }
    p
}

/// `pack_R2_<bits>` of C, by its name. `out` must hold `32 * bits` bytes.
pub fn pack_r2<const BITS: u32>(out: &mut [u8], p: &Poly) {
    pack_bits(out, p, BITS, r2_shift(BITS));
}

/// `unpack_R2_<bits>` of C, by its name.
#[must_use]
pub fn unpack_r2<const BITS: u32>(input: &[u8]) -> Poly {
    unpack_bits(input, BITS, r2_shift(BITS))
}

const fn r2_shift(bits: u32) -> u32 {
    if bits >= 10 { 16 - bits } else { 0 }
}

/// Polynomial in `R_q` (scaled by `2^(16 - log q)`). C: `pack.c` `pack_ring`.
pub fn pack_ring<P: ParameterSet>(out: &mut [u8], p: &Poly) {
    pack_bits(out, p, P::LOG_Q, 16 - P::LOG_Q);
}

/// C: `pack.c` `unpack_ring`.
#[must_use]
pub fn unpack_ring<P: ParameterSet>(input: &[u8]) -> Poly {
    unpack_bits(input, P::LOG_Q, 16 - P::LOG_Q)
}

/// Polynomial in `R_p`. C: `pack.c` `pack_ring_p`.
pub fn pack_ring_p<P: ParameterSet>(out: &mut [u8], p: &Poly) {
    pack_bits(out, p, P::LOG_P, 0);
}

/// C: `pack.c` `unpack_ring_p`.
#[must_use]
pub fn unpack_ring_p<P: ParameterSet>(input: &[u8]) -> Poly {
    unpack_bits(input, P::LOG_P, 0)
}

/// Polynomial in `R_p'`. C: `pack.c` `pack_ring_p_prime`.
pub fn pack_ring_p_prime<P: ParameterSet>(out: &mut [u8], p: &Poly) {
    pack_bits(out, p, P::LOG_P_PRIME, 0);
}

/// C: `pack.c` `unpack_ring_p_prime`.
#[must_use]
pub fn unpack_ring_p_prime<P: ParameterSet>(input: &[u8]) -> Poly {
    unpack_bits(input, P::LOG_P_PRIME, 0)
}

/// Vector in `R_q^k`. C: `pack.c` `pack_ring_vec`.
pub fn pack_ring_vec<P: ParameterSet>(out: &mut [u8], v: &PolyVec<P>) {
    for (o, p) in out.chunks_mut(P::PKPOLY_BYTES).zip(v.iter()) {
        pack_ring::<P>(o, p);
    }
}

/// C: `pack.c` `unpack_ring_vec`.
#[must_use]
pub fn unpack_ring_vec<P: ParameterSet>(input: &[u8]) -> PolyVec<P> {
    let mut v = zero_vec::<P>();
    for (p, i) in v.iter_mut().zip(input.chunks(P::PKPOLY_BYTES)) {
        *p = unpack_ring::<P>(i);
    }
    v
}

/// Vector in `R_p^k`. C: `pack.c` `pack_ring_p_vec`.
pub fn pack_ring_p_vec<P: ParameterSet>(out: &mut [u8], v: &PolyVec<P>) {
    for (o, p) in out.chunks_mut(P::CTPOLY1_BYTES).zip(v.iter()) {
        pack_ring_p::<P>(o, p);
    }
}

/// C: `pack.c` `unpack_ring_p_vec`.
#[must_use]
pub fn unpack_ring_p_vec<P: ParameterSet>(input: &[u8]) -> PolyVec<P> {
    let mut v = zero_vec::<P>();
    for (p, i) in v.iter_mut().zip(input.chunks(P::CTPOLY1_BYTES)) {
        *p = unpack_ring_p::<P>(i);
    }
    v
}

/// Matrix in `R_q^{k x k}`, row-major. C: `pack.c` `pack_ring_mat`.
pub fn pack_ring_mat<P: ParameterSet>(out: &mut [u8], m: &Matrix<P>) {
    for (o, v) in out.chunks_mut(P::K * P::PKPOLY_BYTES).zip(m.iter()) {
        pack_ring_vec::<P>(o, v);
    }
}

/// C: `pack.c` `unpack_ring_mat`.
#[must_use]
pub fn unpack_ring_mat<P: ParameterSet>(input: &[u8]) -> Matrix<P> {
    let mut m = crate::poly::zero_mat::<P>();
    for (v, i) in m.iter_mut().zip(input.chunks(P::K * P::PKPOLY_BYTES)) {
        *v = unpack_ring_vec::<P>(i);
    }
    m
}

/// Secret polynomial: 2 bits per coefficient, `1 - s` (so 1 -> 0, 0 -> 1, -1 -> 2).
/// Coefficients outside {-1, 0, 1} are packed as `(1 - s) & 3`, as in C.
///
/// Spec: none (byte encoding of the secret key). C: `pack.c` `pack_s_poly`.
/// Branch-free.
pub fn pack_s_poly(out: &mut [u8; N / 4], s: &Poly) {
    for (o, c) in out.iter_mut().zip(s.chunks_exact(4)) {
        let mut b = 0u8;
        for (j, x) in c.iter().enumerate() {
            b |= ((1i16.wrapping_sub(*x) & 0x03) as u8) << (2 * j);
        }
        *o = b;
    }
}

/// Inverse of [`pack_s_poly`] as in C: each 2-bit field `t` becomes `1 - t`, so the
/// pattern `11` becomes -2 (BUG-SMAUG-005). Branch-free.
///
/// C: `pack.c` `unpack_s_poly`.
#[must_use]
pub fn unpack_s_poly(input: &[u8; N / 4]) -> Poly {
    unpack_s_poly_checked(input).0
}

/// [`unpack_s_poly`] that also reports whether any field is `11` (ADR-0008 D-1).
/// The flag is accumulated without branches; the caller branches once on it (a
/// format check, whose result may be public).
pub(crate) fn unpack_s_poly_checked(input: &[u8; N / 4]) -> (Poly, u8) {
    let mut s = [0i16; N];
    let mut bad = 0u8;
    for (c, b) in s.chunks_exact_mut(4).zip(input.iter()) {
        for (j, x) in c.iter_mut().enumerate() {
            let t = (b >> (2 * j)) & 0x03;
            bad |= t & (t >> 1);
            *x = 1 - i16::from(t);
        }
    }
    (s, bad)
}

/// PKE secret key: `k` packed secret polynomials. C: `pack.c` `pack_deck`.
pub fn pack_deck<P: ParameterSet>(out: &mut [u8], s: &PolyVec<P>) {
    for (o, p) in out.chunks_exact_mut(N / 4).zip(s.iter()) {
        if let Ok(o) = <&mut [u8; N / 4]>::try_from(o) {
            pack_s_poly(o, p);
        }
    }
}

/// C: `pack.c` `unpack_deck` (accepts the pattern `11`, as C).
#[must_use]
pub fn unpack_deck<P: ParameterSet>(input: &[u8]) -> PolyVec<P> {
    unpack_deck_checked::<P>(input).0
}

/// [`unpack_deck`] with the `11` flag (ADR-0008 D-1).
pub(crate) fn unpack_deck_checked<P: ParameterSet>(input: &[u8]) -> (PolyVec<P>, u8) {
    let mut s = zero_vec::<P>();
    let mut bad = 0u8;
    for (p, i) in s.iter_mut().zip(input.chunks_exact(N / 4)) {
        if let Ok(i) = <&[u8; N / 4]>::try_from(i) {
            let (q, b) = unpack_s_poly_checked(i);
            *p = q;
            bad |= b;
        }
    }
    (s, bad)
}

/// Public key `seed_A || b`. C: `pack.c` `pack_enck`.
pub fn pack_enck<P: ParameterSet>(out: &mut [u8], seed: &[u8; 32], b: &PolyVec<P>) {
    let (s, rest) = out.split_at_mut(32.min(out.len()));
    s.copy_from_slice(&seed[..s.len()]);
    pack_ring_vec::<P>(rest, b);
}

/// Ciphertext `c1 || c2`. C: `pack.c` `pack_ct`.
pub fn pack_ct<P: ParameterSet>(out: &mut [u8], c1: &PolyVec<P>, c2: &Poly) {
    let (a, b) = out.split_at_mut((P::K * P::CTPOLY1_BYTES).min(out.len()));
    pack_ring_p_vec::<P>(a, c1);
    pack_ring_p_prime::<P>(b, c2);
}

/// C: `pack.c` `unpack_ct`.
#[must_use]
pub fn unpack_ct<P: ParameterSet>(input: &[u8]) -> (PolyVec<P>, Poly) {
    let (a, b) = input.split_at((P::K * P::CTPOLY1_BYTES).min(input.len()));
    (unpack_ring_p_vec::<P>(a), unpack_ring_p_prime::<P>(b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;

    /// Literal transcription of C `pack_R2_9` (the only non-byte-aligned layout with a
    /// split coefficient besides `pack_R2_11`), to check the generic packer.
    fn c_pack_r2_9(data: &Poly) -> [u8; 288] {
        let mut bytes = [0u8; 288];
        let mut bi = 0;
        for di in (0..N).step_by(8) {
            let mut packed: u64 = 0;
            for i in 0..7 {
                packed |= ((data[di + i] & 0x01ff) as u64) << (9 * i);
            }
            packed |= ((data[di + 7] & 0x0001) as u64) << 63;
            let packed2 = (data[di + 7] >> 1) as u8;
            for k in 0..8 {
                bytes[bi] = (packed >> (8 * k)) as u8;
                bi += 1;
            }
            bytes[bi] = packed2;
            bi += 1;
        }
        bytes
    }

    /// Literal transcription of C `pack_R2_11`.
    fn c_pack_r2_11(data: &Poly) -> [u8; 352] {
        let mut bytes = [0u8; 352];
        let mut bi = 0;
        for di in (0..N).step_by(8) {
            let mut packed: u64 = 0;
            for i in 0..5 {
                packed |= (((data[di + i] >> 5) & 0x07ff) as u64) << (11 * i);
            }
            packed |= (((data[di + 5] >> 5) & 0x0001) as u64) << 55;
            let mut packed2 = ((data[di + 5] >> 6) & 0x03ff) as u32;
            for i in 0..2 {
                packed2 |= (((data[di + 6 + i] >> 5) & 0x07ff) as u32) << (10 + 11 * i);
            }
            for k in 0..7 {
                bytes[bi] = (packed >> (8 * k)) as u8;
                bi += 1;
            }
            for k in 0..4 {
                bytes[bi] = (packed2 >> (8 * k)) as u8;
                bi += 1;
            }
        }
        bytes
    }

    fn sample(seed: u64) -> Poly {
        let mut x = seed;
        core::array::from_fn(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as i16
        })
    }

    #[test]
    fn generic_packer_matches_c_layouts() {
        for s in 1..20 {
            let p = sample(s);
            let mut out = [0u8; 288];
            pack_r2::<9>(&mut out, &p);
            assert_eq!(out, c_pack_r2_9(&p));
            let mut out = [0u8; 352];
            pack_r2::<11>(&mut out, &p);
            assert_eq!(out, c_pack_r2_11(&p));
        }
    }

    #[test]
    fn roundtrip() {
        let p = sample(7);
        for bits in [3u32, 4, 5, 7, 8, 9, 10, 11] {
            let shift = r2_shift(bits);
            let mut out = [0u8; 352];
            pack_bits(&mut out[..32 * bits as usize], &p, bits, shift);
            let q = unpack_bits(&out[..32 * bits as usize], bits, shift);
            for (a, b) in p.iter().zip(q.iter()) {
                let m = ((1u32 << bits) - 1) << shift;
                assert_eq!(u32::from(*a as u16) & m, u32::from(*b as u16));
            }
        }
    }

    #[test]
    fn s_poly_patterns() {
        let mut s = [0i16; N];
        for (i, c) in s.iter_mut().enumerate() {
            *c = (i % 3) as i16 - 1;
        }
        let mut b = [0u8; 64];
        pack_s_poly(&mut b, &s);
        let (t, bad) = unpack_s_poly_checked(&b);
        assert_eq!((t, bad), (s, 0));
        b[10] = 0xff;
        let (t, bad) = unpack_s_poly_checked(&b);
        assert_eq!(bad, 1);
        assert_eq!(t[40], -2);
    }
}
