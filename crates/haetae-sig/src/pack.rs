//! Byte formats of keys, signatures and the challenge input (spec 261204 Section 5.4;
//! C: `packing.c`).

use crate::encoding::{decode_h, decode_hb_z1, encode_h, encode_hb_z1};
use crate::ntt::ntt;
use crate::params::{Derived, HIGHBITS_BYTES, N, ParameterSet, Poly, SEED_BYTES};
use crate::poly::{PolyVec, expand_a_entry, expand_veca_entry};
use hybrid_array::Array;
use zeroize::Zeroizing;

/// The matrix `A1` in the NTT domain, `k` rows of `l` polynomials.
pub(crate) type MatrixKl<P> = Array<PolyVec<<P as ParameterSet>::L>, <P as ParameterSet>::K>;

/// Packs the low `bits` bits of every coefficient, lowest bit first. `out` has exactly the
/// length for all coefficients.
#[inline(always)]
fn pack_bits(out: &mut [u8], a: &Poly, bits: u32) {
    let (mut acc, mut have) = (0u32, 0);
    let mut out = out.iter_mut();
    for &x in a {
        acc |= (x as u32 & ((1 << bits) - 1)) << have;
        have += bits;
        while have >= 8 {
            if let Some(b) = out.next() {
                *b = acc as u8;
            }
            acc >>= 8;
            have -= 8;
        }
    }
}

/// Inverse of [`pack_bits`]: `a_i = f(value)`.
#[inline(always)]
fn unpack_bits(a: &mut Poly, bytes: &[u8], bits: u32, f: impl Fn(i32) -> i32) {
    let (mut acc, mut have) = (0u32, 0);
    let mut bytes = bytes.iter();
    for x in a {
        while have < bits {
            acc |= (bytes.next().copied().unwrap_or(0) as u32) << have;
            have += 8;
        }
        *x = f((acc & ((1 << bits) - 1)) as i32);
        acc >>= bits;
        have -= bits;
    }
}

/// `vk = seed || b`. C: `pack_vk`, `pack_poly_q`.
pub(crate) fn pack_vk<P: ParameterSet>(vk: &mut [u8], b: &[Poly], seed: &[u8; SEED_BYTES]) {
    let (head, body) = vk.split_at_mut(SEED_BYTES);
    head.copy_from_slice(seed);
    for (out, p) in body.chunks_exact_mut(P::POLYQ_BYTES).zip(b) {
        pack_bits(out, p, 16 - P::D);
    }
}

/// The seed at the start of a verification or signing key.
pub(crate) fn vk_seed(vk: &[u8]) -> [u8; SEED_BYTES] {
    let mut seed = [0; SEED_BYTES];
    seed.copy_from_slice(&vk[..SEED_BYTES]);
    seed
}

/// Whether every coefficient of `b` is one that key generation can output (spec 261204
/// Figure 15). C: return value of `unpack_vk`.
pub(crate) fn vk_in_range<P: ParameterSet>(vk: &[u8]) -> bool {
    let mut p = [0; N];
    let mut ok = true;
    for bytes in vk[SEED_BYTES..P::VK_BYTES].chunks_exact(P::POLYQ_BYTES) {
        unpack_bits(&mut p, bytes, 16 - P::D, |x| x);
        ok &= p.iter().all(|&x| x <= P::VK_COEFF_MAX);
    }
    ok
}

/// The matrix `A1` in the NTT domain from a verification key. The range of `b` is not checked
/// here, see [`vk_in_range`]. C: `unpack_vk`.
pub(crate) fn unpack_vk<P: ParameterSet>(a1: &mut MatrixKl<P>, vk: &[u8]) {
    let seed = vk_seed(vk);
    let packed = vk[SEED_BYTES..P::VK_BYTES].chunks_exact(P::POLYQ_BYTES);
    for (i, (row, bytes)) in a1.iter_mut().zip(packed).enumerate() {
        let Some((first, rest)) = row.split_first_mut() else {
            continue;
        };
        for (j, p) in rest.iter_mut().enumerate() {
            expand_a_entry(p, &seed, i, j);
            for x in p {
                *x *= 2;
            }
        }
        if P::D == 0 {
            // the key holds NTT(-2b)
            unpack_bits(first, bytes, 16, |x| x);
        } else {
            // 2 (a - 2 b1)
            let mut b1 = [0; N];
            unpack_bits(&mut b1, bytes, 15, |x| x);
            expand_veca_entry::<P>(first, &seed, i);
            for (x, b) in first.iter_mut().zip(&b1) {
                *x = 2 * (*x - 2 * b);
            }
            ntt(first);
        }
    }
}

/// Four 2-bit fields `1 - x` per byte. The fields are not masked, as in C: a coefficient
/// outside the range (never from key generation) overlaps its neighbors in the same way.
/// C: `pack_poly_eta`.
fn pack_poly_eta(out: &mut [u8], a: &Poly) {
    for (b, x) in out.iter_mut().zip(a.chunks_exact(4)) {
        let t = |i: usize| 1i32.wrapping_sub(x[i]) as u8;
        *b = t(0) | t(1) << 2 | t(2) << 4 | t(3) << 6;
    }
}

/// Eight 3-bit fields `2 - x` in three bytes, not masked. C: `pack_poly2_eta`.
fn pack_poly2_eta(out: &mut [u8], a: &Poly) {
    for (b, x) in out.chunks_exact_mut(3).zip(a.chunks_exact(8)) {
        let t = |i: usize| 2i32.wrapping_sub(x[i]) as u8;
        b[0] = t(0) | t(1) << 3 | t(2) << 6;
        b[1] = t(2) >> 2 | t(3) << 1 | t(4) << 4 | t(5) << 7;
        b[2] = t(5) >> 1 | t(6) << 2 | t(7) << 5;
    }
}

/// `sk = vk || s0 || s1 || key`; `sk` holds `vk` already. C: `pack_sk`.
pub(crate) fn pack_sk_secrets<P: ParameterSet>(
    sk: &mut [u8],
    s0: &[Poly],
    s1: &[Poly],
    key: &[u8],
) {
    let (s0_bytes, rest) = sk[P::VK_BYTES..].split_at_mut(P::M * N / 4);
    let (s1_bytes, key_bytes) = rest.split_at_mut(P::K * P::S1_BYTES);
    for (out, p) in s0_bytes.chunks_exact_mut(N / 4).zip(s0) {
        pack_poly_eta(out, p);
    }
    for (out, p) in s1_bytes.chunks_exact_mut(P::S1_BYTES).zip(s1) {
        if P::D == 0 {
            pack_poly_eta(out, p);
        } else {
            pack_poly2_eta(out, p);
        }
    }
    key_bytes.copy_from_slice(key);
}

/// Secret part of a signing key. The coefficients are not checked. C: `unpack_sk`.
pub(crate) fn unpack_sk_secrets<P: ParameterSet>(
    s0: &mut [Poly],
    s1: &mut [Poly],
    key: &mut [u8; SEED_BYTES],
    sk: &[u8],
) {
    let (s0_bytes, rest) = sk[P::VK_BYTES..].split_at(P::M * N / 4);
    let (s1_bytes, key_bytes) = rest.split_at(P::K * P::S1_BYTES);
    for (p, bytes) in s0.iter_mut().zip(s0_bytes.chunks_exact(N / 4)) {
        unpack_bits(p, bytes, 2, |x| 1 - x);
    }
    for (p, bytes) in s1.iter_mut().zip(s1_bytes.chunks_exact(P::S1_BYTES)) {
        unpack_bits(p, bytes, 2 + P::D, |x| 1 + P::D as i32 - x);
    }
    key.copy_from_slice(key_bytes);
}

/// `challenge || LowBits(z1) || len || len || Enc(HighBits(z1)) || Enc(h) || 0..0`.
/// `None` if the encodings do not fit; signing then starts over. C: `pack_sig`.
pub(crate) fn pack_sig<P: ParameterSet>(
    sig: &mut [u8],
    c: &Poly,
    lb_z1: &[Poly],
    hb_z1: &[Poly],
    h: &[Poly],
) -> Option<()> {
    /// `l * n` of the largest parameter set
    const MAX: usize = 7 * N;
    sig.fill(0);
    let (c_bytes, rest) = sig.split_at_mut(N / 8);
    let (lb_bytes, rest) = rest.split_at_mut(P::L * N);
    let (lens, codes) = rest.split_at_mut(2);
    pack_bits(c_bytes, c, 1);
    for (out, x) in lb_bytes.iter_mut().zip(lb_z1.as_flattened()) {
        *out = *x as u8;
    }

    let mut buf = Zeroizing::new([0u8; MAX]);
    let hb_len = encode_hb_z1::<P>(&mut buf[..P::L * N], hb_z1)?;
    lens[0] = u8::try_from(hb_len.checked_sub(P::BASE_HB)?).ok()?;
    codes.get_mut(..hb_len)?.copy_from_slice(&buf[..hb_len]);

    let h_len = encode_h::<P>(&mut buf[..P::K * N], h)?;
    lens[1] = u8::try_from(h_len.checked_sub(P::BASE_H)?).ok()?;
    codes
        .get_mut(hb_len..hb_len + h_len)?
        .copy_from_slice(&buf[..h_len]);
    Some(())
}

/// Inverse of [`pack_sig`]. `None` for every byte string that `pack_sig` does not output:
/// lengths, both codes and the zero padding are checked. C: `unpack_sig`.
pub(crate) fn unpack_sig<P: ParameterSet>(
    c: &mut Poly,
    lb_z1: &mut [Poly],
    hb_z1: &mut [Poly],
    h: &mut [Poly],
    sig: &[u8],
) -> Option<()> {
    let (c_bytes, rest) = sig.split_at_checked(N / 8)?;
    let (lb_bytes, rest) = rest.split_at_checked(P::L * N)?;
    let (lens, codes) = rest.split_at_checked(2)?;
    unpack_bits(c, c_bytes, 1, |x| x);
    for (x, b) in lb_z1.as_flattened_mut().iter_mut().zip(lb_bytes) {
        *x = *b as i8 as i32;
    }
    let hb_len = lens[0] as usize + P::BASE_HB;
    let h_len = lens[1] as usize + P::BASE_H;
    let padding = codes.get(hb_len + h_len..)?;
    decode_hb_z1::<P>(hb_z1, &codes[..hb_len])?;
    decode_h::<P>(h, &codes[hb_len..hb_len + h_len])?;
    padding.iter().all(|&b| b == 0).then_some(())
}

/// Challenge input: high bits of `w` (one byte per coefficient in modes 2 and 3, then unused
/// zero bytes; 9 bits in mode 5) and the LSB polynomial. `buf` must be zero.
/// C: `pack_vec_highbits`, `pack_poly_lsb`.
pub(crate) fn pack_challenge_input<P: ParameterSet>(buf: &mut [u8], w1: &[Poly], lsb: &Poly) {
    let (high, low) = buf.split_at_mut(P::K * HIGHBITS_BYTES);
    for (out, p) in high.chunks_exact_mut(HIGHBITS_BYTES).zip(w1) {
        // W1_COUNT is 252 in modes 2 and 3, 504 in mode 5
        pack_bits(out, p, if P::W1_COUNT > 256 { 9 } else { 8 });
    }
    pack_bits(low, lsb, 1);
}
