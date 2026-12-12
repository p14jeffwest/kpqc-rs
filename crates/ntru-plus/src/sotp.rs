//! Semi-generalized one-time pad (SOTP) encoding (spec 2026-07-10 Section 6, `Encode` and
//! `Decode`; C: `poly.c` `poly_sotp_encode`, `poly_sotp_decode`).

use crate::ct::{value_barrier_u32, value_barrier_u8};
use crate::params::ParameterSet;
use crate::poly::{Poly, poly_cbd1};
use hybrid_array::Array;
use zeroize::Zeroize;

/// `Encode(msg, buf)`: CBD1 of `(buf[..n/8] ^ msg) || buf[n/8..]`. The temporary buffer
/// is cleared (C `u8_clear(tmp)`). C: `poly.c` `poly_sotp_encode`.
#[must_use]
pub fn poly_sotp_encode<P: ParameterSet>(
    msg: &Array<u8, P::MsgSize>,
    buf: &Array<u8, P::BufSize>,
) -> Poly<P> {
    let mut tmp = buf.clone();
    for (t, m) in tmp.iter_mut().zip(msg.iter()) {
        *t ^= m;
    }
    let r = poly_cbd1::<P>(&tmp);
    tmp.zeroize();
    r
}

/// `Decode(a, buf)`: recovers `msg` from `a = Encode(msg, buf)` (`a` is `m0`, the
/// centered-mod-3 result of decryption). Returns `1` and a zero message if any
/// `a_i + u2_i` is not in `{0, 1}`, else `0`. C: `poly.c` `poly_sotp_decode`.
///
/// Grade C. The binary check (`fail |= t2`, then `fail >> 1`) is the countermeasure to the
/// CCA attack of ePrint 2023/1188: it must not be dropped or replaced by `& 1`
/// (2-conversion-design section 4). The failure mask goes through a value barrier (C uses a
/// `volatile` mask here).
pub fn poly_sotp_decode<P: ParameterSet>(
    msg: &mut Array<u8, P::MsgSize>,
    a: &Poly<P>,
    buf: &Array<u8, P::BufSize>,
) -> u32 {
    let mut fail: u32 = 0;
    let (lo, hi) = buf.split_at(P::N / 8);
    for (((m, coeffs), &b_lo), &b_hi) in msg.iter_mut().zip(a.chunks_exact(8)).zip(lo).zip(hi) {
        let mut t0 = b_hi;
        let mut t1: u8 = 0;
        for (j, &c) in coeffs.iter().enumerate() {
            // C: `uint16_t t2 = t0 & 1; t2 += a->coeffs[..];` (sum truncated to uint16_t)
            let t2 = ((t0 & 1) as u16).wrapping_add(c as u16);
            fail |= t2 as u32;
            t1 ^= ((t2 as u32) << j) as u8;
            t0 >>= 1;
        }
        *m = t1 ^ b_lo;
    }

    // 1 unless every t2 was 0 or 1
    fail >>= 1;
    fail = value_barrier_u32(fail.wrapping_neg() >> 31);

    // C: `mask = (uint8_t)(fail - 1);`
    let mask = value_barrier_u8((fail as u8).wrapping_sub(1));
    for m in msg.iter_mut() {
        *m &= mask;
    }
    fail
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::params::NtruPlus768;
    type P = NtruPlus768;

    #[test]
    fn decode_inverts_encode_and_checks_binary() {
        let msg = Array::<u8, <P as ParameterSet>::MsgSize>::from_fn(|i| (i * 7 + 3) as u8);
        let buf = Array::<u8, <P as ParameterSet>::BufSize>::from_fn(|i| (i * 13 + 1) as u8);
        let a = poly_sotp_encode::<P>(&msg, &buf);
        let mut out = Array::<u8, <P as ParameterSet>::MsgSize>::default();
        assert_eq!(poly_sotp_decode::<P>(&mut out, &a, &buf), 0);
        assert_eq!(out, msg);
        // a coefficient that makes a_i + u2_i = 2 (or -1): rejected, message cleared
        for j in [0usize, 5, 8, 384, 767] {
            for t2 in [2i16, -1] {
                let mut a2 = a;
                let u2 = ((buf[96 + j / 8] >> (j % 8)) & 1) as i16;
                a2[j] = t2 - u2;
                let mut out = msg;
                assert_eq!(poly_sotp_decode::<P>(&mut out, &a2, &buf), 1, "{j} {t2}");
                assert!(out.iter().all(|&x| x == 0));
            }
        }
    }
}
