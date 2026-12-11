//! 12-bit polynomial encoding `Encode_q` / `Decode_q` (spec 2026-07-10 Section 6.3.1;
//! C: `poly.c` `poly_tobytes`, `poly_frombytes`).

use crate::ct::value_barrier_i32;
use crate::params::{ParameterSet, Q};
use crate::poly::Poly;
use hybrid_array::Array;

/// Encodes a polynomial with coefficients in `[-q, 2^15)` as 12-bit values: negative
/// coefficients get `q` added (`(t >> 15) & q`, through a value barrier), then two
/// coefficients are packed into three bytes. C: `poly.c` `poly_tobytes`.
#[must_use]
// Not inlined: the result is written into the caller's slot, as before the `_into`
// split; inlined, it adds a temporary to `decapsulate_c` (ADR-0017 V-4).
#[inline(never)]
pub fn poly_tobytes<P: ParameterSet>(a: &Poly<P>) -> Array<u8, P::PolyBytes> {
    let mut r = Array::<u8, P::PolyBytes>::default();
    tobytes_into::<P>(&mut r, a);
    r
}

/// [`poly_tobytes`] into `r` (`P::POLY_BYTES` bytes). Key generation uses it to write
/// straight into the key buffers (ADR-0017 V-4).
pub(crate) fn tobytes_into<P: ParameterSet>(r: &mut [u8], a: &Poly<P>) {
    debug_assert_eq!(r.len(), P::POLY_BYTES);
    for (out, c) in r.chunks_exact_mut(3).zip(a.chunks_exact(2)) {
        let t0 = add_q_if_negative(c[0]) as i32;
        let t1 = add_q_if_negative(c[1]) as i32;
        // C stores `int` values into `uint8_t` (truncation)
        out[0] = t0 as u8;
        out[1] = ((t0 >> 8) | (t1 << 4)) as u8;
        out[2] = (t1 >> 4) as u8;
    }
}

/// `t += (t >> 15) & q` with the C truncation to `int16_t`.
#[inline(always)]
fn add_q_if_negative(t: i16) -> i16 {
    (t as i32 + (value_barrier_i32((t >> 15) as i32) & Q as i32)) as i16
}

/// Decodes 12-bit values without clearing on failure. Returns the polynomial and `1` if a
/// coefficient is `>= q` (non-canonical, BUG-NTRU-001), else `0`. The failure bit is
/// accumulated without a branch per coefficient (2-conversion-design 2.3).
#[must_use]
// Not inlined: the result is written into the caller's slot, as before the `_into`
// split; inlined, it adds a temporary to `decapsulate_c` (ADR-0017 V-4).
#[inline(never)]
pub(crate) fn frombytes_unchecked<P: ParameterSet>(a: &[u8]) -> (Poly<P>, u32) {
    let mut r = Poly::<P>::default();
    let fail = frombytes_into::<P>(&mut r, a);
    (r, fail)
}

/// [`frombytes_unchecked`] into `r`, overwriting every coefficient. Key generation uses it
/// to decode `f` back from the key (ADR-0017 V-4).
pub(crate) fn frombytes_into<P: ParameterSet>(r: &mut Poly<P>, a: &[u8]) -> u32 {
    let mut fail: u32 = 0;
    for (out, b) in r.chunks_exact_mut(2).zip(a.chunks_exact(3)) {
        let t0 = (b[0] as u16 | ((b[1] as u16) << 8)) & 0xFFF;
        let t1 = ((b[1] >> 4) as u16 | ((b[2] as u16) << 4)) & 0xFFF;
        out[0] = t0 as i16;
        out[1] = t1 as i16;
        // C: `fail |= (uint32_t)(NTRUPLUS_Q - 1) - t0;` (wraps when t0 >= q)
        fail |= (Q as u32 - 1).wrapping_sub(t0 as u32);
        fail |= (Q as u32 - 1).wrapping_sub(t1 as u32);
    }
    fail >> 31
}

/// Decodes a polynomial. Returns `1` and clears `r` if a coefficient is `>= q`
/// (non-canonical encoding, rejected since `main` `e12445a`, BUG-NTRU-001), else `0`.
/// C: `poly.c` `poly_frombytes`.
///
/// The result is public in every use (public key, ciphertext, secret key format); C marks
/// it with `ntruplus_declassify`.
pub fn poly_frombytes<P: ParameterSet>(r: &mut Poly<P>, a: &Array<u8, P::PolyBytes>) -> u32 {
    let (p, fail) = frombytes_unchecked::<P>(a);
    *r = p;
    if fail != 0 {
        zeroize::Zeroize::zeroize(r);
    }
    fail
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::params::{NtruPlus768, NtruPlus864};

    #[test]
    fn roundtrip_and_reject() {
        let p = Poly::<NtruPlus864>::from_fn(|i| ((i * 37) % (2 * Q as usize)) as i16 - Q);
        let b = poly_tobytes::<NtruPlus864>(&p);
        let mut r = Poly::<NtruPlus864>::default();
        assert_eq!(poly_frombytes::<NtruPlus864>(&mut r, &b), 0);
        for i in 0..864 {
            assert_eq!(r[i], p[i].rem_euclid(Q));
        }
        // q at an odd position: non-canonical
        let mut p2 = Poly::<NtruPlus768>::default();
        p2[767] = Q;
        let b = poly_tobytes::<NtruPlus768>(&p2);
        let mut r = Poly::<NtruPlus768>::default();
        assert_eq!(poly_frombytes::<NtruPlus768>(&mut r, &b), 1);
        assert!(r.iter().all(|&x| x == 0));
        p2[767] = Q - 1;
        assert_eq!(poly_frombytes::<NtruPlus768>(&mut r, &poly_tobytes::<NtruPlus768>(&p2)), 0);
    }
}
