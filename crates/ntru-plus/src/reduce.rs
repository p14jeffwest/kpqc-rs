//! Modular reduction and field inversion mod `q = 3457` (C: `poly.c` `barrett_reduce`,
//! `montgomery_reduce`, `fqmul`, `fqinv`).
//!
//! C computes these expressions in `int` and stores the results in `int16_t`. The Rust code
//! computes in `i32` and truncates with `as i16` at the same places, so the bits are the
//! same over the whole input range where C has no undefined behaviour (ADR-0016 D-1). The
//! `i32` arithmetic uses `wrapping_*` so that debug builds never panic.

use crate::params::Q;

/// Montgomery radix `R = 2^16 mod q` (centered). C: `NTRUPLUS_R`.
#[allow(dead_code)]
pub(crate) const R: i16 = -147;
/// `R^2 mod q`. C: `NTRUPLUS_RSQ`.
pub(crate) const RSQ: i16 = 867;
/// `q^-1 mod 2^16`. C: `NTRUPLUS_QINV`.
pub(crate) const QINV: i16 = 12929;
/// `R^-1 mod q`. C: `NTRUPLUS_RINV`.
pub(crate) const RINV: i16 = -682;
/// `omega * R mod q` (primitive cube root of unity). C: `NTRUPLUS_OMEGA`.
pub(crate) const OMEGA: i16 = -886;
/// `(z - z^5)^-1 * R mod q`. C: `NTRUPLUS_ZMINUSZ5INV`.
pub(crate) const ZMINUSZ5INV: i16 = -1665;

/// Barrett reduction: `a mod q` in about `[-q/2, q/2]`. C: `poly.c` `barrett_reduce`.
#[inline]
#[must_use]
pub fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = ((1 << 26) + Q as i32 / 2) / Q as i32;
    let t = ((V * a as i32 + (1 << 25)) >> 26) as i16;
    (a as i32).wrapping_sub((t as i32).wrapping_mul(Q as i32)) as i16
}

/// Montgomery reduction: `a * R^-1 mod q` in `(-q, q)` for `|a| <= 2^31 - 1 - q * 2^15`.
/// C: `poly.c` `montgomery_reduce`.
#[inline]
#[must_use]
pub fn montgomery_reduce(a: i32) -> i16 {
    // C: `int16_t t = (int16_t)a * NTRUPLUS_QINV;` (int product truncated to int16_t)
    let t = (a as i16).wrapping_mul(QINV);
    (a.wrapping_sub((t as i32).wrapping_mul(Q as i32)) >> 16) as i16
}

/// `a * b * R^-1 mod q`. C: `poly.c` `fqmul`.
#[inline]
#[must_use]
pub fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce(a as i32 * b as i32)
}

/// Inverse in Montgomery form: `a^(q-2) * R^...` with a fixed addition chain (spec 2026-07-10
/// p.40: Fermat inversion instead of the extended Euclidean algorithm, against side
/// channels). `fqinv(0) = 0`. C: `poly.c` `fqinv`.
///
/// Grade C (2-conversion-design section 4): the chain is the same for every input.
#[must_use]
pub fn fqinv(a: i16) -> i16 {
    let mut t0 = fqmul(a, a); // 10
    t0 = fqmul(t0, t0); // 100
    t0 = fqmul(t0, t0); // 1000
    t0 = fqmul(t0, t0); // 10000
    let mut t1 = fqmul(t0, a); // 10001

    t0 = fqmul(t0, t0); // 100000
    t0 = fqmul(t0, t0); // 1000000
    t0 = fqmul(t0, t0); // 10000000
    t1 = fqmul(t0, t1); // 10010001

    t0 = fqmul(t1, t0); // 100010001
    t1 = fqmul(t0, t1); // 110100010
    t1 = fqmul(t1, t0); // 1010110011
    t0 = fqmul(t1, t1); // 10101100110
    t0 = fqmul(t0, t0); // 101011001100
    t0 = fqmul(t0, t1); // 110101111111

    fqmul(RINV, t0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn modq(x: i64) -> i64 {
        x.rem_euclid(Q as i64)
    }

    #[test]
    fn barrett_is_congruent() {
        for a in i16::MIN..=i16::MAX {
            let r = barrett_reduce(a);
            assert_eq!(modq(r as i64), modq(a as i64), "{a}");
            assert!((r as i32).abs() <= Q as i32 / 2 + 1, "{a} -> {r}");
        }
    }

    #[test]
    fn montgomery_is_congruent() {
        // R = 2^16: montgomery_reduce(a) * 2^16 = a mod q
        let lim = Q as i64 * 32768;
        for a in (-lim..lim).step_by(997) {
            let r = montgomery_reduce(a as i32) as i64;
            assert_eq!(modq(r << 16), modq(a), "{a}");
            assert!(r.abs() < Q as i64);
        }
        assert_eq!(modq(R as i64), modq(1 << 16));
    }

    #[test]
    fn fqinv_inverts() {
        // fqinv(x) * x is the same power of R for every x != 0 mod q
        let c = modq(fqinv(1) as i64);
        for a in 1..Q as i64 {
            assert_eq!(modq(fqinv(a as i16) as i64 * a), c, "{a}");
            assert_eq!(modq(fqinv((a - Q as i64) as i16) as i64 * a), c, "{a}");
        }
        assert_eq!(fqinv(0), 0);
    }
}
