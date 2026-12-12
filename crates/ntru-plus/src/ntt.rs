//! Mixed radix (2, 3) NTT over `Z_q[x]/(x^n - x^(n/2) + 1)` and arithmetic in the NTT
//! domain (spec 2026-07-10 Section 5 and Table 5; C: `poly.c` `poly_ntt`, `poly_invntt`,
//! `basemul`, `poly_basemul`, `baseinv`, `poly_baseinv`).
//!
//! One generic implementation serves the three parameter sets: the layer bounds and the
//! `zetas` table come from [`ParameterSet`] (2-conversion-design section 1, ADR-0015
//! item 5). The NTT domain is a product of `n/d` blocks `Z_q[x]/(x^d - zeta)` with
//! `d = 3` (NTRU+864) or `d = 4` (NTRU+768, NTRU+1152).
//!
//! C computes the butterflies in `int` and truncates to `int16_t` when a value is stored or
//! passed to `barrett_reduce`/`fqmul`; the `as i16` casts below are at the same places
//! (3-test-design section 10.1, U-1).

use crate::ct::{value_barrier_i32, value_barrier_u32};
use crate::params::ParameterSet;
use crate::poly::Poly;
use crate::reduce::{OMEGA, RSQ, ZMINUSZ5INV, barrett_reduce, fqinv, fqmul, montgomery_reduce};
use zeroize::Zeroize;

/// `a + b` and `a - b` etc. in `int`, as C writes them.
#[inline(always)]
fn i(x: i16) -> i32 {
    x as i32
}

/// Forward NTT in place (output in normal order, coefficients Barrett reduced).
/// C: `poly.c` `poly_ntt`.
pub fn poly_ntt<P: ParameterSet>(r: &mut Poly<P>) {
    let a = r.as_mut_slice();
    let n = P::N;
    let z = P::ZETAS;
    let mut k = 1;

    // first layer: x^n - x^(n/2) + 1 = (x^(n/2) - zeta)(x^(n/2) - zeta^5)
    {
        let zeta = z[k];
        k += 1;
        let (lo, hi) = a.split_at_mut(n / 2);
        for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = fqmul(zeta, *y);
            *y = barrett_reduce((i(*x) + i(*y) - i(t)) as i16);
            *x = barrett_reduce((i(*x) + i(t)) as i16);
        }
    }

    // radix-3 layers
    let mut step = n / 6;
    while step >= P::RADIX3_END {
        for blk in a.chunks_exact_mut(3 * step) {
            let zeta0 = z[k];
            let zeta1 = z[k + 1];
            k += 2;
            let (x0, rest) = blk.split_at_mut(step);
            let (x1, x2) = rest.split_at_mut(step);
            for ((a0, a1), a2) in x0.iter_mut().zip(x1.iter_mut()).zip(x2.iter_mut()) {
                let t0 = fqmul(zeta0, *a1);
                let t1 = fqmul(zeta1, *a2);
                let t2 = fqmul(OMEGA, (i(t0) - i(t1)) as i16);

                *a2 = barrett_reduce((i(*a0) - i(t0) - i(t2)) as i16);
                *a1 = barrett_reduce((i(*a0) - i(t1) + i(t2)) as i16);
                *a0 = barrett_reduce((i(*a0) + i(t0) + i(t1)) as i16);
            }
        }
        step /= 3;
    }

    // radix-2 layers
    let mut step = P::RADIX2_START;
    while step >= P::D {
        for blk in a.chunks_exact_mut(2 * step) {
            let zeta = z[k];
            k += 1;
            let (x0, x1) = blk.split_at_mut(step);
            for (a0, a1) in x0.iter_mut().zip(x1.iter_mut()) {
                let t = fqmul(zeta, *a1);
                *a1 = barrett_reduce((i(*a0) - i(t)) as i16);
                *a0 = barrett_reduce((i(*a0) + i(t)) as i16);
            }
        }
        step >>= 1;
    }
}

/// Inverse NTT in place, including the scaling by `(n/d)^-1` (output in normal domain,
/// not Montgomery). C: `poly.c` `poly_invntt`.
pub fn poly_invntt<P: ParameterSet>(r: &mut Poly<P>) {
    let a = r.as_mut_slice();
    let n = P::N;
    let z = P::ZETAS;
    let mut k = P::N / P::D - 1;

    // radix-2 layers
    let mut step = P::D;
    while step <= P::RADIX2_START {
        for blk in a.chunks_exact_mut(2 * step) {
            let zeta = z[k];
            k -= 1;
            let (x0, x1) = blk.split_at_mut(step);
            for (a0, a1) in x0.iter_mut().zip(x1.iter_mut()) {
                let t = *a1;
                *a1 = fqmul(zeta, (i(t) - i(*a0)) as i16);
                *a0 = barrett_reduce((i(*a0) + i(t)) as i16);
            }
        }
        step <<= 1;
    }

    // radix-3 layers
    let mut step = P::RADIX3_END;
    while step <= n / 6 {
        for blk in a.chunks_exact_mut(3 * step) {
            let zeta1 = z[k];
            let zeta0 = z[k - 1];
            k -= 2;
            let (x0, rest) = blk.split_at_mut(step);
            let (x1, x2) = rest.split_at_mut(step);
            for ((a0, a1), a2) in x0.iter_mut().zip(x1.iter_mut()).zip(x2.iter_mut()) {
                let t0 = fqmul(OMEGA, (i(*a1) - i(*a0)) as i16);
                let t1 = fqmul(zeta0, (i(*a2) - i(*a0) + i(t0)) as i16);
                let t2 = fqmul(zeta1, (i(*a2) - i(*a1) - i(t0)) as i16);

                *a0 = barrett_reduce((i(*a0) + i(*a1) + i(*a2)) as i16);
                *a1 = t1;
                *a2 = t2;
            }
        }
        step *= 3;
    }

    // first layer and scaling
    let (lo, hi) = a.split_at_mut(n / 2);
    for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
        let t0 = barrett_reduce((i(*x) + i(*y)) as i16);
        let t1 = fqmul(ZMINUSZ5INV, (i(*x) - i(*y)) as i16);

        *x = fqmul(P::NINV, (i(t0) - i(t1)) as i16);
        *y = fqmul(P::TWO_NINV, t1);
    }
}

/// Product of two `i16` in `int`.
#[inline(always)]
fn p(a: i16, b: i16) -> i32 {
    i(a) * i(b)
}

/// `r = a * b` in `Z_q[x]/(x^4 - zeta)` (NTRU+768, NTRU+1152). Inputs `|x| <= 2^14`
/// (ADR-0016 D-1). C: `NTRU+768/poly.c` `basemul`.
fn basemul4(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    let t0 = montgomery_reduce(p(a[1], b[3]).wrapping_add(p(a[2], b[2])).wrapping_add(p(a[3], b[1])));
    let t1 = montgomery_reduce(p(a[2], b[3]).wrapping_add(p(a[3], b[2])));
    let t2 = montgomery_reduce(p(a[3], b[3]));

    let c0 = montgomery_reduce(p(t0, zeta).wrapping_add(p(a[0], b[0])));
    let c1 = montgomery_reduce(p(t1, zeta).wrapping_add(p(a[0], b[1])).wrapping_add(p(a[1], b[0])));
    let c2 = montgomery_reduce(
        p(t2, zeta).wrapping_add(p(a[0], b[2])).wrapping_add(p(a[1], b[1])).wrapping_add(p(a[2], b[0])),
    );
    let c3 = montgomery_reduce(
        p(a[0], b[3]).wrapping_add(p(a[1], b[2])).wrapping_add(p(a[2], b[1])).wrapping_add(p(a[3], b[0])),
    );

    r[0] = montgomery_reduce(p(c0, RSQ));
    r[1] = montgomery_reduce(p(c1, RSQ));
    r[2] = montgomery_reduce(p(c2, RSQ));
    r[3] = montgomery_reduce(p(c3, RSQ));
}

/// `r = a * b` in `Z_q[x]/(x^3 - zeta)` (NTRU+864). C: `NTRU+864/poly.c` `basemul`.
fn basemul3(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    let mut r0 = montgomery_reduce(p(a[2], b[1]).wrapping_add(p(a[1], b[2])));
    let mut r1 = montgomery_reduce(p(a[2], b[2]));

    r0 = montgomery_reduce(p(r0, zeta).wrapping_add(p(a[0], b[0])));
    r1 = montgomery_reduce(p(r1, zeta).wrapping_add(p(a[0], b[1])).wrapping_add(p(a[1], b[0])));
    let r2 = montgomery_reduce(p(a[2], b[0]).wrapping_add(p(a[1], b[1])).wrapping_add(p(a[0], b[2])));

    r[0] = montgomery_reduce(p(r0, RSQ));
    r[1] = montgomery_reduce(p(r1, RSQ));
    r[2] = montgomery_reduce(p(r2, RSQ));
}

/// `r = a * b` in one NTT block `Z_q[x]/(x^d - zeta)`; `r`, `a`, `b` have `d` entries.
/// C: `poly.c` `basemul`.
pub(crate) fn basemul<P: ParameterSet>(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    if P::D == 3 {
        basemul3(r, a, b, zeta);
    } else {
        basemul4(r, a, b, zeta);
    }
}

/// `1` if `t == 0`, else `0`, without a branch.
#[inline(always)]
fn is_zero(t: i16) -> u32 {
    value_barrier_u32((t as u16 as u32).wrapping_sub(1) >> 31)
}

/// `r = a^-1` in `Z_q[x]/(x^4 - zeta)`. Returns `1` if `a` is not invertible (`r` is then
/// meaningless), else `0`. C: `NTRU+768/poly.c` `baseinv`.
fn baseinv4(r: &mut [i16], a: &[i16], zeta: i16) -> u32 {
    let mut t0 = montgomery_reduce(p(a[2], a[2]).wrapping_sub((2 * i(a[1])).wrapping_mul(i(a[3]))));
    let mut t1 = montgomery_reduce(p(a[3], a[3]));
    t0 = montgomery_reduce(p(a[0], a[0]).wrapping_add(p(t0, zeta)));
    t1 = montgomery_reduce(
        p(a[1], a[1]).wrapping_add(p(t1, zeta)).wrapping_sub((2 * i(a[0])).wrapping_mul(i(a[2]))),
    );
    let t2 = montgomery_reduce(p(t1, zeta));

    let mut t3 = montgomery_reduce(p(t0, t0).wrapping_sub(p(t1, t2)));
    // C returns here when t3 == 0; this code goes on and reports the failure at the end
    // (2-conversion-design 2.1)
    let fail = is_zero(t3);

    let r0 = montgomery_reduce(p(a[0], t0).wrapping_add(p(a[2], t2)));
    let r1 = montgomery_reduce(p(a[3], t2).wrapping_add(p(a[1], t0)));
    let r2 = montgomery_reduce(p(a[2], t0).wrapping_add(p(a[0], t1)));
    let r3 = montgomery_reduce(p(a[1], t1).wrapping_add(p(a[3], t0)));

    t3 = fqinv(t3);

    r[0] = montgomery_reduce(p(r0, t3));
    r[1] = montgomery_reduce(p(r1, t3)).wrapping_neg();
    r[2] = montgomery_reduce(p(r2, t3));
    r[3] = montgomery_reduce(p(r3, t3)).wrapping_neg();
    fail
}

/// `r = a^-1` in `Z_q[x]/(x^3 - zeta)`. Returns `1` if `a` is not invertible, else `0`.
/// C: `NTRU+864/poly.c` `baseinv`.
fn baseinv3(r: &mut [i16], a: &[i16], zeta: i16) -> u32 {
    let mut r0 = montgomery_reduce(p(a[1], a[2]));
    let mut r1 = montgomery_reduce(p(a[2], a[2]));
    let r2 = montgomery_reduce(p(a[1], a[1]).wrapping_sub(p(a[0], a[2])));
    r0 = montgomery_reduce(p(a[0], a[0]).wrapping_sub(p(r0, zeta)));
    r1 = montgomery_reduce(p(r1, zeta).wrapping_sub(p(a[0], a[1])));

    let mut t = montgomery_reduce(p(r2, a[1]).wrapping_add(p(r1, a[2])));
    t = montgomery_reduce(p(t, zeta).wrapping_add(p(r0, a[0])));
    // C returns here when t == 0 (see baseinv4)
    let fail = is_zero(t);

    t = fqinv(t);

    r[0] = montgomery_reduce(p(r0, t));
    r[1] = montgomery_reduce(p(r1, t));
    r[2] = montgomery_reduce(p(r2, t));
    fail
}

/// `r = a^-1` in one NTT block. Returns `1` if `a` is not invertible, else `0`.
/// C: `poly.c` `baseinv`.
///
/// Grade C: no early return. The block is always computed in full and the zero test is a
/// mask (2-conversion-design 2.1, ADR-0015 item 7). On failure C returns before writing
/// the output (d = 4) or after writing part of it (d = 3); the output is not used then.
pub(crate) fn baseinv<P: ParameterSet>(r: &mut [i16], a: &[i16], zeta: i16) -> u32 {
    if P::D == 3 { baseinv3(r, a, zeta) } else { baseinv4(r, a, zeta) }
}

/// Block-wise product in the NTT domain. Inputs `|x| <= 2^14` (ADR-0016 D-1).
/// C: `poly.c` `poly_basemul`.
#[must_use]
pub fn poly_basemul<P: ParameterSet>(a: &Poly<P>, b: &Poly<P>) -> Poly<P> {
    let mut r = Poly::<P>::default();
    let d = P::D;
    let zetas = &P::ZETAS[P::N / (2 * d)..];
    for (((rr, aa), bb), &zeta) in
        r.chunks_exact_mut(2 * d).zip(a.chunks_exact(2 * d)).zip(b.chunks_exact(2 * d)).zip(zetas)
    {
        let (r0, r1) = rr.split_at_mut(d);
        basemul::<P>(r0, &aa[..d], &bb[..d], zeta);
        basemul::<P>(r1, &aa[d..], &bb[d..], zeta.wrapping_neg());
    }
    r
}

/// `a = a * b` block-wise in the NTT domain, the same values as `poly_basemul(a, b)`.
/// Each block of `a` is copied to a small local array before the product, so only one
/// block (at most 8 coefficients, zeroized at the end) is held besides `a` and `b`. Key
/// generation uses it to keep the stack under ADR-0010 E-1 (ADR-0017 V-4).
pub(crate) fn basemul_assign<P: ParameterSet>(a: &mut Poly<P>, b: &Poly<P>) {
    let d = P::D;
    let zetas = &P::ZETAS[P::N / (2 * d)..];
    let mut t = [0i16; 8];
    for ((aa, bb), &zeta) in a.chunks_exact_mut(2 * d).zip(b.chunks_exact(2 * d)).zip(zetas) {
        t[..2 * d].copy_from_slice(aa);
        let (r0, r1) = aa.split_at_mut(d);
        basemul::<P>(r0, &t[..d], &bb[..d], zeta);
        basemul::<P>(r1, &t[d..2 * d], &bb[d..], zeta.wrapping_neg());
    }
    t.zeroize();
}

/// Block-wise inverse in the NTT domain. Returns `1` and clears `r` if a block is not
/// invertible, else `0`. C: `poly.c` `poly_baseinv`.
///
/// Grade C: every block is inverted and the failure bits are accumulated; there is no
/// early return (2-conversion-design 2.1). The result itself is public: key generation
/// retries with new coins (C marks it with `ntruplus_declassify`), and only rejected
/// candidates reach the failure path.
pub fn poly_baseinv<P: ParameterSet>(r: &mut Poly<P>, a: &Poly<P>) -> u32 {
    let d = P::D;
    let zetas = &P::ZETAS[P::N / (2 * d)..];
    let mut fail = 0u32;
    for ((rr, aa), &zeta) in r.chunks_exact_mut(2 * d).zip(a.chunks_exact(2 * d)).zip(zetas) {
        let (r0, r1) = rr.split_at_mut(d);
        fail |= baseinv::<P>(r0, &aa[..d], zeta);
        fail |= baseinv::<P>(r1, &aa[d..], zeta.wrapping_neg());
    }
    // C clears r on failure
    let keep = !value_barrier_i32(-(fail as i32)) as i16;
    for c in r.iter_mut() {
        *c &= keep;
    }
    fail
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::params::{NtruPlus768, NtruPlus864, NtruPlus1152, Q};
    use std::{vec, vec::Vec};

    fn modq(x: i64) -> i64 {
        x.rem_euclid(Q as i64)
    }

    /// Schoolbook product in Z_q[x]/(x^n - x^(n/2) + 1).
    fn schoolbook<P: ParameterSet>(a: &[i16], b: &[i16]) -> Vec<i64> {
        let n = P::N;
        let mut c = vec![0i64; 2 * n];
        for i in 0..n {
            for j in 0..n {
                c[i + j] += a[i] as i64 * b[j] as i64;
            }
        }
        // x^n = x^(n/2) - 1
        for k in (n..2 * n).rev() {
            let v = c[k];
            c[k] = 0;
            c[k - n / 2] += v;
            c[k - n] -= v;
        }
        c.truncate(n);
        c.iter().map(|&x| modq(x)).collect()
    }

    fn lcg(state: &mut u64) -> u64 {
        *state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        *state >> 33
    }

    fn mul_matches<P: ParameterSet>() {
        let mut s = 0x1234_5678u64 + P::N as u64;
        for _ in 0..3 {
            let a = Poly::<P>::from_fn(|_| (lcg(&mut s) % Q as u64) as i16 - Q / 2);
            let b = Poly::<P>::from_fn(|_| (lcg(&mut s) % 3) as i16 - 1);
            let want = schoolbook::<P>(&a, &b);
            let (mut ah, mut bh) = (a.clone(), b.clone());
            poly_ntt::<P>(&mut ah);
            poly_ntt::<P>(&mut bh);
            let mut c = poly_basemul::<P>(&ah, &bh);
            poly_invntt::<P>(&mut c);
            let got: Vec<i64> = c.iter().map(|&x| modq(x as i64)).collect();
            assert_eq!(got, want, "{}", P::NAME);

            // inverse: a * a^-1 = 1 when a is invertible
            let mut inv = Poly::<P>::default();
            if poly_baseinv::<P>(&mut inv, &ah) == 0 {
                let mut one = poly_basemul::<P>(&ah, &inv);
                poly_invntt::<P>(&mut one);
                for (k, &x) in one.iter().enumerate() {
                    assert_eq!(modq(x as i64), i64::from(k == 0), "{}", P::NAME);
                }
            }
        }
        // zero is not invertible, and r is cleared
        let mut inv = Poly::<P>::from_fn(|_| 5);
        assert_eq!(poly_baseinv::<P>(&mut inv, &Poly::<P>::default()), 1);
        assert!(inv.iter().all(|&x| x == 0));
    }

    #[test]
    fn ntt_product_matches_schoolbook() {
        mul_matches::<NtruPlus768>();
        mul_matches::<NtruPlus864>();
        mul_matches::<NtruPlus1152>();
    }
}
