//! Polynomials of `R_q = Z_q[x]/(x^n - x^(n/2) + 1)` and coefficient-wise operations
//! (C: `poly.c` `poly_add`, `poly_sub`, `poly_triple`, `poly_crepmod3`, `poly_cbd1`).

use crate::ct::value_barrier_i32;
use crate::params::{ParameterSet, Q};
use crate::reduce::barrett_reduce;
use hybrid_array::Array;

/// A polynomial: `n` coefficients, same values as the C `poly`.
pub type Poly<P> = Array<i16, <P as ParameterSet>::N>;

/// `r = a + b`, Barrett reduced. C: `poly.c` `poly_add` (the `int` sum is truncated to
/// `int16_t` when it is passed to `barrett_reduce`).
#[must_use]
pub fn poly_add<P: ParameterSet>(a: &Poly<P>, b: &Poly<P>) -> Poly<P> {
    Poly::<P>::from_fn(|i| barrett_reduce(a[i].wrapping_add(b[i])))
}

/// `r = a - b`, not reduced. C: `poly.c` `poly_sub`.
///
/// The result is the input of the next `basemul`; in the KEM its coefficients stay below
/// `2^14` in absolute value (1-analysis-report section 5).
#[must_use]
pub fn poly_sub<P: ParameterSet>(a: &Poly<P>, b: &Poly<P>) -> Poly<P> {
    Poly::<P>::from_fn(|i| a[i].wrapping_sub(b[i]))
}

/// `r = 3r`, not reduced. C: `poly.c` `poly_triple`.
pub fn poly_triple<P: ParameterSet>(r: &mut Poly<P>) {
    for c in r.iter_mut() {
        *c = c.wrapping_mul(3);
    }
}

/// Centered representative mod 3 of the centered representative mod `q` of each
/// coefficient (spec 2026-07-10 Algorithm 13 line 4). C: `poly.c` `poly_crepmod3`.
///
/// Grade C: the sign masks `(t >> 15) & q` go through a value barrier (2-conversion-design
/// section 4). Every C assignment to `int16_t` is an `as i16` here.
pub fn poly_crepmod3<P: ParameterSet>(r: &mut Poly<P>) {
    const V: i32 = ((1 << 15) + 3 / 2) / 3;
    const Q32: i32 = Q as i32;
    for c in r.iter_mut() {
        let mut t0 = *c;
        t0 = (t0 as i32 + (value_barrier_i32((t0 >> 15) as i32) & Q32)) as i16;
        t0 = (t0 as i32 - (Q32 + 1) / 2) as i16;
        t0 = (t0 as i32 + (value_barrier_i32((t0 >> 15) as i32) & Q32)) as i16;
        t0 = (t0 as i32 - (Q32 - 1) / 2) as i16;

        let mut t1 = ((V * t0 as i32 + (1 << 14)) >> 15) as i16;
        t1 = (t1 as i32 * 3) as i16;

        *c = (t0 as i32 - t1 as i32) as i16;
    }
}

/// Centered binomial distribution with `eta = 1`: coefficient `8i + j` is bit `j` of
/// `buf[i]` minus bit `j` of `buf[i + n/8]`. C: `poly.c` `poly_cbd1`.
#[must_use]
// Not inlined: the result is written into the caller's slot, as before the `_into`
// split; inlined, it adds a temporary to `decapsulate_c` (ADR-0017 V-4).
#[inline(never)]
pub fn poly_cbd1<P: ParameterSet>(buf: &Array<u8, P::BufSize>) -> Poly<P> {
    let mut r = Poly::<P>::default();
    cbd1_into::<P>(&mut r, buf);
    r
}

/// [`poly_cbd1`] into `r`, overwriting every coefficient. Key generation uses it so the
/// result does not need a temporary on the stack (ADR-0017 V-4).
pub(crate) fn cbd1_into<P: ParameterSet>(r: &mut Poly<P>, buf: &Array<u8, P::BufSize>) {
    let (lo, hi) = buf.split_at(P::N / 8);
    for ((out, &a), &b) in r.chunks_exact_mut(8).zip(lo).zip(hi) {
        let (mut t0, mut t1) = (a, b);
        for o in out.iter_mut() {
            *o = (t0 & 1) as i16 - (t1 & 1) as i16;
            t0 >>= 1;
            t1 >>= 1;
        }
    }
}
