//! Polynomials, vectors and matrices, and the products of Figure 7 (C: `poly.c`).
//!
//! Coefficients are `i16` values mod 2^16, as the C `int16_t` arrays. Additions and
//! shifts wrap explicitly (C converts `int` results back to `int16_t`).

use crate::mul::{MulScratch, poly_mul_acc_with};
use crate::params::{N, ParameterSet};
use hybrid_array::Array;
use zeroize::Zeroize;

/// A polynomial in `Z_{2^16}[x] / (x^256 + 1)`. C: `poly`.
pub type Poly = [i16; N];
/// A vector of `k` polynomials. C: `polyvec`.
pub type PolyVec<P> = Array<Poly, <P as ParameterSet>::Rank>;
/// A `k x k` matrix, row-major (`A[i][j]` is C `A[i].vec[j]`). C: `polyvec A[K]`.
pub type Matrix<P> = Array<PolyVec<P>, <P as ParameterSet>::Rank>;

/// The zero vector.
#[must_use]
pub fn zero_vec<P: ParameterSet>() -> PolyVec<P> {
    Array::from_fn(|_| [0; N])
}

/// The zero matrix.
#[must_use]
pub fn zero_mat<P: ParameterSet>() -> Matrix<P> {
    Array::from_fn(|_| zero_vec::<P>())
}

/// `a + b`, no reduction. C: `poly.c` `poly_add`.
#[must_use]
pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0; N];
    for ((r, x), y) in r.iter_mut().zip(a).zip(b) {
        *r = x.wrapping_add(*y);
    }
    r
}

/// `a - b`, no reduction. C: `poly.c` `poly_sub`.
#[must_use]
pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0; N];
    for ((r, x), y) in r.iter_mut().zip(a).zip(b) {
        *r = x.wrapping_sub(*y);
    }
    r
}

/// `a * 2^s mod 2^16` for a coefficient that may be negative. C: `poly.c` `shl16`.
///
/// C shifts the value as `uint32_t`; any `s` up to 31 is allowed there. Here `s` is
/// taken mod 32 as well and bits above 15 are dropped.
#[must_use]
pub fn shl16(a: i16, s: u32) -> i16 {
    (u32::from(a as u16).wrapping_shl(s)) as u16 as i16
}

/// Arithmetic right shift of an `int16_t` coefficient promoted to `int`, as in C
/// (`a >> mod`): shifts of 16 or more give 0 or -1.
#[inline(always)]
pub(crate) fn sar(a: i16, m: u32) -> i16 {
    (i32::from(a) >> (m & 31)) as i16
}

/// `r += sum_i a[i] * b[i]`. C: `poly.c` `vec_vec_mult`.
pub fn vec_vec_mult<P: ParameterSet>(r: &mut Poly, a: &PolyVec<P>, b: &PolyVec<P>) {
    let mut s = MulScratch::new();
    for (x, y) in a.iter().zip(b.iter()) {
        poly_mul_acc_with(x, y, r, &mut s);
    }
}

/// `r += ((a >> m)^T b) << m`, the product mod 2^(16 - m) scaled back.
///
/// Spec Figure 7 (`b^T r` in encryption, `c1^T s` in decryption).
/// C: `poly.c` `vec_vec_mult_add` (`m` is `mod`).
pub fn vec_vec_mult_add<P: ParameterSet>(r: &mut Poly, a: &PolyVec<P>, b: &PolyVec<P>, m: u32) {
    vec_vec_mult_add_with::<P>(r, a, b, m, &mut MulScratch::new());
}

/// [`vec_vec_mult_add`] with the caller's scratch. `a` is public in both uses
/// (`b` of the public key, `c1` of the ciphertext); `b` is secret.
pub(crate) fn vec_vec_mult_add_with<P: ParameterSet>(
    r: &mut Poly,
    a: &PolyVec<P>,
    b: &PolyVec<P>,
    m: u32,
    s: &mut MulScratch,
) {
    let mut al = [0i16; N];
    let mut res = [0i16; N];
    for (x, y) in a.iter().zip(b.iter()) {
        for (d, c) in al.iter_mut().zip(x) {
            *d = sar(*c, m);
        }
        poly_mul_acc_with(&al, y, &mut res, s);
    }
    for (r, x) in r.iter_mut().zip(res.iter()) {
        *r = r.wrapping_add(shl16(*x, m));
    }
    // the product with the secret vector
    res.zeroize();
}

/// `r[i] = (r[i] + sum_j (A[j][i] >> (16 - log q)) * b[j]) << (16 - log q)`: the
/// transposed product `A^T b` (spec Figure 7, `c1 = A r`; C's `A` is stored transposed
/// with respect to the spec).
///
/// C: `poly.c` `matrix_vec_mult_add`. As in C, the previous value of `r[i]` is shifted
/// together with the sum.
pub fn matrix_vec_mult_add<P: ParameterSet>(r: &mut PolyVec<P>, a: &Matrix<P>, b: &PolyVec<P>) {
    matrix_vec_mult_add_by::<P>(r, |i, j, t| *t = a[j][i], b, &mut MulScratch::new());
}

/// [`matrix_vec_mult_add`] with the entries of `A` produced on demand:
/// `a_ji(i, j, t)` writes `A[j][i]` (public) into `t`. Only one entry is held at a
/// time. Same sums as C (the additions are mod 2^16, so their order is free).
pub(crate) fn matrix_vec_mult_add_by<P: ParameterSet>(
    r: &mut PolyVec<P>,
    mut a_ji: impl FnMut(usize, usize, &mut Poly),
    b: &PolyVec<P>,
    s: &mut MulScratch,
) {
    let m = 16 - P::LOG_Q;
    let mut t = [0i16; N];
    for (i, ri) in r.iter_mut().enumerate() {
        for (j, bj) in b.iter().enumerate() {
            a_ji(i, j, &mut t);
            for c in &mut t {
                *c = sar(*c, m);
            }
            poly_mul_acc_with(&t, bj, ri, s);
        }
        for c in ri.iter_mut() {
            *c = shl16(*c, m);
        }
    }
}

/// `r[i] -= ((A[i] >> (16 - log q))^T b) << (16 - log q)`: `b = e - A s`
/// (spec Figure 7, key generation).
///
/// C: `poly.c` `matrix_vec_mult_sub`.
pub fn matrix_vec_mult_sub<P: ParameterSet>(r: &mut PolyVec<P>, a: &Matrix<P>, b: &PolyVec<P>) {
    matrix_vec_mult_sub_by::<P>(r, |i, j, t| *t = a[i][j], b, &mut MulScratch::new());
}

/// [`matrix_vec_mult_sub`] with the entries of `A` produced on demand:
/// `a_ij(i, j, t)` writes `A[i][j]` (public) into `t`.
pub(crate) fn matrix_vec_mult_sub_by<P: ParameterSet>(
    r: &mut PolyVec<P>,
    mut a_ij: impl FnMut(usize, usize, &mut Poly),
    b: &PolyVec<P>,
    s: &mut MulScratch,
) {
    let m = 16 - P::LOG_Q;
    let mut t = [0i16; N];
    let mut res = [0i16; N];
    for (i, ri) in r.iter_mut().enumerate() {
        res = [0; N];
        for (j, bj) in b.iter().enumerate() {
            a_ij(i, j, &mut t);
            for c in &mut t {
                *c = sar(*c, m);
            }
            poly_mul_acc_with(&t, bj, &mut res, s);
        }
        for (c, x) in ri.iter_mut().zip(res.iter()) {
            *c = c.wrapping_sub(shl16(*x, m));
        }
    }
    // the product with the secret vector
    res.zeroize();
}
