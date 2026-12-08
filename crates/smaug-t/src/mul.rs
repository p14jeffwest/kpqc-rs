//! Polynomial multiplication in `Z_{2^16}[x] / (x^256 + 1)`: Toom-Cook 4-way over
//! Karatsuba (C: `toomcook.c`).
//!
//! Fixed loop bounds and memory access pattern; no secret-dependent branch.
//! Intermediate values hold the secret operand and are zeroized as in C v1.2.1
//! (ADR-0008 D-2, BUG-SMAUG-004).
//!
//! All arithmetic is mod 2^16 ([`Wrapping<u16>`]) as in the C `uint16_t` code, except
//! where C computes in `int` or `uint32_t` before truncating; those places are noted.

use crate::params::N;
use core::num::Wrapping;
use zeroize::Zeroize;

type W = Wrapping<u16>;

const KARATSUBA_N: usize = 64;
const N_SB: usize = N >> 2;
const N_SB_RES: usize = 2 * N_SB - 1;

#[inline(always)]
fn w(x: u16) -> W {
    Wrapping(x)
}

/// Product of two 64-coefficient polynomials (no reduction), 127 coefficients.
///
/// Spec: none (implementation of the multiplication in Figure 7).
/// C: `toomcook.c` `karatsuba_simple`.
#[must_use]
pub fn karatsuba_simple(a_1: &[u16; KARATSUBA_N], b_1: &[u16; KARATSUBA_N]) -> [u16; 2 * KARATSUBA_N - 1] {
    const Q: usize = KARATSUBA_N / 4;
    let mut d01 = [w(0); KARATSUBA_N / 2 - 1];
    let mut d0123 = [w(0); KARATSUBA_N / 2 - 1];
    let mut d23 = [w(0); KARATSUBA_N / 2 - 1];
    let mut result_d01 = [w(0); KARATSUBA_N - 1];
    let mut rf = [w(0); 2 * KARATSUBA_N - 1];

    for i in 0..Q {
        let acc1 = w(a_1[i]); // a0
        let acc2 = w(a_1[i + Q]); // a1
        let acc3 = w(a_1[i + 2 * Q]); // a2
        let acc4 = w(a_1[i + 3 * Q]); // a3
        for j in 0..Q {
            let mut acc5 = w(b_1[j]); // b0
            let mut acc6 = w(b_1[j + Q]); // b1

            rf[i + j] += acc1 * acc5;
            rf[i + j + 2 * Q] += acc2 * acc6;

            let mut acc7 = acc5 + acc6; // b01
            let mut acc8 = acc1 + acc2; // a01
            d01[i + j] += acc7 * acc8;

            acc7 = w(b_1[j + 2 * Q]); // b2
            acc8 = w(b_1[j + 3 * Q]); // b3
            rf[i + j + 4 * Q] += acc7 * acc3;
            rf[i + j + 6 * Q] += acc8 * acc4;

            let acc9 = acc3 + acc4;
            let acc10 = acc7 + acc8;
            d23[i + j] += acc9 * acc10;

            acc5 += acc7; // b02
            acc7 = acc1 + acc3; // a02
            result_d01[i + j] += acc5 * acc7;

            acc6 += acc8; // b13
            acc8 = acc2 + acc4;
            result_d01[i + j + 2 * Q] += acc6 * acc8;

            acc5 += acc6;
            acc7 += acc8;
            d0123[i + j] += acc5 * acc7;
        }
    }

    // 2nd last stage
    for i in 0..KARATSUBA_N / 2 - 1 {
        d0123[i] = d0123[i] - result_d01[i] - result_d01[i + 2 * Q];
        d01[i] = d01[i] - rf[i] - rf[i + 2 * Q];
        d23[i] = d23[i] - rf[i + 4 * Q] - rf[i + 6 * Q];
    }
    for i in 0..KARATSUBA_N / 2 - 1 {
        result_d01[i + Q] += d0123[i];
        rf[i + Q] += d01[i];
        rf[i + 5 * Q] += d23[i];
    }

    // Last stage
    for i in 0..KARATSUBA_N - 1 {
        result_d01[i] = result_d01[i] - rf[i] - rf[i + KARATSUBA_N];
    }
    for i in 0..KARATSUBA_N - 1 {
        rf[i + KARATSUBA_N / 2] += result_d01[i];
    }

    let mut out = [0u16; 2 * KARATSUBA_N - 1];
    for (o, r) in out.iter_mut().zip(rf.iter()) {
        *o = r.0;
    }
    // The partial products depend on the secret operand.
    zeroize_w(&mut d01);
    zeroize_w(&mut d0123);
    zeroize_w(&mut d23);
    zeroize_w(&mut result_d01);
    zeroize_w(&mut rf);
    out
}

fn zeroize_w(x: &mut [W]) {
    for v in x.iter_mut() {
        v.0.zeroize();
    }
}

/// Evaluation of one operand at the 7 Toom-4 points (C: the two `EVALUATION` loops).
fn evaluate(a: &[u16; N], aw: &mut [[u16; N_SB]; 7]) {
    for j in 0..N_SB {
        let r0 = w(a[j]);
        let r1 = w(a[N_SB + j]);
        let r2 = w(a[2 * N_SB + j]);
        let r3 = w(a[3 * N_SB + j]);
        let mut r4 = r0 + r2;
        let mut r5 = r1 + r3;
        let mut r6 = r4 + r5;
        let mut r7 = r4 - r5;
        aw[2][j] = r6.0;
        aw[3][j] = r7.0;
        r4 = ((r0 << 2) + r2) << 1;
        r5 = (r1 << 2) + r3;
        r6 = r4 + r5;
        r7 = r4 - r5;
        aw[4][j] = r6.0;
        aw[5][j] = r7.0;
        r4 = (r3 << 3) + (r2 << 2) + (r1 << 1) + r0;
        aw[1][j] = r4.0;
        aw[6][j] = r0.0;
        aw[0][j] = r3.0;
    }
}

/// Product of two 256-coefficient polynomials (no reduction), accumulated into
/// `result` (512 coefficients; the caller passes zeros, as C does).
///
/// Spec: none (implementation of the multiplication in Figure 7).
/// C: `toomcook.c` `toom_cook_4way`.
pub fn toom_cook_4way(a1: &[u16; N], b1: &[u16; N], result: &mut [u16; 2 * N]) {
    const INV3: u32 = 43691;
    const INV9: u32 = 36409;
    const INV15: u32 = 61167;

    let mut aw = [[0u16; N_SB]; 7];
    let mut bw = [[0u16; N_SB]; 7];
    let mut ws = [[0u16; N_SB_RES]; 7];

    evaluate(a1, &mut aw);
    evaluate(b1, &mut bw);

    // MULTIPLICATION
    for ((x, y), r) in aw.iter().zip(bw.iter()).zip(ws.iter_mut()) {
        *r = karatsuba_simple(x, y);
    }

    // INTERPOLATION
    for i in 0..N_SB_RES {
        let r0 = w(ws[0][i]);
        let mut r1 = w(ws[1][i]);
        let mut r2 = w(ws[2][i]);
        let mut r3 = w(ws[3][i]);
        let mut r4 = w(ws[4][i]);
        let mut r5 = w(ws[5][i]);
        let r6 = w(ws[6][i]);

        r1 += r4;
        r5 -= r4;
        // C: `(r3 - r2) >> 1` is computed in `int`: an arithmetic shift of a value
        // that may be negative, then truncated to 16 bits.
        r3 = w(((i32::from(r3.0) - i32::from(r2.0)) >> 1) as u16);
        r4 -= r0;
        r4 -= r6 << 6;
        r4 = (r4 << 1) + r5;
        r2 += r3;
        r1 = r1 - (r2 << 6) - r2;
        r2 -= r6;
        r2 -= r0;
        r1 += w(45) * r2;
        // C: `(uint16_t)(((r4 - (r2 << 3)) * (uint32_t)inv3) >> 3)`: the operand is
        // an `int` converted to `uint32_t` (mod 2^32) and the shift is logical.
        r4 = w((u32::from(r4.0).wrapping_sub(u32::from(r2.0) << 3).wrapping_mul(INV3) >> 3) as u16);
        r5 += r1;
        r1 = w(((u32::from(r1.0) + (u32::from(r3.0) << 4)).wrapping_mul(INV9) >> 1) as u16);
        r3 = -(r3 + r1);
        r5 = w(((30 * u32::from(r1.0)).wrapping_sub(u32::from(r5.0)).wrapping_mul(INV15) >> 2) as u16);
        r2 -= r4;
        r1 -= r5;

        result[i] = result[i].wrapping_add(r6.0);
        result[i + 64] = result[i + 64].wrapping_add(r5.0);
        result[i + 128] = result[i + 128].wrapping_add(r4.0);
        result[i + 192] = result[i + 192].wrapping_add(r3.0);
        result[i + 256] = result[i + 256].wrapping_add(r2.0);
        result[i + 320] = result[i + 320].wrapping_add(r1.0);
        result[i + 384] = result[i + 384].wrapping_add(r0.0);
    }

    // The evaluations and products depend on the secret operand.
    aw.zeroize();
    bw.zeroize();
    ws.zeroize();
}

/// `res += a * b` in `Z_{2^16}[x] / (x^256 + 1)`, exact mod 2^13 (the Toom-4
/// interpolation divides by 8; callers use at most `log q` = 11 bits, as in C).
///
/// Spec: Figure 7 (the products `A r`, `b^T r`, `c1^T s`).
/// C: `toomcook.c` `poly_mul_acc`.
pub fn poly_mul_acc(a: &[i16; N], b: &[i16; N], res: &mut [i16; N]) {
    let mut au = [0u16; N];
    let mut bu = [0u16; N];
    for ((x, y), (p, q)) in au.iter_mut().zip(bu.iter_mut()).zip(a.iter().zip(b.iter())) {
        *x = *p as u16;
        *y = *q as u16;
    }
    let mut c = [0u16; 2 * N];
    toom_cook_4way(&au, &bu, &mut c);

    // reduction modulo x^256 + 1
    for i in 0..N {
        res[i] = res[i].wrapping_add(c[i].wrapping_sub(c[i + N]) as i16);
    }

    // The unreduced product reveals the secret operand.
    c.zeroize();
    au.zeroize();
    bu.zeroize();
}

/// Schoolbook `res += a * b` (test oracle only, 2-변환설계서 5절 3).
#[cfg(test)]
pub(crate) fn poly_mul_acc_schoolbook(a: &[i16; N], b: &[i16; N], res: &mut [i16; N]) {
    for i in 0..N {
        for j in 0..N {
            let p = a[i].wrapping_mul(b[j]);
            if i + j < N {
                res[i + j] = res[i + j].wrapping_add(p);
            } else {
                res[i + j - N] = res[i + j - N].wrapping_sub(p);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;

    /// Toom-Cook 4 interpolation divides by 8 (`>> 3`), so the product is exact
    /// only mod 2^13. Callers keep at most 11 bits (`log q`), as in C.
    fn eq13(a: &[i16; N], b: &[i16; N]) -> bool {
        a.iter().zip(b).all(|(x, y)| (x.wrapping_sub(*y) as u16) & 0x1fff == 0)
    }

    struct Xs(u64);
    impl Xs {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn toom_cook_matches_schoolbook() {
        let mut rng = Xs(0x1234_5678_9abc_def1);
        for round in 0..50 {
            let mut a = [0i16; N];
            let mut b = [0i16; N];
            let mut r1 = [0i16; N];
            for i in 0..N {
                a[i] = rng.next() as i16;
                // ternary or full-range second operand
                b[i] = if round % 2 == 0 { (rng.next() % 3) as i16 - 1 } else { rng.next() as i16 };
                r1[i] = rng.next() as i16;
            }
            let mut r2 = r1;
            poly_mul_acc(&a, &b, &mut r1);
            poly_mul_acc_schoolbook(&a, &b, &mut r2);
            assert!(eq13(&r1, &r2), "round {round}");
        }
    }

    #[test]
    fn extremes() {
        for (x, y) in [(i16::MIN, i16::MIN), (-1, -1), (i16::MAX, -1), (0, 0)] {
            let a = [x; N];
            let b = [y; N];
            let mut r1 = [0i16; N];
            let mut r2 = [0i16; N];
            poly_mul_acc(&a, &b, &mut r1);
            poly_mul_acc_schoolbook(&a, &b, &mut r2);
            assert!(eq13(&r1, &r2));
        }
    }
}
