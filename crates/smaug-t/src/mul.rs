//! Polynomial multiplication in `Z_{2^16}[x] / (x^256 + 1)`: Toom-Cook 4-way over
//! Karatsuba (C: `toomcook.c`).
//!
//! Fixed loop bounds and memory access pattern; no secret-dependent branch.
//!
//! Intermediate values hold the secret operand. C v1.2.1 clears them in every call
//! (ADR-0008 D-2, BUG-SMAUG-004). Here they live in one [`MulScratch`] per KEM
//! operation, which is reused by every product and zeroized when it is dropped,
//! before the operation returns. The hazmat entry points make their own scratch,
//! so each of their calls is cleared as in C.
//!
//! All arithmetic is mod 2^16 (`u16` wrapping) as in the C `uint16_t` code, except
//! where C computes in `int` or `uint32_t` before truncating; those places are noted.

use crate::params::N;
use zeroize::Zeroize;

const KARATSUBA_N: usize = 64;
const N_SB: usize = N >> 2;
const N_SB_RES: usize = 2 * N_SB - 1;
const KQ: usize = KARATSUBA_N / 4;
const KH: usize = KARATSUBA_N / 2 - 1;

/// Working memory of [`karatsuba_simple`] (C: its local arrays).
struct KaraScratch {
    d01: [u16; KH],
    d0123: [u16; KH],
    d23: [u16; KH],
    result_d01: [u16; KARATSUBA_N - 1],
}

impl KaraScratch {
    const fn new() -> Self {
        Self { d01: [0; KH], d0123: [0; KH], d23: [0; KH], result_d01: [0; KARATSUBA_N - 1] }
    }
}

impl Zeroize for KaraScratch {
    fn zeroize(&mut self) {
        self.d01.zeroize();
        self.d0123.zeroize();
        self.d23.zeroize();
        self.result_d01.zeroize();
    }
}

/// Working memory of the polynomial product: the Toom-4 evaluations (one point at a
/// time), the 7 point products and the Karatsuba temporaries. Zeroized on drop.
pub(crate) struct MulScratch {
    kara: KaraScratch,
    aw: [u16; N_SB],
    bw: [u16; N_SB],
    ws: [[u16; N_SB_RES]; 7],
}

impl MulScratch {
    pub(crate) const fn new() -> Self {
        Self {
            kara: KaraScratch::new(),
            aw: [0; N_SB],
            bw: [0; N_SB],
            ws: [[0; N_SB_RES]; 7],
        }
    }
}

impl Drop for MulScratch {
    fn drop(&mut self) {
        self.kara.zeroize();
        self.aw.zeroize();
        self.bw.zeroize();
        self.ws.zeroize();
    }
}

/// Product of two 64-coefficient polynomials (no reduction) into `rf` (127
/// coefficients, overwritten). The temporaries in `k` are reset first.
#[inline(always)]
fn karatsuba_into(
    a_1: &[u16; KARATSUBA_N],
    b_1: &[u16; KARATSUBA_N],
    rf: &mut [u16; 2 * KARATSUBA_N - 1],
    k: &mut KaraScratch,
) {
    const Q: usize = KQ;
    *rf = [0; 2 * KARATSUBA_N - 1];
    *k = KaraScratch::new();
    let KaraScratch { d01, d0123, d23, result_d01 } = k;

    for i in 0..Q {
        let acc1 = a_1[i]; // a0
        let acc2 = a_1[i + Q]; // a1
        let acc3 = a_1[i + 2 * Q]; // a2
        let acc4 = a_1[i + 3 * Q]; // a3
        for j in 0..Q {
            let mut acc5 = b_1[j]; // b0
            let mut acc6 = b_1[j + Q]; // b1

            rf[i + j] = rf[i + j].wrapping_add(acc1.wrapping_mul(acc5));
            rf[i + j + 2 * Q] = rf[i + j + 2 * Q].wrapping_add(acc2.wrapping_mul(acc6));

            let mut acc7 = acc5.wrapping_add(acc6); // b01
            let mut acc8 = acc1.wrapping_add(acc2); // a01
            d01[i + j] = d01[i + j].wrapping_add(acc7.wrapping_mul(acc8));

            acc7 = b_1[j + 2 * Q]; // b2
            acc8 = b_1[j + 3 * Q]; // b3
            rf[i + j + 4 * Q] = rf[i + j + 4 * Q].wrapping_add(acc7.wrapping_mul(acc3));
            rf[i + j + 6 * Q] = rf[i + j + 6 * Q].wrapping_add(acc8.wrapping_mul(acc4));

            let acc9 = acc3.wrapping_add(acc4);
            let acc10 = acc7.wrapping_add(acc8);
            d23[i + j] = d23[i + j].wrapping_add(acc9.wrapping_mul(acc10));

            acc5 = acc5.wrapping_add(acc7); // b02
            acc7 = acc1.wrapping_add(acc3); // a02
            result_d01[i + j] = result_d01[i + j].wrapping_add(acc5.wrapping_mul(acc7));

            acc6 = acc6.wrapping_add(acc8); // b13
            acc8 = acc2.wrapping_add(acc4);
            result_d01[i + j + 2 * Q] = result_d01[i + j + 2 * Q].wrapping_add(acc6.wrapping_mul(acc8));

            acc5 = acc5.wrapping_add(acc6);
            acc7 = acc7.wrapping_add(acc8);
            d0123[i + j] = d0123[i + j].wrapping_add(acc5.wrapping_mul(acc7));
        }
    }

    // 2nd last stage
    for i in 0..KH {
        d0123[i] = d0123[i].wrapping_sub(result_d01[i]).wrapping_sub(result_d01[i + 2 * Q]);
        d01[i] = d01[i].wrapping_sub(rf[i]).wrapping_sub(rf[i + 2 * Q]);
        d23[i] = d23[i].wrapping_sub(rf[i + 4 * Q]).wrapping_sub(rf[i + 6 * Q]);
    }
    for i in 0..KH {
        result_d01[i + Q] = result_d01[i + Q].wrapping_add(d0123[i]);
        rf[i + Q] = rf[i + Q].wrapping_add(d01[i]);
        rf[i + 5 * Q] = rf[i + 5 * Q].wrapping_add(d23[i]);
    }

    // Last stage
    for i in 0..KARATSUBA_N - 1 {
        result_d01[i] = result_d01[i].wrapping_sub(rf[i]).wrapping_sub(rf[i + KARATSUBA_N]);
    }
    for i in 0..KARATSUBA_N - 1 {
        rf[i + KARATSUBA_N / 2] = rf[i + KARATSUBA_N / 2].wrapping_add(result_d01[i]);
    }
}

/// Product of two 64-coefficient polynomials (no reduction), 127 coefficients.
///
/// Spec: none (implementation of the multiplication in Figure 7).
/// C: `toomcook.c` `karatsuba_simple`.
#[must_use]
pub fn karatsuba_simple(a_1: &[u16; KARATSUBA_N], b_1: &[u16; KARATSUBA_N]) -> [u16; 2 * KARATSUBA_N - 1] {
    let mut k = KaraScratch::new();
    let mut out = [0u16; 2 * KARATSUBA_N - 1];
    karatsuba_into(a_1, b_1, &mut out, &mut k);
    // The partial products depend on the secret operand.
    k.zeroize();
    out
}

/// Evaluation of one operand at Toom-4 point `k` (C: the two `EVALUATION` loops,
/// which fill all 7 points at once; C's `aw[k]` is `out` here). The `i16`
/// coefficients are read as `uint16_t`, as C does. `k` is a public loop index.
#[inline(always)]
fn evaluate_point(a: &[i16; N], k: usize, out: &mut [u16; N_SB]) {
    // one loop per point (not a `match` inside the loop), so that each one vectorizes
    macro_rules! point {
        ($e:expr) => {
            for (j, o) in out.iter_mut().enumerate() {
                let r0 = a[j] as u16;
                let r1 = a[N_SB + j] as u16;
                let r2 = a[2 * N_SB + j] as u16;
                let r3 = a[3 * N_SB + j] as u16;
                *o = $e(r0, r1, r2, r3);
            }
        };
    }
    #[inline(always)]
    fn p1(r0: u16, r1: u16, r2: u16, r3: u16) -> u16 {
        (r3 << 3).wrapping_add(r2 << 2).wrapping_add(r1 << 1).wrapping_add(r0)
    }
    #[inline(always)]
    fn p2(r0: u16, r1: u16, r2: u16, r3: u16) -> u16 {
        r0.wrapping_add(r2).wrapping_add(r1.wrapping_add(r3))
    }
    #[inline(always)]
    fn p3(r0: u16, r1: u16, r2: u16, r3: u16) -> u16 {
        r0.wrapping_add(r2).wrapping_sub(r1.wrapping_add(r3))
    }
    #[inline(always)]
    fn p4(r0: u16, r1: u16, r2: u16, r3: u16) -> u16 {
        ((r0 << 2).wrapping_add(r2) << 1).wrapping_add((r1 << 2).wrapping_add(r3))
    }
    #[inline(always)]
    fn p5(r0: u16, r1: u16, r2: u16, r3: u16) -> u16 {
        ((r0 << 2).wrapping_add(r2) << 1).wrapping_sub((r1 << 2).wrapping_add(r3))
    }
    #[inline(always)]
    fn p0(_: u16, _: u16, _: u16, r3: u16) -> u16 {
        r3
    }
    #[inline(always)]
    fn p6(r0: u16, _: u16, _: u16, _: u16) -> u16 {
        r0
    }
    match k {
        0 => point!(p0),
        1 => point!(p1),
        2 => point!(p2),
        3 => point!(p3),
        4 => point!(p4),
        5 => point!(p5),
        _ => point!(p6),
    }
}

/// Where the interpolation adds coefficient `p` (0..512) of the product.
trait Sink {
    fn add(&mut self, p: usize, v: u16);
}

/// The unreduced product (C: `result` of `toom_cook_4way`).
struct Unreduced<'a>(&'a mut [u16; 2 * N]);

impl Sink for Unreduced<'_> {
    #[inline(always)]
    fn add(&mut self, p: usize, v: u16) {
        self.0[p] = self.0[p].wrapping_add(v);
    }
}

/// The product reduced mod `x^256 + 1` as it is produced: `x^(256 + t) = -x^t`.
/// C adds into a 512-coefficient buffer and reduces after; the sums are the same
/// mod 2^16. The branch depends only on the (public) index.
struct Reduced<'a>(&'a mut [i16; N]);

impl Sink for Reduced<'_> {
    #[inline(always)]
    fn add(&mut self, p: usize, v: u16) {
        if p < N {
            self.0[p] = self.0[p].wrapping_add(v as i16);
        } else {
            self.0[p - N] = self.0[p - N].wrapping_sub(v as i16);
        }
    }
}

/// Toom-Cook 4-way: `out += a * b` (512 coefficients, reduced or not by `out`).
#[inline(always)]
fn toom_cook_core(a1: &[i16; N], b1: &[i16; N], s: &mut MulScratch, out: &mut impl Sink) {
    const INV3: u32 = 43691;
    const INV9: u32 = 36409;
    const INV15: u32 = 61167;

    let MulScratch { kara, aw, bw, ws } = s;

    // EVALUATION and MULTIPLICATION, one point at a time
    for (k, r) in ws.iter_mut().enumerate() {
        evaluate_point(a1, k, aw);
        evaluate_point(b1, k, bw);
        karatsuba_into(aw, bw, r, kara);
    }

    // INTERPOLATION
    for i in 0..N_SB_RES {
        let r0 = ws[0][i];
        let mut r1 = ws[1][i];
        let mut r2 = ws[2][i];
        let mut r3 = ws[3][i];
        let mut r4 = ws[4][i];
        let mut r5 = ws[5][i];
        let r6 = ws[6][i];

        r1 = r1.wrapping_add(r4);
        r5 = r5.wrapping_sub(r4);
        // C: `(r3 - r2) >> 1` is computed in `int`: an arithmetic shift of a value
        // that may be negative, then truncated to 16 bits.
        r3 = ((i32::from(r3) - i32::from(r2)) >> 1) as u16;
        r4 = r4.wrapping_sub(r0);
        r4 = r4.wrapping_sub(r6 << 6);
        r4 = (r4 << 1).wrapping_add(r5);
        r2 = r2.wrapping_add(r3);
        r1 = r1.wrapping_sub(r2 << 6).wrapping_sub(r2);
        r2 = r2.wrapping_sub(r6);
        r2 = r2.wrapping_sub(r0);
        r1 = r1.wrapping_add(r2.wrapping_mul(45));
        // C: `(uint16_t)(((r4 - (r2 << 3)) * (uint32_t)inv3) >> 3)`: the operand is
        // an `int` converted to `uint32_t` (mod 2^32) and the shift is logical.
        r4 = (u32::from(r4).wrapping_sub(u32::from(r2) << 3).wrapping_mul(INV3) >> 3) as u16;
        r5 = r5.wrapping_add(r1);
        r1 = ((u32::from(r1) + (u32::from(r3) << 4)).wrapping_mul(INV9) >> 1) as u16;
        r3 = 0u16.wrapping_sub(r3.wrapping_add(r1));
        r5 = ((30 * u32::from(r1)).wrapping_sub(u32::from(r5)).wrapping_mul(INV15) >> 2) as u16;
        r2 = r2.wrapping_sub(r4);
        r1 = r1.wrapping_sub(r5);

        out.add(i, r6);
        out.add(i + 64, r5);
        out.add(i + 128, r4);
        out.add(i + 192, r3);
        out.add(i + 256, r2);
        out.add(i + 320, r1);
        out.add(i + 384, r0);
    }
}

/// Product of two 256-coefficient polynomials (no reduction), accumulated into
/// `result` (512 coefficients; the caller passes zeros, as C does).
///
/// Spec: none (implementation of the multiplication in Figure 7).
/// C: `toomcook.c` `toom_cook_4way`.
pub fn toom_cook_4way(a1: &[u16; N], b1: &[u16; N], result: &mut [u16; 2 * N]) {
    let mut a = [0i16; N];
    let mut b = [0i16; N];
    for ((x, y), (p, q)) in a.iter_mut().zip(b.iter_mut()).zip(a1.iter().zip(b1.iter())) {
        *x = *p as i16;
        *y = *q as i16;
    }
    let mut s = MulScratch::new();
    toom_cook_core(&a, &b, &mut s, &mut Unreduced(result));
    a.zeroize();
    b.zeroize();
    // `s` (the evaluations and products) is zeroized on drop
}

/// `res += a * b` with the scratch `s`, reduced mod `x^256 + 1`.
pub(crate) fn poly_mul_acc_with(a: &[i16; N], b: &[i16; N], res: &mut [i16; N], s: &mut MulScratch) {
    toom_cook_core(a, b, s, &mut Reduced(res));
}

/// `res += a * b` in `Z_{2^16}[x] / (x^256 + 1)`, exact mod 2^13 (the Toom-4
/// interpolation divides by 8; callers use at most `log q` = 11 bits, as in C).
///
/// Spec: Figure 7 (the products `A r`, `b^T r`, `c1^T s`).
/// C: `toomcook.c` `poly_mul_acc`.
pub fn poly_mul_acc(a: &[i16; N], b: &[i16; N], res: &mut [i16; N]) {
    let mut s = MulScratch::new();
    poly_mul_acc_with(a, b, res, &mut s);
    // `s` (the evaluations and partial products) is zeroized on drop
}

/// Schoolbook `res += a * b` (test oracle only, 2-conversion-design section 5, item 3).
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
