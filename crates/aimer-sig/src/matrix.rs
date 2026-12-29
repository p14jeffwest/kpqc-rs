//! Vectors times binary matrices, by parities (C: `field_common.c`, `gf_mat_vec_mul_rowpar`).
//!
//! A matrix `M` has `n` rows, each a field element. The product is `v M = XOR of v[i] M[i]`,
//! with the row vector on the left. All products, secret or public, use one function on the
//! transposed matrix: bit `c` of `v M` is the parity of `v & column c`. No mask is made from a
//! single secret bit (2-conversion-design section 4.2).

use crate::gf::Gf;

/// Binary `n x n` matrix, one row per element. Bit `c` of row `r` is the entry `(r, c)`.
pub(crate) type Matrix<const W: usize, const BITS: usize> = [Gf<W>; BITS];

/// Transposes a 64 x 64 bit matrix. C: `transpose_64x64`.
fn transpose64(x: &mut [u64; 64]) {
    let mut mask = 0x0000_0000_ffff_ffff;
    let mut j = 32;
    while j != 0 {
        let mut k = 0;
        while k < 64 {
            let t = ((x[k] >> j) ^ x[k | j]) & mask;
            x[k] ^= t << j;
            x[k | j] ^= t;
            k = ((k | j) + 1) & !j;
        }
        j >>= 1;
        mask ^= mask << j;
    }
}

/// Transposes a public matrix in place. C: `gf_mat_rowpar_layout`.
pub(crate) fn transpose<const W: usize, const BITS: usize>(m: &mut Matrix<W, BITS>) {
    for r in 0..W {
        for c in r..W {
            let mut x = [0; 64];
            let mut y = [0; 64];
            for i in 0..64 {
                x[i] = m[64 * r + i][c];
                y[i] = m[64 * c + i][r];
            }
            transpose64(&mut x);
            transpose64(&mut y);
            // for r = c the two blocks are the same
            for i in 0..64 {
                m[64 * c + i][r] = x[i];
                m[64 * r + i][c] = y[i];
            }
        }
    }
}

/// Bit `j` of the result is the parity of `s[j]`. C: `parity_64x64`.
#[inline(always)]
pub(crate) fn parity64(s: &mut [u64; 64]) -> u64 {
    // XORs the halves of every lane of `2 shift` bits, and packs two words into one
    let mut low = 0x0000_0000_ffff_ffff;
    let mut n = 32;
    while n > 0 {
        let shift = n;
        for i in 0..n {
            let (x, y) = (s[i], s[i + n]);
            s[i] = ((x ^ (x >> shift)) & low) | ((y ^ (y << shift)) & !low);
        }
        n >>= 1;
        low ^= low << n;
    }
    s[0]
}

/// `v M`, where `column(c)` is column `c` of `M`. The number of steps is fixed.
#[inline(always)]
pub(crate) fn vec_mul_columns<const W: usize>(v: &Gf<W>, column: impl Fn(usize) -> Gf<W>) -> Gf<W> {
    let mut out = [0; W];
    for (w, out) in out.iter_mut().enumerate() {
        let mut s = [0; 64];
        for (j, s) in s.iter_mut().enumerate() {
            let col = column(64 * w + j);
            for k in 0..W {
                *s ^= v[k] & col[k];
            }
        }
        *out = parity64(&mut s);
    }
    out
}

/// `v M` for the transposed matrix `mt` of `M`. C: `gf_mat_vec_mul_rowpar`.
#[inline(never)]
pub(crate) fn vec_mul<const W: usize, const BITS: usize>(v: &Gf<W>, mt: &Matrix<W, BITS>) -> Gf<W> {
    vec_mul_columns(v, |c| mt[c])
}
