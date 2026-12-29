//! The one-way function AIM3 (C: `aim3.c`; specification v3.0 section 4.1, algorithms 4 and 5).
//!
//! ```text
//! x_j = pt M_j + b_j,            y_j = S_j(x_j)       for j < l
//! x_l = sum of y_j M_(l+j) + b_l,  ct = S_l(x_l) + pt
//! ```
//!
//! The S-box is `S_j(x) = x^(2^e_j - 1) + x^-1`, so `x y = x^(2^e_j) + 1` if `x` is not zero.

use crate::gf::{Gf, add_assign, frobenius, inv, is_zero, mul};
use crate::hash::{Hash, Reader, seed_hash};
use crate::matrix::{Matrix, transpose, vec_mul, vec_mul_columns};
use zeroize::{Zeroize, Zeroizing};

/// The linear layer, made from `iv` and public. C: `aim_lin_t`.
///
/// The code uses `M = low up` with row vectors on the left. The specification, read literally,
/// gives other matrices (AIMER-COMMENT-002).
pub(crate) struct Linear<const W: usize, const BITS: usize, const L1: usize, const L2: usize> {
    /// Transposed. The input layer (`l` matrices), then the output layer (`l` matrices).
    pub(crate) mt: [Matrix<W, BITS>; L2],
    pub(crate) b: [Gf<W>; L1],
}

/// The part of `t` below bit `i` and the part above it, both with bit `i` set.
#[inline(always)]
fn split<const W: usize>(t: &Gf<W>, i: usize) -> (Gf<W>, Gf<W>) {
    let bit = 1 << (i % 64);
    let mut below = [0; W];
    let mut above = [0; W];
    for w in 0..W {
        // positions below i in this word
        let mask = match w.cmp(&(i / 64)) {
            core::cmp::Ordering::Less => u64::MAX,
            core::cmp::Ordering::Equal => bit - 1,
            core::cmp::Ordering::Greater => 0,
        };
        below[w] = t[w] & mask;
        above[w] = t[w] & !mask;
    }
    below[i / 64] |= bit;
    above[i / 64] |= bit;
    (below, above)
}

fn iv_stream<const W: usize>(iv: &[u8]) -> Reader<W> {
    let mut h = Hash::new();
    h.update(iv);
    h.finalize()
}

impl<const W: usize, const BITS: usize, const L1: usize, const L2: usize> Linear<W, BITS, L1, L2> {
    /// A constant, because an array expression would build a copy on the stack.
    pub(crate) const ZERO: Self = Self {
        mt: [[[0; W]; BITS]; L2],
        b: [[0; W]; L1],
    };

    /// Fills the layer from `iv`. C: `aim3_generate_linear_secret`, `squeeze_invertible_matrix`.
    #[inline(never)]
    pub(crate) fn generate(&mut self, iv: &[u8]) {
        let mut r = iv_stream(iv);
        for m in &mut self.mt {
            let mut up = [[0; W]; BITS];
            for i in 0..BITS {
                (m[i], up[i]) = split(&r.read_gf(), i);
            }
            transpose(&mut up);
            for row in m.iter_mut() {
                *row = vec_mul(row, &up);
            }
            transpose(m);
        }
        for b in &mut self.b {
            *b = r.read_gf();
        }
    }
}

/// `S(x)` with the exponent `e`; 0 for `x` = 0.
pub(crate) fn sbox<const W: usize>(x: &Gf<W>, e: usize) -> Gf<W> {
    let mut t = frobenius(x, e);
    t[0] ^= 1;
    mul(&t, &inv(x))
}

/// `v M` for the next matrix `M = low up` of the stream, as `(v low) up`, with one matrix in
/// memory. `raw` is a buffer.
fn vec_mul_next<const W: usize, const BITS: usize>(
    v: &Gf<W>,
    r: &mut Reader<W>,
    raw: &mut Matrix<W, BITS>,
) -> Gf<W> {
    for row in raw.iter_mut() {
        *row = r.read_gf();
    }
    transpose(raw);
    // column c of `low` has the rows from c on, column c of `up` those up to c
    let t = Zeroizing::new(vec_mul_columns(v, |c| split(&raw[c], c).1));
    vec_mul_columns(&t, |c| split(&raw[c], c).0)
}

/// `ct = AIM3(pt, iv)`, or `None` if the input of an S-box is zero. C: `aim3_nozeroinpsb`.
///
/// All S-boxes are computed before the one decision. It shows only that a key was rejected
/// (2-conversion-design section 5).
#[inline(never)]
pub(crate) fn evaluate<const W: usize, const BITS: usize, const L: usize, const L1: usize>(
    pt: &Gf<W>,
    iv: &[u8],
    exponents: &[usize; L1],
) -> Option<Gf<W>> {
    let mut raw = [[0; W]; BITS];
    let mut layer = iv_stream(iv);
    let mut y = Zeroizing::new([[0; W]; L]);
    for y in y.iter_mut() {
        *y = vec_mul_next(pt, &mut layer, &mut raw);
    }

    // the vectors b come after the matrices of the output layer
    let mut vectors = layer.clone();
    for _ in 0..L * BITS {
        vectors.read_gf();
    }
    let mut zero = 0;
    for (y, e) in y.iter_mut().zip(exponents) {
        add_assign(y, &vectors.read_gf());
        zero |= is_zero(y);
        *y = sbox(y, *e);
    }

    let mut x = Zeroizing::new(vectors.read_gf());
    for y in y.iter() {
        let t = Zeroizing::new(vec_mul_next(y, &mut layer, &mut raw));
        add_assign(&mut x, &t);
    }
    zero |= is_zero(&x);
    let mut ct = Zeroizing::new(sbox(&x, exponents[L]));
    add_assign(&mut ct, pt);
    if zero == 0 { Some(*ct) } else { None }
}

/// Inputs `x` and outputs `y` of all S-boxes; `y_l = pt + ct`. C: `aim3_sbox_outputs`.
pub(crate) fn sbox_values<const W: usize, const BITS: usize, const L1: usize, const L2: usize>(
    x: &mut [Gf<W>; L1],
    y: &mut [Gf<W>; L1],
    lin: &Linear<W, BITS, L1, L2>,
    pt: &Gf<W>,
    ct: &Gf<W>,
    exponents: &[usize; L1],
) {
    let l = L1 - 1;
    x[l] = lin.b[l];
    for j in 0..l {
        x[j] = vec_mul(pt, &lin.mt[j]);
        add_assign(&mut x[j], &lin.b[j]);
        y[j] = sbox(&x[j], exponents[j]);
        let t = Zeroizing::new(vec_mul(&y[j], &lin.mt[l + j]));
        add_assign(&mut x[l], &t);
    }
    y[l] = *pt;
    add_assign(&mut y[l], ct);
}

/// Share of one party, in the order of the hash output. C: `tape_t`.
pub(crate) struct Tape<const W: usize, const L: usize, const L1: usize> {
    pub(crate) pt: Gf<W>,
    pub(crate) y: [Gf<W>; L],
    pub(crate) a: [Gf<W>; L1],
    pub(crate) c: Gf<W>,
}

impl<const W: usize, const L: usize, const L1: usize> Zeroize for Tape<W, L, L1> {
    fn zeroize(&mut self) {
        self.pt.zeroize();
        self.y.zeroize();
        self.a.zeroize();
        self.c.zeroize();
    }
}

impl<const W: usize, const L: usize, const L1: usize> Tape<W, L, L1> {
    pub(crate) const ZERO: Self = Self {
        pt: [0; W],
        y: [[0; W]; L],
        a: [[0; W]; L1],
        c: [0; W],
    };

    /// Fills the tape and writes the commitment of `16 W` bytes for one party.
    /// C: `sign.c` `commit_and_expand_tape`.
    #[inline]
    pub(crate) fn expand(
        &mut self,
        commitment: &mut [u8],
        salt: &Gf<W>,
        rep: usize,
        party: usize,
        seed: &Gf<W>,
    ) {
        let mut r = seed_hash(crate::hash::H5, salt, rep, party, seed);
        r.read(commitment);
        r.read_secret(&mut self.pt);
        for y in &mut self.y {
            r.read_secret(y);
        }
        for a in &mut self.a {
            r.read_secret(a);
        }
        r.read_secret(&mut self.c);
    }

    /// Adds another tape.
    pub(crate) fn add(&mut self, other: &Self) {
        add_assign(&mut self.pt, &other.pt);
        for (y, o) in self.y.iter_mut().zip(&other.y) {
            add_assign(y, o);
        }
        for (a, o) in self.a.iter_mut().zip(&other.a) {
            add_assign(a, o);
        }
        add_assign(&mut self.c, &other.c);
    }

    /// Shares `x` of the S-box inputs. The last party adds the constants. C: `aim3_mpc`.
    pub(crate) fn x_shares<const BITS: usize, const L2: usize>(
        &self,
        x: &mut [Gf<W>; L1],
        lin: &Linear<W, BITS, L1, L2>,
        last: bool,
    ) {
        x[L] = [0; W];
        for j in 0..L {
            x[j] = vec_mul(&self.pt, &lin.mt[j]);
            let t = Zeroizing::new(vec_mul(&self.y[j], &lin.mt[L + j]));
            add_assign(&mut x[L], &t);
        }
        if last {
            for (x, b) in x.iter_mut().zip(&lin.b) {
                add_assign(x, b);
            }
        }
    }

    /// Shares `b` of the S-box outputs. C: `aim3_mpc`.
    pub(crate) fn b_shares(&self, b: &mut [Gf<W>; L1], ct: &Gf<W>, last: bool) {
        b[..L].copy_from_slice(&self.y);
        b[L] = self.pt;
        if last {
            add_assign(&mut b[L], ct);
        }
    }
}

/// Share of `z = x^(2^e) + 1` from the share of `x`. C: `aim3_mpc`.
#[inline]
pub(crate) fn z_share<const W: usize>(x: &Gf<W>, e: usize, last: bool) -> Gf<W> {
    let mut z = frobenius(x, e);
    z[0] ^= u64::from(last);
    z
}
