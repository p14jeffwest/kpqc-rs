//! `GF(2^n)` for `n` = 128, 192 and 256 (C: `field_common.c`, `field{128,192,256}.c`,
//! `field_internal.h`).
//!
//! Coefficient `i` of an element is bit `i mod 8` of byte `i / 8`, and bit `i mod 64` of word
//! `i / 64` (AIMER-COMMENT-004). No table, no branch and no memory address depends on a value.

/// Field element, least significant word first. Seeds and salts, which have the same length,
/// are kept in this type, too.
pub(crate) type Gf<const W: usize> = [u64; W];

/// `a += b`. C: `gf_add`.
#[inline(always)]
pub(crate) fn add_assign<const W: usize>(a: &mut Gf<W>, b: &Gf<W>) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// `c += a * b`. C: `gf_mul_add`.
#[inline(always)]
pub(crate) fn mul_add<const W: usize>(c: &mut Gf<W>, a: &Gf<W>, b: &Gf<W>) {
    add_assign(c, &mul(a, b));
}

/// 1 if `a` is zero, else 0, without a branch. C: `gf_is0`.
#[inline]
pub(crate) fn is_zero<const W: usize>(a: &Gf<W>) -> u64 {
    let any = a.iter().fold(0, |acc, w| acc | w);
    // the top bit of `any | -any` is set if and only if `any` is not zero
    ((any | any.wrapping_neg()) >> 63) ^ 1
}

/// Reads an element from `8 W` bytes. C: `gf_from_bytes`.
#[inline(always)]
pub(crate) fn from_bytes<const W: usize>(bytes: &[u8]) -> Gf<W> {
    debug_assert_eq!(bytes.len(), 8 * W);
    let mut a = [0; W];
    for (w, chunk) in a.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut b = [0; 8];
        b.copy_from_slice(chunk);
        *w = u64::from_le_bytes(b);
    }
    a
}

/// Writes an element to `8 W` bytes. C: `gf_to_bytes`.
#[inline(always)]
pub(crate) fn to_bytes<const W: usize>(out: &mut [u8], a: &Gf<W>) {
    debug_assert_eq!(out.len(), 8 * W);
    for (b, w) in out.chunks_exact_mut(8).zip(a) {
        b.copy_from_slice(&w.to_le_bytes());
    }
}

/// Low 64 bits of the carry-less product.
///
/// Each factor is split into four parts that use every fourth bit. In an integer product of two
/// parts, the group of four bits at `4 g` counts at most `g + 1` ones: up to 15 fit into the
/// group, and 16 is possible only for `g` = 15, where the carry leaves the word. So the lowest
/// bit of each group is the XOR that is wanted, and the mask drops the others.
#[inline(always)]
fn mul64_low(x: u64, y: u64) -> u64 {
    const M: [u64; 4] = [
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x4444_4444_4444_4444,
        0x8888_8888_8888_8888,
    ];
    let x = M.map(|m| x & m);
    let y = M.map(|m| y & m);
    let mut r = 0;
    for k in 0..4 {
        let mut z = 0;
        for i in 0..4 {
            z ^= x[i].wrapping_mul(y[(k + 4 - i) % 4]);
        }
        r |= z & M[k];
    }
    r
}

/// Carry-less product of two words, `(high, low)`. C: `poly64_mul` (bit operations only there).
///
/// The run time of the integer multiplication must not depend on the values
/// (2-conversion-design section 4.3).
#[inline(always)]
pub(crate) fn mul64(x: u64, y: u64) -> (u64, u64) {
    let high = mul64_low(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (high, mul64_low(x, y))
}

/// Square of a word, `(high, low)`: a zero between all bits. C: `poly64_sqr`.
#[inline(always)]
fn sqr64(x: u64) -> (u64, u64) {
    #[inline(always)]
    fn spread(mut x: u64) -> u64 {
        x &= 0x0000_0000_ffff_ffff;
        x = (x | (x << 16)) & 0x0000_ffff_0000_ffff;
        x = (x | (x << 8)) & 0x00ff_00ff_00ff_00ff;
        x = (x | (x << 4)) & 0x0f0f_0f0f_0f0f_0f0f;
        x = (x | (x << 2)) & 0x3333_3333_3333_3333;
        (x | (x << 1)) & 0x5555_5555_5555_5555
    }
    (spread(x >> 32), spread(x))
}

/// Reduces a product of `2 W` words (the rest of `t` is not used). C: `gf_mod`.
///
/// `x^n = x^7 + x^2 + x + 1` for `n` = 128 and 192, `x^n = x^10 + x^5 + x^2 + 1` for 256.
#[inline(always)]
fn reduce<const W: usize>(t: &[u64; 8]) -> Gf<W> {
    let (a, b, c) = if W == 4 { (10, 5, 2) } else { (7, 2, 1) };
    let carry = |w: u64| (w >> (64 - a)) ^ (w >> (64 - b)) ^ (w >> (64 - c));
    let mut high = [0; W];
    high.copy_from_slice(&t[W..2 * W]);
    // what the top word moves past x^n is folded in first
    high[0] ^= carry(high[W - 1]);
    let mut r = [0; W];
    for i in 0..W {
        let h = high[i];
        r[i] = t[i] ^ h ^ (h << a) ^ (h << b) ^ (h << c);
        if i > 0 {
            r[i] ^= carry(high[i - 1]);
        }
    }
    r
}

/// Karatsuba product of two-word polynomials.
#[inline(always)]
fn mul128(a: [u64; 2], b: [u64; 2]) -> [u64; 4] {
    let (l1, l0) = mul64(a[0], b[0]);
    let (h1, h0) = mul64(a[1], b[1]);
    let (m1, m0) = mul64(a[0] ^ a[1], b[0] ^ b[1]);
    [l0, l1 ^ m0 ^ l0 ^ h0, h0 ^ m1 ^ l1 ^ h1, h1]
}

/// `a * b`, with 3, 6 or 9 word products. C: `gf_mul`.
#[inline]
pub(crate) fn mul<const W: usize>(a: &Gf<W>, b: &Gf<W>) -> Gf<W> {
    let mut t = [0; 8];
    match W {
        2 => t[..4].copy_from_slice(&mul128([a[0], a[1]], [b[0], b[1]])),
        3 => {
            let p = [mul64(a[0], b[0]), mul64(a[1], b[1]), mul64(a[2], b[2])];
            for (i, (high, low)) in p.into_iter().enumerate() {
                t[2 * i] = low;
                t[2 * i + 1] = high;
            }
            for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                let (high, low) = mul64(a[i] ^ a[j], b[i] ^ b[j]);
                t[i + j] ^= low ^ p[i].1 ^ p[j].1;
                t[i + j + 1] ^= high ^ p[i].0 ^ p[j].0;
            }
        }
        _ => {
            let low = mul128([a[0], a[1]], [b[0], b[1]]);
            let high = mul128([a[2], a[3]], [b[2], b[3]]);
            let mid = mul128([a[0] ^ a[2], a[1] ^ a[3]], [b[0] ^ b[2], b[1] ^ b[3]]);
            t[..4].copy_from_slice(&low);
            t[4..].copy_from_slice(&high);
            for i in 0..4 {
                t[i + 2] ^= low[i] ^ high[i] ^ mid[i];
            }
        }
    }
    reduce(&t)
}

/// `a^2`. C: `gf_sqr`.
#[inline]
pub(crate) fn sqr<const W: usize>(a: &Gf<W>) -> Gf<W> {
    let mut t = [0; 8];
    for (i, w) in a.iter().enumerate() {
        (t[2 * i + 1], t[2 * i]) = sqr64(*w);
    }
    reduce(&t)
}

/// `a^(2^k)`. `k` is public.
#[inline]
pub(crate) fn frobenius<const W: usize>(a: &Gf<W>, k: usize) -> Gf<W> {
    let mut r = *a;
    for _ in 0..k {
        r = sqr(&r);
    }
    r
}

/// `a^(2^n - 2)`: the inverse, or 0 for 0. C: `gf_inv`, which multiplies `n - 1` times.
///
/// Builds `a^(2^k - 1)` for `k` up to `n - 1` along the bits of `n - 1` (Itoh and Tsujii). The
/// sequence of operations is fixed.
pub(crate) fn inv<const W: usize>(a: &Gf<W>) -> Gf<W> {
    let target = 64 * W - 1;
    let mut r = *a; // a^(2^k - 1)
    let mut k = 1;
    for bit in (0..target.ilog2()).rev() {
        r = mul(&frobenius(&r, k), &r);
        k *= 2;
        if (target >> bit) & 1 == 1 {
            r = mul(&sqr(&r), a);
            k += 1;
        }
    }
    sqr(&r)
}
