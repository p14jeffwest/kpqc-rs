//! Discrete Gaussian sampler (spec 261204 Section 5.2.1; C: `sampler.c`).
//!
//! Whether a candidate is accepted decides how much of the stream is used and where the next
//! candidate is written. As in C this order is treated as public (2-conversion-design 3.2,
//! ADR-0022 decision 5; see the "Security" section of the crate documentation). The values
//! that lead to the decision do not reach a branch or an address.

use crate::ct::{mask_bit_u64, mask_neg_i64, value_barrier_u64};
use crate::fixpoint::{Fp96_76, fixpoint_square, smulh48};
use crate::hash::{RATE256, stream256};
use crate::params::{CRH_BYTES, N};
use shake::XofReader;
use zeroize::{Zeroize, Zeroizing};

/// Random bytes of one candidate. C: `GAUSS_RAND_BYTES`.
pub(crate) const GAUSS_RAND_BYTES: usize = 26;
/// First squeeze of `sample_gauss_n`, 49 blocks. C: `POLY_HYPERBALL_NBLOCKS`.
const BUF_BYTES: usize = (GAUSS_RAND_BYTES * N).div_ceil(RATE256) * RATE256;

/// `exp(-xi / 2^48) 2^48` for `xi < 2^48`, by a polynomial of degree 10. C: `approx_exp`.
/// **Grade C.**
pub(crate) fn approx_exp(xi: u64) -> u64 {
    const C: [i64; 10] = [
        -743_564_434,
        6_953_427_278,
        -55_833_338_892,
        390_932_311_155,
        -2_345_623_661_771,
        11_728_123_872_951,
        -46_912_496_106_200,
        140_737_488_354_861,
        -281_474_976_710_650,
        281_474_976_710_657,
    ];
    let mut r = 55_868_746;
    for c in C {
        r = smulh48(r, xi).wrapping_add(c);
    }
    r as u64
}

/// The borrow of `x - y`: 1 if `x < y`, else 0, without a comparison.
#[inline(always)]
fn borrow(x: u64, y: u64) -> u64 {
    ((!x & y) | (!(x ^ y) & x.wrapping_sub(y))) >> 63
}

/// Number of table entries that are not larger than the 83-bit input
/// `rand_hi 2^64 + rand_lo`, by a scan of the whole table. C: `sample_gauss83` (form for
/// 64-bit words). **Grade C.**
///
/// The crate uses this form on every target (2-conversion-design 3.3).
pub(crate) fn sample_gauss83(rand_lo: u64, rand_hi: u32) -> u64 {
    let hi = rand_hi as u64;
    let (lo_first, lo_rest) = CDT83_LO.split_at(CDT_HI_LEN);
    let mut c = 0; // number of entries above the input
    for (&t_lo, &t_hi) in lo_first.iter().zip(&CDT83_HI) {
        c += hi
            .wrapping_sub(t_hi as u64)
            .wrapping_sub(borrow(rand_lo, t_lo))
            >> 63;
    }
    // The upper bits of the other entries are 2^19 - 1 >= hi: all of them are above the input
    // if hi < 2^19 - 1, and those with a borrow otherwise.
    let mut d = 0;
    for &t_lo in lo_rest {
        d += borrow(rand_lo, t_lo);
    }
    let lt = mask_bit_u64(hi.wrapping_sub(CDT_HI_MAX as u64) >> 63);
    let eq = mask_bit_u64((hi ^ CDT_HI_MAX as u64).wrapping_sub(1) >> 63);
    c += (lt & lo_rest.len() as u64) | (eq & d);
    CDT_LEN as u64 - c
}

/// [`sample_gauss83`] on limbs of 28, 28 and 27 bits. C: `sample_gauss83` (form for 32-bit
/// words). Not used by the library; kept for the comparison of the two forms.
pub(crate) fn sample_gauss83_limb32(rand_lo: u64, rand_hi: u32) -> u64 {
    const M28: u64 = (1 << 28) - 1;
    let limbs = |lo: u64, hi: u32| {
        [
            (lo & M28) as u32,
            ((lo >> 28) & M28) as u32,
            (lo >> 56) as u32 | (hi << 8),
        ]
    };
    let r = limbs(rand_lo, rand_hi).map(|x| value_barrier_u64(x as u64) as u32);
    let mut c = 0u32;
    for (i, &t_lo) in CDT83_LO.iter().enumerate() {
        let t = limbs(
            t_lo,
            if i < CDT_HI_LEN {
                CDT83_HI[i]
            } else {
                CDT_HI_MAX
            },
        );
        let b0 = r[0].wrapping_sub(t[0]) >> 31;
        let b1 = r[1].wrapping_sub(t[1]).wrapping_sub(b0) >> 31;
        c += r[2].wrapping_sub(t[2]).wrapping_sub(b1) >> 31;
    }
    CDT_LEN as u64 - c as u64
}

/// Little-endian integer from at most 8 bytes.
#[inline(always)]
fn load(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |x, &b| x << 8 | b as u64)
}

/// One candidate for a Gaussian sample with standard deviation 76: writes the absolute value
/// to `r` and its square to `sqr`, and returns 1 if it is accepted, else 0.
/// C: `sample_gauss_sigma76`. **Grade C.**
///
/// The result comes out of the value barrier. The caller may branch on it (see the module
/// documentation), but not on anything else here.
pub(crate) fn sample_gauss_sigma76(
    r: &mut Fp96_76,
    sqr: &mut Fp96_76,
    rand: &[u8; GAUSS_RAND_BYTES],
) -> u64 {
    // 83 bits for the table, 48 bits for the rejection, 72 bits for the low part
    let rand_hi = load(&rand[8..11]) as u32 & CDT_HI_MAX;
    let rand_rej = load(&rand[11..17]);
    let mut x = sample_gauss83(load(&rand[..8]), rand_hi);

    r.limb48 = [load(&rand[17..23]), load(&rand[23..26]) | x << 24];
    *sqr = fixpoint_square(r);

    // (r^2 - x^2 2^68) / 2, rounded to 48 fraction bits
    let mut exp_in = sqr.limb48[1].wrapping_sub((x * x) << (68 - 48));
    exp_in = ((exp_in << 20 | sqr.limb48[0] >> 28).wrapping_add(1)) >> 1;

    // Accept with probability approx_exp(exp_in). The lowest bit of rand_rej does not take
    // part; it rejects a zero sample with probability 1/2 (zero has no sign).
    let diff = ((rand_rej & !1) as i64).wrapping_sub(approx_exp(exp_in) as i64);
    let keep = mask_neg_i64(diff) as u64;
    let nz = r.limb48[0] | r.limb48[1];
    let not_dropped = ((nz | nz.wrapping_neg()) >> 63 | rand_rej) & 1;
    let accepted = value_barrier_u64(keep & value_barrier_u64(not_dropped));
    x.zeroize();
    exp_in.zeroize();
    accepted
}

/// Fills `r` with samples from the candidates in `buf`, until `len` are accepted or the
/// buffer is used up. Adds the squares of the accepted ones to `sqsum`. Returns the number of
/// accepted samples. With `dont_write_last` the sample number `len` counts for the sum but is
/// not written, and `r` needs `len - 1` places. C: `sample_gauss`.
pub(crate) fn sample_gauss(
    r: &mut [Fp96_76],
    sqsum: &mut Fp96_76,
    buf: &[u8],
    len: usize,
    dont_write_last: bool,
) -> usize {
    let mut sqr = Zeroizing::new(Fp96_76::ZERO);
    let mut dummy = Zeroizing::new(Fp96_76::ZERO);
    let mut count = 0;
    let mut rest = buf;
    while count < len {
        let Some((rand, tail)) = rest.split_first_chunk::<GAUSS_RAND_BYTES>() else {
            break;
        };
        rest = tail;
        let out = if dont_write_last && count == len - 1 {
            &mut *dummy
        } else {
            &mut r[count]
        };
        let accepted = sample_gauss_sigma76(out, &mut sqr, rand);
        let mask = accepted.wrapping_neg();
        for (s, q) in sqsum.limb48.iter_mut().zip(&sqr.limb48) {
            *s = s.wrapping_add(q & mask);
        }
        count += accepted as usize;
    }
    sqsum.renormalize();
    count
}

/// 256 Gaussian samples (absolute values) and their signs from `SHAKE256(seed || nonce)`; adds
/// the squares to `sqsum`. With `extra` a further sample is drawn that only counts for the
/// sum. C: `sample_gauss_N` with `len` 256 or 257.
pub(crate) fn sample_gauss_n(
    r: &mut [Fp96_76; N],
    signs: &mut [u8; N / 8],
    sqsum: &mut Fp96_76,
    seed: &[u8; CRH_BYTES],
    nonce: u16,
    extra: bool,
) {
    let len = N + extra as usize;
    let mut xof = stream256(seed, nonce);
    let mut buf = Zeroizing::new([0u8; BUF_BYTES]);
    xof.read(&mut buf[..]);
    signs.copy_from_slice(&buf[..N / 8]);
    let mut count = sample_gauss(r, sqsum, &buf[N / 8..], len, extra);
    let mut end = BUF_BYTES;
    let mut avail = BUF_BYTES - N / 8;
    while count < len {
        // the unused bytes go in front of the next block
        let off = avail % GAUSS_RAND_BYTES;
        buf.copy_within(end - off..end, 0);
        end = off + RATE256;
        avail = end;
        xof.read(&mut buf[off..end]);
        count += sample_gauss(
            &mut r[count.min(N)..],
            sqsum,
            &buf[..end],
            len - count,
            extra,
        );
    }
}

/// Entries of the table. C: `CDTLEN`.
const CDT_LEN: usize = 166;
/// Entries whose upper 19 bits are stored. C: `CDTHILEN`.
const CDT_HI_LEN: usize = 76;
/// Upper bits of the other entries, `2^19 - 1`.
const CDT_HI_MAX: u32 = 0x7_ffff;

/// Upper 19 bits of the 83-bit cumulative distribution table of the half-Gaussian
/// `exp(-k^2 / 512)`. C: `CDT83_HI`.
#[rustfmt::skip]
#[allow(clippy::unreadable_literal)]
static CDT83_HI: [u32; CDT_HI_LEN] = [
    0x063a5, 0x0c718, 0x129f6, 0x18bdf, 0x1ec73, 0x24b59, 0x2a83a, 0x302c6,
    0x35ab6, 0x3afc7, 0x401be, 0x4506a, 0x49ba1, 0x4e343, 0x52736, 0x5676c,
    0x5a3dc, 0x5dc86, 0x61172, 0x642ad, 0x6704c, 0x69a68, 0x6c120, 0x6e496,
    0x704ef, 0x72255, 0x73cf1, 0x754f0, 0x76a7c, 0x77dc4, 0x78ef2, 0x79e32,
    0x7abaf, 0x7b78f, 0x7c1fb, 0x7cb17, 0x7d304, 0x7d9e4, 0x7dfd4, 0x7e4f0,
    0x7e950, 0x7ed0d, 0x7f03b, 0x7f2ec, 0x7f531, 0x7f71a, 0x7f8b3, 0x7fa08,
    0x7fb24, 0x7fc0e, 0x7fccf, 0x7fd6e, 0x7fdf0, 0x7fe5a, 0x7feaf, 0x7fef5,
    0x7ff2c, 0x7ff59, 0x7ff7d, 0x7ff99, 0x7ffb0, 0x7ffc2, 0x7ffd0, 0x7ffdb,
    0x7ffe3, 0x7ffea, 0x7ffef, 0x7fff3, 0x7fff6, 0x7fff8, 0x7fffa, 0x7fffb,
    0x7fffd, 0x7fffd, 0x7fffe, 0x7fffe,
];

/// Lower 64 bits of the table. C: `CDT83_LO`.
#[rustfmt::skip]
static CDT83_LO: [u64; CDT_LEN] = [
    0x0aa5_72bc_88db_1e28, 0x4f38_20e6_9064_b2ee, 0xd68d_c44d_d141_8704, 0x6587_a04d_9b97_b1dd,
    0x9b84_3ce0_a65d_0050, 0x02b6_2cb8_6900_3e7d, 0x0d44_f194_f8bf_43c6, 0xfaa0_c7ac_b211_b4db,
    0xa113_87f7_f524_be80, 0x1852_6ca6_f2ce_b77f, 0x42a0_1a90_6b7d_ad17, 0x32e5_337a_1966_b9a7,
    0x6f00_f7ac_9735_f58a, 0x0e6c_48f4_0642_ba60, 0xb619_2fa1_afb5_e4ec, 0x7339_dba8_ffc2_fcf5,
    0x7746_cbe1_ac90_c9eb, 0xb830_0434_1d78_466f, 0x781d_cca5_72bb_3d8a, 0xb880_376c_c82a_5384,
    0x9c68_a5c4_77df_ecb9, 0xbe45_ceb0_2a25_fef3, 0x7d1a_8ccd_208d_baa1, 0x452c_002b_9085_e7db,
    0xd7ef_361c_5551_378d, 0x96b4_ff49_d9e5_a8bb, 0xd337_c94e_de73_2d83, 0x28c7_5b8d_3fe8_3c38,
    0xe05d_7bd1_30fe_20e0, 0x6170_e60b_76d8_5108, 0xb0e5_9892_4149_01ff, 0xff05_cf70_b911_f3de,
    0x4501_460f_dfd5_08c9, 0xf20b_1303_a2a5_4906, 0xa7d3_badb_eb04_b20c, 0x05ce_666b_741b_666d,
    0x826e_689f_ded2_0430, 0x5155_d135_4fcf_6ff6, 0x5546_9226_a1d3_18f6, 0x1c8d_3820_cfa9_cabc,
    0xe68d_83bb_f700_fc40, 0xb115_2d89_4404_2803, 0x4c1e_741a_abe5_3700, 0x72b9_4c56_e0f9_a967,
    0xe7e5_a80a_79e4_539c, 0x9641_c5d1_1feb_4d12, 0xb18b_7159_8b73_dde0, 0xd911_2fb5_a790_4d7e,
    0x3a4f_57cb_efab_c820, 0xb314_025f_d502_2976, 0xf2a2_b228_aab1_981b, 0x996c_e1e6_0378_cd98,
    0x570e_c64b_38e3_ca90, 0x0657_2696_15dc_d7c6, 0xc736_0038_bdc8_5312, 0x167f_a02a_57a8_ae1a,
    0xe380_fab2_ea9b_2bef, 0xa36e_6abd_6509_b5a2, 0x62bf_cf1d_6ba8_1c37, 0xd494_6e8b_f96c_aa93,
    0x603e_6262_ea8c_da2d, 0x2d18_c8b3_33ae_9203, 0x2ccd_edb5_a771_8d61, 0x2433_3eca_b849_7c0a,
    0xb2e0_6eb3_3bf2_b7d9, 0x59a5_f6c5_50df_e7e2, 0x8005_48f3_927f_906e, 0x78ca_c146_b573_bc40,
    0x85e6_dade_c4b6_aff1, 0xdba1_7dfa_17de_f8ec, 0xa33f_84d0_6ce2_0a93, 0xfd2f_e967_c518_6746,
    0x02d3_7ecd_7e9b_180f, 0xc7ef_afa8_bd33_f0bb, 0x5bda_8263_41e7_91cc, 0xca6c_1c6c_e045_599f,
    0x1cc0_2c0f_aa9a_526e, 0x59d0_0290_1a4a_4e52, 0x86ec_bd13_9ce0_7540, 0xa81f_9f15_ffb4_7f4c,
    0xc075_b174_8168_7af0, 0xd23a_d13e_6830_1c65, 0xdf27_955f_ae1c_84cb, 0xe884_cdb0_7368_c266,
    0xef46_d4f8_97fc_83f6, 0xf422_7e46_663e_c049, 0xf79d_091c_1b5a_ff07, 0xfa18_3c53_3c38_90a6,
    0xfbdb_8a60_2066_b0f2, 0xfd1a_f06d_f3db_86b7, 0xfdfc_1a81_8587_e2aa, 0xfe9a_37a3_48ac_2a93,
    0xff08_d079_7970_dbfe, 0xff55_df73_fd7a_00bc, 0xff8b_5aa5_73bc_a5ce, 0xffb0_53c1_09f5_1681,
    0xffc9_c9bd_39a0_36ec, 0xffdb_40bd_4ee1_f846, 0xffe7_2fa8_59b2_0a4a, 0xffef_4edd_a93d_266d,
    0xfff4_d07a_9fb0_d4e0, 0xfff8_8868_ef31_b1cc, 0xfffb_08c1_6a3f_5f0c, 0xfffc_b5d3_0be5_cabf,
    0xfffd_d434_65d9_5fe6, 0xfffe_929a_538a_d2fa, 0xffff_10b1_c211_9732, 0xffff_63df_8795_a2c9,
    0xffff_9a87_a0a9_f2af, 0xffff_be4d_f6f0_f4a9, 0xffff_d5a1_0f20_4910, 0xffff_e4c6_f166_8b32,
    0xffff_ee93_9680_bfaf, 0xffff_f4e4_2162_90db, 0xffff_f8f1_c044_613e, 0xffff_fb89_2dc2_b174,
    0xffff_fd2f_b418_8608, 0xffff_fe3b_c0a5_6eba, 0xffff_fee5_23b2_18c6, 0xffff_ff4f_c310_97e3,
    0xffff_ff92_9d76_dbeb, 0xffff_ffbc_5e7c_0350, 0xffff_ffd6_586c_6684, 0xffff_ffe6_7168_65f7,
    0xffff_fff0_613c_76e2, 0xffff_fff6_7d62_ab64, 0xffff_fffa_3b66_64c0, 0xffff_fffc_83e1_3d66,
    0xffff_fffd_e713_ef71, 0xffff_fffe_be18_936f, 0xffff_ffff_3fbf_c997, 0xffff_ffff_8d9f_a29a,
    0xffff_ffff_bc37_2590, 0xffff_ffff_d7fb_7dfd, 0xffff_ffff_e877_47f9, 0xffff_ffff_f236_8b89,
    0xffff_ffff_f7f4_4d88, 0xffff_ffff_fb52_a49b, 0xffff_ffff_fd4a_9ffb, 0xffff_ffff_fe70_0579,
    0xffff_ffff_ff1a_287f, 0xffff_ffff_ff7c_6f06, 0xffff_ffff_ffb4_fa99, 0xffff_ffff_ffd5_6300,
    0xffff_ffff_ffe7_e364, 0xffff_ffff_fff2_68d7, 0xffff_ffff_fff8_5e8e, 0xffff_ffff_fffb_bb6f,
    0xffff_ffff_fffd_9f49, 0xffff_ffff_fffe_ae2c, 0xffff_ffff_ffff_453d, 0xffff_ffff_ffff_9928,
    0xffff_ffff_ffff_c797, 0xffff_ffff_ffff_e12f, 0xffff_ffff_ffff_ef3c, 0xffff_ffff_ffff_f6eb,
    0xffff_ffff_ffff_fb1b, 0xffff_ffff_ffff_fd60, 0xffff_ffff_ffff_fe9a, 0xffff_ffff_ffff_ff43,
    0xffff_ffff_ffff_ff9e, 0xffff_ffff_ffff_ffce, 0xffff_ffff_ffff_ffe7, 0xffff_ffff_ffff_fff4,
    0xffff_ffff_ffff_fffb, 0xffff_ffff_ffff_fffe,
];
