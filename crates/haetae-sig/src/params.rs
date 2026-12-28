//! Parameter sets (spec 261204 Table 1; C: `params.h`, and the constants of `sign.c`,
//! `fixpoint.c`, `packing.c` and `encoding.c`).
//!
//! The C code computes the norm bounds from `double` constants. Here they are integer
//! literals (2-conversion-design 1.1); the tests compare them with the values of the compiled
//! C code (BUG-HAETAE-002).

use crate::rans::RansTable;
use core::fmt::Debug;
use hybrid_array::{
    ArraySize,
    sizes::{U2, U3, U4, U5, U6, U7, U9, U11, U992, U1408, U1472, U2080, U2112, U2752},
};

/// Modulus `q`. C: `HAETAE_Q`.
pub(crate) const Q: i32 = 64513;
/// `2q`. C: `HAETAE_DQ`.
pub(crate) const DQ: i32 = 2 * Q;
/// Degree of the ring `Z[x]/(x^n + 1)`. C: `HAETAE_N`.
pub(crate) const N: usize = 256;
/// Seed length. C: `HAETAE_SEEDBYTES`.
pub(crate) const SEED_BYTES: usize = 32;
/// Length of `mu` and of the sampling seeds. C: `HAETAE_CRHBYTES`.
pub(crate) const CRH_BYTES: usize = 64;
/// Fixed-point scale of the hyperball samples, `2^13`. C: `HAETAE_LNBITS`.
pub(crate) const LN_BITS: u32 = 13;
/// Bytes of one packed high-bits polynomial in the challenge input.
pub(crate) const HIGHBITS_BYTES: usize = 288;
/// Challenge input of the largest parameter set.
pub(crate) const CHALLENGE_INPUT_MAX: usize = HIGHBITS_BYTES * 4 + N / 8;

/// A polynomial with 256 coefficients. Also used for the fixed-point polynomials
/// (C: `poly`, `polyfix`).
pub type Poly = [i32; N];

/// How the challenge polynomial is made from the XOF output. C: `poly_challenge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Modes 2 and 3: exactly `TAU` ones, placed one after the other.
    FixedWeight,
    /// Mode 5: 256 bits, complemented if more than 128 of them are set. The number of ones
    /// can be smaller than `TAU`.
    HammingWeight,
}

pub(crate) mod sealed {
    use super::{ChallengeKind, RansTable};

    /// Constants that are not part of the public API.
    pub trait Sealed {
        const CHALLENGE: ChallengeKind;
        /// `floor(B^2)`, bound of the hyperball. C: `HAETAE_B0SQ`.
        const B0SQ: u64;
        /// `floor(B'^2)`, bound of `z`. C: `HAETAE_B1SQ`.
        const B1SQ: u64;
        /// `floor(B''^2)`, bound in verification. C: `HAETAE_B2SQ`.
        const B2SQ: u64;
        /// Margin of the key rejection. C: `HAETAE_SV_MARGIN`.
        const SV_MARGIN: i64;
        /// `floor(gamma^2 n) - SV_MARGIN`. C: `HAETAE_SV_BOUND`.
        const SV_BOUND: i64;
        /// `floor(B * 2^13 + sqrt(n m) / 2)`, the scaled radius.
        const RADIUS: u64;
        /// C: `INVSQRT_SHIFT`.
        const INVSQRT_SHIFT: u32;
        /// First iterate of the Newton iteration. C: `invsqrt_start`.
        const INVSQRT_START: [u64; 2];
        /// Code of the hint `h`. C: `esyms_h`, `dsyms_h`, `symbol_h`.
        const RANS_H: &'static RansTable;
        /// Code of `HighBits(z1)`. C: `esyms_hb_z1`, `dsyms_hb_z1`, `symbol_hb_z1`.
        const RANS_HB: &'static RansTable;
        /// Smallest encoded length of `h`. C: `HAETAE_BASE_ENC_H`.
        const BASE_H: usize;
        /// Smallest encoded length of `HighBits(z1)`. C: `HAETAE_BASE_ENC_HB_Z1`.
        const BASE_HB: usize;
    }
}

/// A HAETAE parameter set. Sealed: implemented only by [`Haetae2`], [`Haetae3`] and
/// [`Haetae5`].
pub trait ParameterSet:
    sealed::Sealed + Copy + Clone + Debug + Default + Eq + Ord + Send + Sync + 'static
{
    /// Rows `k` as a type-level size.
    type K: ArraySize;
    /// Columns `l` as a type-level size.
    type L: ArraySize;
    /// `m = l - 1` as a type-level size.
    type M: ArraySize;
    /// `k + l` as a type-level size.
    type Kl: ArraySize;
    /// Verification key size.
    type VkSize: ArraySize;
    /// Signing key size (C and KAT format).
    type SkSize: ArraySize;
    /// Signature as a byte array.
    type SigBytes: AsRef<[u8]>
        + AsMut<[u8]>
        + Copy
        + Debug
        + Eq
        + Send
        + Sync
        + 'static
        + for<'a> TryFrom<&'a [u8]>;

    /// Name, as in the C build and the KAT files (`haetae_mode2` etc.).
    const NAME: &'static str;
    /// Rows `k`. C: `HAETAE_K`.
    const K: usize;
    /// Columns `l`. C: `HAETAE_L`.
    const L: usize;
    /// Weight of the challenge `tau`. C: `HAETAE_TAU`.
    const TAU: usize;
    /// Bits dropped from the verification key: 1 (modes 2 and 3) or 0 (mode 5).
    const D: u32;
    /// `log2` of the hint divisor `alpha_h`. C: `HAETAE_LOG_ALPHA_HINT`.
    const LOG_ALPHA_H: u32;

    /// `m = l - 1`. C: `HAETAE_M`.
    const M: usize = Self::L - 1;
    /// Hint divisor `alpha_h`. C: `HAETAE_ALPHA_HINT`.
    const ALPHA_H: i32 = 1 << Self::LOG_ALPHA_H;
    /// Verification key bytes. C: `HAETAE_CRYPTO_PUBLICKEYBYTES`.
    const VK_BYTES: usize;
    /// Signing key bytes in the C and KAT format. C: `HAETAE_CRYPTO_SECRETKEYBYTES`.
    const SK_BYTES: usize;
    /// Signature bytes. C: `HAETAE_CRYPTO_BYTES`.
    const SIG_BYTES: usize;
    /// An all-zero signature buffer.
    #[doc(hidden)]
    const ZERO_SIG: Self::SigBytes;
}

/// Constants derived from the parameter set.
pub(crate) trait Derived: ParameterSet {
    /// Number of high-bits values, `(2q - 2) / alpha_h`.
    const W1_COUNT: i32 = (DQ - 2) >> Self::LOG_ALPHA_H;
    /// `B^2 2^26`, the bound for squared norms of fixed-point vectors.
    const B0SQ_LN: u64 = Self::B0SQ << (2 * LN_BITS);
    /// `B'^2 2^26`.
    const B1SQ_LN: u64 = Self::B1SQ << (2 * LN_BITS);
    /// The radius as the 48-bit factor of `fixpoint_mul_high`.
    const RADIUS_SCALED: u64 = Self::RADIUS << (28 - 13 - Self::INVSQRT_SHIFT / 2);
    /// Largest coefficient of `b` that key generation outputs. C: `VK_COEFF_MAX`.
    const VK_COEFF_MAX: i32 = (Q - 1) >> Self::D;
    /// Bytes of one packed polynomial of the verification key. C: `HAETAE_POLYQ_PACKEDBYTES`.
    const POLYQ_BYTES: usize = N * (16 - Self::D as usize) / 8;
    /// Bytes of one packed polynomial of `s1`.
    const S1_BYTES: usize = N * (2 + Self::D as usize) / 8;
    /// Bytes of the packed high bits and the LSB polynomial.
    const CHALLENGE_INPUT: usize = HIGHBITS_BYTES * Self::K + N / 8;
}
impl<P: ParameterSet> Derived for P {}

macro_rules! params {
    (
        $(#[$doc:meta])* $name:ident, $str:literal,
        k: $k:literal $kt:ty, l: $l:literal $lt:ty, m: $mt:ty, kl: $klt:ty,
        tau: $tau:literal, d: $d:literal, log_alpha: $la:literal, challenge: $ch:ident,
        bounds: $b0:literal $b1:literal $b2:literal, sv: $svb:literal $svm:literal,
        radius: $rad:literal, newton: $shift:literal $s0:literal $s1:literal,
        rans_h: $rh:ident $bh:literal, rans_hb: $rhb:ident $bhb:literal,
        vk: $vk:literal $vkt:ty, sk: $sk:literal $skt:ty, sig: $sig:literal
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name;

        impl sealed::Sealed for $name {
            const CHALLENGE: ChallengeKind = ChallengeKind::$ch;
            const B0SQ: u64 = $b0;
            const B1SQ: u64 = $b1;
            const B2SQ: u64 = $b2;
            const SV_MARGIN: i64 = $svm;
            const SV_BOUND: i64 = $svb;
            const RADIUS: u64 = $rad;
            const INVSQRT_SHIFT: u32 = $shift;
            const INVSQRT_START: [u64; 2] = [$s0, $s1];
            const RANS_H: &'static RansTable = &$rh;
            const RANS_HB: &'static RansTable = &$rhb;
            const BASE_H: usize = $bh;
            const BASE_HB: usize = $bhb;
        }

        impl ParameterSet for $name {
            type K = $kt;
            type L = $lt;
            type M = $mt;
            type Kl = $klt;
            type VkSize = $vkt;
            type SkSize = $skt;
            type SigBytes = [u8; $sig];
            const NAME: &'static str = $str;
            const K: usize = $k;
            const L: usize = $l;
            const TAU: usize = $tau;
            const D: u32 = $d;
            const LOG_ALPHA_H: u32 = $la;
            const VK_BYTES: usize = $vk;
            const SK_BYTES: usize = $sk;
            const SIG_BYTES: usize = $sig;
            const ZERO_SIG: [u8; $sig] = [0; $sig];
        }
    };
}

params!(
    /// HAETAE-2 (NIST level 2), `(k, l) = (2, 4)`. C: `HAETAE_MODE2`.
    Haetae2, "haetae_mode2",
    k: 2 U2, l: 4 U4, m: U3, kl: U6,
    tau: 58, d: 1, log_alpha: 9, challenge: FixedWeight,
    bounds: 0x05c7_3fed 0x05c5_2297 0x09bb_39f9, sv: 0x9531a 0,
    radius: 0x04ce_c0b7, newton: 10 0x1a08_23cc_4a40 0x0d0e_31de,
    rans_h: RANS_H_2 7, rans_hb: RANS_HB_2 132,
    vk: 992 U992, sk: 1408 U1408, sig: 1474
);
params!(
    /// HAETAE-3 (NIST level 3), `(k, l) = (3, 6)`. C: `HAETAE_MODE3`.
    Haetae3, "haetae_mode3",
    k: 3 U3, l: 6 U6, m: U5, kl: U9,
    tau: 80, d: 1, log_alpha: 9, challenge: FixedWeight,
    bounds: 0x13fe_629c 0x13fa_5127 0x1c9a_b682, sv: 0xd0219 0,
    radius: 0x08f1_5f74, newton: 12 0xcdae_3040_dde9 0x1552_f6e9,
    rans_h: RANS_H_3 127, rans_hb: RANS_HB_3 376,
    vk: 1472 U1472, sk: 2112 U2112, sig: 2349
);
params!(
    /// HAETAE-5 (NIST level 5), `(k, l) = (4, 7)`. C: `HAETAE_MODE5`.
    Haetae5, "haetae_mode5",
    k: 4 U4, l: 7 U7, m: U6, kl: U11,
    tau: 128, d: 0, log_alpha: 8, challenge: HammingWeight,
    bounds: 0x1dc1_c8e6 0x1dbb_d8c7 0x239b_64c1, sv: 0xbdeb1 160,
    radius: 0x0ae8_f539, newton: 12 0xe6b9_6d27_883d 0x134a_3563,
    rans_h: RANS_H_5 358, rans_hb: RANS_HB_5 501,
    vk: 2080 U2080, sk: 2752 U2752, sig: 2948
);

// Symbol frequencies of the two rANS codes (sum 2^10) and the offset between symbols and
// values. C: `encoding.c` `dsyms_*`, `OFFSET_*`.
static RANS_H_2: RansTable = RansTable::new(&[382, 246, 65, 7, 1, 1, 1, 1, 1, 1, 7, 65, 246], 239);
static RANS_HB_2: RansTable = RansTable::new(&[1, 1, 1, 5, 58, 246, 398, 247, 59, 5, 1, 1, 1], 6);
static RANS_H_3: RansTable = RansTable::new(
    &[
        266, 213, 113, 40, 9, 1, 1, 1, 1, 1, 1, 1, 1, 9, 40, 113, 213,
    ],
    235,
);
static RANS_HB_3: RansTable = RansTable::new(
    &[
        1, 1, 1, 1, 8, 37, 112, 216, 269, 216, 112, 38, 8, 1, 1, 1, 1,
    ],
    8,
);
static RANS_H_5: RansTable = RansTable::new(
    &[
        122, 117, 102, 81, 59, 39, 23, 13, 6, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 6,
        13, 24, 39, 59, 81, 102, 118,
    ],
    471,
);
static RANS_HB_5: RansTable = RansTable::new(
    &[
        1, 1, 1, 1, 2, 13, 48, 118, 204, 245, 204, 118, 48, 14, 2, 1, 1, 1, 1,
    ],
    9,
);
