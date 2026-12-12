//! Parameter sets (spec 2026-07-10 Tables 5 and 7; C: `params.h` and the constants and
//! `zetas` table at the top of `poly.c`).

use core::fmt::Debug;
use hybrid_array::{
    ArraySize,
    sizes::{
        U32, U64, U96, U108, U128, U140, U144, U176, U192, U216, U224, U248, U288, U320, U768,
        U864, U1152, U1296, U1728, U2336, U2624, U3488,
    },
};

/// Modulus `q`. C: `NTRUPLUS_Q`.
pub const Q: i16 = 3457;

mod sealed {
    pub trait Sealed {}
}

/// An NTRU+ parameter set. Sealed: implemented only by [`NtruPlus768`], [`NtruPlus864`]
/// and [`NtruPlus1152`].
///
/// The ring is `Z_q[x]/(x^n - x^(n/2) + 1)` with `q = 3457` for all sets. The NTT splits it
/// into blocks `Z_q[x]/(x^d - zeta)`. The sets differ only in `n`, `d`, the NTT layers and
/// the constants below; these are public values.
pub trait ParameterSet:
    sealed::Sealed + Copy + Clone + Debug + Default + Eq + Ord + Send + Sync + 'static
{
    /// Degree `n` as a type-level size (coefficients of a polynomial).
    type N: ArraySize;
    /// Bytes of one encoded polynomial, `3n/2` (public key and ciphertext).
    type PolyBytes: ArraySize;
    /// Message size `n/8` (the encapsulation randomness `m`).
    type MsgSize: ArraySize;
    /// Size `n/4` of the CBD / SOTP randomness (output of `G`).
    type BufSize: ArraySize;
    /// Input size of `H`, `n/8 + 32`.
    type HashHIn: ArraySize;
    /// Output size of `H`, `32 + n/4`.
    type HashHOut: ArraySize;
    /// Expanded secret key size (C and KAT format `Encode(f) || Encode(h^-1) || F(pk)`).
    type ExpandedKeySize: ArraySize;

    /// Name, as in the C build (`NTRU+768` etc.). C: `NTRUPLUS_ALGNAME`.
    const NAME: &'static str;
    /// Degree `n`. C: `NTRUPLUS_N`.
    const N: usize;
    /// Degree `d` of the NTT blocks (3 or 4). C: `NTRUPLUS_D`.
    const D: usize;
    /// Smallest step of the radix-3 NTT layers. C: `NTRUPLUS_RADIX3_END`.
    const RADIX3_END: usize;
    /// Largest step of the radix-2 NTT layers. C: `NTRUPLUS_RADIX2_START`.
    const RADIX2_START: usize;
    /// `(n/d)^-1 * R mod q`. C: `NTRUPLUS_NINV`.
    const NINV: i16;
    /// `2 * (n/d)^-1 * R mod q`. C: `NTRUPLUS_2NINV`.
    const TWO_NINV: i16;
    /// Twiddle factors in Montgomery form, `n/d` entries. C: `poly.c` `zetas`.
    const ZETAS: &'static [i16];

    /// Bytes of one encoded polynomial. C: `NTRUPLUS_POLYBYTES`.
    const POLY_BYTES: usize = 3 * Self::N / 2;
    /// Public key bytes. C: `NTRUPLUS_PUBLICKEYBYTES`.
    const PK_BYTES: usize = Self::POLY_BYTES;
    /// Ciphertext bytes. C: `NTRUPLUS_CIPHERTEXTBYTES`.
    const CT_BYTES: usize = Self::POLY_BYTES;
    /// Expanded secret key bytes. C: `NTRUPLUS_SECRETKEYBYTES`.
    const SK_BYTES: usize = 2 * Self::POLY_BYTES + 32;
    /// Message bytes `n/8`.
    const MSG_BYTES: usize = Self::N / 8;
}

macro_rules! params {
    (
        $(#[$doc:meta])* $name:ident, $str:literal, $n:literal, $d:literal, $r3:expr, $r2:expr,
        $ninv:literal, $ninv2:literal, $zetas:ident,
        $nt:ty, $pb:ty, $msg:ty, $buf:ty, $hin:ty, $hout:ty, $sk:ty
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name;

        impl sealed::Sealed for $name {}

        impl ParameterSet for $name {
            type N = $nt;
            type PolyBytes = $pb;
            type MsgSize = $msg;
            type BufSize = $buf;
            type HashHIn = $hin;
            type HashHOut = $hout;
            type ExpandedKeySize = $sk;
            const NAME: &'static str = $str;
            const N: usize = $n;
            const D: usize = $d;
            const RADIX3_END: usize = $r3;
            const RADIX2_START: usize = $r2;
            const NINV: i16 = $ninv;
            const TWO_NINV: i16 = $ninv2;
            const ZETAS: &'static [i16] = &$zetas;
        }
    };
}

params!(
    /// NTRU+768 (NIST level 1). NTT layers: radix-2, one radix-3, five radix-2.
    NtruPlus768, "NTRU+768", 768, 4, 768 / 6, 16 * 4, -811, -1622, ZETAS_768,
    U768, U1152, U96, U192, U128, U224, U2336
);
params!(
    /// NTRU+864 (NIST level 3). NTT layers: radix-2, two radix-3, four radix-2.
    NtruPlus864, "NTRU+864", 864, 3, 16 * 3, 8 * 3, -1693, 71, ZETAS_864,
    U864, U1296, U108, U216, U140, U248, U2624
);
params!(
    /// NTRU+1152 (NIST level 5). NTT layers: radix-2, two radix-3, four radix-2.
    NtruPlus1152, "NTRU+1152", 1152, 4, 16 * 4, 8 * 4, -1693, 71, ZETAS_1152,
    U1152, U1728, U144, U288, U176, U320, U3488
);

/// Shared key size (32 bytes). C: `NTRUPLUS_SSBYTES`.
pub type SharedKeySize = U32;
/// Seed size of the decapsulation key (`coins_f || coins_g`, 64 bytes).
pub type SeedSize = U64;

/// Montgomery-form twiddle factors of NTRU+768. C: `NTRU+768/poly.c` `zetas`.
pub(crate) static ZETAS_768: [i16; 192] = [
    -147, -1033,  -682,  -248,  -708,   682,     1,  -722,
    -723,  -257, -1124,  -867,  -256,  1484,  1262, -1590,
    1611,   222,  1164, -1346,  1716, -1521,  -357,   395,
    -455,   639,   502,   655,  -699,   541,    95, -1577,
    -1241,   550,   -44,    39,  -820,  -216,  -121,  -757,
    -348,   937,   893,   387,  -603,  1713, -1105,  1058,
    1449,   837,   901,  1637,  -569, -1617, -1530,  1199,
    50,  -830,  -625,     4,   176,  -156,  1257, -1507,
    -380,  -606,  1293,   661,  1428, -1580,  -565,  -992,
    548,  -800,    64,  -371,   961,   641,    87,   630,
    675,  -834,   205,    54, -1081,  1351,  1413, -1331,
    -1673, -1267, -1558,   281, -1464,  -588,  1015,   436,
    223,  1138, -1059,  -397,  -183,  1655,   559, -1674,
    277,   933,  1723,   437, -1514,   242,  1640,   432,
    -1583,   696,   774,  1671,   927,   514,   512,   489,
    297,   601,  1473,  1130,  1322,   871,   760,  1212,
    -312,  -352,   443,   943,     8,  1250,  -100,  1660,
    -31,  1206, -1341, -1247,   444,   235,  1364, -1209,
    361,   230,   673,   582,  1409,  1501,  1401,   251,
    1022, -1063,  1053,  1188,   417, -1391,   -27, -1626,
    1685,  -315,  1408, -1248,   400,   274, -1543,    32,
    -1550,  1531, -1367,  -124,  1458,  1379,  -940, -1681,
    22,  1709,  -275,  1108,   354, -1728,  -968,   858,
    1221,  -218,   294,  -732, -1095,   892,  1588,  -779
];
/// Montgomery-form twiddle factors of NTRU+864. C: `NTRU+864/poly.c` `zetas`.
pub(crate) static ZETAS_864: [i16; 288] = [
    -147, -1033, -1265,   708,   460,  1265,  -467,   727,
    556,  1307,  -773,  -161,  1200, -1612,   570,  1529,
    1135,  -556,  1120,   298,  -822, -1556,   -93,  1463,
    532,  -377,  -909,    58,  -392,  -450,  1722,  1236,
    -486,  -491, -1569, -1078,    36,  1289, -1443,  1628,
    1664,  -725,  -952,    99, -1020,   353,  -599,  1119,
    592,   839,  1622,   652,  1244,  -783, -1085,  -726,
    566,  -284, -1369, -1292,   268,  -391,   781,  -172,
    96, -1172,   211,   737,   473,  -445,  -234,   264,
    -1536,  1467,  -676, -1542,  -170,   635,  -705, -1332,
    -658,   831, -1712,  1311,  1488,  -881,  1087, -1315,
    1245,   -75,   791,    -6,  -875,  -697,   -70, -1162,
    287,  -767,  -945,  1598,  -882,  1261,   206,   654,
    -1421,   -81,   716, -1251,   838, -1300,  1035,  -104,
    966,  -558,   -61, -1704,   404,  -899,   862, -1593,
    -1460,   -37,  1266,   965, -1584, -1404,  -265,  -942,
    905,  1195,  -619,   787,   118,   576,   286, -1475,
    -194,   928,  1229, -1032,  1608,  1111, -1669,   642,
    -1323,   163,   309,   981,  -557,  -258,   232, -1680,
    -1657, -1233,   144,  1699,   311, -1060,   578,  1298,
    -403,  1607,  1074,  -148,   447, -1568,  1142,  -402,
    -1412,  -623,   855,   365,   -98,  -244,   407,  1225,
    416,   683,  -105,  1714, -1019,  1061,  1163,   638,
    798,  1493,  -351,   396,  -542,    -9,  1616,  -139,
    -987,  -482,   889,   238, -1513,   466, -1089,  -101,
    849,  -426,  1589,  1487,   671,  1459,  -776,   255,
    -1014,  1144,   472, -1153,  -325,  1519,   -26, -1123,
    324,  1230,  1547,  -593,  -428,  1192,  1072, -1564,
    688,  -333,  1023, -1686,   841,   824,   -71,  1587,
    522,  -323,  1148,   389,  1231,   384,  1343,   169,
    628, -1329, -1056,  -936,    24,  -293,  1523,  -300,
    -1654,   891,  -962,   -67,   179, -1177,   844,  -509,
    -1677, -1565,  -549, -1508,  1191,  -280,   -43,   669,
    -746,   753,   770, -1046,  1711,  1438,   690,  1083,
    1062,  1727,  -883,   553,  1670,    66,   825,  -133,
    -1586,   637,  -680,  -917,   644,  -372, -1193, -1136
];
/// Montgomery-form twiddle factors of NTRU+1152. C: `NTRU+1152/poly.c` `zetas`.
pub(crate) static ZETAS_1152: [i16; 288] = [
    -147, -1033, -1265,   708,   460,  1265,  -467,   727,
    556,  1307,  -773,  -161,  1200, -1612,   570,  1529,
    1135,  -556,  1120,   298,  -822, -1556,   -93,  1463,
    532,  -377,  -909,    58,  -392,  -450,  1722,  1236,
    -486,  -491, -1569, -1078,    36,  1289, -1443,  1628,
    1664,  -725,  -952,    99, -1020,   353,  -599,  1119,
    592,   839,  1622,   652,  1244,  -783, -1085,  -726,
    566,  -284, -1369, -1292,   268,  -391,   781,  -172,
    96, -1172,   211,   737,   473,  -445,  -234,   264,
    -1536,  1467,  -676, -1542,  -170,   635,  -705, -1332,
    -658,   831, -1712,  1311,  1488,  -881,  1087, -1315,
    1245,   -75,   791,    -6,  -875,  -697,   -70, -1162,
    287,  -767,  -945,  1598,  -882,  1261,   206,   654,
    -1421,   -81,   716, -1251,   838, -1300,  1035,  -104,
    966,  -558,   -61, -1704,   404,  -899,   862, -1593,
    -1460,   -37,  1266,   965, -1584, -1404,  -265,  -942,
    905,  1195,  -619,   787,   118,   576,   286, -1475,
    -194,   928,  1229, -1032,  1608,  1111, -1669,   642,
    -1323,   163,   309,   981,  -557,  -258,   232, -1680,
    -1657, -1233,   144,  1699,   311, -1060,   578,  1298,
    -403,  1607,  1074,  -148,   447, -1568,  1142,  -402,
    -1412,  -623,   855,   365,   -98,  -244,   407,  1225,
    416,   683,  -105,  1714, -1019,  1061,  1163,   638,
    798,  1493,  -351,   396,  -542,    -9,  1616,  -139,
    -987,  -482,   889,   238, -1513,   466, -1089,  -101,
    849,  -426,  1589,  1487,   671,  1459,  -776,   255,
    -1014,  1144,   472, -1153,  -325,  1519,   -26, -1123,
    324,  1230,  1547,  -593,  -428,  1192,  1072, -1564,
    688,  -333,  1023, -1686,   841,   824,   -71,  1587,
    522,  -323,  1148,   389,  1231,   384,  1343,   169,
    628, -1329, -1056,  -936,    24,  -293,  1523,  -300,
    -1654,   891,  -962,   -67,   179, -1177,   844,  -509,
    -1677, -1565,  -549, -1508,  1191,  -280,   -43,   669,
    -746,   753,   770, -1046,  1711,  1438,   690,  1083,
    1062,  1727,  -883,   553,  1670,    66,   825,  -133,
    -1586,   637,  -680,  -917,   644,  -372, -1193, -1136
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use hybrid_array::typenum::Unsigned;

    fn check<P: ParameterSet>() {
        assert_eq!(P::N::USIZE, P::N);
        assert_eq!(P::PolyBytes::USIZE, P::POLY_BYTES);
        assert_eq!(P::MsgSize::USIZE, P::N / 8);
        assert_eq!(P::BufSize::USIZE, P::N / 4);
        assert_eq!(P::HashHIn::USIZE, P::N / 8 + 32);
        assert_eq!(P::HashHOut::USIZE, 32 + P::N / 4);
        assert_eq!(P::ExpandedKeySize::USIZE, P::SK_BYTES);
        assert_eq!(P::ZETAS.len(), P::N / P::D);
        // the zetas table is used up exactly: 1 + 2 per radix-3 butterfly group + radix-2
        let mut k = 2;
        let mut s = P::N / 6;
        while s >= P::RADIX3_END {
            k += 2 * (P::N / (3 * s));
            s /= 3;
        }
        let mut s = P::RADIX2_START;
        while s >= P::D {
            k += P::N / (2 * s);
            s >>= 1;
        }
        assert_eq!(k, P::ZETAS.len(), "{}", P::NAME);
    }

    #[test]
    fn sizes_match_c() {
        check::<NtruPlus768>();
        check::<NtruPlus864>();
        check::<NtruPlus1152>();
        // params.h and the first entries of the official KAT (2-conversion-design section 1)
        assert_eq!((NtruPlus768::PK_BYTES, NtruPlus768::SK_BYTES), (1152, 2336));
        assert_eq!((NtruPlus864::PK_BYTES, NtruPlus864::SK_BYTES), (1296, 2624));
        assert_eq!((NtruPlus1152::PK_BYTES, NtruPlus1152::SK_BYTES), (1728, 3488));
    }

    #[test]
    fn ntt_layers_match_spec_table() {
        fn layers<P: ParameterSet>() -> (usize, usize) {
            let (mut r3, mut s) = (0, P::N / 6);
            while s >= P::RADIX3_END {
                r3 += 1;
                s /= 3;
            }
            let (mut r2, mut s) = (0, P::RADIX2_START);
            while s >= P::D {
                r2 += 1;
                s >>= 1;
            }
            (r3, r2)
        }
        assert_eq!(layers::<NtruPlus768>(), (1, 5));
        assert_eq!(layers::<NtruPlus864>(), (2, 4));
        assert_eq!(layers::<NtruPlus1152>(), (2, 4));
    }
}
