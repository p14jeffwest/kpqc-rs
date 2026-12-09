//! Parameter sets (spec 2026-12-04 Table of parameters; C: `params.h`, `hwt.h`,
//! `ciphertext.h`).

use core::fmt::Debug;
use hybrid_array::{
    ArraySize,
    sizes::{
        U2, U3, U4, U16, U32, U64, U96, U128, U192, U256, U608, U672, U832, U992, U1088, U1312,
        U1376, U1440, U1728,
    },
};

/// Polynomial degree `n`.
pub const N: usize = 256;

mod sealed {
    pub trait Sealed {}
}

/// Sampler used for the ephemeral vector `r` (spec Figure 4; C: `cbd.c` `sp_cbd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RSampler {
    /// Sparse CBD with P(0) = 3/4, P(±1) = 1/8 (C: `sp_cbd1`).
    SpCbd1,
    /// Centered binomial distribution with eta = 1 (C: `cbd`).
    Cbd1,
    /// Sparse CBD with P(0) = 5/8, P(±1) = 3/16 (C: `sp_cbd2`).
    SpCbd2,
}

/// A SMAUG-T parameter set. Sealed: implemented only by [`SmaugT1`], [`SmaugT3`],
/// [`SmaugT5`] and [`SmaugTiMER`].
///
/// Mode-dependent behavior is selected through these constants, which are public values.
pub trait ParameterSet:
    sealed::Sealed + Copy + Clone + Debug + Default + Eq + Ord + Send + Sync + 'static
{
    /// Module rank `k` as a type-level size.
    type Rank: ArraySize;
    /// Message size (32 bytes, or 16 bytes for TiMER).
    type MsgSize: ArraySize;
    /// Encoded public key size.
    type PublicKeySize: ArraySize;
    /// Expanded secret key size (C and KAT format: `s || d || pk`).
    type SecretKeySize: ArraySize;
    /// Ciphertext size.
    type CiphertextSize: ArraySize;
    /// Encoded PKE secret key size (`s` only).
    type PkeSecretKeySize: ArraySize;
    /// Size of the `r` sampler input per polynomial.
    type CbdSeedSize: ArraySize;

    /// Name, as in the C build (`smaugt_mode1` etc.).
    const NAME: &'static str;
    /// Module rank `k`.
    const K: usize;
    /// `log q`.
    const LOG_Q: u32;
    /// `log p`.
    const LOG_P: u32;
    /// `log p'`.
    const LOG_P_PRIME: u32;
    /// Hamming weight of each secret polynomial (C: `SMAUGT_HS`).
    const HS: u16;
    /// Sampler for `r`.
    const R_SAMPLER: RSampler;
    /// TiMER: 128-bit message with the D2 encoding.
    const TIMER: bool;

    /// Message bytes.
    const MSG_BYTES: usize;
    /// Public key bytes.
    const PK_BYTES: usize = 32 + Self::K * Self::PKPOLY_BYTES;
    /// Expanded secret key bytes.
    const SK_BYTES: usize = Self::PKE_SK_BYTES + 32 + Self::PK_BYTES;
    /// Ciphertext bytes.
    const CT_BYTES: usize = Self::K * Self::CTPOLY1_BYTES + Self::CTPOLY2_BYTES;
    /// PKE secret key bytes.
    const PKE_SK_BYTES: usize = Self::K * (N / 4);
    /// Bytes of one polynomial in `R_q`.
    const PKPOLY_BYTES: usize = Self::LOG_Q as usize * N / 8;
    /// Bytes of one polynomial in `R_p`.
    const CTPOLY1_BYTES: usize = Self::LOG_P as usize * N / 8;
    /// Bytes of one polynomial in `R_p'`.
    const CTPOLY2_BYTES: usize = Self::LOG_P_PRIME as usize * N / 8;
    /// Bytes of `r` sampler input per polynomial (C: `SMAUGT_CBDSEED_BYTES`).
    const CBDSEED_BYTES: usize;
}

macro_rules! params {
    (
        $(#[$doc:meta])* $name:ident, $str:literal, $k:literal, $rank:ty, $logq:literal, $logp:literal,
        $logpp:literal, $hs:literal, $samp:ident, $timer:literal, $msg:ty, $msgb:literal,
        $pk:ty, $sk:ty, $ct:ty, $pkesk:ty, $cbd:ty, $cbdb:literal
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name;

        impl sealed::Sealed for $name {}

        impl ParameterSet for $name {
            type Rank = $rank;
            type MsgSize = $msg;
            type PublicKeySize = $pk;
            type SecretKeySize = $sk;
            type CiphertextSize = $ct;
            type PkeSecretKeySize = $pkesk;
            type CbdSeedSize = $cbd;
            const NAME: &'static str = $str;
            const K: usize = $k;
            const LOG_Q: u32 = $logq;
            const LOG_P: u32 = $logp;
            const LOG_P_PRIME: u32 = $logpp;
            const HS: u16 = $hs;
            const R_SAMPLER: RSampler = RSampler::$samp;
            const TIMER: bool = $timer;
            const MSG_BYTES: usize = $msgb;
            const CBDSEED_BYTES: usize = $cbdb;
        }
    };
}

params!(
    /// SMAUG-T Mode 1 (NIST level 1). C: `SMAUGT_MODE1`.
    SmaugT1, "smaugt_mode1", 2, U2, 10, 8, 5, 70, SpCbd1, false, U32, 32,
    U672, U832, U672, U128, U96, 96
);
params!(
    /// SMAUG-T Mode 3 (NIST level 3). C: `SMAUGT_MODE3`.
    SmaugT3, "smaugt_mode3", 3, U3, 11, 9, 4, 88, Cbd1, false, U32, 32,
    U1088, U1312, U992, U192, U64, 64
);
params!(
    /// SMAUG-T Mode 5 (NIST level 5). C: `SMAUGT_MODE5`.
    SmaugT5, "smaugt_mode5", 4, U4, 11, 9, 7, 87, SpCbd2, false, U32, 32,
    U1440, U1728, U1376, U256, U128, 128
);
params!(
    /// SMAUG-T TiMER (NIST level 1, 128-bit message with D2). C: `SMAUGT_MODET`.
    SmaugTiMER, "smaugt_modet", 2, U2, 10, 8, 3, 70, SpCbd1, true, U16, 16,
    U672, U832, U608, U128, U96, 96
);

/// Shared key size (32 bytes).
pub type SharedKeySize = U32;
/// Seed size of the decapsulation key (`d || seed`, 64 bytes).
pub type SeedSize = U64;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;
    use hybrid_array::typenum::Unsigned;

    fn check<P: ParameterSet>() {
        assert_eq!(P::Rank::USIZE, P::K);
        assert_eq!(P::MsgSize::USIZE, P::MSG_BYTES);
        assert_eq!(P::PublicKeySize::USIZE, P::PK_BYTES);
        assert_eq!(P::SecretKeySize::USIZE, P::SK_BYTES);
        assert_eq!(P::CiphertextSize::USIZE, P::CT_BYTES);
        assert_eq!(P::PkeSecretKeySize::USIZE, P::PKE_SK_BYTES);
        assert_eq!(P::CbdSeedSize::USIZE, P::CBDSEED_BYTES);
    }

    #[test]
    fn sizes_match_c() {
        check::<SmaugT1>();
        check::<SmaugT3>();
        check::<SmaugT5>();
        check::<SmaugTiMER>();
        // params.h, v1.2.1 KAT first entries (2-conversion-design section 1)
        assert_eq!((SmaugT1::PK_BYTES, SmaugT1::SK_BYTES, SmaugT1::CT_BYTES), (672, 832, 672));
        assert_eq!((SmaugT3::PK_BYTES, SmaugT3::SK_BYTES, SmaugT3::CT_BYTES), (1088, 1312, 992));
        assert_eq!((SmaugT5::PK_BYTES, SmaugT5::SK_BYTES, SmaugT5::CT_BYTES), (1440, 1728, 1376));
        assert_eq!((SmaugTiMER::PK_BYTES, SmaugTiMER::SK_BYTES, SmaugTiMER::CT_BYTES), (672, 832, 608));
    }
}
