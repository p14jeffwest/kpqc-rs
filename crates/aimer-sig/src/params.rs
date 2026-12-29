//! Parameter sets (specification v3.0 tables 3 and 4; C: `params/params-aimer-*.h`).

use crate::{aim3, gf, hash, sign};
use core::fmt::Debug;
use hybrid_array::{
    ArraySize,
    sizes::{U32, U48, U64, U72, U96},
};
use signature::Error;
use zeroize::Zeroizing;

#[cfg(feature = "hazmat")]
use crate::hazmat::Internals;

/// Without `hazmat` nothing more is needed of a parameter set.
#[cfg(not(feature = "hazmat"))]
mod no_hazmat {
    pub trait Internals {}
    impl<P> Internals for P {}
}
#[cfg(not(feature = "hazmat"))]
use no_hazmat::Internals;

/// Bytes of the longest element, seed or salt.
pub(crate) const MAX_BLOCK: usize = 32;
/// Bytes of the longest `mu`.
pub(crate) const MAX_HASH: usize = 64;

pub(crate) mod sealed {
    use super::Error;

    /// The operations for one parameter set, on byte strings whose lengths the caller has
    /// checked.
    pub trait Sealed {
        /// Bytes of an element, `n / 8`: `pt`, `iv`, `ct`, seeds, salt and randomness.
        const BLOCK: usize;

        /// `out` is `ct`. False if an S-box input is zero; then `out` is not written.
        fn evaluate(out: &mut [u8], pt: &[u8], iv: &[u8]) -> bool;
        /// `out` has `2 BLOCK` bytes.
        fn mu(out: &mut [u8], vk: &[u8], ctx: &[u8], msg: &[&[u8]]);
        fn sign_mu(sig: &mut [u8], sk: &[u8], rnd: &[u8], mu: &[u8]);
        fn verify_mu(vk: &[u8], mu: &[u8], sig: &[u8]) -> Result<(), Error>;
    }
}

/// An AIMer parameter set. Sealed: implemented only by [`Aimer128f`], [`Aimer128s`],
/// [`Aimer192f`], [`Aimer192s`], [`Aimer256f`] and [`Aimer256s`].
pub trait ParameterSet:
    sealed::Sealed + Internals + Copy + Clone + Debug + Default + Eq + Ord + Send + Sync + 'static
{
    /// Verification key size.
    type VkSize: ArraySize;
    /// Signing key size.
    type SkSize: ArraySize;
    /// Signature as a byte array.
    type SigBytes: AsRef<[u8]>
        + AsMut<[u8]>
        + Clone
        + Debug
        + Eq
        + Send
        + Sync
        + 'static
        + for<'a> TryFrom<&'a [u8]>;

    /// Name, as in the KAT folders of the reference code (`aimer-128f` etc.).
    const NAME: &'static str;
    /// Security parameter and field size in bits. C: `SECURITY_BITS`.
    const SECURITY_BITS: usize;
    /// Number of repetitions `tau`. C: `AIMER_T`.
    const T: usize;
    /// Number of parties. C: `AIMER_N`.
    const N: usize;
    /// Verification key bytes. C: `AIMER_PK_BYTES`.
    const VK_BYTES: usize;
    /// Signing key bytes. C: `AIMER_SK_BYTES`.
    const SK_BYTES: usize;
    /// Signature bytes. C: `AIMER_SIG_BYTES`.
    const SIG_BYTES: usize;
    /// An all-zero signature buffer.
    #[doc(hidden)]
    const ZERO_SIG: Self::SigBytes;
}

/// Calls `$then!` for every parameter set.
///
/// `w` words and `bits` per element, `l` input S-boxes, `l1 = l + 1`, `l2 = 2 l`, `l_2 = l + 2`,
/// `t` repetitions, `n` parties, bytes of an element (`block`) and of a hash (`hash`), prefix of
/// `H0`, S-box exponents, and the sizes of the verification key, signing key and signature.
macro_rules! for_each_parameter_set {
    ($then:ident) => {
        $then!(
            /// AIMer-128f: NIST level 1, faster. C: `aimer-128f`.
            Aimer128f, "aimer-128f",
            w: 2, bits: 128, l: 2, l1: 3, l2: 4, l_2: 4, t: 33, n: 16, log_n: 4,
            block: 16, hash: 32, prefix: 0x00, exponents: [3, 7, 11],
            vk: 32 U32, sk: 48 U48, sig: 6944
        );
        $then!(
            /// AIMer-128s: NIST level 1, shorter signatures. C: `aimer-128s`.
            Aimer128s, "aimer-128s",
            w: 2, bits: 128, l: 2, l1: 3, l2: 4, l_2: 4, t: 17, n: 256, log_n: 8,
            block: 16, hash: 32, prefix: 0x10, exponents: [3, 7, 11],
            vk: 32 U32, sk: 48 U48, sig: 4704
        );
        $then!(
            /// AIMer-192f: NIST level 3, faster. C: `aimer-192f`.
            Aimer192f, "aimer-192f",
            w: 3, bits: 192, l: 2, l1: 3, l2: 4, l_2: 4, t: 49, n: 16, log_n: 4,
            block: 24, hash: 48, prefix: 0x20, exponents: [11, 23, 47],
            vk: 48 U48, sk: 72 U72, sig: 15408
        );
        $then!(
            /// AIMer-192s: NIST level 3, shorter signatures. C: `aimer-192s`.
            Aimer192s, "aimer-192s",
            w: 3, bits: 192, l: 2, l1: 3, l2: 4, l_2: 4, t: 25, n: 256, log_n: 8,
            block: 24, hash: 48, prefix: 0x30, exponents: [11, 23, 47],
            vk: 48 U48, sk: 72 U72, sig: 10320
        );
        $then!(
            /// AIMer-256f: NIST level 5, faster. C: `aimer-256f`.
            Aimer256f, "aimer-256f",
            w: 4, bits: 256, l: 3, l1: 4, l2: 6, l_2: 5, t: 65, n: 16, log_n: 4,
            block: 32, hash: 64, prefix: 0x40, exponents: [3, 7, 11, 19],
            vk: 64 U64, sk: 96 U96, sig: 31360
        );
        $then!(
            /// AIMer-256s: NIST level 5, shorter signatures. C: `aimer-256s`.
            Aimer256s, "aimer-256s",
            w: 4, bits: 256, l: 3, l1: 4, l2: 6, l_2: 5, t: 33, n: 256, log_n: 8,
            block: 32, hash: 64, prefix: 0x50, exponents: [3, 7, 11, 19],
            vk: 64 U64, sk: 96 U96, sig: 20224
        );
    };
}
#[cfg(feature = "hazmat")]
pub(crate) use for_each_parameter_set;

macro_rules! params {
    (
        $(#[$doc:meta])* $name:ident, $str:literal,
        w: $w:literal, bits: $bits:literal, l: $l:literal, l1: $l1:literal, l2: $l2:literal,
        l_2: $l_2:literal, t: $t:literal, n: $n:literal, log_n: $log_n:literal,
        block: $block:literal, hash: $hash:literal, prefix: $prefix:literal,
        exponents: $e:expr,
        vk: $vk:literal $vkt:ty, sk: $sk:literal $skt:ty, sig: $sig:literal
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name;

        const _: () = assert!(
            $bits == 64 * $w
                && $l1 == $l + 1
                && $l2 == 2 * $l
                && $l_2 == $l + 2
                && 1 << $log_n == $n
                && $block == 8 * $w
                && $hash == 2 * $block
                && $vk == 2 * $block
                && $sk == 3 * $block
                && $sig == sign::signature_len($w, $l, $t, $n)
        );

        impl sealed::Sealed for $name {
            const BLOCK: usize = $block;

            fn evaluate(out: &mut [u8], pt: &[u8], iv: &[u8]) -> bool {
                let pt = Zeroizing::new(gf::from_bytes(pt));
                match aim3::evaluate::<$w, $bits, $l, $l1>(&pt, iv, &$e) {
                    Some(ct) => {
                        gf::to_bytes(out, &ct);
                        true
                    }
                    None => false,
                }
            }

            fn mu(out: &mut [u8], vk: &[u8], ctx: &[u8], msg: &[&[u8]]) {
                hash::mu::<$w>(out, $prefix, vk, ctx, msg);
            }

            fn sign_mu(sig: &mut [u8], sk: &[u8], rnd: &[u8], mu: &[u8]) {
                sign::sign_mu::<$w, $bits, $l, $l1, $l2, $t, $n>(sig, sk, rnd, mu, &$e);
            }

            fn verify_mu(vk: &[u8], mu: &[u8], sig: &[u8]) -> Result<(), Error> {
                sign::verify_mu::<$w, $bits, $l, $l1, $l2, $t, $n>(vk, mu, sig, &$e)
            }
        }

        impl ParameterSet for $name {
            type VkSize = $vkt;
            type SkSize = $skt;
            type SigBytes = [u8; $sig];
            const NAME: &'static str = $str;
            const SECURITY_BITS: usize = $bits;
            const T: usize = $t;
            const N: usize = $n;
            const VK_BYTES: usize = $vk;
            const SK_BYTES: usize = $sk;
            const SIG_BYTES: usize = $sig;
            const ZERO_SIG: [u8; $sig] = [0; $sig];
        }
    };
}
for_each_parameter_set!(params);
