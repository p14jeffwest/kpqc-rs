//! Public API: keys, signatures and the `signature` traits (2-conversion-design section 2,
//! ADR-0022).

use crate::hash::mu;
use crate::pack::vk_in_range;
use crate::params::{Haetae2, Haetae3, Haetae5, ParameterSet, SEED_BYTES};
use crate::sign::{check_sk, keypair_internal, sign_mu, verify_mu};
use core::fmt;
use ctutils::CtEq;
use hybrid_array::Array;
use rand_core::{CryptoRng, TryCryptoRng};
use signature::{
    Error, Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner,
    RandomizedSigner, SignatureEncoding, Signer, Verifier,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Longest context string, in bytes.
const MAX_CONTEXT: usize = 255;

/// A verification or signing key has a wrong length, holds a value that key generation never
/// outputs, or its parts do not belong together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HAETAE key")
    }
}

impl core::error::Error for InvalidKey {}

// ---------------------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------------------

/// A signature: a byte string of fixed length.
///
/// `TryFrom<&[u8]>` checks the length only. Whether the bytes are a well-formed signature is
/// checked by the verification, as in C.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature<P: ParameterSet> {
    bytes: P::SigBytes,
}

impl<P: ParameterSet> Signature<P> {
    /// The signature as a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> P::SigBytes {
        self.bytes
    }

    /// The signature as a slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<P: ParameterSet> AsRef<[u8]> for Signature<P> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for Signature<P> {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        P::SigBytes::try_from(bytes)
            .map(|bytes| Self { bytes })
            .map_err(|_| Error::new())
    }
}

impl<P: ParameterSet> fmt::Debug for Signature<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("params", &P::NAME)
            .field("bytes", &self.as_bytes())
            .finish()
    }
}

// `hybrid-array` has no array sizes 1474, 2349 and 2948, so the representation is a plain
// array, and these impls cannot be generic over the parameter set.
macro_rules! signature_encoding {
    ($($p:ty),*) => {$(
        impl From<Signature<$p>> for <$p as ParameterSet>::SigBytes {
            fn from(sig: Signature<$p>) -> Self {
                sig.bytes
            }
        }

        impl SignatureEncoding for Signature<$p> {
            type Repr = <$p as ParameterSet>::SigBytes;
        }
    )*};
}
signature_encoding!(Haetae2, Haetae3, Haetae5);

// ---------------------------------------------------------------------------------------
// Verification key
// ---------------------------------------------------------------------------------------

/// Verification key. Holds only coefficients that key generation can output, so a verification
/// never fails because of a malformed key.
#[derive(Clone)]
pub struct VerifyingKey<P: ParameterSet> {
    bytes: Array<u8, P::VkSize>,
}

impl<P: ParameterSet> VerifyingKey<P> {
    /// Loads a verification key.
    ///
    /// # Errors
    /// [`InvalidKey`] if a coefficient is larger than key generation outputs (specification
    /// 261204, Figure 15). C makes the same check in every verification.
    pub fn from_bytes(bytes: &Array<u8, P::VkSize>) -> Result<Self, InvalidKey> {
        if vk_in_range::<P>(bytes) {
            Ok(Self {
                bytes: bytes.clone(),
            })
        } else {
            Err(InvalidKey)
        }
    }

    /// Encodes the verification key.
    #[must_use]
    pub fn to_bytes(&self) -> Array<u8, P::VkSize> {
        self.bytes.clone()
    }

    /// The encoded verification key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a signature of `msg` with the context string `ctx`.
    ///
    /// # Errors
    /// [`Error`] if the signature is not valid or `ctx` is longer than 255 bytes.
    pub fn verify_with_context(
        &self,
        ctx: &[u8],
        msg: &[u8],
        sig: &Signature<P>,
    ) -> Result<(), Error> {
        self.verify_parts(ctx, &[msg], sig)
    }

    fn verify_parts(&self, ctx: &[u8], msg: &[&[u8]], sig: &Signature<P>) -> Result<(), Error> {
        check_context(ctx)?;
        verify_mu::<P>(&self.bytes, &mu(&self.bytes, ctx, msg), sig.as_bytes())
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for VerifyingKey<P> {
    type Error = InvalidKey;

    /// See [`VerifyingKey::from_bytes`]. A wrong length is an error, too.
    fn try_from(bytes: &[u8]) -> Result<Self, InvalidKey> {
        Self::from_bytes(bytes.try_into().map_err(|_| InvalidKey)?)
    }
}

impl<P: ParameterSet> AsRef<[u8]> for VerifyingKey<P> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

// Not derived: the derive would add bounds on `P::VkSize`.
impl<P: ParameterSet> PartialEq for VerifyingKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl<P: ParameterSet> Eq for VerifyingKey<P> {}

impl<P: ParameterSet> fmt::Debug for VerifyingKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("params", &P::NAME)
            .field("bytes", &self.as_bytes())
            .finish()
    }
}

/// Empty context.
impl<P: ParameterSet> Verifier<Signature<P>> for VerifyingKey<P> {
    fn verify(&self, msg: &[u8], sig: &Signature<P>) -> Result<(), Error> {
        self.verify_parts(&[], &[msg], sig)
    }
}

/// Empty context. The parts are the message in order.
impl<P: ParameterSet> MultipartVerifier<Signature<P>> for VerifyingKey<P> {
    fn multipart_verify(&self, msg: &[&[u8]], sig: &Signature<P>) -> Result<(), Error> {
        self.verify_parts(&[], msg, sig)
    }
}

// ---------------------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------------------

fn check_context(ctx: &[u8]) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT {
        Err(Error::new())
    } else {
        Ok(())
    }
}

/// Signing key in the C and KAT format `vk || s0 || s1 || K`. Zeroized on drop; `Debug` shows
/// no secret.
///
/// Use [`SigningKey`] unless a key in this format is given: it is much smaller, and nothing in
/// it can be inconsistent.
#[derive(Clone)]
pub struct ExpandedSigningKey<P: ParameterSet> {
    bytes: Array<u8, P::SkSize>,
}

impl<P: ParameterSet> ExpandedSigningKey<P> {
    /// Loads a signing key in the C and KAT format.
    ///
    /// The C code trusts the signing key. This function checks that the coefficients of the
    /// verification key and of `s0` and `s1` are in range, and computes the verification key
    /// again from `s0`, `s1` and the matrix seed.
    ///
    /// **The last 32 bytes, the seed `K` for the randomness of signing, cannot be checked**:
    /// nothing else in the key depends on them. A key with a changed `K` is accepted. Its
    /// signatures are valid, but deterministic ones differ from those of the original key.
    ///
    /// # Errors
    /// [`InvalidKey`] if one of the checks fails.
    pub fn from_expanded_bytes(bytes: &Array<u8, P::SkSize>) -> Result<Self, InvalidKey> {
        if check_sk::<P>(bytes) {
            Ok(Self {
                bytes: bytes.clone(),
            })
        } else {
            Err(InvalidKey)
        }
    }

    /// Encodes the key in the C and KAT format. The bytes are zeroized on drop.
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<Array<u8, P::SkSize>> {
        Zeroizing::new(self.bytes.clone())
    }

    /// Signs `msg` with the context string `ctx`, deterministically (see [`SigningKey`]).
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes.
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error> {
        self.sign_parts(ctx, &[msg], &[0; SEED_BYTES])
    }

    /// Signs `msg` with the context string `ctx` and 32 bytes of randomness, which are drawn
    /// with one call of `rng`.
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes (then nothing is drawn) or `rng` fails.
    pub fn try_sign_with_context_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[u8],
    ) -> Result<Signature<P>, Error> {
        self.sign_parts_rng(rng, ctx, &[msg])
    }

    fn sign_parts_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[&[u8]],
    ) -> Result<Signature<P>, Error> {
        check_context(ctx)?;
        let mut rnd = Zeroizing::new([0u8; SEED_BYTES]);
        rng.try_fill_bytes(&mut rnd[..]).map_err(|_| Error::new())?;
        self.sign_parts(ctx, msg, &rnd)
    }

    fn sign_parts(
        &self,
        ctx: &[u8],
        msg: &[&[u8]],
        rnd: &[u8; SEED_BYTES],
    ) -> Result<Signature<P>, Error> {
        check_context(ctx)?;
        let mu = mu(&self.bytes[..P::VK_BYTES], ctx, msg);
        let mut sig = Signature { bytes: P::ZERO_SIG };
        sign_mu::<P>(AsMut::<[u8]>::as_mut(&mut sig.bytes), &self.bytes, &mu, rnd)?;
        Ok(sig)
    }
}

impl<P: ParameterSet> Drop for ExpandedSigningKey<P> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Signing key, made from a 32-byte seed. Zeroized on drop; `Debug` shows no secret.
///
/// # Signing
///
/// - [`Signer`] and [`Self::sign_with_context`] are **deterministic**: the randomness `rnd` of
///   the scheme is 32 zero bytes, as in the KS standard draft and in the C reference code. The
///   figures of the specification 261204 derive it from `K` and `mu` alone instead; that
///   variant is not implemented.
/// - [`RandomizedSigner`] and [`Self::try_sign_with_context_rng`] draw the 32 bytes `rnd` from
///   the RNG with one call.
///
/// The traits use the empty context string.
///
/// # Stability of the RNG use
///
/// [`Self::generate`] and randomized signing each draw 32 bytes with one call, exactly as the C
/// code does. This is part of the semver contract: a NIST CTR_DRBG passed as the RNG
/// reproduces the official known-answer tests.
#[derive(Clone)]
pub struct SigningKey<P: ParameterSet> {
    seed: [u8; SEED_BYTES],
    expanded: ExpandedSigningKey<P>,
}

impl<P: ParameterSet> SigningKey<P> {
    /// Makes the key from its seed. Never fails: rejected candidates are replaced inside
    /// (C: `crypto_sign_keypair_internal`).
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let mut key = Self {
            seed: *seed,
            expanded: ExpandedSigningKey {
                bytes: Array::default(),
            },
        };
        keypair_internal::<P>(&mut key.expanded.bytes, seed);
        key
    }

    /// Makes a new key from 32 random bytes, drawn with one call of `rng`.
    #[must_use]
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// [`Self::generate`] for an RNG that can fail, such as the system RNG.
    ///
    /// # Errors
    /// The error of `rng`.
    pub fn try_generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        rng.try_fill_bytes(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// The seed. The caller has to protect and erase the bytes.
    #[must_use]
    pub fn to_seed(&self) -> [u8; SEED_BYTES] {
        self.seed
    }

    /// The key in the C and KAT format.
    #[must_use]
    pub fn to_expanded(&self) -> ExpandedSigningKey<P> {
        self.expanded.clone()
    }

    /// Signs `msg` with the context string `ctx`, deterministically.
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes.
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error> {
        self.expanded.sign_with_context(ctx, msg)
    }

    /// Signs `msg` with the context string `ctx` and 32 bytes of randomness, which are drawn
    /// with one call of `rng`.
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes (then nothing is drawn) or `rng` fails.
    pub fn try_sign_with_context_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[u8],
    ) -> Result<Signature<P>, Error> {
        self.expanded.try_sign_with_context_rng(rng, ctx, msg)
    }
}

impl<P: ParameterSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl<P: ParameterSet> AsRef<ExpandedSigningKey<P>> for ExpandedSigningKey<P> {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<P: ParameterSet> AsRef<ExpandedSigningKey<P>> for SigningKey<P> {
    fn as_ref(&self) -> &ExpandedSigningKey<P> {
        &self.expanded
    }
}

macro_rules! signing_key_traits {
    ($($key:ident),*) => {$(
        impl<P: ParameterSet> ZeroizeOnDrop for $key<P> {}

        /// Constant-time comparison.
        impl<P: ParameterSet> PartialEq for $key<P> {
            fn eq(&self, other: &Self) -> bool {
                let (a, b): (&ExpandedSigningKey<P>, &ExpandedSigningKey<P>) =
                    (self.as_ref(), other.as_ref());
                a.bytes.ct_eq(&b.bytes).to_bool()
            }
        }
        impl<P: ParameterSet> Eq for $key<P> {}

        impl<P: ParameterSet> fmt::Debug for $key<P> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($key)).field("params", &P::NAME).finish_non_exhaustive()
            }
        }

        impl<P: ParameterSet> Keypair for $key<P> {
            type VerifyingKey = VerifyingKey<P>;

            fn verifying_key(&self) -> VerifyingKey<P> {
                let sk: &ExpandedSigningKey<P> = self.as_ref();
                let mut bytes = Array::default();
                bytes.copy_from_slice(&sk.bytes[..P::VK_BYTES]);
                VerifyingKey { bytes }
            }
        }

        /// Deterministic, empty context.
        impl<P: ParameterSet> Signer<Signature<P>> for $key<P> {
            fn try_sign(&self, msg: &[u8]) -> Result<Signature<P>, Error> {
                self.try_multipart_sign(&[msg])
            }
        }

        /// Deterministic, empty context. The parts are the message in order.
        impl<P: ParameterSet> MultipartSigner<Signature<P>> for $key<P> {
            fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature<P>, Error> {
                let sk: &ExpandedSigningKey<P> = self.as_ref();
                sk.sign_parts(&[], msg, &[0; SEED_BYTES])
            }
        }

        /// Empty context. Draws 32 bytes with one call of the RNG.
        impl<P: ParameterSet> RandomizedSigner<Signature<P>> for $key<P> {
            fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
                &self,
                rng: &mut R,
                msg: &[u8],
            ) -> Result<Signature<P>, Error> {
                self.try_multipart_sign_with_rng(rng, &[msg])
            }
        }

        /// Empty context. Draws 32 bytes with one call of the RNG.
        impl<P: ParameterSet> RandomizedMultipartSigner<Signature<P>> for $key<P> {
            fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
                &self,
                rng: &mut R,
                msg: &[&[u8]],
            ) -> Result<Signature<P>, Error> {
                let sk: &ExpandedSigningKey<P> = self.as_ref();
                sk.sign_parts_rng(rng, &[], msg)
            }
        }
    )*};
}
signing_key_traits!(ExpandedSigningKey, SigningKey);
