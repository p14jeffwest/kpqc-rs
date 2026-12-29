//! Public API: keys, signatures and the `signature` traits (2-conversion-design section 2,
//! ADR-0022, ADR-0025).

use crate::params::{
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, MAX_BLOCK, MAX_HASH,
    ParameterSet,
};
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
pub(crate) const MAX_CONTEXT: usize = 255;

/// A key has a wrong length, or the parts of a signing key do not belong together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid AIMer key")
    }
}

impl core::error::Error for InvalidKey {}

fn check_context(ctx: &[u8]) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT {
        Err(Error::new())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------------------

/// A signature: a byte string of fixed length, 4,704 to 31,360 bytes.
///
/// `TryFrom<&[u8]>` checks the length. Every byte string of that length is well-formed. The
/// type is not `Copy` because of its size.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature<P: ParameterSet> {
    bytes: P::SigBytes,
}

impl<P: ParameterSet> Signature<P> {
    /// The signature as a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> P::SigBytes {
        self.bytes.clone()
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

/// Shows the parameter set and the length, not the bytes.
impl<P: ParameterSet> fmt::Debug for Signature<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("params", &P::NAME)
            .field("len", &P::SIG_BYTES)
            .finish_non_exhaustive()
    }
}

// `hybrid-array` does not have the signature sizes, so the representation is a plain array, and
// these impls cannot be generic over the parameter set.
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
signature_encoding!(
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s
);

// ---------------------------------------------------------------------------------------
// Verification key
// ---------------------------------------------------------------------------------------

/// Verification key `iv || ct`. Every byte string of the right length is well-formed.
#[derive(Clone)]
pub struct VerifyingKey<P: ParameterSet> {
    bytes: Array<u8, P::VkSize>,
}

impl<P: ParameterSet> VerifyingKey<P> {
    /// Loads a verification key. Never fails.
    #[must_use]
    pub fn from_bytes(bytes: &Array<u8, P::VkSize>) -> Self {
        Self {
            bytes: bytes.clone(),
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
        let mut mu = [0; MAX_HASH];
        let mu = &mut mu[..2 * P::BLOCK];
        P::mu(mu, &self.bytes, ctx, msg);
        P::verify_mu(&self.bytes, mu, sig.as_bytes())
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for VerifyingKey<P> {
    type Error = InvalidKey;

    /// Checks the length only.
    fn try_from(bytes: &[u8]) -> Result<Self, InvalidKey> {
        bytes
            .try_into()
            .map(Self::from_bytes)
            .map_err(|_| InvalidKey)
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
// Signing key
// ---------------------------------------------------------------------------------------

/// Signing key in the C and KAT format `pt || iv || ct`. Zeroized on drop; `Debug` shows no
/// secret.
///
/// AIMer has no key generation seed: only `pt` is secret, and `iv || ct` is the verification
/// key.
///
/// # Signing
///
/// - [`RandomizedSigner`] and [`Self::try_sign_with_context_rng`] draw `SECURITY_BITS / 8` bytes
///   of randomness from the RNG with one call. This is the default of the C code, and
///   recommended.
/// - [`Signer`] and [`Self::sign_with_context`] are **deterministic**: the randomness is all
///   zero, as in the specification and in the C code without `RANDOMIZED_SIGNING`.
///
/// The traits use the empty context string.
///
/// # Stability of the RNG use
///
/// [`Self::generate`] draws `pt` and then `iv`, `SECURITY_BITS / 8` bytes each, with one call
/// for each, and draws both again if the input of an S-box is zero (probability about
/// `4 / 2^SECURITY_BITS` or less). Together with the one call of randomized signing, this is
/// exactly what the C code does, and part of the semver contract: a NIST CTR_DRBG passed as the
/// RNG reproduces the official known-answer tests.
#[derive(Clone)]
pub struct SigningKey<P: ParameterSet> {
    bytes: Array<u8, P::SkSize>,
}

impl<P: ParameterSet> SigningKey<P> {
    /// Makes a new key.
    #[must_use]
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        match Self::try_generate(rng) {
            Ok(key) => key,
            Err(e) => match e {},
        }
    }

    /// [`Self::generate`] for an RNG that can fail, such as the system RNG.
    ///
    /// # Errors
    /// The error of `rng`.
    pub fn try_generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        // wiped on drop, on an error of `rng`, too
        let mut key = Self {
            bytes: Array::default(),
        };
        loop {
            let (pt, vk) = key.bytes.split_at_mut(P::BLOCK);
            let (iv, ct) = vk.split_at_mut(P::BLOCK);
            rng.try_fill_bytes(pt)?;
            rng.try_fill_bytes(iv)?;
            // a rejected `pt` is overwritten by the next one
            if P::evaluate(ct, pt, iv) {
                return Ok(key);
            }
        }
    }

    /// Loads a signing key in the C and KAT format.
    ///
    /// The C code trusts the signing key: with parts that do not belong together it reports
    /// success and gives signatures that do not verify. This function computes `ct` again and
    /// compares it, which takes a few percent of the time of one signature at most.
    ///
    /// # Errors
    /// [`InvalidKey`] if `ct` is wrong, or if `pt` and `iv` are a pair that key generation
    /// rejects.
    pub fn from_bytes(bytes: &Array<u8, P::SkSize>) -> Result<Self, InvalidKey> {
        let (pt, vk) = bytes.split_at(P::BLOCK);
        let (iv, ct) = vk.split_at(P::BLOCK);
        let mut again = Zeroizing::new([0; MAX_BLOCK]);
        let again = &mut again[..P::BLOCK];
        if P::evaluate(again, pt, iv) && again.ct_eq(ct).to_bool() {
            Ok(Self {
                bytes: bytes.clone(),
            })
        } else {
            Err(InvalidKey)
        }
    }

    /// Encodes the key in the C and KAT format. The bytes are zeroized on drop.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Array<u8, P::SkSize>> {
        Zeroizing::new(self.bytes.clone())
    }

    /// Signs `msg` with the context string `ctx`, deterministically.
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes.
    #[inline(always)]
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error> {
        self.sign_parts(ctx, &[msg], &[0; MAX_BLOCK])
    }

    /// Signs `msg` with the context string `ctx` and `SECURITY_BITS / 8` bytes of randomness,
    /// which are drawn with one call of `rng`.
    ///
    /// # Errors
    /// [`Error`] if `ctx` is longer than 255 bytes (then nothing is drawn) or `rng` fails.
    #[inline(always)]
    pub fn try_sign_with_context_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[u8],
    ) -> Result<Signature<P>, Error> {
        self.sign_parts_rng(rng, ctx, &[msg])
    }

    // A signature has up to 31 KB, and every function that returns one by value can add a copy
    // to the stack. So the functions that return it are thin and always inlined, build it in the
    // place of the result, and leave the work to `sign_to`. The traits' own versions of the
    // infallible methods would add one more copy.

    #[inline(always)]
    fn sign_parts_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[&[u8]],
    ) -> Result<Signature<P>, Error> {
        let mut rnd = Zeroizing::new([0; MAX_BLOCK]);
        check_context(ctx)?;
        Self::draw(rng, &mut rnd).map_err(|_| Error::new())?;
        self.sign_parts(ctx, msg, &rnd)
    }

    #[inline(always)]
    fn sign_parts(
        &self,
        ctx: &[u8],
        msg: &[&[u8]],
        rnd: &[u8; MAX_BLOCK],
    ) -> Result<Signature<P>, Error> {
        check_context(ctx)?;
        let mut result = Ok(Signature { bytes: P::ZERO_SIG });
        if let Ok(sig) = &mut result {
            self.sign_to(sig, ctx, msg, rnd);
        }
        result
    }

    /// Empty context, which is never too long.
    #[inline(always)]
    fn sign_plain(&self, msg: &[&[u8]], rnd: &[u8; MAX_BLOCK]) -> Signature<P> {
        let mut sig = Signature { bytes: P::ZERO_SIG };
        self.sign_to(&mut sig, &[], msg, rnd);
        sig
    }

    #[inline(always)]
    fn sign_plain_rng<R: CryptoRng + ?Sized>(&self, rng: &mut R, msg: &[&[u8]]) -> Signature<P> {
        let mut rnd = Zeroizing::new([0; MAX_BLOCK]);
        match Self::draw(rng, &mut rnd) {
            Ok(()) => self.sign_plain(msg, &rnd),
            Err(e) => match e {},
        }
    }

    /// The randomness of one signature, with one call of `rng`.
    fn draw<R: TryCryptoRng + ?Sized>(
        rng: &mut R,
        rnd: &mut [u8; MAX_BLOCK],
    ) -> Result<(), R::Error> {
        rng.try_fill_bytes(&mut rnd[..P::BLOCK])
    }

    #[inline(never)]
    fn sign_to(&self, sig: &mut Signature<P>, ctx: &[u8], msg: &[&[u8]], rnd: &[u8; MAX_BLOCK]) {
        let mut mu = [0; MAX_HASH];
        let mu = &mut mu[..2 * P::BLOCK];
        P::mu(mu, &self.bytes[P::BLOCK..], ctx, msg);
        let sig = AsMut::<[u8]>::as_mut(&mut sig.bytes);
        P::sign_mu(sig, &self.bytes, &rnd[..P::BLOCK], mu);
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for SigningKey<P> {
    type Error = InvalidKey;

    /// See [`SigningKey::from_bytes`]. A wrong length is an error, too.
    fn try_from(bytes: &[u8]) -> Result<Self, InvalidKey> {
        Self::from_bytes(bytes.try_into().map_err(|_| InvalidKey)?)
    }
}

impl<P: ParameterSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
impl<P: ParameterSet> ZeroizeOnDrop for SigningKey<P> {}

/// Constant-time comparison.
impl<P: ParameterSet> PartialEq for SigningKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).to_bool()
    }
}
impl<P: ParameterSet> Eq for SigningKey<P> {}

impl<P: ParameterSet> fmt::Debug for SigningKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("params", &P::NAME)
            .finish_non_exhaustive()
    }
}

impl<P: ParameterSet> Keypair for SigningKey<P> {
    type VerifyingKey = VerifyingKey<P>;

    fn verifying_key(&self) -> VerifyingKey<P> {
        let mut bytes = Array::default();
        bytes.copy_from_slice(&self.bytes[P::BLOCK..]);
        VerifyingKey { bytes }
    }
}

/// Deterministic, empty context.
impl<P: ParameterSet> Signer<Signature<P>> for SigningKey<P> {
    #[inline(always)]
    fn sign(&self, msg: &[u8]) -> Signature<P> {
        self.sign_plain(&[msg], &[0; MAX_BLOCK])
    }

    #[inline(always)]
    fn try_sign(&self, msg: &[u8]) -> Result<Signature<P>, Error> {
        self.sign_parts(&[], &[msg], &[0; MAX_BLOCK])
    }
}

/// Deterministic, empty context. The parts are the message in order.
impl<P: ParameterSet> MultipartSigner<Signature<P>> for SigningKey<P> {
    #[inline(always)]
    fn multipart_sign(&self, msg: &[&[u8]]) -> Signature<P> {
        self.sign_plain(msg, &[0; MAX_BLOCK])
    }

    #[inline(always)]
    fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature<P>, Error> {
        self.sign_parts(&[], msg, &[0; MAX_BLOCK])
    }
}

/// Empty context. Draws `SECURITY_BITS / 8` bytes with one call of the RNG.
impl<P: ParameterSet> RandomizedSigner<Signature<P>> for SigningKey<P> {
    #[inline(always)]
    fn sign_with_rng<R: CryptoRng + ?Sized>(&self, rng: &mut R, msg: &[u8]) -> Signature<P> {
        self.sign_plain_rng(rng, &[msg])
    }

    #[inline(always)]
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature<P>, Error> {
        self.sign_parts_rng(rng, &[], &[msg])
    }
}

/// Empty context. Draws `SECURITY_BITS / 8` bytes with one call of the RNG.
impl<P: ParameterSet> RandomizedMultipartSigner<Signature<P>> for SigningKey<P> {
    #[inline(always)]
    fn multipart_sign_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Signature<P> {
        self.sign_plain_rng(rng, msg)
    }

    #[inline(always)]
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Result<Signature<P>, Error> {
        self.sign_parts_rng(rng, &[], msg)
    }
}
