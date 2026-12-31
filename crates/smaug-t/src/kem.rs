//! The KEM: key types, Fujisaki-Okamoto transform with implicit rejection
//! (spec Figure 8; C: `kem.c`, `verify.c`).

use crate::hash::{hash_g, sha3_256};
use crate::pack::unpack_deck_checked;
use crate::params::{ParameterSet, SeedSize, SharedKeySize};
use crate::pke;
use core::fmt;
use ctutils::{CtAssign, CtEq};
use hybrid_array::Array;
use kem::{
    Ciphertext, Decapsulate, Decapsulator, Encapsulate, Generate, InvalidKey, Kem, KeyExport,
    KeyInit, KeySizeUser, SharedKey, TryKeyInit,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Ciphertext and shared key.
pub type CtAndKey<P> = (Array<u8, <P as ParameterSet>::CiphertextSize>, Array<u8, SharedKeySize>);

/// Encapsulation (public) key `seed_A || b`. Every byte string of the right length is
/// a valid key.
///
/// Only the bytes are stored. As in C, each encapsulation hashes the key (`H(pk)`)
/// and generates the entries of the matrix `A` one at a time from `seed_A`, so that
/// the stack stays small.
#[derive(Clone)]
pub struct EncapsulationKey<P: ParameterSet> {
    bytes: Array<u8, P::PublicKeySize>,
}

impl<P: ParameterSet> EncapsulationKey<P> {
    /// Decodes a public key. All byte strings are valid (`q` is a power of two and the
    /// packing uses every bit), so this cannot fail.
    ///
    /// C: `pack.c` `unpack_enck`.
    #[must_use]
    pub fn from_bytes(bytes: &Array<u8, P::PublicKeySize>) -> Self {
        Self { bytes: bytes.clone() }
    }

    /// Encodes the public key. C: `pack.c` `pack_enck`.
    #[must_use]
    pub fn to_bytes(&self) -> Array<u8, P::PublicKeySize> {
        self.bytes.clone()
    }

    /// Encapsulation with a fallible RNG: draws the message (`MSG_BYTES`) with one
    /// call. Returns the RNG error unchanged (C `crypto_kem_enc` returns -1).
    ///
    /// # Errors
    /// The error of `rng`.
    pub fn try_encapsulate_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<CtAndKey<P>, R::Error> {
        let mut mu = Array::<u8, P::MsgSize>::default();
        let r = rng.try_fill_bytes(&mut mu);
        let out = r.map(|()| encapsulate_internal(self, &mu));
        mu.zeroize();
        out
    }
}

impl<P: ParameterSet> PartialEq for EncapsulationKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<P: ParameterSet> Eq for EncapsulationKey<P> {}

impl<P: ParameterSet> fmt::Debug for EncapsulationKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationKey")
            .field("params", &P::NAME)
            .field("bytes", &self.bytes.as_slice())
            .finish_non_exhaustive()
    }
}

impl<P: ParameterSet> KeySizeUser for EncapsulationKey<P> {
    type KeySize = P::PublicKeySize;
}

impl<P: ParameterSet> TryKeyInit for EncapsulationKey<P> {
    fn new(key: &Array<u8, P::PublicKeySize>) -> Result<Self, InvalidKey> {
        Ok(Self::from_bytes(key))
    }
}

impl<P: ParameterSet> KeyExport for EncapsulationKey<P> {
    fn to_bytes(&self) -> Array<u8, P::PublicKeySize> {
        self.bytes.clone()
    }
}

impl<P> Encapsulate for EncapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::CiphertextSize,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    fn encapsulate_with_rng<R>(&self, rng: &mut R) -> (Ciphertext<P>, SharedKey<P>)
    where
        R: CryptoRng + ?Sized,
    {
        let mut mu = Array::<u8, P::MsgSize>::default();
        rng.fill_bytes(&mut mu);
        let out = encapsulate_internal(self, &mu);
        mu.zeroize();
        out
    }
}

// ---------------------------------------------------------------------------------------
// Expanded decapsulation key (C and KAT format)
// ---------------------------------------------------------------------------------------

/// Decapsulation key in the C and KAT format `s || d || pk`: the secret vector `s`
/// (packed, 2 bits per coefficient), the implicit rejection value `d` and the
/// encapsulation key. It holds no seed. Zeroized on drop; `Debug` shows no secret.
#[derive(Clone)]
pub struct ExpandedDecapsulationKey<P: ParameterSet> {
    /// `s` packed as in the C key (`pack_deck`).
    s: Array<u8, P::PkeSecretKeySize>,
    d: [u8; 32],
    ek: EncapsulationKey<P>,
}

impl<P: ParameterSet> ExpandedDecapsulationKey<P> {
    /// Loads a key in the C and KAT format `s || d || pk` (`P::SK_BYTES` bytes).
    ///
    /// # Errors
    /// [`InvalidKey`] if a 2-bit field of `s` is `11`: C reads it as the coefficient
    /// -2, outside {-1, 0, 1} (ADR-0008 D-1, BUG-SMAUG-005). The embedded public key is
    /// not checked against `s` (it cannot be: the key holds no hash of it).
    ///
    /// C: `pack.c` `unpack_deck` (the C KEM reads the expanded key directly).
    pub fn from_expanded_bytes(bytes: &Array<u8, P::SecretKeySize>) -> Result<Self, InvalidKey> {
        let (s_bytes, rest) = bytes.split_at(P::PKE_SK_BYTES);
        let (d_bytes, pk_bytes) = rest.split_at(32);
        let (mut s, bad) = unpack_deck_checked::<P>(s_bytes);
        s.zeroize();
        if bad != 0 {
            return Err(InvalidKey);
        }
        let pk = <&Array<u8, P::PublicKeySize>>::try_from(pk_bytes).map_err(|_| InvalidKey)?;
        // `s` and `d` are copied straight into the key: no local copy is left behind
        let mut dk = Self { s: Array::default(), d: [0; 32], ek: EncapsulationKey::from_bytes(pk) };
        dk.s.copy_from_slice(s_bytes);
        dk.d.copy_from_slice(d_bytes);
        Ok(dk)
    }

    /// Encodes the key in the C and KAT format `s || d || pk`. The result holds the
    /// secret and is zeroized when dropped.
    ///
    /// C: `kem.c` `crypto_kem_keypair_internal` (output `sk`).
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<Array<u8, P::SecretKeySize>> {
        let mut out = Zeroizing::new(Array::<u8, P::SecretKeySize>::default());
        let (s_out, rest) = out.split_at_mut(P::PKE_SK_BYTES);
        s_out.copy_from_slice(&self.s);
        let (d_out, pk_out) = rest.split_at_mut(32);
        d_out.copy_from_slice(&self.d);
        pk_out.copy_from_slice(&self.ek.bytes);
        out
    }

    /// The matching encapsulation key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }
}

impl<P: ParameterSet> Drop for ExpandedDecapsulationKey<P> {
    fn drop(&mut self) {
        self.s.zeroize();
        self.d.zeroize();
    }
}

impl<P: ParameterSet> ZeroizeOnDrop for ExpandedDecapsulationKey<P> {}

impl<P: ParameterSet> PartialEq for ExpandedDecapsulationKey<P> {
    /// Compares `s`, `d` and the public key in constant time.
    fn eq(&self, other: &Self) -> bool {
        let s = self.s.as_slice().ct_eq(other.s.as_slice());
        let d = self.d.as_slice().ct_eq(other.d.as_slice());
        let pk = self.ek.bytes.as_slice().ct_eq(other.ek.bytes.as_slice());
        (s & d & pk).to_bool()
    }
}
impl<P: ParameterSet> Eq for ExpandedDecapsulationKey<P> {}

impl<P: ParameterSet> fmt::Debug for ExpandedDecapsulationKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpandedDecapsulationKey")
            .field("params", &P::NAME)
            .field("ek", &self.ek)
            .finish_non_exhaustive()
    }
}

impl<P> Decapsulator for ExpandedDecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::CiphertextSize,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }
}

impl<P> Decapsulate for ExpandedDecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::CiphertextSize,
            SharedKeySize = SharedKeySize,
        >,
{
    fn decapsulate(&self, ct: &Ciphertext<P>) -> SharedKey<P> {
        decapsulate(self, ct)
    }
}

// ---------------------------------------------------------------------------------------
// Decapsulation key (seed)
// ---------------------------------------------------------------------------------------

/// Decapsulation (secret) key: the 64-byte seed `d || seed` and the expanded key.
/// Zeroized on drop; `Debug` shows no secret.
///
/// - [`KeyInit`] / [`KeyExport`] take and give the seed (2-conversion-design section 2).
///   Every key of this type has its seed, so [`KeyExport`] never fails.
/// - [`Generate`] draws `d` (32 bytes), then the PKE seed (32 bytes), with two RNG calls,
///   as C `crypto_kem_keypair` does. This order and these sizes are part of the semver
///   contract, so a NIST CTR_DRBG as RNG reproduces the official KAT.
/// - The C and KAT format `s || d || pk` is [`ExpandedDecapsulationKey`]: use
///   [`Self::expanded`] or [`Self::to_expanded_bytes`] to get it.
#[derive(Clone)]
pub struct DecapsulationKey<P: ParameterSet> {
    seed: Array<u8, SeedSize>,
    inner: ExpandedDecapsulationKey<P>,
}

impl<P: ParameterSet> DecapsulationKey<P> {
    /// Deterministic key generation from `d` and the PKE seed.
    ///
    /// Spec: Figure 8 (KeyGen). C: `kem.c` `crypto_kem_keypair_internal`.
    #[must_use]
    pub(crate) fn from_d_seed(d: &[u8; 32], seed: &[u8; 32]) -> Self {
        let mut dk = Self {
            seed: Array::default(),
            inner: ExpandedDecapsulationKey {
                s: Array::default(),
                d: *d,
                ek: EncapsulationKey { bytes: Array::default() },
            },
        };
        dk.seed[..32].copy_from_slice(d);
        dk.seed[32..].copy_from_slice(seed);
        pke::keypair_into::<P>(seed, &mut dk.inner.ek.bytes, &mut dk.inner.s);
        dk
    }

    /// Encodes the key in the C and KAT format `s || d || pk`. The result holds the
    /// secret and is zeroized when dropped.
    ///
    /// C: `kem.c` `crypto_kem_keypair_internal` (output `sk`).
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<Array<u8, P::SecretKeySize>> {
        self.inner.to_expanded_bytes()
    }

    /// The key in the C and KAT format, without the seed.
    #[must_use]
    pub fn expanded(&self) -> &ExpandedDecapsulationKey<P> {
        &self.inner
    }

    /// The matching encapsulation key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.inner.ek
    }
}

impl<P: ParameterSet> Drop for DecapsulationKey<P> {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl<P: ParameterSet> ZeroizeOnDrop for DecapsulationKey<P> {}

impl<P: ParameterSet> PartialEq for DecapsulationKey<P> {
    /// Compares the seeds and the expanded keys in constant time.
    fn eq(&self, other: &Self) -> bool {
        let seed = self.seed.as_slice().ct_eq(other.seed.as_slice());
        let s = self.inner.s.as_slice().ct_eq(other.inner.s.as_slice());
        let d = self.inner.d.as_slice().ct_eq(other.inner.d.as_slice());
        let pk = self.inner.ek.bytes.as_slice().ct_eq(other.inner.ek.bytes.as_slice());
        (seed & s & d & pk).to_bool()
    }
}
impl<P: ParameterSet> Eq for DecapsulationKey<P> {}

impl<P: ParameterSet> fmt::Debug for DecapsulationKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("params", &P::NAME)
            .field("ek", &self.inner.ek)
            .finish_non_exhaustive()
    }
}

impl<P: ParameterSet> KeySizeUser for DecapsulationKey<P> {
    type KeySize = SeedSize;
}

/// From the 64-byte seed `d || seed`.
impl<P: ParameterSet> KeyInit for DecapsulationKey<P> {
    fn new(key: &Array<u8, SeedSize>) -> Self {
        let mut d = [0u8; 32];
        let mut seed = [0u8; 32];
        d.copy_from_slice(&key[..32]);
        seed.copy_from_slice(&key[32..]);
        let dk = Self::from_d_seed(&d, &seed);
        d.zeroize();
        seed.zeroize();
        dk
    }
}

/// The 64-byte seed `d || seed` given to [`KeyInit`] or drawn by [`Generate`].
impl<P: ParameterSet> KeyExport for DecapsulationKey<P> {
    fn to_bytes(&self) -> Array<u8, SeedSize> {
        self.seed
    }
}

/// Draws `d`, then the PKE seed, with two RNG calls of 32 bytes (C `crypto_kem_keypair`).
/// The order and the sizes are part of the semver contract (KAT reproduction).
impl<P: ParameterSet> Generate for DecapsulationKey<P> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, <R as TryRng>::Error> {
        let mut d = [0u8; 32];
        let mut seed = [0u8; 32];
        let r = rng.try_fill_bytes(&mut d).and_then(|()| rng.try_fill_bytes(&mut seed));
        let out = r.map(|()| Self::from_d_seed(&d, &seed));
        d.zeroize();
        seed.zeroize();
        out
    }
}

impl<P> Decapsulator for DecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::CiphertextSize,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.inner.ek
    }
}

impl<P> Decapsulate for DecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::CiphertextSize,
            SharedKeySize = SharedKeySize,
        >,
{
    fn decapsulate(&self, ct: &Ciphertext<P>) -> SharedKey<P> {
        decapsulate(&self.inner, ct)
    }
}

/// Deterministic encapsulation: `(seed_r || K) = G(mu, H(pk))`, `ct = Enc(pk, mu; seed_r)`.
/// TiMER hashes its 16-byte `mu` as is (spec A.3).
///
/// Spec: Figure 8 (Encap). C: `kem.c` `crypto_kem_enc_internal`.
#[must_use]
pub fn encapsulate_internal<P: ParameterSet>(
    ek: &EncapsulationKey<P>,
    mu: &Array<u8, P::MsgSize>,
) -> (Array<u8, P::CiphertextSize>, Array<u8, SharedKeySize>) {
    let mut buf = [0u8; 64];
    // C: `hash_h(pk)`, then `hash_g`
    let h = sha3_256(&ek.bytes);
    hash_g(&mut buf, mu, &h);
    let mut seed_r = [0u8; 32];
    seed_r.copy_from_slice(&buf[..32]);
    let mut ct = Array::<u8, P::CiphertextSize>::default();
    pke::encrypt_into::<P>(&mut ct, &ek.bytes, mu, &seed_r);
    let mut ss = Array::<u8, SharedKeySize>::default();
    ss.copy_from_slice(&buf[32..]);
    buf.zeroize();
    seed_r.zeroize();
    (ct, ss)
}

/// Decapsulation with implicit rejection: decrypt `mu'`, re-encrypt, and return
/// `K'` from `G(mu', H(pk))` if the ciphertexts match, else `K-bar` from `G(d, H(ct))`.
/// The comparison and the selection are constant time (`ctutils`).
///
/// Spec: Figure 8 (Decap). C: `kem.c` `crypto_kem_dec_internal`, `verify.c`
/// `verify`, `cmov`.
#[must_use]
pub fn decapsulate<P: ParameterSet>(
    dk: &ExpandedDecapsulationKey<P>,
    ct: &Array<u8, P::CiphertextSize>,
) -> Array<u8, SharedKeySize> {
    let mut mu = pke::decrypt::<P>(&dk.s, ct);
    let mut buf = [0u8; 64];
    let h = sha3_256(&dk.ek.bytes);
    hash_g(&mut buf, &mu, &h);
    let mut seed_r = [0u8; 32];
    seed_r.copy_from_slice(&buf[..32]);
    let mut ct_temp = Array::<u8, P::CiphertextSize>::default();
    pke::encrypt_into::<P>(&mut ct_temp, &dk.ek.bytes, &mu, &seed_r);
    let ok = ct.as_slice().ct_eq(ct_temp.as_slice());

    let mut hash_res = sha3_256(ct);
    let mut buf_tmp = [0u8; 64];
    hash_g(&mut buf_tmp, &dk.d, &hash_res);

    let mut k = [0u8; 32];
    k.copy_from_slice(&buf_tmp[32..]);
    let mut k_prime = [0u8; 32];
    k_prime.copy_from_slice(&buf[32..]);
    k.ct_assign(&k_prime, ok);
    let mut ss = Array::<u8, SharedKeySize>::default();
    ss.copy_from_slice(&k);

    // the decrypted message, the derived keys and the re-encryption
    mu.zeroize();
    buf.zeroize();
    buf_tmp.zeroize();
    seed_r.zeroize();
    hash_res.zeroize();
    ct_temp.zeroize();
    k.zeroize();
    k_prime.zeroize();
    ss
}
