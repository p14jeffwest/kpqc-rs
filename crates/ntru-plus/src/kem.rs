//! The KEM: key types, key generation, encapsulation and decapsulation with explicit
//! rejection (spec 2026-07-10 Algorithms 11-13; C: `kem.c`, `util.h`).
//!
//! API decisions (2-conversion-design section 2, ADR-0015):
//! - [`DecapsulationKey`] always holds its 64-byte seed `coins_f || coins_g`, so it exports
//!   it with `KeyExport` and never panics. The C and KAT format is
//!   [`ExpandedDecapsulationKey`].
//! - Decapsulation failure (spec `⊥`) is `Err(DecapsulationError)` from `TryDecapsulate`,
//!   chosen only at the very end of a constant-time computation.
//! - Canonical encodings (BUG-NTRU-001) are checked when a key is loaded and, for the
//!   ciphertext, inside decapsulation without a branch.

use crate::hash::{hash_f, hash_g, hash_h, rederive, shake256};
use crate::ct::value_barrier_u8;
use crate::ntt::{poly_basemul, poly_baseinv, poly_invntt, poly_ntt};
use crate::pack::{frombytes_unchecked, poly_tobytes};
use crate::params::{ParameterSet, SeedSize, SharedKeySize};
use crate::poly::{Poly, poly_add, poly_cbd1, poly_crepmod3, poly_sub, poly_triple};
use crate::sotp::{poly_sotp_decode, poly_sotp_encode};
use core::fmt;
use ctutils::CtEq;
use hybrid_array::Array;
use kem::{
    Ciphertext, Decapsulator, Encapsulate, Generate, InvalidKey, Kem, KeyExport, KeyInit,
    KeySizeUser, SharedKey, TryDecapsulate, TryKeyInit,
};
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Ciphertext and shared key.
pub type CtAndKey<P> = (Array<u8, <P as ParameterSet>::PolyBytes>, Array<u8, SharedKeySize>);

/// Decapsulation failed (spec 2026-07-10 Algorithm 13 returns `⊥`): the ciphertext is not a
/// canonical encoding, its SOTP decoding is not binary, or re-encryption does not match.
/// The C code returns 1 and a zero shared key in these cases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecapsulationError;

impl fmt::Display for DecapsulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NTRU+ decapsulation failed")
    }
}

impl core::error::Error for DecapsulationError {}

/// A ciphertext slice of the wrong length (`try_decapsulate_slice`).
impl From<core::array::TryFromSliceError> for DecapsulationError {
    fn from(_: core::array::TryFromSliceError) -> Self {
        Self
    }
}

/// A seed half gives a polynomial `f` or `g` that is not invertible in the NTT domain
/// (C `genf_derand`/`geng_derand` return 1). Only from the `hazmat` functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NotInvertible;

impl fmt::Display for NotInvertible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NTRU+ secret polynomial is not invertible")
    }
}

impl core::error::Error for NotInvertible {}

// ---------------------------------------------------------------------------------------
// Encapsulation key
// ---------------------------------------------------------------------------------------

/// Encapsulation (public) key `Encode_q(h)`. Holds a canonical encoding only (every
/// coefficient `< q`).
///
/// As in C, each encapsulation decodes the key again; only the bytes are stored.
#[derive(Clone)]
pub struct EncapsulationKey<P: ParameterSet> {
    bytes: Array<u8, P::PolyBytes>,
}

impl<P: ParameterSet> EncapsulationKey<P> {
    /// Loads a public key.
    ///
    /// # Errors
    /// [`InvalidKey`] if a 12-bit coefficient is `>= q` (non-canonical encoding; spec
    /// 2026-07-10 Section 6.3.1, BUG-NTRU-001). C `crypto_kem_enc` makes the same check on
    /// every call and fails; here it is done once (2-conversion-design 2.4).
    pub fn from_bytes(bytes: &Array<u8, P::PolyBytes>) -> Result<Self, InvalidKey> {
        let (_, fail) = frombytes_unchecked::<P>(bytes);
        if fail != 0 {
            return Err(InvalidKey);
        }
        Ok(Self { bytes: bytes.clone() })
    }

    /// Encodes the public key.
    #[must_use]
    pub fn to_bytes(&self) -> Array<u8, P::PolyBytes> {
        self.bytes.clone()
    }

    /// Encapsulation with a fallible RNG: draws `m` (`n/8` bytes) with one call. Returns the
    /// RNG error unchanged.
    ///
    /// # Errors
    /// The error of `rng`.
    pub fn try_encapsulate_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<CtAndKey<P>, R::Error> {
        let mut m = Array::<u8, P::MsgSize>::default();
        let r = rng.try_fill_bytes(&mut m);
        let out = r.map(|()| encapsulate_derand(self, &m));
        m.zeroize();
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
    type KeySize = P::PolyBytes;
}

impl<P: ParameterSet> TryKeyInit for EncapsulationKey<P> {
    /// See [`EncapsulationKey::from_bytes`].
    fn new(key: &Array<u8, P::PolyBytes>) -> Result<Self, InvalidKey> {
        Self::from_bytes(key)
    }
}

impl<P: ParameterSet> KeyExport for EncapsulationKey<P> {
    fn to_bytes(&self) -> Array<u8, P::PolyBytes> {
        self.bytes.clone()
    }
}

impl<P> Encapsulate for EncapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    /// Draws `m` (`n/8` bytes) with one RNG call (C `crypto_kem_enc`).
    fn encapsulate_with_rng<R>(&self, rng: &mut R) -> (Ciphertext<P>, SharedKey<P>)
    where
        R: CryptoRng + ?Sized,
    {
        let mut m = Array::<u8, P::MsgSize>::default();
        rng.fill_bytes(&mut m);
        let out = encapsulate_derand(self, &m);
        m.zeroize();
        out
    }
}

// ---------------------------------------------------------------------------------------
// Expanded decapsulation key (C and KAT format)
// ---------------------------------------------------------------------------------------

/// Decapsulation key in the C and KAT format `Encode_q(f) || Encode_q(h^-1) || F(pk)`
/// (`f` and `h^-1` in the NTT domain). Zeroized on drop; `Debug` shows no secret.
///
/// The C format does not contain the public key; [`Self::from_expanded_bytes`] recomputes
/// it as `h = (h^-1)^-1` (2-conversion-design 2.2).
#[derive(Clone)]
pub struct ExpandedDecapsulationKey<P: ParameterSet> {
    sk: Array<u8, P::ExpandedKeySize>,
    ek: EncapsulationKey<P>,
}

impl<P: ParameterSet> ExpandedDecapsulationKey<P> {
    /// Loads a key in the C and KAT format.
    ///
    /// # Errors
    /// [`InvalidKey`] if `f` or `h^-1` is not a canonical encoding, `h^-1` is not
    /// invertible, or `F(Encode_q(h))` differs from the stored `F(pk)`
    /// (2-conversion-design 2.2). These checks are on the key format and are not constant
    /// time; the inversion itself is the branch-free [`poly_baseinv`].
    pub fn from_expanded_bytes(bytes: &Array<u8, P::ExpandedKeySize>) -> Result<Self, InvalidKey> {
        let pb = P::POLY_BYTES;
        let (mut f, fail_f) = frombytes_unchecked::<P>(&bytes[..pb]);
        f.zeroize();
        let (mut hinv, fail_h) = frombytes_unchecked::<P>(&bytes[pb..2 * pb]);
        let mut h = Poly::<P>::default();
        let fail_inv = poly_baseinv::<P>(&mut h, &hinv);
        hinv.zeroize();
        if fail_f | fail_h | fail_inv != 0 {
            return Err(InvalidKey);
        }
        let pk = poly_tobytes::<P>(&h);
        let fpk = hash_f::<P>(&pk);
        if !fpk.as_slice().ct_eq(&bytes[2 * pb..]).to_bool() {
            return Err(InvalidKey);
        }
        Ok(Self { sk: bytes.clone(), ek: EncapsulationKey { bytes: pk } })
    }

    /// Encodes the key in the C and KAT format. The result holds the secret and is zeroized
    /// when dropped.
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<Array<u8, P::ExpandedKeySize>> {
        Zeroizing::new(self.sk.clone())
    }

    /// The matching encapsulation key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }
}

impl<P: ParameterSet> Drop for ExpandedDecapsulationKey<P> {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl<P: ParameterSet> ZeroizeOnDrop for ExpandedDecapsulationKey<P> {}

impl<P: ParameterSet> PartialEq for ExpandedDecapsulationKey<P> {
    /// Compares the secret key bytes in constant time (the public key follows from them).
    fn eq(&self, other: &Self) -> bool {
        self.sk.as_slice().ct_eq(other.sk.as_slice()).to_bool()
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
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.ek
    }
}

impl<P> TryDecapsulate for ExpandedDecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    type Error = DecapsulationError;

    fn try_decapsulate(&self, ct: &Ciphertext<P>) -> Result<SharedKey<P>, DecapsulationError> {
        decapsulate_result::<P>(&self.sk, ct)
    }
}

// ---------------------------------------------------------------------------------------
// Decapsulation key (seed)
// ---------------------------------------------------------------------------------------

/// Decapsulation (secret) key: the 64-byte seed `coins_f || coins_g` and the expanded key.
/// Zeroized on drop; `Debug` shows no secret.
///
/// - [`KeyInit`] / [`KeyExport`] take and give the seed. [`KeyInit`] never fails: a seed
///   half that gives a non-invertible polynomial is replaced by
///   `SHAKE256(0xFF || coins)[..32]` until the polynomial is invertible. This rule is
///   specific to this crate; it changes the result only for seeds the C code rejects
///   (2-conversion-design 2.1).
/// - [`Generate`] draws 32 bytes for `f` until `f` is invertible, then 32 bytes for `g`
///   until `g` is invertible, as C `crypto_kem_keypair` does, and keeps the two accepted
///   draws as the seed. This order and these sizes are part of the semver contract, so a
///   NIST CTR_DRBG as RNG reproduces the official KAT.
#[derive(Clone)]
pub struct DecapsulationKey<P: ParameterSet> {
    seed: Array<u8, SeedSize>,
    inner: ExpandedDecapsulationKey<P>,
}

/// `f` (or `g`) and its inverse in the NTT domain.
struct SecretPoly<P: ParameterSet> {
    a: Poly<P>,
    inv: Poly<P>,
}

impl<P: ParameterSet> Drop for SecretPoly<P> {
    fn drop(&mut self) {
        self.a.zeroize();
        self.inv.zeroize();
    }
}

/// `f = 3 * CBD1(SHAKE256(coins)) + 1` (or `g` without `+ 1`) in the NTT domain and its
/// inverse. Returns the failure bit of the inversion (public: C declassifies it).
/// C: `kem.c` `genf_derand`, `geng_derand`.
fn gen_secret<P: ParameterSet>(coins: &[u8; 32], plus_one: bool) -> (SecretPoly<P>, u32) {
    let mut buf = Array::<u8, P::BufSize>::default();
    shake256(&mut buf, coins);
    let mut s = SecretPoly::<P> { a: poly_cbd1::<P>(&buf), inv: Poly::<P>::default() };
    buf.zeroize();
    poly_triple::<P>(&mut s.a);
    if plus_one {
        s.a[0] = s.a[0].wrapping_add(1);
    }
    poly_ntt::<P>(&mut s.a);
    let fail = poly_baseinv::<P>(&mut s.inv, &s.a);
    (s, fail)
}

/// `f` and `f^-1` from `coins_f`. C: `kem.c` `genf_derand`.
///
/// # Errors
/// [`NotInvertible`] if `f` is not invertible.
pub fn genf_derand<P: ParameterSet>(coins: &[u8; 32]) -> Result<(Poly<P>, Poly<P>), NotInvertible> {
    let (s, fail) = gen_secret::<P>(coins, true);
    if fail != 0 { Err(NotInvertible) } else { Ok((s.a.clone(), s.inv.clone())) }
}

/// `g` and `g^-1` from `coins_g`. C: `kem.c` `geng_derand`.
///
/// # Errors
/// [`NotInvertible`] if `g` is not invertible.
pub fn geng_derand<P: ParameterSet>(coins: &[u8; 32]) -> Result<(Poly<P>, Poly<P>), NotInvertible> {
    let (s, fail) = gen_secret::<P>(coins, false);
    if fail != 0 { Err(NotInvertible) } else { Ok((s.a.clone(), s.inv.clone())) }
}

impl<P: ParameterSet> DecapsulationKey<P> {
    /// `h = g * f^-1`, `h^-1 = f * g^-1`, `pk = Encode_q(h)`,
    /// `sk = Encode_q(f) || Encode_q(h^-1) || F(pk)`.
    /// Spec: Algorithm 11. C: `kem.c` `crypto_kem_keypair_derand`.
    fn from_parts(seed: Array<u8, SeedSize>, f: &SecretPoly<P>, g: &SecretPoly<P>) -> Self {
        let pb = P::POLY_BYTES;
        let mut h = poly_basemul::<P>(&g.a, &f.inv);
        let mut hinv = poly_basemul::<P>(&f.a, &g.inv);
        let pk = poly_tobytes::<P>(&h);
        let mut sk = Array::<u8, P::ExpandedKeySize>::default();
        sk[..pb].copy_from_slice(&poly_tobytes::<P>(&f.a));
        sk[pb..2 * pb].copy_from_slice(&poly_tobytes::<P>(&hinv));
        sk[2 * pb..].copy_from_slice(&hash_f::<P>(&pk));
        h.zeroize();
        hinv.zeroize();
        Self { seed, inner: ExpandedDecapsulationKey { sk, ek: EncapsulationKey { bytes: pk } } }
    }

    /// Deterministic key generation from two seed halves that both give invertible
    /// polynomials. Spec: Algorithm 11. C: `genf_derand`, `geng_derand`,
    /// `crypto_kem_keypair_derand`.
    pub(crate) fn from_coins(coins_f: &[u8; 32], coins_g: &[u8; 32]) -> Result<Self, NotInvertible> {
        let (f, fail_f) = gen_secret::<P>(coins_f, true);
        if fail_f != 0 {
            return Err(NotInvertible);
        }
        let (g, fail_g) = gen_secret::<P>(coins_g, false);
        if fail_g != 0 {
            return Err(NotInvertible);
        }
        Ok(Self::from_parts(seed_of(coins_f, coins_g), &f, &g))
    }

    /// Encodes the key in the C and KAT format. The result holds the secret and is zeroized
    /// when dropped.
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<Array<u8, P::ExpandedKeySize>> {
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

fn seed_of(coins_f: &[u8; 32], coins_g: &[u8; 32]) -> Array<u8, SeedSize> {
    let mut seed = Array::<u8, SeedSize>::default();
    seed[..32].copy_from_slice(coins_f);
    seed[32..].copy_from_slice(coins_g);
    seed
}

/// Generates `f` (or `g`) from `coins`, replacing `coins` by `SHAKE256(0xFF || coins)[..32]`
/// until the polynomial is invertible (2-conversion-design 2.1). The number of rounds
/// depends only on the seed and the result of each round is public (common-design 6.1
/// rule 6 exception, as the C key generation loop).
fn gen_rederive<P: ParameterSet>(coins: &mut [u8; 32], plus_one: bool) -> SecretPoly<P> {
    loop {
        let (s, fail) = gen_secret::<P>(coins, plus_one);
        if fail == 0 {
            return s;
        }
        rederive(coins);
    }
}

/// Draws 32 bytes until the polynomial is invertible (C `crypto_kem_keypair` loop).
fn gen_draw<P: ParameterSet, R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    coins: &mut [u8; 32],
    plus_one: bool,
) -> Result<SecretPoly<P>, R::Error> {
    loop {
        rng.try_fill_bytes(coins)?;
        let (s, fail) = gen_secret::<P>(coins, plus_one);
        if fail == 0 {
            return Ok(s);
        }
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
        let s = self.seed.as_slice().ct_eq(other.seed.as_slice());
        let k = self.inner.sk.as_slice().ct_eq(other.inner.sk.as_slice());
        (s & k).to_bool()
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

/// From the 64-byte seed `coins_f || coins_g`; never fails (see [`DecapsulationKey`]).
impl<P: ParameterSet> KeyInit for DecapsulationKey<P> {
    fn new(key: &Array<u8, SeedSize>) -> Self {
        let mut cf = [0u8; 32];
        let mut cg = [0u8; 32];
        cf.copy_from_slice(&key[..32]);
        cg.copy_from_slice(&key[32..]);
        let f = gen_rederive::<P>(&mut cf, true);
        let g = gen_rederive::<P>(&mut cg, false);
        cf.zeroize();
        cg.zeroize();
        Self::from_parts(*key, &f, &g)
    }
}

/// The 64-byte seed given to [`KeyInit`] or drawn by [`Generate`].
impl<P: ParameterSet> KeyExport for DecapsulationKey<P> {
    fn to_bytes(&self) -> Array<u8, SeedSize> {
        self.seed
    }
}

/// Draws 32 bytes for `f` until `f` is invertible, then 32 bytes for `g` until `g` is
/// invertible (C `crypto_kem_keypair`). The accepted draws are the seed.
impl<P: ParameterSet> Generate for DecapsulationKey<P> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, <R as TryRng>::Error> {
        let mut cf = [0u8; 32];
        let mut cg = [0u8; 32];
        let r = gen_draw::<P, R>(rng, &mut cf, true).and_then(|f| {
            let g = gen_draw::<P, R>(rng, &mut cg, false)?;
            Ok(Self::from_parts(seed_of(&cf, &cg), &f, &g))
        });
        cf.zeroize();
        cg.zeroize();
        r
    }
}

impl<P> Decapsulator for DecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    type Kem = P;

    fn encapsulation_key(&self) -> &EncapsulationKey<P> {
        &self.inner.ek
    }
}

impl<P> TryDecapsulate for DecapsulationKey<P>
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    type Error = DecapsulationError;

    fn try_decapsulate(&self, ct: &Ciphertext<P>) -> Result<SharedKey<P>, DecapsulationError> {
        decapsulate_result::<P>(&self.inner.sk, ct)
    }
}

// ---------------------------------------------------------------------------------------
// Encapsulation and decapsulation
// ---------------------------------------------------------------------------------------

/// Deterministic encapsulation with the randomness `m` (`n/8` bytes):
/// `(K, u) = H(m || F(pk))`, `r = NTT(CBD1(u))`, `c = h * r + NTT(Encode(m, G(Encode_q(r))))`.
///
/// Spec: Algorithm 12. C: `kem.c` `crypto_kem_enc_derand` (the canonical check of `pk` is
/// done when the key is loaded, 2-conversion-design 2.4).
#[must_use]
pub fn encapsulate_derand<P: ParameterSet>(
    ek: &EncapsulationKey<P>,
    m: &Array<u8, P::MsgSize>,
) -> CtAndKey<P> {
    let n8 = P::N / 8;
    let mut msg = Array::<u8, P::HashHIn>::default();
    msg[..n8].copy_from_slice(m);
    msg[n8..].copy_from_slice(&hash_f::<P>(&ek.bytes));
    let mut buf0 = hash_h::<P>(&msg);

    let mut u = Array::<u8, P::BufSize>::from_fn(|i| buf0[32 + i]);
    let mut r = poly_cbd1::<P>(&u);
    u.zeroize();
    poly_ntt::<P>(&mut r);

    let mut buf1 = poly_tobytes::<P>(&r);
    let mut g = hash_g::<P>(&buf1);
    let mut mp = poly_sotp_encode::<P>(m, &g);
    poly_ntt::<P>(&mut mp);

    // canonical by construction of EncapsulationKey
    let (h, _) = frombytes_unchecked::<P>(&ek.bytes);
    let mut c = poly_basemul::<P>(&h, &r);
    c = poly_add::<P>(&c, &mp);
    let ct = poly_tobytes::<P>(&c);

    let mut ss = Array::<u8, SharedKeySize>::default();
    ss.copy_from_slice(&buf0[..32]);

    msg.zeroize();
    buf0.zeroize();
    buf1.zeroize();
    g.zeroize();
    r.zeroize();
    mp.zeroize();
    c.zeroize();
    (ct, ss)
}

/// Decapsulation in constant time on the raw C-format key and ciphertext. Returns the
/// shared key (all zero on failure) and the failure bit (1 on failure), exactly as C
/// `crypto_kem_dec` (`ss`, return value).
///
/// Spec: Algorithm 13. C: `kem.c` `crypto_kem_dec`, `util.h` `u8_verify`.
///
/// Grade C (2-conversion-design 2.3): every failure condition (non-canonical `ct`, `f` or
/// `h^-1`; non-binary SOTP decoding; re-encryption mismatch) is folded into one bit without
/// a branch, the whole computation always runs, and the shared key is masked with the bit
/// (C `ss[i] = buf2[i] & ~(-fail)`) through a value barrier. C returns early on
/// non-canonical inputs; its outputs are the same.
#[must_use]
pub fn decapsulate_c<P: ParameterSet>(
    sk: &Array<u8, P::ExpandedKeySize>,
    ct: &Array<u8, P::PolyBytes>,
) -> (Array<u8, SharedKeySize>, u8) {
    let pb = P::POLY_BYTES;
    let n8 = P::N / 8;
    let (mut c, fail_c) = frombytes_unchecked::<P>(ct);
    let (mut f, fail_f) = frombytes_unchecked::<P>(&sk[..pb]);
    let (mut hinv, fail_h) = frombytes_unchecked::<P>(&sk[pb..2 * pb]);

    // m0 = crepmod3(c * f), m1 = NTT(m0)
    let mut m0 = poly_basemul::<P>(&c, &f);
    poly_invntt::<P>(&mut m0);
    poly_crepmod3::<P>(&mut m0);
    let mut m1 = m0.clone();
    poly_ntt::<P>(&mut m1);

    // r1 = (c - m1) * h^-1
    let mut cm = poly_sub::<P>(&c, &m1);
    let mut r1 = poly_basemul::<P>(&cm, &hinv);

    let mut buf0 = poly_tobytes::<P>(&r1);
    let mut g = hash_g::<P>(&buf0);
    let mut m = Array::<u8, P::MsgSize>::default();
    let mut fail = poly_sotp_decode::<P>(&mut m, &m0, &g);

    // re-encryption: (K, u) = H(m || F(pk)), r0 = NTT(CBD1(u))
    let mut msg = Array::<u8, P::HashHIn>::default();
    msg[..n8].copy_from_slice(&m);
    msg[n8..].copy_from_slice(&sk[2 * pb..]);
    let mut buf2 = hash_h::<P>(&msg);
    let mut u = Array::<u8, P::BufSize>::from_fn(|i| buf2[32 + i]);
    let mut r0 = poly_cbd1::<P>(&u);
    poly_ntt::<P>(&mut r0);
    let mut buf1 = poly_tobytes::<P>(&r0);

    // C: `fail |= u8_verify(buf0, buf1, NTRUPLUS_POLYBYTES);`
    fail |= u32::from(buf0.as_slice().ct_eq(buf1.as_slice()).not().to_u8());
    fail |= fail_c | fail_f | fail_h;

    // C: `ss[i] = buf2[i] & ~(-fail);`
    let mask = value_barrier_u8((fail as u8).wrapping_neg());
    let mut ss = Array::<u8, SharedKeySize>::default();
    for (s, &b) in ss.iter_mut().zip(buf2.iter()) {
        *s = b & !mask;
    }

    c.zeroize();
    f.zeroize();
    hinv.zeroize();
    m0.zeroize();
    m1.zeroize();
    cm.zeroize();
    r1.zeroize();
    buf0.zeroize();
    g.zeroize();
    m.zeroize();
    msg.zeroize();
    buf2.zeroize();
    u.zeroize();
    r0.zeroize();
    buf1.zeroize();
    (ss, fail as u8)
}

/// `TryDecapsulate`: [`decapsulate_c`], then `Ok`/`Err` from the failure bit. This is the
/// only branch on the result, at the very end (ADR-0015 decision 3).
fn decapsulate_result<P: ParameterSet>(
    sk: &Array<u8, P::ExpandedKeySize>,
    ct: &Array<u8, P::PolyBytes>,
) -> Result<Array<u8, SharedKeySize>, DecapsulationError> {
    let (ss, fail) = decapsulate_c::<P>(sk, ct);
    if fail == 0 { Ok(ss) } else { Err(DecapsulationError) }
}
