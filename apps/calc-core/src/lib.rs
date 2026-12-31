//! Core of the KpqC PQC calculator.
//!
//! **For testing and learning.** Not independently audited, and not a KCMVP-validated
//! implementation. Secret keys are handled as plain byte strings.
//!
//! - [`DynKem`]: one object-safe, byte-oriented KEM interface, selected by name with
//!   [`kem_by_name`] (like Java `Cipher.getInstance`).
//! - [`DynSig`]: the same for signatures, selected with [`sig_by_name`] ([`sig`]).
//! - Single KEMs are attached by one generic adapter over the RustCrypto `kem`
//!   0.3 traits ([`adapter`]).
//! - Hybrid KEMs ([`hybrid`]) implement the same trait (ECDH P-256 + PQC KEM + KDF),
//!   following the example in KCMVP implementation guide Part 1, annex C.5.
//! - [`kat`] reads NIST-style `.rsp` files and replays them with the NIST AES-256
//!   CTR_DRBG ([`rng::CtrDrbg`]).
//!
//! Design: `docs/calc/1-plan.md` sections 4.1 and 5.1, ADR-0011.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod codec;
pub mod hybrid;
pub mod kat;
pub mod rng;
pub mod sig;
pub mod testvec;

use std::fmt;
use zeroize::Zeroizing;

pub use rng::{CalcRng, CtrDrbg, OsRng};
pub use sig::{DynSig, SIGNATURES, SigSizes, sig_by_name};

/// Secret bytes (secret keys, shared keys), wiped on drop.
pub type Secret = Zeroizing<Vec<u8>>;

/// Errors of the calculator core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The algorithm name is not known. Holds the name.
    UnknownAlgorithm(String),
    /// An input has the wrong length.
    Length {
        /// What the input is (`"public key"`, ...).
        what: &'static str,
        /// The accepted lengths.
        expected: Vec<usize>,
        /// The given length.
        got: usize,
    },
    /// An input has the right length but is not valid (for example a point not on the
    /// curve, or a secret key the library rejects).
    Invalid(String),
    /// The operation is not supported by this algorithm.
    Unsupported(String),
    /// The inputs are well formed, but the signature does not match the message, the
    /// context and the public key.
    BadSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAlgorithm(n) => write!(f, "unknown algorithm `{n}` (see `list`)"),
            Self::Length {
                what,
                expected,
                got,
            } => {
                let exp: Vec<String> = expected.iter().map(ToString::to_string).collect();
                write!(f, "{what}: expected {} bytes, got {got}", exp.join(" or "))
            }
            Self::Invalid(m) => write!(f, "invalid input: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::BadSignature => write!(f, "the signature does not verify"),
        }
    }
}

impl std::error::Error for Error {}

/// Result type of the calculator core.
pub type Result<T> = std::result::Result<T, Error>;

/// Byte lengths of a KEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemSizes {
    /// Public (encapsulation) key.
    pub public_key: usize,
    /// Secret key in the calculator's format (seed form for single KEMs).
    pub secret_key: usize,
    /// Secret key in the expanded (C reference, KAT) format, if supported.
    pub expanded_secret_key: Option<usize>,
    /// Ciphertext.
    pub ciphertext: usize,
    /// Shared key.
    pub shared_key: usize,
    /// Random bytes one encapsulation draws (the message `m`; hybrids also draw the
    /// ephemeral P-256 secret after it). P-256 draws again with negligible probability.
    pub encap_random: usize,
}

/// A KEM selected at run time, with byte-string inputs and outputs.
///
/// Inputs of the wrong length give [`Error::Length`]. Secret outputs are [`Secret`].
pub trait DynKem: Send + Sync {
    /// The algorithm name, as accepted by [`kem_by_name`].
    fn name(&self) -> &str;

    /// Byte lengths.
    fn sizes(&self) -> KemSizes;

    /// A changed ciphertext makes [`DynKem::decap`] fail (explicit rejection, NTRU+).
    /// `false`: it gives another shared key (implicit rejection, ML-KEM and SMAUG-T).
    fn explicit_rejection(&self) -> bool;

    /// Generates a key pair: `(secret key, public key)`.
    ///
    /// # Errors
    /// Only on internal failures.
    fn keygen(&self, rng: &mut dyn CalcRng) -> Result<(Secret, Vec<u8>)>;

    /// Encapsulates to `pk`: `(ciphertext, shared key)`.
    ///
    /// # Errors
    /// [`Error::Length`] or [`Error::Invalid`] for a bad public key.
    fn encap(&self, pk: &[u8], rng: &mut dyn CalcRng) -> Result<(Vec<u8>, Secret)>;

    /// Decapsulates `ct` with `sk` (seed form, or expanded form where supported).
    ///
    /// # Errors
    /// [`Error::Length`] or [`Error::Invalid`] for a bad key or ciphertext.
    fn decap(&self, sk: &[u8], ct: &[u8]) -> Result<Secret>;

    /// The public key that belongs to `sk`.
    ///
    /// # Errors
    /// As for [`DynKem::decap`].
    fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>>;

    /// `sk` in the expanded (C reference, KAT) format.
    ///
    /// # Errors
    /// [`Error::Unsupported`] if the algorithm or this key has no expanded form.
    fn expanded_secret_key(&self, sk: &[u8]) -> Result<Secret>;
}

/// Names of the single (non-hybrid) KEMs.
///
/// Add new names at the end: the seeds of the locked hybrid vectors
/// (`tests/vectors/hybrid-kem.txt`) follow this order.
pub const SINGLE_KEMS: &[&str] = &[
    "smaug-t-1",
    "smaug-t-3",
    "smaug-t-5",
    "smaug-t-timer",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "ntru-plus-768",
    "ntru-plus-864",
    "ntru-plus-1152",
];

/// Every supported KEM name, single and hybrid.
#[must_use]
pub fn kem_names() -> Vec<String> {
    let mut v: Vec<String> = SINGLE_KEMS.iter().map(|s| (*s).to_string()).collect();
    for classic in hybrid::CLASSICAL {
        for pq in SINGLE_KEMS {
            for kdf in hybrid::Kdf::ALL {
                v.push(format!("{classic}+{pq}/{}", kdf.name()));
            }
        }
    }
    v
}

/// Selects a KEM by name: a single KEM (`smaug-t-3`, `ml-kem-768`) or a hybrid
/// `<classical>+<pq>/<kdf>` (`p256+smaug-t-3/hkdf-sha256`).
///
/// # Errors
/// [`Error::UnknownAlgorithm`] if the name is not supported.
pub fn kem_by_name(name: &str) -> Result<Box<dyn DynKem>> {
    if name.contains('+') {
        return hybrid::HybridKem::by_name(name).map(|h| Box::new(h) as Box<dyn DynKem>);
    }
    single_kem(name).ok_or_else(|| Error::UnknownAlgorithm(name.to_string()))
}

fn single_kem(name: &str) -> Option<Box<dyn DynKem>> {
    use adapter::KemAdapter;
    Some(match name {
        "smaug-t-1" => Box::new(KemAdapter::<smaug_t::SmaugT1>::new()),
        "smaug-t-3" => Box::new(KemAdapter::<smaug_t::SmaugT3>::new()),
        "smaug-t-5" => Box::new(KemAdapter::<smaug_t::SmaugT5>::new()),
        "smaug-t-timer" => Box::new(KemAdapter::<smaug_t::SmaugTiMER>::new()),
        "ml-kem-512" => Box::new(KemAdapter::<ml_kem::MlKem512>::new()),
        "ml-kem-768" => Box::new(KemAdapter::<ml_kem::MlKem768>::new()),
        "ml-kem-1024" => Box::new(KemAdapter::<ml_kem::MlKem1024>::new()),
        "ntru-plus-768" => Box::new(KemAdapter::<ntru_plus::NtruPlus768>::new()),
        "ntru-plus-864" => Box::new(KemAdapter::<ntru_plus::NtruPlus864>::new()),
        "ntru-plus-1152" => Box::new(KemAdapter::<ntru_plus::NtruPlus1152>::new()),
        _ => return None,
    })
}

/// Checks that `bytes` has one of the `expected` lengths.
pub(crate) fn check_len(what: &'static str, bytes: &[u8], expected: &[usize]) -> Result<()> {
    if expected.contains(&bytes.len()) {
        Ok(())
    } else {
        Err(Error::Length {
            what,
            expected: expected.to_vec(),
            got: bytes.len(),
        })
    }
}
