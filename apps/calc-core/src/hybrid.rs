//! Hybrid KEM: ECDH P-256 + PQC KEM + KDF, following the key-establishment example of
//! KCMVP implementation guide Part 1 (2025-12), annex C.5.
//!
//! ```text
//! (ct_PQ, K_PQ)  = PQ.Encap(pk_PQ)
//! (eph_pk, K_T)  = ECDH(eph_sk, pk_T)              P-256, ephemeral key
//! K_Z            = K_T || K_PQ
//! K_Hybrid       = KDF(K_Z, FixedInfo)            32 bytes
//! ciphertext     = eph_pk || ct_PQ
//! ```
//!
//! Formats (calculator-defined, not a standard):
//!
//! | value | layout |
//! |---|---|
//! | public key | `pk_T` (SEC1 uncompressed, 65 B) `||` `pk_PQ` |
//! | secret key | `sk_T` (32 B scalar) `||` `sk_PQ` (seed, or expanded where supported) |
//! | ciphertext | `eph_pk` (SEC1 uncompressed, 65 B) `||` `ct_PQ` |
//!
//! `K_T` is the x-coordinate of the shared point (32 B). FixedInfo binds the name and
//! the PQ public values (open problem O-2, decided in `docs/calc/1-plan.md` 4.1):
//!
//! ```text
//! FixedInfo = L(name) || L(eph_pk) || L(ct_PQ) || L(pk_PQ),   L(x) = u32_be(len(x)) || x
//! ```
//!
//! KDFs:
//! - `hkdf-sha256`: RFC 5869. `PRK = HMAC-SHA256(salt = 32 zero bytes, K_Z)` (K_Z is
//!   the Extract message), `K_Hybrid = HKDF-Expand(PRK, FixedInfo, 32)`.
//! - `sp800-56c-onestep-sha256`: SP 800-56C Rev. 2 section 4.1, option 1 (H = SHA-256),
//!   `K_Hybrid = SHA-256(u32_be(1) || K_Z || FixedInfo)`.

use crate::{CalcRng, DynKem, Error, KemSizes, Result, Secret, check_len, single_kem};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Supported classical key-establishment schemes.
pub const CLASSICAL: &[&str] = &["p256"];

const P256_PK: usize = 65;
const P256_SK: usize = 32;
const OUT: usize = 32;

/// The KDF that combines `K_Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// HKDF-SHA256 (RFC 5869).
    HkdfSha256,
    /// SP 800-56C Rev. 2 One-step KDF with SHA-256.
    OneStepSha256,
}

impl Kdf {
    /// All KDFs.
    pub const ALL: [Self; 2] = [Self::HkdfSha256, Self::OneStepSha256];

    /// The name used in algorithm names.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HkdfSha256 => "hkdf-sha256",
            Self::OneStepSha256 => "sp800-56c-onestep-sha256",
        }
    }

    /// Parses a KDF name.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == s)
    }

    /// Derives the 32-byte hybrid key from `k_z` and `fixed_info`.
    #[must_use]
    pub fn derive(self, k_z: &[u8], fixed_info: &[u8]) -> Secret {
        let mut out = Zeroizing::new(vec![0u8; OUT]);
        match self {
            Self::HkdfSha256 => {
                let hk = Hkdf::<Sha256>::new(None, k_z);
                // 32 bytes is far below the HKDF limit of 255 * 32.
                #[allow(clippy::expect_used)]
                hk.expand(fixed_info, &mut out).expect("HKDF output length");
            }
            Self::OneStepSha256 => {
                let mut h = Sha256::new();
                h.update(1u32.to_be_bytes());
                h.update(k_z);
                h.update(fixed_info);
                out.copy_from_slice(&h.finalize());
            }
        }
        out
    }
}

/// `FixedInfo = L(name) || L(eph_pk) || L(ct_PQ) || L(pk_PQ)`.
#[must_use]
pub fn fixed_info(name: &str, eph_pk: &[u8], ct_pq: &[u8], pk_pq: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for field in [name.as_bytes(), eph_pk, ct_pq, pk_pq] {
        // Field lengths are a few kilobytes at most.
        #[allow(clippy::cast_possible_truncation)]
        v.extend_from_slice(&(field.len() as u32).to_be_bytes());
        v.extend_from_slice(field);
    }
    v
}

/// A hybrid KEM `p256+<pq>/<kdf>`.
pub struct HybridKem {
    name: String,
    pq: Box<dyn DynKem>,
    kdf: Kdf,
}

impl core::fmt::Debug for HybridKem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKem")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn p256_pk_bytes(pk: &PublicKey) -> Vec<u8> {
    pk.to_sec1_point(false).as_bytes().to_vec()
}

/// Draws a P-256 secret key: 32 bytes per try, retried while not in `[1, n-1]`.
fn p256_keygen(rng: &mut dyn CalcRng) -> SecretKey {
    loop {
        let mut b = Zeroizing::new([0u8; P256_SK]);
        rng.fill(b.as_mut_slice());
        if let Ok(sk) = SecretKey::from_slice(b.as_slice()) {
            return sk;
        }
    }
}

fn p256_sk(bytes: &[u8]) -> Result<SecretKey> {
    SecretKey::from_slice(bytes).map_err(|_| Error::Invalid("P-256 secret key".into()))
}

fn p256_pk(bytes: &[u8]) -> Result<PublicKey> {
    PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::Invalid("P-256 public point".into()))
}

impl HybridKem {
    /// Builds a hybrid from its parts.
    ///
    /// # Errors
    /// [`Error::UnknownAlgorithm`] if `pq` is not a single KEM name.
    pub fn new(pq: &str, kdf: Kdf) -> Result<Self> {
        let pq = single_kem(pq).ok_or_else(|| Error::UnknownAlgorithm(pq.to_string()))?;
        Ok(Self {
            name: format!("p256+{}/{}", pq.name(), kdf.name()),
            pq,
            kdf,
        })
    }

    /// Parses `<classical>+<pq>/<kdf>`.
    ///
    /// # Errors
    /// [`Error::UnknownAlgorithm`] for any unsupported part.
    pub fn by_name(name: &str) -> Result<Self> {
        let unknown = || Error::UnknownAlgorithm(name.to_string());
        let (classic, rest) = name.split_once('+').ok_or_else(unknown)?;
        let (pq, kdf) = rest.split_once('/').ok_or_else(unknown)?;
        if !CLASSICAL.contains(&classic) {
            return Err(unknown());
        }
        let kdf = Kdf::from_name(kdf).ok_or_else(unknown)?;
        Self::new(pq, kdf).map_err(|_| unknown())
    }

    fn split_sk<'a>(&self, sk: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
        let s = self.pq.sizes();
        let mut lens = vec![P256_SK + s.secret_key];
        lens.extend(s.expanded_secret_key.map(|e| P256_SK + e));
        check_len("secret key", sk, &lens)?;
        Ok(sk.split_at(P256_SK))
    }

    /// The PQC part.
    #[must_use]
    pub fn pq(&self) -> &dyn DynKem {
        self.pq.as_ref()
    }

    /// The KDF.
    #[must_use]
    pub const fn kdf(&self) -> Kdf {
        self.kdf
    }

    #[allow(clippy::too_many_arguments)]
    fn trace(
        &self,
        pk_t: Vec<u8>,
        pk_pq: &[u8],
        eph_pk: &[u8],
        ct_pq: &[u8],
        k_t: &[u8],
        k_pq: Secret,
        mut times: StepTimes,
    ) -> HybridTrace {
        let start = Instant::now();
        let mut k_z = Zeroizing::new(Vec::with_capacity(k_t.len() + k_pq.len()));
        k_z.extend_from_slice(k_t);
        k_z.extend_from_slice(&k_pq);
        let fixed_info = fixed_info(&self.name, eph_pk, ct_pq, pk_pq);
        let k_hybrid = self.kdf.derive(&k_z, &fixed_info);
        times.kdf = start.elapsed();
        HybridTrace {
            name: self.name.clone(),
            kdf: self.kdf,
            pk_t,
            pk_pq: pk_pq.to_vec(),
            eph_pk: eph_pk.to_vec(),
            ct_pq: ct_pq.to_vec(),
            k_t: Zeroizing::new(k_t.to_vec()),
            k_pq,
            k_z,
            fixed_info,
            k_hybrid,
            times,
        }
    }

    /// Encapsulation with every intermediate value: `(ciphertext, trace)`.
    ///
    /// # Errors
    /// As for [`DynKem::encap`].
    pub fn encap_trace(&self, pk: &[u8], rng: &mut dyn CalcRng) -> Result<(Vec<u8>, HybridTrace)> {
        check_len("public key", pk, &[self.sizes().public_key])?;
        let (pk_t_bytes, pk_pq) = pk.split_at(P256_PK);
        let pk_t = p256_pk(pk_t_bytes)?;
        // Order of plan 4.1: PQ encapsulation, then the ephemeral ECDH.
        let mut times = StepTimes::default();
        let start = Instant::now();
        let (ct_pq, k_pq) = self.pq.encap(pk_pq, rng)?;
        times.pq = start.elapsed();
        let start = Instant::now();
        let eph = p256_keygen(rng);
        let eph_pk = p256_pk_bytes(&eph.public_key());
        let shared = eph.diffie_hellman(&pk_t);
        times.ecdh = start.elapsed();
        let t = self.trace(
            pk_t_bytes.to_vec(),
            pk_pq,
            &eph_pk,
            &ct_pq,
            shared.raw_secret_bytes(),
            k_pq,
            times,
        );
        let mut ct = eph_pk;
        ct.extend_from_slice(&ct_pq);
        Ok((ct, t))
    }

    /// Decapsulation with every intermediate value.
    ///
    /// # Errors
    /// As for [`DynKem::decap`].
    pub fn decap_trace(&self, sk: &[u8], ct: &[u8]) -> Result<HybridTrace> {
        let (sk_t, sk_pq) = self.split_sk(sk)?;
        check_len("ciphertext", ct, &[self.sizes().ciphertext])?;
        let (eph_pk, ct_pq) = ct.split_at(P256_PK);
        let sk_t = p256_sk(sk_t)?;
        let eph = p256_pk(eph_pk)?;
        let mut times = StepTimes::default();
        let start = Instant::now();
        let k_pq = self.pq.decap(sk_pq, ct_pq)?;
        times.pq = start.elapsed();
        let pk_pq = self.pq.public_key(sk_pq)?;
        let start = Instant::now();
        let shared = sk_t.diffie_hellman(&eph);
        times.ecdh = start.elapsed();
        let pk_t = p256_pk_bytes(&sk_t.public_key());
        Ok(self.trace(
            pk_t,
            &pk_pq,
            eph_pk,
            ct_pq,
            shared.raw_secret_bytes(),
            k_pq,
            times,
        ))
    }
}

/// Time spent in each part of one hybrid encapsulation or decapsulation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StepTimes {
    /// PQC encapsulation or decapsulation.
    pub pq: Duration,
    /// ECDH (ephemeral key generation and shared point on encapsulation; shared
    /// point on decapsulation).
    pub ecdh: Duration,
    /// FixedInfo and the KDF.
    pub kdf: Duration,
}

/// Every intermediate value of one hybrid encapsulation or decapsulation, for the
/// step-by-step view. Secret values are [`Secret`].
#[derive(Debug)]
pub struct HybridTrace {
    /// Algorithm name (also the first FixedInfo field).
    pub name: String,
    /// KDF.
    pub kdf: Kdf,
    /// Recipient's P-256 public key (SEC1 uncompressed).
    pub pk_t: Vec<u8>,
    /// Recipient's PQC public key.
    pub pk_pq: Vec<u8>,
    /// Ephemeral P-256 public key (SEC1 uncompressed), first part of the ciphertext.
    pub eph_pk: Vec<u8>,
    /// PQC ciphertext, second part of the ciphertext.
    pub ct_pq: Vec<u8>,
    /// ECDH shared secret (x-coordinate).
    pub k_t: Secret,
    /// PQC shared key.
    pub k_pq: Secret,
    /// `K_T || K_PQ`.
    pub k_z: Secret,
    /// FixedInfo (KDF context).
    pub fixed_info: Vec<u8>,
    /// Final hybrid key.
    pub k_hybrid: Secret,
    /// Time per part.
    pub times: StepTimes,
}

impl DynKem for HybridKem {
    fn name(&self) -> &str {
        &self.name
    }

    fn sizes(&self) -> KemSizes {
        let s = self.pq.sizes();
        KemSizes {
            public_key: P256_PK + s.public_key,
            secret_key: P256_SK + s.secret_key,
            expanded_secret_key: s.expanded_secret_key.map(|e| P256_SK + e),
            ciphertext: P256_PK + s.ciphertext,
            shared_key: OUT,
            encap_random: s.encap_random + P256_SK,
        }
    }

    fn explicit_rejection(&self) -> bool {
        self.pq.explicit_rejection()
    }

    fn keygen(&self, rng: &mut dyn CalcRng) -> Result<(Secret, Vec<u8>)> {
        let sk_t = p256_keygen(rng);
        let (sk_pq, pk_pq) = self.pq.keygen(rng)?;
        let mut sk = Zeroizing::new(sk_t.to_bytes().to_vec());
        sk.extend_from_slice(&sk_pq);
        let mut pk = p256_pk_bytes(&sk_t.public_key());
        pk.extend_from_slice(&pk_pq);
        Ok((sk, pk))
    }

    fn encap(&self, pk: &[u8], rng: &mut dyn CalcRng) -> Result<(Vec<u8>, Secret)> {
        self.encap_trace(pk, rng).map(|(ct, t)| (ct, t.k_hybrid))
    }

    fn decap(&self, sk: &[u8], ct: &[u8]) -> Result<Secret> {
        self.decap_trace(sk, ct).map(|t| t.k_hybrid)
    }

    fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>> {
        let (sk_t, sk_pq) = self.split_sk(sk)?;
        let mut pk = p256_pk_bytes(&p256_sk(sk_t)?.public_key());
        pk.extend_from_slice(&self.pq.public_key(sk_pq)?);
        Ok(pk)
    }

    fn expanded_secret_key(&self, sk: &[u8]) -> Result<Secret> {
        let (sk_t, sk_pq) = self.split_sk(sk)?;
        let mut out = Zeroizing::new(sk_t.to_vec());
        out.extend_from_slice(&self.pq.expanded_secret_key(sk_pq)?);
        Ok(out)
    }
}
