//! Test-vector folders in the CLI format (`apps/kpqc-cli/testdata/<name>/`): `alg.txt`,
//! `seed.txt`, `pk.pem`, `sk.pem`, `SOURCE.txt`, and for a KEM `ct.pem`, `ss.txt`, for a
//! signature `msg.txt`, `ctx.txt` (both hex, `ctx.txt` may be empty), `sig.pem`.
//!
//! [`check`] does what `check.ps1` does: decapsulation gives `ss` (or `sig` verifies),
//! key generation from the seed gives `pk`, and a fresh encapsulation to `pk` (or
//! signature with `sk`) round-trips.

use crate::codec::{Encoding, decode_file, decode_text};
use crate::sig::with_large_stack;
use crate::{CtrDrbg, Error, OsRng, Result, SIGNATURES, Secret, kem_by_name, sig_by_name};
use std::path::{Path, PathBuf};

/// The values that depend on the kind of algorithm.
#[derive(Debug)]
pub enum VectorData {
    /// KEM.
    Kem {
        /// Ciphertext.
        ct: Vec<u8>,
        /// Expected shared key.
        ss: Vec<u8>,
    },
    /// Signature.
    Sig {
        /// Message.
        msg: Vec<u8>,
        /// Context (may be empty).
        ctx: Vec<u8>,
        /// Signature.
        sig: Vec<u8>,
    },
}

/// One vector folder.
#[derive(Debug)]
pub struct VectorDir {
    /// Folder path.
    pub path: PathBuf,
    /// Algorithm name.
    pub alg: String,
    /// CTR_DRBG seed (48 bytes).
    pub seed: Vec<u8>,
    /// Public key.
    pub pk: Vec<u8>,
    /// Secret key (seed or expanded form).
    pub sk: Secret,
    /// Ciphertext and shared key, or message, context and signature.
    pub data: VectorData,
    /// Where the vector comes from (`SOURCE.txt`, may be empty).
    pub source: String,
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>> {
    let p = dir.join(name);
    std::fs::read(&p).map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))
}

fn read_text(dir: &Path, name: &str) -> Result<String> {
    Ok(String::from_utf8_lossy(&read(dir, name)?)
        .trim()
        .to_string())
}

impl VectorDir {
    /// Loads a vector folder.
    ///
    /// # Errors
    /// [`Error::Invalid`] if a file is missing or malformed.
    pub fn load(dir: &Path) -> Result<Self> {
        let hex = |name: &str| Ok(decode_text(Encoding::Hex, &read_text(dir, name)?)?.to_vec());
        let alg = read_text(dir, "alg.txt")?;
        let data = if SIGNATURES.contains(&alg.as_str()) {
            VectorData::Sig {
                msg: hex("msg.txt")?,
                ctx: hex("ctx.txt")?,
                sig: decode_file(&read(dir, "sig.pem")?)?.to_vec(),
            }
        } else {
            VectorData::Kem {
                ct: decode_file(&read(dir, "ct.pem")?)?.to_vec(),
                ss: hex("ss.txt")?,
            }
        };
        Ok(Self {
            path: dir.to_path_buf(),
            alg,
            seed: hex("seed.txt")?,
            pk: decode_file(&read(dir, "pk.pem")?)?.to_vec(),
            sk: decode_file(&read(dir, "sk.pem")?)?,
            data,
            source: read_text(dir, "SOURCE.txt").unwrap_or_default(),
        })
    }

    /// Folder name.
    #[must_use]
    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Loads every subfolder of `root` that has an `alg.txt`, sorted by name.
///
/// # Errors
/// [`Error::Invalid`] if `root` cannot be read or a vector folder is malformed.
pub fn load_all(root: &Path) -> Result<Vec<VectorDir>> {
    let entries =
        std::fs::read_dir(root).map_err(|e| Error::Invalid(format!("{}: {e}", root.display())))?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("alg.txt").is_file())
        .collect();
    dirs.sort();
    dirs.iter().map(|d| VectorDir::load(d)).collect()
}

/// Result of [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorReport {
    /// `decap(sk, ct) == ss`, or `sig` verifies.
    pub answer: bool,
    /// Key generation from `seed` gives `pk`.
    pub keygen_pk: bool,
    /// Encapsulation to `pk` and decapsulation with `sk` agree, or a fresh signature with
    /// `sk` verifies with `pk`.
    pub round_trip: bool,
}

impl VectorReport {
    /// All checks passed.
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.answer && self.keygen_pk && self.round_trip
    }
}

/// Checks one vector.
///
/// # Errors
/// [`Error::UnknownAlgorithm`], or length errors from a malformed vector.
pub fn check(v: &VectorDir) -> Result<VectorReport> {
    let seed: [u8; 48] = v.seed.as_slice().try_into().map_err(|_| Error::Length {
        what: "seed",
        expected: vec![48],
        got: v.seed.len(),
    })?;
    match &v.data {
        VectorData::Kem { ct, ss } => {
            let kem = kem_by_name(&v.alg)?;
            let answer = kem.decap(&v.sk, ct)?.as_slice() == ss.as_slice();
            let (_, pk) = kem.keygen(&mut CtrDrbg::new(&seed))?;
            let (ct, k1) = kem.encap(&v.pk, &mut OsRng)?;
            let round_trip = kem.decap(&v.sk, &ct)? == k1;
            Ok(VectorReport {
                answer,
                keygen_pk: pk == v.pk,
                round_trip,
            })
        }
        VectorData::Sig { msg, ctx, sig } => with_large_stack(|| {
            let alg = sig_by_name(&v.alg)?;
            let verifies = |sig: &[u8]| match alg.verify(&v.pk, ctx, msg, sig) {
                Ok(()) => Ok(true),
                Err(Error::BadSignature) => Ok(false),
                Err(e) => Err(e),
            };
            let answer = verifies(sig)?;
            let (_, pk) = alg.keygen(&mut CtrDrbg::new(&seed))?;
            let round_trip = verifies(&alg.sign(&v.sk, ctx, msg, &mut OsRng)?)?;
            Ok(VectorReport {
                answer,
                keygen_pk: pk == v.pk,
                round_trip,
            })
        }),
    }
}
