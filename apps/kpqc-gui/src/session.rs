//! GUI state and operations, without any drawing code (tested in `tests`).

use crate::log::{self, Log, Took};
use calc_core::codec::{self, Encoding, Kind};
use calc_core::hybrid::{HybridKem, HybridTrace, Kdf, StepTimes};
use calc_core::kat::{KatComputed, KatRecord, SigKatComputed, SigKatRecord};
use calc_core::testvec::VectorReport;
use calc_core::{
    CalcRng, CtrDrbg, DynKem, KemSizes, OsRng, SIGNATURES, SINGLE_KEMS, Secret, SigSizes,
    kem_by_name, kem_names, sig_by_name,
};
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

pub mod checks;
pub mod sig;

/// Text buffer that is wiped on drop. (The editor may still leave copies when the
/// string grows; this is best effort, like the rest of a learning tool.)
#[derive(Default)]
pub struct SecretText(pub Zeroizing<String>);

impl SecretText {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Replaces the text.
    pub fn set(&mut self, s: String) {
        self.0 = Zeroizing::new(s);
    }
}

impl eframe::egui::TextBuffer for SecretText {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn insert_text(&mut self, text: &str, char_index: eframe::egui::text::CharIndex) -> usize {
        eframe::egui::TextBuffer::insert_text(&mut *self.0, text, char_index)
    }

    fn delete_char_range(&mut self, char_range: std::ops::Range<eframe::egui::text::CharIndex>) {
        eframe::egui::TextBuffer::delete_char_range(&mut *self.0, char_range);
    }

    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<Self>()
    }
}

/// A byte string shown as text in the current [`Encoding`].
pub struct BytesField {
    /// The text (hex, base64 or PEM-like).
    pub text: SecretText,
    /// What it holds.
    pub kind: Kind,
}

impl BytesField {
    /// An empty field.
    #[must_use]
    pub fn new(kind: Kind) -> Self {
        Self {
            text: SecretText::default(),
            kind,
        }
    }

    /// Sets the bytes.
    pub fn set(&mut self, enc: Encoding, alg: &str, bytes: &[u8]) {
        self.text.set(codec::encode(enc, alg, self.kind, bytes));
    }

    /// Empty (only whitespace).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.as_str().trim().is_empty()
    }

    /// Decodes the text.
    ///
    /// # Errors
    /// A message if the field is empty or the text is malformed.
    pub fn get(&self, enc: Encoding) -> Result<Secret, String> {
        if self.is_empty() {
            return Err(format!("{} is empty", self.kind.label().to_lowercase()));
        }
        let enc = if enc == Encoding::Pem {
            Encoding::Base64
        } else {
            enc
        };
        codec::decode_text(enc, self.text.as_str())
            .map_err(|e| format!("{}: {e}", self.kind.label().to_lowercase()))
    }

    /// The label of the PEM-like block, if the text is one.
    #[must_use]
    pub fn pem_label(&self) -> Option<&str> {
        let first = self.text.as_str().trim_start().lines().next()?;
        first.strip_prefix("-----BEGIN ")?.strip_suffix("-----")
    }

    /// Re-encodes the text from `from` to `to` (left as is if it does not decode).
    pub fn reencode(&mut self, from: Encoding, to: Encoding, alg: &str) {
        if let Ok(b) = self.get(from) {
            self.set(to, alg, &b);
        }
    }

    /// Clears the field.
    pub fn clear(&mut self) {
        self.text.set(String::new());
    }

    /// Masked: secret and secrets are not shown.
    #[must_use]
    pub fn masked(&self, show_secrets: bool) -> bool {
        self.kind.is_secret() && !show_secrets
    }

    /// Loads a file (raw binary, or PEM-like text) as in the CLI's `@FILE`; returns
    /// the PEM label, if any.
    ///
    /// # Errors
    /// A message for I/O or format errors.
    pub fn load(
        &mut self,
        path: &Path,
        enc: Encoding,
        alg: &str,
    ) -> Result<Option<String>, String> {
        let raw =
            Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        let b = codec::decode_file(&raw).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&raw[..raw.len().min(200)]).into_owned();
        let label = text
            .trim_start()
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("-----BEGIN ")?.strip_suffix("-----"))
            .map(str::to_string);
        self.set(enc, alg, &b);
        Ok(label)
    }

    /// Saves to a file: PEM-like text if the name ends in `.pem`, else raw binary
    /// (the same files the CLI reads with `@FILE`).
    ///
    /// # Errors
    /// A message for I/O or format errors.
    pub fn save(&self, path: &Path, enc: Encoding, alg: &str) -> Result<(), String> {
        let b = self.get(enc)?;
        let pem = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pem"));
        let out: Zeroizing<Vec<u8>> = if pem {
            Zeroizing::new(
                format!("{}\n", codec::encode(Encoding::Pem, alg, self.kind, &b)).into_bytes(),
            )
        } else {
            b
        };
        std::fs::write(path, out.as_slice()).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// One value of the hybrid step view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepValue {
    /// Name of the value (`K_T`, ...).
    pub label: &'static str,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// Secret (masked unless revealed).
    pub secret: bool,
}

/// Hybrid traces of the last encapsulation and decapsulation (kept for the Hybrid
/// tab; cleared when keys or the algorithm change).
#[derive(Default)]
pub struct HybridState {
    /// Sender's trace.
    pub send: Option<HybridTrace>,
    /// Receiver's trace.
    pub recv: Option<HybridTrace>,
    /// Why the last decapsulation failed.
    pub recv_err: Option<String>,
    /// Show the other KDF's result next to step 6.
    pub compare_kdf: bool,
}

impl HybridState {
    fn clear(&mut self) {
        self.send = None;
        self.recv = None;
        self.recv_err = None;
    }
}

/// One row of the vector check.
#[derive(Debug, Clone)]
pub struct VectorRow {
    /// Folder name.
    pub name: String,
    /// Algorithm.
    pub alg: String,
    /// Report, or the error message.
    pub result: Result<VectorReport, String>,
}

/// A KAT record from the file, and what the calculator computed for it.
#[derive(Debug, Clone)]
pub enum KatData {
    /// KEM.
    Kem(KatRecord, KatComputed),
    /// Signature.
    Sig(SigKatRecord, SigKatComputed),
}

impl KatData {
    /// `count`.
    #[must_use]
    pub const fn count(&self) -> u32 {
        match self {
            Self::Kem(r, _) => r.count,
            Self::Sig(r, _) => r.count,
        }
    }

    /// Names of the values that are compared, in order.
    #[must_use]
    pub const fn names(&self) -> &'static [&'static str] {
        match self {
            Self::Kem(..) => &["pk", "sk", "ct", "ss", "decap"],
            Self::Sig(..) => &["pk", "sk", "sig", "verify"],
        }
    }

    /// Expected and computed bytes of a value. Both are empty for `verify`, which is a
    /// yes or no.
    #[must_use]
    pub fn pair(&self, name: &str) -> (&[u8], &[u8]) {
        match self {
            Self::Kem(rec, got) => match name {
                "pk" => (&rec.pk, &got.pk),
                "sk" => (&rec.sk, &got.sk),
                "ct" => (&rec.ct, &got.ct),
                "ss" => (&rec.ss, &got.ss),
                _ => (&rec.ss, &got.decap_ss),
            },
            Self::Sig(rec, got) => match name {
                "pk" => (&rec.pk, &got.pk),
                "sk" => (&rec.sk, &got.sk),
                "sig" => match &rec.sig_sha256 {
                    Some(h) => (h, &got.sig_sha256),
                    None => (&rec.sig, &got.sig),
                },
                _ => (&[], &[]),
            },
        }
    }

    /// The file holds only the SHA-256 of this value, and [`KatData::pair`] gives hashes.
    #[must_use]
    pub fn is_hash(&self, name: &str) -> bool {
        matches!(self, Self::Sig(r, _) if name == "sig" && r.sig_sha256.is_some())
    }
}

/// One replayed KAT record.
#[derive(Debug, Clone)]
pub struct KatRow {
    /// Expected and computed values.
    pub data: KatData,
    /// Names of the values that differ ([`KatData::names`]); empty: pass.
    pub bad: Vec<&'static str>,
    /// Time for this record.
    pub took: Duration,
}

/// The last KAT run.
#[derive(Debug, Clone, Default)]
pub struct KatRun {
    /// Algorithm.
    pub alg: String,
    /// Records, in file order.
    pub rows: Vec<KatRow>,
    /// The user stopped the run before the end.
    pub stopped: bool,
}

impl KatRun {
    /// Records that passed.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.rows.iter().filter(|r| r.bad.is_empty()).count()
    }

    /// Median time per record.
    #[must_use]
    pub fn median(&self) -> Option<Duration> {
        let mut t: Vec<Duration> = self.rows.iter().map(|r| r.took).collect();
        t.sort_unstable();
        t.get(t.len() / 2).copied()
    }

    /// The first failing record.
    #[must_use]
    pub fn first_failure(&self) -> Option<&KatRow> {
        self.rows.iter().find(|r| !r.bad.is_empty())
    }
}

/// One line of "Run all".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegRow {
    /// What was checked.
    pub name: String,
    /// Passed.
    pub passed: usize,
    /// Checked.
    pub checked: usize,
    /// Error that stopped it, if any.
    pub error: Option<String>,
}

/// KAT file (relative to the repository root) for an algorithm, if there is one.
#[must_use]
pub fn kat_file(alg: &str) -> Option<&'static str> {
    Some(match alg {
        "smaug-t-1" => "baseline/smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp",
        "smaug-t-3" => "baseline/smaug-t/kat/PQCkemKAT_smaugt_mode3.rsp",
        "smaug-t-5" => "baseline/smaug-t/kat/PQCkemKAT_smaugt_mode5.rsp",
        "smaug-t-timer" => "baseline/smaug-t/kat/PQCkemKAT_smaugt_modet.rsp",
        "ntru-plus-768" => "baseline/ntru-plus/kat/NTRU+768/PQCkemKAT_2336.rsp",
        "ntru-plus-864" => "baseline/ntru-plus/kat/NTRU+864/PQCkemKAT_2624.rsp",
        "ntru-plus-1152" => "baseline/ntru-plus/kat/NTRU+1152/PQCkemKAT_3488.rsp",
        "haetae-2" => "baseline/haetae/kat/PQCsignKAT_haetae_mode2.rsp",
        "haetae-3" => "baseline/haetae/kat/PQCsignKAT_haetae_mode3.rsp",
        "haetae-5" => "baseline/haetae/kat/PQCsignKAT_haetae_mode5.rsp",
        "aimer-128f" => "baseline/aimer/kat/aimer-128f.txt",
        "aimer-128s" => "baseline/aimer/kat/aimer-128s.txt",
        "aimer-192f" => "baseline/aimer/kat/aimer-192f.txt",
        "aimer-192s" => "baseline/aimer/kat/aimer-192s.txt",
        "aimer-256f" => "baseline/aimer/kat/aimer-256f.txt",
        "aimer-256s" => "baseline/aimer/kat/aimer-256s.txt",
        _ => return None,
    })
}

/// Algorithms with a KAT file: KEMs, then signatures, in menu order.
pub fn kat_algorithms() -> impl Iterator<Item = &'static str> {
    menu_order(
        SINGLE_KEMS
            .iter()
            .chain(SIGNATURES)
            .copied()
            .filter(|n| kat_file(n).is_some())
            .collect(),
    )
    .into_iter()
}

/// Order of the KEM menus: single KEMs before hybrids, and within each the KpqC
/// algorithms (SMAUG-T, NTRU+) before ML-KEM. Stable, so the rest keeps the order of
/// `SINGLE_KEMS`, which itself must not change (the seeds of the locked hybrid vectors
/// follow it). Signatures keep their place after the KEMs.
pub fn menu_order<S: AsRef<str>>(mut names: Vec<S>) -> Vec<S> {
    names.sort_by_key(|n| {
        let n = n.as_ref();
        let pq = n.split_once('+').map_or(n, |(_, rest)| rest);
        let family = if pq.starts_with("smaug-t") {
            0
        } else if pq.starts_with("ntru-plus") {
            1
        } else if pq.starts_with("ml-kem") {
            2
        } else {
            3
        };
        (n.contains('+'), family)
    });
    names
}

/// Where two byte strings first differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteDiff {
    /// First differing index.
    pub at: usize,
    /// Differing bytes (over the common length, plus the length difference).
    pub count: usize,
}

/// First difference of `expected` and `got`, or `None` if equal.
#[must_use]
pub fn first_diff(expected: &[u8], got: &[u8]) -> Option<ByteDiff> {
    let common = expected.len().min(got.len());
    let mut at = None;
    let mut count = expected.len().abs_diff(got.len());
    for i in 0..common {
        if expected[i] != got[i] {
            at.get_or_insert(i);
            count += 1;
        }
    }
    at.or((expected.len() != got.len()).then_some(common))
        .map(|at| ByteDiff { at, count })
}

/// A one-line guess at which step went wrong, from the differing values.
#[must_use]
pub fn diagnose(bad: &[&str]) -> &'static str {
    let has = |n| bad.contains(&n);
    if has("pk") {
        "pk differs: key generation (or the DRBG) disagrees."
    } else if has("sk") {
        "pk matches but sk differs: the secret key encoding disagrees."
    } else if has("ct") {
        "pk and sk match, so key generation is fine; encapsulation differs."
    } else if has("sig") {
        "pk and sk match, so key generation is fine; signing (or the KAT's context) differs."
    } else if has("verify") {
        "The computed values match, but the signature of the file does not verify."
    } else if has("ss") {
        "ct matches but ss differs: the key derivation in encapsulation disagrees."
    } else if has("decap") {
        "Decapsulating the file's sk and ct gives a different ss, or is rejected (0 bytes computed)."
    } else {
        "All values match."
    }
}

/// Default key-generation seed: the NIST KAT `count = 0` seed (the one in
/// `apps/kpqc-cli/testdata/*-kat0/seed.txt`).
pub const DEFAULT_SEED: &str = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1";

/// Bytes of encapsulation randomness the algorithm draws: the message `m`, whose length
/// depends on the KEM; a hybrid also draws the ephemeral P-256 secret, 32 B more (PQC
/// part first, as in `docs/calc/1-plan.md` 4.1).
#[must_use]
pub fn m_len(alg: &str) -> usize {
    kem_by_name(alg).map_or(0, |k| k.sizes().encap_random)
}

/// A visible default for the fixed encapsulation input: `00 01 02 ...`.
#[must_use]
pub fn default_m(alg: &str) -> String {
    (0..m_len(alg)).map(|i| format!("{i:02x}")).collect()
}

/// Serves fixed bytes, then (if the algorithm asks for more, e.g. P-256 rejection
/// sampling) continues deterministically from a zero-seeded CTR_DRBG.
struct PrefixRng {
    fixed: Zeroizing<Vec<u8>>,
    pos: usize,
    then: CtrDrbg,
}

impl CalcRng for PrefixRng {
    fn fill(&mut self, dst: &mut [u8]) {
        let n = dst.len().min(self.fixed.len() - self.pos);
        dst[..n].copy_from_slice(&self.fixed[self.pos..self.pos + n]);
        self.pos += n;
        if n < dst.len() {
            self.then.fill(&mut dst[n..]);
        }
    }
}

/// Whose side of the KEM the user plays (decides which fields and actions show).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Role {
    /// Both sides.
    #[default]
    Both,
    /// Sender: encapsulates to someone's public key.
    Sender,
    /// Receiver: owns the key pair and decapsulates.
    Receiver,
}

/// An action of the KEM tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Generate a key pair.
    Keygen,
    /// Encapsulate to `pk`.
    Encap,
    /// Decapsulate `ct` with `sk`.
    Decap,
    /// Flip one byte of `ct` (to show how the KEM rejects it); for hybrids, of `ct_PQ`.
    FlipCt,
    /// Flip one byte of a hybrid's `eph_pk` (the point becomes invalid).
    FlipEph,
}

impl Action {
    /// Button text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Keygen => "KeyGen",
            Self::Encap => "Encap",
            Self::Decap => "Decap",
            Self::FlipCt => "Flip ct byte",
            Self::FlipEph => "Flip eph_pk",
        }
    }

    /// Can be timed with repeated runs.
    #[must_use]
    pub const fn measurable(self) -> bool {
        !matches!(self, Self::FlipCt | Self::FlipEph)
    }
}

impl Role {
    /// Actions offered to this role, in order.
    #[must_use]
    pub fn actions(self) -> &'static [Action] {
        match self {
            Self::Both => &[Action::Keygen, Action::Encap, Action::Decap, Action::FlipCt],
            Self::Sender => &[Action::Encap],
            Self::Receiver => &[Action::Keygen, Action::Decap, Action::FlipCt],
        }
    }

    /// Actions of the Hybrid tab offered to this role, in order.
    #[must_use]
    pub fn hybrid_actions(self) -> &'static [Action] {
        match self {
            Self::Both => &[
                Action::Keygen,
                Action::Encap,
                Action::Decap,
                Action::FlipCt,
                Action::FlipEph,
            ],
            Self::Sender => &[Action::Encap],
            Self::Receiver => &[
                Action::Keygen,
                Action::Decap,
                Action::FlipCt,
                Action::FlipEph,
            ],
        }
    }

    /// Fields shown to this role, in order.
    #[must_use]
    pub fn fields(self) -> &'static [Which] {
        match self {
            Self::Both => &[Which::Pk, Which::Sk, Which::Ct],
            Self::Sender => &[Which::Pk, Which::Ct],
            Self::Receiver => &[Which::Pk, Which::Sk, Which::Ct],
        }
    }

    /// Shared-key rows shown to this role.
    #[must_use]
    pub fn shared_keys(self) -> &'static [Which] {
        match self {
            Self::Both => &[Which::SsEnc, Which::SsDec, Which::SsExpected],
            Self::Sender => &[Which::SsEnc, Which::SsExpected],
            Self::Receiver => &[Which::SsDec, Which::SsExpected],
        }
    }
}

/// A field of the KEM tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// Public key.
    Pk,
    /// Secret key.
    Sk,
    /// Ciphertext.
    Ct,
    /// Shared key from encapsulation (sender).
    SsEnc,
    /// Shared key from decapsulation (receiver).
    SsDec,
    /// Shared key the user expects (pasted, to compare).
    SsExpected,
}

impl Which {
    /// Title in the UI.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Pk => "Public key",
            Self::Sk => "Secret key",
            Self::Ct => "Ciphertext",
            Self::SsEnc => "Sender",
            Self::SsDec => "Receiver",
            Self::SsExpected => "Expected",
        }
    }

    /// Default file name stem for saving.
    #[must_use]
    pub const fn file_stem(self) -> &'static str {
        match self {
            Self::Pk => "pk",
            Self::Sk => "sk",
            Self::Ct => "ct",
            Self::SsEnc | Self::SsDec | Self::SsExpected => "ss",
        }
    }
}

/// Result of the live length/label check of a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// Nothing entered.
    Empty,
    /// Fits the algorithm: the badge text (`1088 B ok`).
    Ok(String),
    /// Does not fit: the message.
    Bad(String),
}

/// All GUI state that is not purely visual.
pub struct Session {
    /// Selected algorithm.
    pub alg: String,
    /// Role.
    pub role: Role,
    /// Display encoding.
    pub enc: Encoding,
    /// Show secret values in clear.
    pub show_secrets: bool,
    /// Key generation uses the deterministic CTR_DRBG seed.
    pub use_seed: bool,
    /// 48-byte seed, hex.
    pub seed: String,
    /// Encapsulation uses the fixed input [`Session::m`] instead of the OS RNG.
    pub fixed_m: bool,
    /// Fixed encapsulation input, hex ([`m_len`] bytes).
    pub m: String,
    /// Runs per timing measurement.
    pub repeat: usize,
    /// Public key.
    pub pk: BytesField,
    /// Secret key.
    pub sk: BytesField,
    /// Ciphertext.
    pub ct: BytesField,
    /// Shared key from encapsulation.
    pub ss_enc: BytesField,
    /// Shared key from decapsulation.
    pub ss_dec: BytesField,
    /// Shared key the user expects.
    pub ss_expected: BytesField,
    /// The Signature tab.
    pub sig: sig::SigState,
    /// The log.
    pub log: Log,
    /// Hybrid traces for the Hybrid tab.
    pub hy: HybridState,
    /// Last vector check.
    pub vectors: Vec<VectorRow>,
    /// Last KAT run.
    pub kat: Option<KatRun>,
    /// Lines of the last "Run all".
    pub regression: Vec<RegRow>,
    /// Running check of the Vectors and KAT tab.
    pub check: Option<checks::CheckJob>,
}

impl Default for Session {
    fn default() -> Self {
        let mut log = Log::default();
        log.info(&format!(
            "PQC Calculator (kpqc-gui) {}, {}",
            env!("CARGO_PKG_VERSION"),
            log::build_kind()
        ));
        Self {
            alg: "smaug-t-3".into(),
            role: Role::Both,
            enc: Encoding::Hex,
            show_secrets: false,
            use_seed: false,
            seed: DEFAULT_SEED.into(),
            fixed_m: false,
            m: default_m("smaug-t-3"),
            repeat: 100,
            pk: BytesField::new(Kind::PublicKey),
            sk: BytesField::new(Kind::SecretKey),
            ct: BytesField::new(Kind::Ciphertext),
            ss_enc: BytesField::new(Kind::SharedKey),
            ss_dec: BytesField::new(Kind::SharedKey),
            ss_expected: BytesField::new(Kind::SharedKey),
            sig: sig::SigState::default(),
            log,
            hy: HybridState::default(),
            vectors: Vec::new(),
            kat: None,
            regression: Vec::new(),
            check: None,
        }
    }
}

/// `(name, sizes)` of every supported KEM, as `kpqc-calc list`.
#[must_use]
pub fn algorithm_table() -> Vec<(String, KemSizes)> {
    kem_names()
        .into_iter()
        .filter_map(|n| kem_by_name(&n).ok().map(|k| (n, k.sizes())))
        .collect()
}

/// `(name, sizes)` of every signature algorithm.
#[must_use]
pub fn signature_table() -> Vec<(&'static str, SigSizes)> {
    SIGNATURES
        .iter()
        .filter_map(|n| sig_by_name(n).ok().map(|a| (*n, a.sizes())))
        .collect()
}

/// The OS RNG, or the CTR_DRBG seeded with `seed` (48 bytes, hex).
fn seed_rng(use_seed: bool, seed: &str) -> Result<Box<dyn CalcRng>, String> {
    if !use_seed {
        return Ok(Box::new(OsRng));
    }
    let b = hex::decode(seed.trim()).map_err(|e| format!("seed: hex: {e}"))?;
    let seed: [u8; 48] = b
        .as_slice()
        .try_into()
        .map_err(|_| format!("seed: need 48 bytes, got {}", b.len()))?;
    Ok(Box::new(CtrDrbg::new(&seed)))
}

/// What an operation reports to the log.
struct Done {
    detail: String,
    took: Option<Took>,
}

fn done(detail: String, took: Duration) -> Done {
    Done {
        detail,
        took: Some(Took::from_runs(&[took])),
    }
}

impl Session {
    fn kem(&self) -> Result<Box<dyn DynKem>, String> {
        kem_by_name(&self.alg).map_err(|e| e.to_string())
    }

    /// Sizes of the selected algorithm.
    #[must_use]
    pub fn sizes(&self) -> Option<KemSizes> {
        kem_by_name(&self.alg).ok().map(|k| k.sizes())
    }

    fn rng(&self) -> Result<Box<dyn CalcRng>, String> {
        seed_rng(self.use_seed, &self.seed)
    }

    /// Randomness for encapsulation: the OS RNG, or the fixed input `m`.
    fn encap_rng(&self) -> Result<Box<dyn CalcRng>, String> {
        if !self.fixed_m {
            return Ok(Box::new(OsRng));
        }
        let b = Zeroizing::new(hex::decode(self.m.trim()).map_err(|e| format!("m: hex: {e}"))?);
        let want = m_len(&self.alg);
        if b.len() != want {
            return Err(format!("m: need {want} bytes, got {}", b.len()));
        }
        Ok(Box::new(PrefixRng {
            fixed: b,
            pos: 0,
            then: CtrDrbg::new(&[0; 48]),
        }))
    }

    /// Checks the seed (when used).
    #[must_use]
    pub fn check_seed(&self) -> Check {
        hex_len_check(&self.seed, 48)
    }

    /// Checks the fixed encapsulation input (when used).
    #[must_use]
    pub fn check_m(&self) -> Check {
        hex_len_check(&self.m, m_len(&self.alg))
    }

    fn log_result(&mut self, op: &str, subject: &str, r: Result<Done, String>) {
        match r {
            Ok(d) => self.log.push(op, subject, d.detail, d.took, false),
            Err(e) => self.log.push(op, subject, e, None, true),
        }
    }

    /// The last log line was an error.
    #[cfg(test)]
    #[must_use]
    pub fn last_failed(&self) -> bool {
        self.log.last().is_some_and(|e| e.error)
    }

    /// The field `w`.
    #[must_use]
    pub const fn field(&self, w: Which) -> &BytesField {
        match w {
            Which::Pk => &self.pk,
            Which::Sk => &self.sk,
            Which::Ct => &self.ct,
            Which::SsEnc => &self.ss_enc,
            Which::SsDec => &self.ss_dec,
            Which::SsExpected => &self.ss_expected,
        }
    }

    /// The field `w`, mutable.
    pub const fn field_mut(&mut self, w: Which) -> &mut BytesField {
        match w {
            Which::Pk => &mut self.pk,
            Which::Sk => &mut self.sk,
            Which::Ct => &mut self.ct,
            Which::SsEnc => &mut self.ss_enc,
            Which::SsDec => &mut self.ss_dec,
            Which::SsExpected => &mut self.ss_expected,
        }
    }

    fn fields_mut(&mut self) -> [&mut BytesField; 6] {
        [
            &mut self.pk,
            &mut self.sk,
            &mut self.ct,
            &mut self.ss_enc,
            &mut self.ss_dec,
            &mut self.ss_expected,
        ]
    }

    /// Checks field `w` against the algorithm: decodes, length, PEM label.
    #[must_use]
    pub fn check(&self, w: Which) -> Check {
        let f = self.field(w);
        if f.is_empty() {
            return Check::Empty;
        }
        if let Some(label) = f.pem_label() {
            let want = codec::pem_label(&self.alg, f.kind);
            let want_exp = codec::pem_label(&self.alg, Kind::ExpandedSecretKey);
            if label != want && !(w == Which::Sk && label == want_exp) {
                return Check::Bad(format!("PEM label \"{label}\", expected \"{want}\""));
            }
        }
        let b = match f.get(self.enc) {
            Ok(b) => b,
            Err(e) => return Check::Bad(e),
        };
        let Some(s) = self.sizes() else {
            return Check::Bad("unknown algorithm".into());
        };
        let n = b.len();
        let (ok, note) = match w {
            Which::Pk => (n == s.public_key, ""),
            Which::Ct => (n == s.ciphertext, ""),
            Which::Sk if n == s.secret_key => (true, " seed form"),
            Which::Sk => (Some(n) == s.expanded_secret_key, " expanded"),
            Which::SsEnc | Which::SsDec | Which::SsExpected => (n == s.shared_key, ""),
        };
        if ok {
            Check::Ok(format!("{n} B{note} ok"))
        } else {
            let want = match w {
                Which::Pk => s.public_key.to_string(),
                Which::Ct => s.ciphertext.to_string(),
                Which::Sk => s.expanded_secret_key.map_or_else(
                    || s.secret_key.to_string(),
                    |e| format!("{} or {e}", s.secret_key),
                ),
                _ => s.shared_key.to_string(),
            };
            Check::Bad(format!("{n} B, expected {want}"))
        }
    }

    fn bytes_of(&self, w: Which) -> Option<Secret> {
        let f = self.field(w);
        if f.is_empty() {
            None
        } else {
            f.get(self.enc).ok()
        }
    }

    /// Sender's and receiver's shared keys are equal (`None` if either is missing).
    #[must_use]
    pub fn ss_match(&self) -> Option<bool> {
        Some(self.bytes_of(Which::SsEnc)? == self.bytes_of(Which::SsDec)?)
    }

    /// The expected shared key equals the computed one (receiver's if present, else
    /// sender's); `None` if there is nothing to compare.
    #[must_use]
    pub fn expected_match(&self) -> Option<bool> {
        let want = self.bytes_of(Which::SsExpected)?;
        let got = self
            .bytes_of(Which::SsDec)
            .or_else(|| self.bytes_of(Which::SsEnc))?;
        Some(want == got)
    }

    /// Changes the display encoding, re-encoding every field.
    pub fn set_encoding(&mut self, to: Encoding) {
        let (from, alg) = (self.enc, self.alg.clone());
        for f in self.fields_mut() {
            f.reencode(from, to, &alg);
        }
        self.sig.reencode(from, to);
        self.enc = to;
    }

    /// Changes the algorithm; clears the fields, which belong to the old one.
    pub fn set_alg(&mut self, alg: &str) {
        if alg != self.alg {
            self.alg = alg.to_string();
            for f in self.fields_mut() {
                f.clear();
            }
            self.hy.clear();
            if hex::decode(self.m.trim()).map_or(true, |b| b.len() != m_len(alg)) {
                self.m = default_m(alg);
            }
            let sizes = self.sizes().map_or_else(String::new, |s| {
                format!(
                    "pk {} B, sk {} B, ct {} B, ss {} B",
                    s.public_key, s.secret_key, s.ciphertext, s.shared_key
                )
            });
            self.log.push("select", alg, sizes, None, false);
        }
    }

    /// Runs an action once.
    pub fn run(&mut self, a: Action) {
        match a {
            Action::Keygen => self.keygen(),
            Action::Encap => self.encap(),
            Action::Decap => self.decap(),
            Action::FlipCt => self.flip_ct_byte(),
            Action::FlipEph => self.flip_eph_byte(),
        }
    }

    /// Generates a key pair into `pk`, `sk`.
    pub fn keygen(&mut self) {
        let alg = self.alg.clone();
        let r = (|| {
            let kem = self.kem()?;
            let mut rng = self.rng()?;
            let (res, took) = log::timed(|| kem.keygen(rng.as_mut()));
            let (sk, pk) = res.map_err(|e| e.to_string())?;
            let enc = self.enc;
            self.pk.set(enc, &alg, &pk);
            self.sk.set(enc, &alg, &sk);
            for f in [&mut self.ct, &mut self.ss_enc, &mut self.ss_dec] {
                f.clear();
            }
            self.hy.clear();
            let src = if self.use_seed { "seed" } else { "random" };
            Ok(done(
                format!(
                    "{src}: pk {} B {}, sk {} B",
                    pk.len(),
                    log::prefix(&pk),
                    sk.len()
                ),
                took,
            ))
        })();
        self.log_result("keygen", &alg, r);
    }

    /// Encapsulates to `pk` into `ct`, `ss_enc`.
    pub fn encap(&mut self) {
        let alg = self.alg.clone();
        let r = (|| {
            let kem = self.kem()?;
            let pk = self.pk.get(self.enc)?;
            let mut rng = self.encap_rng()?;
            let hybrid = HybridKem::by_name(&alg).ok();
            let ((ct, ss, trace), took) = if let Some(h) = &hybrid {
                let (res, took) = log::timed(|| h.encap_trace(&pk, rng.as_mut()));
                let (ct, t) = res.map_err(|e| e.to_string())?;
                ((ct, t.k_hybrid.clone(), Some(t)), took)
            } else {
                let (res, took) = log::timed(|| kem.encap(&pk, rng.as_mut()));
                let (ct, ss) = res.map_err(|e| e.to_string())?;
                ((ct, ss, None), took)
            };
            let enc = self.enc;
            self.ct.set(enc, &alg, &ct);
            self.ss_enc.set(enc, &alg, &ss);
            self.ss_dec.clear();
            let parts = trace
                .as_ref()
                .map_or_else(String::new, |t| format!("; {}", times_text(&t.times)));
            self.hy.clear();
            self.hy.send = trace;
            let src = if self.fixed_m { "fixed m" } else { "random" };
            Ok(done(
                format!(
                    "{src}: ct {} B {}, ss {} B{parts}",
                    ct.len(),
                    log::prefix(&ct),
                    ss.len()
                ),
                took,
            ))
        })();
        self.log_result("encap", &alg, r);
    }

    /// Decapsulates `ct` with `sk` into `ss_dec`.
    pub fn decap(&mut self) {
        let alg = self.alg.clone();
        let r = (|| {
            let kem = self.kem()?;
            let sk = self.sk.get(self.enc)?;
            let ct = self.ct.get(self.enc)?;
            self.hy.recv = None;
            self.hy.recv_err = None;
            let (ss, took, parts) = if let Ok(h) = HybridKem::by_name(&alg) {
                let (res, took) = log::timed(|| h.decap_trace(&sk, &ct));
                let t = res.map_err(|e| {
                    self.hy.recv_err = Some(e.to_string());
                    e.to_string()
                })?;
                let parts = format!("; {}", times_text(&t.times));
                let ss = t.k_hybrid.clone();
                self.hy.recv = Some(t);
                (ss, took, parts)
            } else {
                let (res, took) = log::timed(|| kem.decap(&sk, &ct));
                (res.map_err(|e| e.to_string())?, took, String::new())
            };
            let enc = self.enc;
            self.ss_dec.set(enc, &alg, &ss);
            let cmp = match self.ss_match() {
                Some(true) => ", sender's ss matches",
                Some(false) => ", sender's ss DIFFERS",
                None => "",
            };
            Ok(done(format!("ss {} B{cmp}{parts}", ss.len()), took))
        })();
        self.log_result("decap", &alg, r);
    }

    /// Flips the last byte of `ct` (in the PQC part for hybrids), so that
    /// decapsulation shows how the KEM rejects it.
    pub fn flip_ct_byte(&mut self) {
        let alg = self.alg.clone();
        let r = (|| {
            let mut ct = self.ct.get(self.enc)?;
            let i = ct.len().checked_sub(1).ok_or("ciphertext is empty")?;
            let old = ct[i];
            ct[i] ^= 0x01;
            let enc = self.enc;
            self.ct.set(enc, &alg, &ct);
            self.ss_dec.clear();
            self.hy.recv = None;
            self.hy.recv_err = None;
            Ok(Done {
                detail: format!("ct[{i}] {old:02x} -> {:02x}; decapsulate to see", ct[i]),
                took: None,
            })
        })();
        self.log_result("flip ct", &alg, r);
    }

    /// Flips the last byte of a hybrid's `eph_pk` (byte 64 of `ct`), so that the
    /// point is no longer on the curve and decapsulation fails.
    pub fn flip_eph_byte(&mut self) {
        let alg = self.alg.clone();
        let r = (|| {
            if !alg.contains('+') {
                return Err("eph_pk exists only in hybrid algorithms".to_string());
            }
            let mut ct = self.ct.get(self.enc)?;
            let i = 64;
            if ct.len() <= i {
                return Err("ciphertext is too short".into());
            }
            let old = ct[i];
            ct[i] ^= 0x01;
            let enc = self.enc;
            self.ct.set(enc, &alg, &ct);
            self.ss_dec.clear();
            self.hy.recv = None;
            self.hy.recv_err = None;
            Ok(Done {
                detail: format!(
                    "eph_pk byte {i} {old:02x} -> {:02x}; decapsulate to see",
                    ct[i]
                ),
                took: None,
            })
        })();
        self.log_result("flip eph", &alg, r);
    }

    /// The hybrid's parts `(pq, kdf)` if the selected algorithm is a hybrid.
    #[must_use]
    pub fn hybrid_parts(&self) -> Option<(String, Kdf)> {
        HybridKem::by_name(&self.alg)
            .ok()
            .map(|h| (h.pq().name().to_string(), h.kdf()))
    }

    /// Makes the selected algorithm a hybrid (for the Hybrid tab): keeps the PQC
    /// part if a single KEM is selected.
    pub fn ensure_hybrid(&mut self) {
        if self.hybrid_parts().is_none() {
            let pq = if SINGLE_KEMS.contains(&self.alg.as_str()) {
                self.alg.clone()
            } else {
                "smaug-t-3".into()
            };
            self.set_hybrid(&pq, Kdf::HkdfSha256);
        }
    }

    /// Makes the selected algorithm a single KEM (for the KEM tab, whose menu lists
    /// only single KEMs): a hybrid becomes its PQC part. Hybrids are chosen in the
    /// Hybrid tab.
    pub fn ensure_single(&mut self) {
        if let Some((pq, _)) = self.hybrid_parts() {
            self.set_alg(&pq);
        }
    }

    /// Selects the hybrid `p256 + pq / kdf`.
    pub fn set_hybrid(&mut self, pq: &str, kdf: Kdf) {
        let name = format!("p256+{pq}/{}", kdf.name());
        self.set_alg(&name);
    }

    /// Runs action `a` [`Session::repeat`] times and logs median/min/max. Fields are
    /// not changed.
    pub fn measure(&mut self, a: Action) {
        let alg = self.alg.clone();
        let n = self.repeat.max(1);
        let op = format!(
            "{} ×{n}",
            match a {
                Action::Keygen => "keygen",
                Action::Encap => "encap",
                Action::Decap => "decap",
                Action::FlipCt => "flip ct",
                Action::FlipEph => "flip eph",
            }
        );
        let r = (|| {
            let kem = self.kem()?;
            let mut runs = Vec::with_capacity(n);
            match a {
                Action::Keygen => {
                    for _ in 0..n {
                        let mut rng = self.rng()?;
                        let (res, t) = log::timed(|| kem.keygen(rng.as_mut()));
                        res.map_err(|e| e.to_string())?;
                        runs.push(t);
                    }
                }
                Action::Encap => {
                    let pk = self.pk.get(self.enc)?;
                    for _ in 0..n {
                        let mut rng = self.encap_rng()?;
                        let (res, t) = log::timed(|| kem.encap(&pk, rng.as_mut()));
                        res.map_err(|e| e.to_string())?;
                        runs.push(t);
                    }
                }
                Action::Decap => {
                    let sk = self.sk.get(self.enc)?;
                    let ct = self.ct.get(self.enc)?;
                    for _ in 0..n {
                        let (res, t) = log::timed(|| kem.decap(&sk, &ct));
                        res.map_err(|e| e.to_string())?;
                        runs.push(t);
                    }
                }
                Action::FlipCt | Action::FlipEph => return Err("not measurable".into()),
            }
            Ok(Done {
                detail: String::new(),
                took: Some(Took::from_runs(&runs)),
            })
        })();
        self.log_result(&op, &alg, r);
    }

    /// Loads field `w` from a file and logs it.
    pub fn load(&mut self, w: Which, path: &Path) {
        let (enc, alg) = (self.enc, self.alg.clone());
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let r = self.field_mut(w).load(path, enc, &alg).map(|label| {
            let n = self.field(w).get(enc).map_or(0, |b| b.len());
            let fmt = label.map_or_else(|| "binary".into(), |l| format!("PEM \"{l}\""));
            Done {
                detail: format!("{fmt}, {n} B into {}", w.title().to_lowercase()),
                took: None,
            }
        });
        self.log_result("load", &name, r);
        if let Check::Bad(m) = self.check(w) {
            self.log.push("check", &name, m, None, true);
        }
    }

    /// Saves field `w` to a file and logs it.
    pub fn save(&mut self, w: Which, path: &Path) {
        let (enc, alg) = (self.enc, self.alg.clone());
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let r = self.field(w).save(path, enc, &alg).map(|()| Done {
            detail: format!("{} saved", w.title().to_lowercase()),
            took: None,
        });
        self.log_result("save", &name, r);
    }

    /// Fills the KEM tab from KAT record `i` of the last run: seed, fixed input `m`
    /// (the DRBG bytes encapsulation drew), pk, sk, ct, and the expected shared key.
    pub fn open_kat_record(&mut self, i: usize) {
        let Some((alg, row)) = self
            .kat
            .as_ref()
            .and_then(|k| k.rows.get(i).map(|r| (k.alg.clone(), r.clone())))
        else {
            return;
        };
        let KatData::Kem(rec, got) = row.data else {
            return;
        };
        self.set_alg(&alg);
        let enc = self.enc;
        self.role = Role::Both;
        self.use_seed = true;
        self.seed = hex::encode(&rec.seed);
        self.fixed_m = true;
        self.m = hex::encode(&got.encap_input);
        self.pk.set(enc, &alg, &rec.pk);
        self.sk.set(enc, &alg, &rec.sk);
        self.ct.set(enc, &alg, &rec.ct);
        self.ss_expected.set(enc, &alg, &rec.ss);
        self.log.info(&format!(
            "KAT count {} opened in the KEM tab: KeyGen (Seed) and Encap (Fix m) reproduce it",
            rec.count
        ));
    }
}

fn hex_len_check(text: &str, want: usize) -> Check {
    match hex::decode(text.trim()) {
        Err(e) => Check::Bad(format!("hex: {e}")),
        Ok(b) if b.len() == want => Check::Ok(format!("{want} B ok")),
        Ok(b) => Check::Bad(format!("{} B, expected {want}", b.len())),
    }
}

fn times_text(t: &StepTimes) -> String {
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    format!(
        "PQC {:.3}, ECDH {:.3}, KDF {:.3} ms",
        ms(t.pq),
        ms(t.ecdh),
        ms(t.kdf)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn round_trip_in_every_encoding() {
        for enc in [Encoding::Hex, Encoding::Base64, Encoding::Pem] {
            for alg in [
                "smaug-t-1",
                "ml-kem-512",
                "ntru-plus-864",
                "p256+ntru-plus-768/hkdf-sha256",
                "p256+smaug-t-timer/sp800-56c-onestep-sha256",
            ] {
                let mut s = Session::default();
                s.set_alg(alg);
                s.set_encoding(enc);
                s.keygen();
                s.encap();
                s.decap();
                assert!(!s.last_failed(), "{alg}: {}", s.log.text(false));
                assert_eq!(s.ss_match(), Some(true), "{alg}");
                assert_eq!(s.ss_enc.get(enc).unwrap(), s.ss_dec.get(enc).unwrap());
            }
        }
    }

    #[test]
    fn encoding_switch_keeps_bytes() {
        let mut s = Session::default();
        s.keygen();
        let pk = s.pk.get(Encoding::Hex).unwrap();
        s.set_encoding(Encoding::Pem);
        assert!(
            s.pk.text
                .as_str()
                .starts_with("-----BEGIN KPQC-CALC smaug-t-3 PUBLIC KEY-----")
        );
        s.set_encoding(Encoding::Base64);
        assert_eq!(s.pk.get(Encoding::Base64).unwrap(), pk);
        assert!(s.sk.masked(false) && !s.pk.masked(false) && !s.sk.masked(true));
    }

    #[test]
    fn seed_reproduces_kat_public_key() {
        let dir = repo().join("apps/kpqc-cli/testdata/smaug-t-1-kat0");
        let mut s = Session::default();
        s.set_alg("smaug-t-1");
        s.use_seed = true;
        s.seed = std::fs::read_to_string(dir.join("seed.txt")).unwrap();
        s.keygen();
        let mut want = BytesField::new(Kind::PublicKey);
        want.load(&dir.join("pk.pem"), Encoding::Hex, "smaug-t-1")
            .unwrap();
        assert_eq!(
            s.pk.get(Encoding::Hex).unwrap(),
            want.get(Encoding::Hex).unwrap()
        );
        s.seed = "00".into();
        s.keygen();
        assert!(s.last_failed());
    }

    #[test]
    fn files_round_trip_and_match_cli_formats() {
        let dir = std::env::temp_dir().join(format!("kpqc-gui-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Session::default();
        s.keygen();
        for name in ["sk.pem", "sk.bin"] {
            s.sk.save(&dir.join(name), s.enc, &s.alg).unwrap();
            let mut f = BytesField::new(Kind::SecretKey);
            f.load(&dir.join(name), s.enc, &s.alg).unwrap();
            assert_eq!(f.get(s.enc).unwrap(), s.sk.get(s.enc).unwrap(), "{name}");
        }
        let pem = std::fs::read_to_string(dir.join("sk.pem")).unwrap();
        assert!(pem.starts_with("-----BEGIN KPQC-CALC smaug-t-3 SECRET KEY-----"));
        assert_eq!(std::fs::read(dir.join("sk.bin")).unwrap().len(), 64);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn first_diff_finds_position_and_count() {
        assert_eq!(first_diff(b"abcd", b"abcd"), None);
        assert_eq!(
            first_diff(b"abcd", b"abXY"),
            Some(ByteDiff { at: 2, count: 2 })
        );
        assert_eq!(
            first_diff(b"abcd", b"ab"),
            Some(ByteDiff { at: 2, count: 2 })
        );
        assert_eq!(
            first_diff(b"ab", b"aXcd"),
            Some(ByteDiff { at: 1, count: 3 })
        );
        assert!(diagnose(&["ct", "ss"]).contains("encapsulation"));
        assert!(diagnose(&["pk", "sk", "ct"]).contains("key generation"));
        assert!(
            diagnose(&["sig", "verify"]).contains("signing")
                && diagnose(&["verify"]).contains("does not verify")
        );
    }

    #[test]
    fn kat_record_opened_in_kem_tab_reproduces() {
        for (alg, m) in [
            ("smaug-t-1", 32),
            ("smaug-t-timer", 16),
            ("ntru-plus-768", 96),
        ] {
            let rsp = repo().join(kat_file(alg).unwrap());
            if !rsp.is_file() {
                return;
            }
            let mut s = Session::default();
            s.run_kat(alg, &rsp, Some(3));
            s.open_kat_record(2);
            assert_eq!(s.alg, alg);
            let KatData::Kem(rec, _) = s.kat.as_ref().unwrap().rows[2].data.clone() else {
                panic!("a KEM")
            };
            assert!(s.use_seed && s.fixed_m);
            assert_eq!(s.check_m(), Check::Ok(format!("{m} B ok")));
            s.keygen();
            assert_eq!(
                s.pk.get(s.enc).unwrap().as_slice(),
                rec.pk.as_slice(),
                "seed reproduces pk"
            );
            s.encap();
            assert_eq!(
                s.ct.get(s.enc).unwrap().as_slice(),
                rec.ct.as_slice(),
                "fixed m reproduces ct"
            );
            s.decap();
            assert_eq!(s.expected_match(), Some(true), "{}", s.log.text(false));
        }
    }

    #[test]
    fn run_all_covers_vectors_and_every_kat() {
        let mut s = Session::default();
        let root = repo();
        s.run_all(&root.join("apps/kpqc-cli/testdata"), &root, 2);
        assert_eq!(s.regression.len(), 1 + 7 + SIGNATURES.len());
        assert_eq!(s.regression[0].passed, 10);
        if root.join("baseline/smaug-t/kat").is_dir() {
            assert!(
                s.regression
                    .iter()
                    .all(|r| r.error.is_none() && r.passed == r.checked),
                "{:?}",
                s.regression
            );
        }
        assert!(s.kat.is_none(), "run all keeps the KAT tab's own result");
    }

    #[test]
    fn vectors_and_kat() {
        let mut s = Session::default();
        s.run_vectors(&repo().join("apps/kpqc-cli/testdata"));
        assert_eq!(s.vectors.len(), 10, "{}", s.log.text(false));
        assert!(
            s.vectors
                .iter()
                .all(|r| r.result.as_ref().is_ok_and(VectorReport::passed))
        );
        let rsp = repo().join("baseline/smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp");
        if rsp.is_file() {
            s.run_kat("smaug-t-1", &rsp, Some(3));
            let k = s.kat.as_ref().unwrap();
            assert_eq!((k.rows.len(), k.passed()), (3, 3));
        }
        s.run_vectors(&repo().join("docs"));
        assert!(s.last_failed());
    }

    #[test]
    fn errors_are_reported_not_panics() {
        let mut s = Session::default();
        s.encap();
        assert!(s.last_failed() && s.log.last().unwrap().detail.contains("empty"));
        s.pk.text.set("zz".into());
        s.encap();
        assert!(s.last_failed());
        assert_eq!(algorithm_table().len(), 30);
        assert_eq!(signature_table().len(), 9);
    }

    #[test]
    fn fixed_m_makes_the_shared_key_reproducible() {
        for alg in [
            "smaug-t-3",
            "smaug-t-timer",
            "ml-kem-768",
            "ntru-plus-1152",
            "p256+ml-kem-512/hkdf-sha256",
            "p256+ntru-plus-768/hkdf-sha256",
        ] {
            let mut s = Session::default();
            s.set_alg(alg);
            assert_eq!(s.m, default_m(alg));
            assert_eq!(s.check_m(), Check::Ok(format!("{} B ok", m_len(alg))));
            s.use_seed = true;
            s.keygen();
            s.fixed_m = true;
            s.encap();
            let (ct1, ss1) = (s.ct.get(s.enc).unwrap(), s.ss_enc.get(s.enc).unwrap());
            s.encap();
            assert_eq!(
                (s.ct.get(s.enc).unwrap(), s.ss_enc.get(s.enc).unwrap()),
                (ct1, ss1.clone()),
                "{alg}"
            );
            s.decap();
            assert_eq!(s.ss_match(), Some(true), "{alg}");
            s.m = "ff".repeat(m_len(alg));
            s.encap();
            assert_ne!(s.ss_enc.get(s.enc).unwrap(), ss1, "{alg}");
            s.m = "00".into();
            s.encap();
            assert!(s.last_failed() && matches!(s.check_m(), Check::Bad(_)));
        }
    }

    #[test]
    fn default_seed_is_the_kat_seed() {
        let s = Session::default();
        assert_eq!(s.check_seed(), Check::Ok("48 B ok".into()));
        let kat0 =
            std::fs::read_to_string(repo().join("apps/kpqc-cli/testdata/smaug-t-1-kat0/seed.txt"))
                .unwrap();
        assert_eq!(s.seed, kat0.trim().to_lowercase());
    }

    #[test]
    fn roles_offer_their_actions_and_fields() {
        assert_eq!(Role::Sender.actions(), &[Action::Encap]);
        assert!(!Role::Sender.fields().contains(&Which::Sk));
        assert!(
            Role::Receiver.actions().contains(&Action::Decap)
                && !Role::Receiver.actions().contains(&Action::Encap)
        );
        assert!(!Role::Receiver.shared_keys().contains(&Which::SsEnc));
        assert_eq!(Role::Both.actions().len(), 4);
        assert!(Action::Encap.measurable() && !Action::FlipCt.measurable());
    }

    #[test]
    fn live_checks_lengths_and_labels() {
        let mut s = Session::default();
        assert_eq!(s.check(Which::Pk), Check::Empty);
        s.keygen();
        assert_eq!(s.check(Which::Pk), Check::Ok("1088 B ok".into()));
        assert_eq!(s.check(Which::Sk), Check::Ok("64 B seed form ok".into()));
        let exp = kem_by_name("smaug-t-3")
            .unwrap()
            .expanded_secret_key(&s.sk.get(s.enc).unwrap())
            .unwrap();
        s.sk.set(s.enc, "smaug-t-3", &exp);
        assert!(matches!(s.check(Which::Sk), Check::Ok(m) if m.contains("expanded")));
        s.pk.set(s.enc, "smaug-t-3", &[0; 10]);
        assert_eq!(s.check(Which::Pk), Check::Bad("10 B, expected 1088".into()));
        s.pk.set(Encoding::Pem, "ml-kem-768", &[0; 1088]);
        assert!(matches!(s.check(Which::Pk), Check::Bad(m) if m.contains("ml-kem-768")));
        s.ct.text.set("not hex".into());
        assert!(matches!(s.check(Which::Ct), Check::Bad(_)));
    }

    #[test]
    fn explicit_rejection_is_an_error() {
        let explicit = |alg: &str| kem_by_name(alg).is_ok_and(|k| k.explicit_rejection());
        assert!(explicit("ntru-plus-768") && !explicit("smaug-t-3"));
        assert!(explicit("p256+ntru-plus-768/hkdf-sha256"));
        let mut s = Session::default();
        s.set_alg("ntru-plus-768");
        s.keygen();
        s.encap();
        s.decap();
        assert_eq!(s.ss_match(), Some(true));
        s.flip_ct_byte();
        s.decap();
        assert!(s.last_failed());
        assert_eq!(s.ss_match(), None, "no key is shown");
        assert!(
            s.log
                .last()
                .unwrap()
                .detail
                .contains("decapsulation failed")
        );
    }

    #[test]
    fn shared_key_badges_and_implicit_rejection() {
        let mut s = Session::default();
        s.keygen();
        s.encap();
        assert_eq!(s.ss_match(), None);
        assert_eq!(s.expected_match(), None);
        s.decap();
        assert_eq!(s.ss_match(), Some(true));
        let ss = s.ss_dec.get(s.enc).unwrap();
        s.ss_expected.set(s.enc, &s.alg.clone(), &ss);
        assert_eq!(s.expected_match(), Some(true));
        s.flip_ct_byte();
        assert!(!s.last_failed());
        s.decap();
        assert!(
            !s.last_failed(),
            "implicit rejection gives a key, not an error"
        );
        assert_eq!(s.ss_match(), Some(false));
        assert_eq!(s.expected_match(), Some(false));
        assert!(s.log.last().unwrap().detail.contains("DIFFERS"));
    }

    #[test]
    fn measure_logs_stats_and_keeps_fields() {
        let mut s = Session {
            repeat: 5,
            ..Session::default()
        };
        s.keygen();
        let pk = s.pk.text.as_str().to_string();
        for a in [Action::Keygen, Action::Encap, Action::Decap] {
            s.ss_enc.clear();
            if a == Action::Decap {
                s.encap();
            }
            s.measure(a);
            let e = s.log.last().unwrap();
            assert!(!e.error && e.op.ends_with("×5"), "{a:?}: {}", e.line());
            assert!(matches!(e.took, Some(Took::Repeated { .. })));
        }
        assert_eq!(s.pk.text.as_str(), pk);
        let e = s.log.entries.iter().find(|e| e.op == "keygen").unwrap();
        assert!(matches!(e.took, Some(Took::Once(t)) if t >= 0.0));
    }

    #[test]
    fn log_never_holds_secret_values() {
        let mut s = Session::default();
        s.keygen();
        s.encap();
        s.decap();
        let mut h = Session::default();
        h.set_alg("p256+smaug-t-1/hkdf-sha256");
        h.keygen();
        h.encap();
        h.decap();
        let hy = h.log.text(false);
        assert!(
            hy.contains("PQC ") && hy.contains("ECDH ") && hy.contains("KDF "),
            "step times logged"
        );
        for secret in [h.sk.get(h.enc).unwrap(), h.ss_dec.get(h.enc).unwrap()] {
            assert!(
                !hy.contains(&hex::encode(&secret[..8])),
                "secret prefix in log"
            );
        }
        let text = s.log.text(false);
        for secret in [s.sk.get(s.enc).unwrap(), s.ss_dec.get(s.enc).unwrap()] {
            assert!(
                !text.contains(&hex::encode(&secret[..8])),
                "secret prefix in log"
            );
        }
        let pk = s.pk.get(s.enc).unwrap();
        assert!(text.contains(&hex::encode(&pk[..8])));
        assert!(text.lines().next().unwrap().contains("build"));
    }

    #[test]
    fn menus_put_kpqc_first_and_fit_without_scrolling() {
        let singles = [
            "smaug-t-1",
            "smaug-t-3",
            "smaug-t-5",
            "smaug-t-timer",
            "ntru-plus-768",
            "ntru-plus-864",
            "ntru-plus-1152",
            "ml-kem-512",
            "ml-kem-768",
            "ml-kem-1024",
        ];
        assert_eq!(menu_order(SINGLE_KEMS.to_vec()), singles);
        let all = menu_order(kem_names());
        assert_eq!(all.len(), kem_names().len());
        assert_eq!(all[..10], singles.map(String::from));
        assert!(all[10].starts_with("p256+smaug-t-1/"), "{}", all[10]);
        assert!(all[18].starts_with("p256+ntru-plus-768/"), "{}", all[18]);
        // Between the KEM and Hybrid tabs the PQC part goes along.
        let mut s = Session::default();
        s.set_alg("ntru-plus-768");
        s.ensure_hybrid();
        assert_eq!(s.alg, "p256+ntru-plus-768/hkdf-sha256");
        s.ensure_single();
        assert_eq!(s.alg, "ntru-plus-768");
        s.keygen();
        let pk = s.pk.get(s.enc).unwrap();
        s.ensure_single();
        assert_eq!(s.pk.get(s.enc).unwrap(), pk, "a single KEM stays as it is");
        let kat: Vec<_> = kat_algorithms().collect();
        // ML-KEM has no KAT file in this repository.
        assert_eq!(kat[..7], singles[..7]);
        assert_eq!(kat[7..], *SIGNATURES);
        // Every single KEM is in sight when a menu opens (rows plus spacing).
        assert!(
            singles.len() as f32 * (crate::theme::ROW_HEIGHT + 4.0) <= crate::theme::LIST_HEIGHT
        );
    }

    #[test]
    fn load_is_logged_with_label() {
        let dir = repo().join("apps/kpqc-cli/testdata/smaug-t-1-kat0");
        let mut s = Session::default();
        s.set_alg("smaug-t-1");
        s.load(Which::Pk, &dir.join("pk.pem"));
        let e = s.log.last().unwrap();
        assert!(
            !e.error && e.detail.contains("PEM \"KPQC-CALC smaug-t-1 PUBLIC KEY\""),
            "{}",
            e.line()
        );
        s.set_alg("smaug-t-3");
        s.load(Which::Pk, &dir.join("pk.pem"));
        assert!(s.last_failed(), "wrong algorithm is flagged after load");
    }
}
