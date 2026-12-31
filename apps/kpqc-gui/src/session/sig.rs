//! State and operations of the Signature tab, without drawing code. Design:
//! `docs/calc/signature-ux.md`.

use super::{
    BytesField, Check, DEFAULT_SEED, Done, KatData, Session, done, hex_len_check, seed_rng,
};
use crate::log::{self, Took};
use calc_core::codec::{self, Encoding, Kind};
use calc_core::rng::FixedRng;
use calc_core::sig::with_large_stack;
use calc_core::{DynSig, Error, OsRng, Secret, SigSizes, sig_by_name};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Values longer than this are shown shortened until the user asks for all of it.
pub const LONG_VALUE: usize = 4096;
/// Bytes shown of a long value.
pub const LONG_SHOWN: usize = 256;
/// An action that ends within this time is shown as done at once.
const AT_ONCE: Duration = Duration::from_millis(40);

/// Whose side the user plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigRole {
    /// Both sides.
    #[default]
    Both,
    /// Owns the key pair and signs.
    Signer,
    /// Has the public key, a message and a signature.
    Verifier,
}

/// An action that can be run and timed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAction {
    /// Generate a key pair.
    Keygen,
    /// Sign the message.
    Sign,
    /// Verify the signature.
    Verify,
}

impl SigAction {
    /// Button text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Keygen => "KeyGen",
            Self::Sign => "Sign",
            Self::Verify => "Verify",
        }
    }

    const fn op(self) -> &'static str {
        match self {
            Self::Keygen => "keygen",
            Self::Sign => "sign",
            Self::Verify => "verify",
        }
    }
}

impl SigRole {
    /// Actions offered to this role, in order.
    #[must_use]
    pub const fn actions(self) -> &'static [SigAction] {
        match self {
            Self::Both => &[SigAction::Keygen, SigAction::Sign, SigAction::Verify],
            Self::Signer => &[SigAction::Keygen, SigAction::Sign],
            Self::Verifier => &[SigAction::Verify],
        }
    }

    /// Fields shown to this role, in order.
    #[must_use]
    pub const fn fields(self) -> &'static [SigField] {
        match self {
            Self::Both | Self::Signer => &[SigField::Sk, SigField::Pk, SigField::Sig],
            Self::Verifier => &[SigField::Pk, SigField::Sig],
        }
    }

    /// This role verifies (verdict and "Try a change" are shown).
    #[must_use]
    pub const fn verifies(self) -> bool {
        !matches!(self, Self::Signer)
    }
}

/// A byte-string field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigField {
    /// Public key.
    Pk,
    /// Secret key.
    Sk,
    /// Signature.
    Sig,
}

impl SigField {
    /// Title in the UI.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Pk => "Public key",
            Self::Sk => "Secret key",
            Self::Sig => "Signature",
        }
    }

    /// Default file name stem for saving.
    #[must_use]
    pub const fn file_stem(self) -> &'static str {
        match self {
            Self::Pk => "pk",
            Self::Sk => "sk",
            Self::Sig => "sig",
        }
    }
}

/// Where the randomness of a signature comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignMode {
    /// OS random numbers.
    #[default]
    Random,
    /// None: the same inputs give the same signature.
    Deterministic,
    /// The bytes in [`SigState::rnd`] (offered for a KAT record).
    Fixed,
}

/// Bytes the user types, as text (UTF-8) or hex.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ByteInput {
    /// The text is hex.
    pub hex: bool,
    /// What was typed.
    pub text: String,
}

/// `b` as text that the user can edit without surprises (no control characters except
/// line breaks and tabs).
fn as_text(b: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(b).ok()?;
    s.chars()
        .all(|c| !c.is_control() || c == '\n' || c == '\t')
        .then(|| s.to_string())
}

impl ByteInput {
    /// Hex of `b`.
    #[must_use]
    pub fn from_hex_of(b: &[u8]) -> Self {
        Self {
            hex: true,
            text: hex::encode(b),
        }
    }

    /// The bytes. Text is UTF-8 with LF line breaks, and nothing added.
    ///
    /// # Errors
    /// A message for bad hex.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        if self.hex {
            return codec::decode_text(Encoding::Hex, &self.text)
                .map(|b| b.to_vec())
                .map_err(|e| e.to_string());
        }
        Ok(self.text.replace("\r\n", "\n").into_bytes())
    }

    /// Switches between text and hex, keeping the bytes.
    ///
    /// # Errors
    /// A message (and no change) if the bytes cannot be shown the other way.
    pub fn set_hex(&mut self, hex: bool) -> Result<(), String> {
        if hex == self.hex {
            return Ok(());
        }
        let b = self.bytes()?;
        *self = if hex {
            Self::from_hex_of(&b)
        } else {
            Self {
                hex,
                text: as_text(&b).ok_or("these bytes are not text; kept as hex")?,
            }
        };
        Ok(())
    }

    /// With the last byte changed; `None` if empty or malformed.
    fn change_last(&self) -> Option<(Self, ByteChange)> {
        let mut b = self.bytes().ok()?;
        let c = flip(&mut b, |n| n - 1)?;
        let out = match as_text(&b) {
            Some(text) if !self.hex => Self { hex: false, text },
            _ => Self::from_hex_of(&b),
        };
        Some((out, c))
    }
}

/// A message read from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgFile {
    /// File name.
    pub name: String,
    /// Contents, as they are.
    pub bytes: Arc<Vec<u8>>,
    /// First 8 bytes of the SHA-256, in hex.
    pub sha256: String,
}

impl MsgFile {
    fn new(name: String, bytes: Vec<u8>) -> Self {
        Self {
            name,
            sha256: hex::encode(&codec::sha256(&bytes)[..8]),
            bytes: Arc::new(bytes),
        }
    }
}

/// How the message is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgSource {
    /// Typed text.
    Text,
    /// Typed hex.
    Hex,
    /// A file.
    File,
}

/// The message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// Use [`Message::file`], not [`Message::input`].
    pub from_file: bool,
    /// Typed message.
    pub input: ByteInput,
    /// File message.
    pub file: Option<MsgFile>,
}

impl Message {
    /// How the message is given.
    #[must_use]
    pub const fn source(&self) -> MsgSource {
        match (self.from_file, self.input.hex) {
            (true, _) => MsgSource::File,
            (false, true) => MsgSource::Hex,
            (false, false) => MsgSource::Text,
        }
    }

    /// The bytes to sign.
    ///
    /// # Errors
    /// A message for bad hex, or if no file was chosen.
    pub fn bytes(&self) -> Result<Arc<Vec<u8>>, String> {
        if self.from_file {
            return self
                .file
                .as_ref()
                .map(|f| f.bytes.clone())
                .ok_or_else(|| "no message file chosen".into());
        }
        self.input.bytes().map(Arc::new)
    }

    fn change_last(&self) -> Option<(Self, ByteChange)> {
        let mut out = self.clone();
        if self.from_file {
            let f = self.file.as_ref()?;
            let mut b = f.bytes.to_vec();
            let c = flip(&mut b, |n| n - 1)?;
            out.file = Some(MsgFile::new(f.name.clone(), b));
            return Some((out, c));
        }
        let (input, c) = self.input.change_last()?;
        out.input = input;
        Some((out, c))
    }
}

/// What "Flip byte" did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteChange {
    at: usize,
    old: u8,
    new: u8,
}

/// Flips one bit of the byte at `at(len)`; `None` if `b` is empty.
fn flip(b: &mut [u8], at: impl Fn(usize) -> usize) -> Option<ByteChange> {
    if b.is_empty() {
        return None;
    }
    let at = at(b.len());
    let old = b[at];
    b[at] ^= 1;
    Some(ByteChange {
        at,
        old,
        new: b[at],
    })
}

/// What "Flip byte" changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Target {
    /// The signature.
    #[default]
    Signature,
    /// The message.
    Message,
    /// The context.
    Context,
    /// The public key.
    PublicKey,
}

impl Target {
    /// Name in the UI and the log.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Signature => "Signature",
            Self::Message => "Message",
            Self::Context => "Context",
            Self::PublicKey => "Public key",
        }
    }
}

/// Value of a [`Target`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Bytes(Vec<u8>),
    Input(ByteInput),
    Msg(Message),
}

/// A change that "Restore" takes back.
struct Change {
    target: Target,
    before: Value,
    after: Value,
}

/// Outcome of the last verification of the current inputs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Verdict {
    /// Not verified since the last change.
    #[default]
    NotChecked,
    /// The signature is valid.
    Valid(String),
    /// Well-formed, but it does not verify.
    NotValid(String),
    /// Malformed input: nothing was verified.
    CannotCheck(String),
}

/// The inputs a verdict is about.
struct Inputs {
    alg: String,
    pk: String,
    sig: String,
    msg: Message,
    ctx: ByteInput,
}

impl Inputs {
    fn of(s: &SigState) -> Self {
        Self {
            alg: s.alg.clone(),
            pk: s.pk.text.as_str().into(),
            sig: s.signature.text.as_str().into(),
            msg: s.msg.clone(),
            ctx: s.ctx.clone(),
        }
    }

    fn same(&self, s: &SigState) -> bool {
        self.alg == s.alg
            && self.pk == s.pk.text.as_str()
            && self.sig == s.signature.text.as_str()
            && self.msg == s.msg
            && self.ctx == s.ctx
    }
}

/// A running timing measurement.
pub struct Job {
    /// What is measured.
    pub action: SigAction,
    /// Runs wanted.
    pub total: usize,
    alg: String,
    finished: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Result<Vec<Duration>, String>>,
}

impl Job {
    /// Runs done so far.
    #[must_use]
    pub fn progress(&self) -> usize {
        self.finished.load(Ordering::Relaxed)
    }

    /// Asks the measurement to end after the current run.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// What an action computed.
enum Outcome {
    Keygen {
        res: Result<(Secret, Vec<u8>), String>,
        took: Duration,
    },
    Sign {
        res: Result<Vec<u8>, Error>,
        took: Duration,
        pk: Option<Vec<u8>>,
        msg: usize,
        ctx: usize,
    },
    Verify {
        res: Result<(), Error>,
        took: Duration,
        msg: usize,
        ctx: usize,
    },
}

/// An action with its inputs, ready to run on a thread with enough stack.
type Prepared = Box<dyn FnOnce() -> Outcome + Send>;

/// An action that is running once.
pub struct Work {
    /// Which one.
    pub action: SigAction,
    handle: JoinHandle<Outcome>,
}

/// What the signature of a KAT record must equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    /// The signature in the file.
    Sig(Vec<u8>),
    /// Its SHA-256: the AIMer files do not hold the signature.
    Sha256([u8; 32]),
}

/// State of the Signature tab.
pub struct SigState {
    /// Selected algorithm.
    pub alg: String,
    /// Role.
    pub role: SigRole,
    /// Key generation uses [`SigState::seed`].
    pub use_seed: bool,
    /// 48-byte CTR_DRBG seed, hex.
    pub seed: String,
    /// Randomness of signatures.
    pub mode: SignMode,
    /// Fixed signing randomness, hex.
    pub rnd: String,
    /// A KAT record was opened: offer [`SignMode::Fixed`].
    pub rnd_offered: bool,
    /// Message.
    pub msg: Message,
    /// Context.
    pub ctx: ByteInput,
    /// Public key.
    pub pk: BytesField,
    /// Secret key.
    pub sk: BytesField,
    /// Signature.
    pub signature: BytesField,
    /// Signature of the opened KAT record.
    pub expected: Option<Expected>,
    /// What "Flip byte" changes.
    pub target: Target,
    /// Show long values in full.
    pub show_all: bool,
    /// Running measurement.
    pub job: Option<Job>,
    /// Running single action: the tab is not editable.
    pub work: Option<Work>,
    verdict: Verdict,
    checked: Option<Inputs>,
    changes: Vec<Change>,
}

impl Default for SigState {
    fn default() -> Self {
        Self {
            alg: "haetae-3".into(),
            role: SigRole::Both,
            use_seed: false,
            seed: DEFAULT_SEED.into(),
            mode: SignMode::Random,
            rnd: String::new(),
            rnd_offered: false,
            msg: Message {
                input: ByteInput {
                    hex: false,
                    text: "message to sign".into(),
                },
                ..Message::default()
            },
            ctx: ByteInput::default(),
            pk: BytesField::new(Kind::PublicKey),
            sk: BytesField::new(Kind::SecretKey),
            signature: BytesField::new(Kind::Signature),
            expected: None,
            target: Target::Signature,
            show_all: false,
            job: None,
            work: None,
            verdict: Verdict::NotChecked,
            checked: None,
            changes: Vec::new(),
        }
    }
}

impl SigState {
    /// The field `w`.
    #[must_use]
    pub const fn field(&self, w: SigField) -> &BytesField {
        match w {
            SigField::Pk => &self.pk,
            SigField::Sk => &self.sk,
            SigField::Sig => &self.signature,
        }
    }

    /// The field `w`, mutable.
    pub const fn field_mut(&mut self, w: SigField) -> &mut BytesField {
        match w {
            SigField::Pk => &mut self.pk,
            SigField::Sk => &mut self.sk,
            SigField::Sig => &mut self.signature,
        }
    }

    /// Sizes of the selected algorithm.
    #[must_use]
    pub fn sizes(&self) -> Option<SigSizes> {
        sig_by_name(&self.alg).ok().map(|a| a.sizes())
    }

    /// The verdict on the current inputs.
    #[must_use]
    pub const fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// Checks the seed.
    #[must_use]
    pub fn check_seed(&self) -> Check {
        hex_len_check(&self.seed, 48)
    }

    /// Checks the fixed signing randomness.
    #[must_use]
    pub fn check_rnd(&self) -> Check {
        hex_len_check(&self.rnd, self.sizes().map_or(0, |s| s.sign_random))
    }

    /// Checks the context: bad hex, or too long.
    #[must_use]
    pub fn check_ctx(&self) -> Check {
        let max = self.sizes().map_or(0, |s| s.max_context);
        match self.ctx.bytes() {
            Err(e) => Check::Bad(e),
            Ok(b) if b.len() > max => Check::Bad(format!("{} B, at most {max}", b.len())),
            Ok(b) if b.is_empty() => Check::Empty,
            Ok(b) => Check::Ok(format!("{} B", b.len())),
        }
    }

    /// The target already has a changed byte (Restore first).
    #[must_use]
    pub fn is_changed(&self, t: Target) -> bool {
        self.changes.iter().any(|c| c.target == t)
    }

    /// There is something to restore.
    #[must_use]
    pub const fn can_restore(&self) -> bool {
        !self.changes.is_empty()
    }

    /// The signature equals the one of the opened KAT record (`None`: nothing to compare).
    #[must_use]
    pub fn expected_match(&self, enc: Encoding) -> Option<bool> {
        let want = self.expected.as_ref()?;
        let sig = self.signature.get(enc).ok()?;
        Some(match want {
            Expected::Sig(b) => sig.as_slice() == b.as_slice(),
            Expected::Sha256(h) => codec::sha256(&sig) == *h,
        })
    }

    /// For a long value that is not shown in full: its length and the first bytes in hex.
    #[must_use]
    pub fn shortened(&self, w: SigField, enc: Encoding) -> Option<(usize, String)> {
        // Every encoding has more characters than bytes: skip decoding short text.
        if self.show_all || self.field(w).text.as_str().len() <= LONG_VALUE {
            return None;
        }
        let b = self.field(w).get(enc).ok()?;
        (b.len() > LONG_VALUE).then(|| (b.len(), hex::encode(&b[..LONG_SHOWN])))
    }

    fn clear_verdict(&mut self) {
        self.verdict = Verdict::NotChecked;
        self.checked = None;
    }

    fn value(&self, t: Target, enc: Encoding) -> Option<Value> {
        Some(match t {
            Target::Signature => Value::Bytes(self.signature.get(enc).ok()?.to_vec()),
            Target::PublicKey => Value::Bytes(self.pk.get(enc).ok()?.to_vec()),
            Target::Message => Value::Msg(self.msg.clone()),
            Target::Context => Value::Input(self.ctx.clone()),
        })
    }

    fn set_value(&mut self, t: Target, enc: Encoding, v: Value) {
        let alg = self.alg.clone();
        match (t, v) {
            (Target::Signature, Value::Bytes(b)) => self.signature.set(enc, &alg, &b),
            (Target::PublicKey, Value::Bytes(b)) => self.pk.set(enc, &alg, &b),
            (_, Value::Msg(m)) => self.msg = m,
            (_, Value::Input(c)) => self.ctx = c,
            (Target::Message | Target::Context, Value::Bytes(_)) => {}
        }
    }

    /// Re-encodes the fields; the bytes stay, so the verdict does, too.
    pub(super) fn reencode(&mut self, from: Encoding, to: Encoding) {
        let current = self.checked.as_ref().is_some_and(|c| c.same(self));
        let alg = self.alg.clone();
        for f in [&mut self.pk, &mut self.sk, &mut self.signature] {
            f.reencode(from, to, &alg);
        }
        if current {
            self.checked = Some(Inputs::of(self));
        }
    }

    fn sign_rng(&self) -> Result<SignRng, String> {
        Ok(match self.mode {
            SignMode::Random => SignRng::Os,
            SignMode::Deterministic => SignRng::None,
            SignMode::Fixed => {
                if let Check::Bad(e) = self.check_rnd() {
                    return Err(format!("rnd: {e}"));
                }
                SignRng::Fixed(hex::decode(self.rnd.trim()).map_err(|e| e.to_string())?)
            }
        })
    }
}

/// `sig_by_name` with a text error.
fn algorithm(name: &str) -> Result<Box<dyn DynSig>, String> {
    sig_by_name(name).map_err(|e| e.to_string())
}

/// The random numbers of a signature.
enum SignRng {
    Os,
    None,
    Fixed(Vec<u8>),
}

impl SignRng {
    fn sign(&self, alg: &dyn DynSig, sk: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Os => alg.sign(sk, ctx, msg, &mut OsRng),
            Self::None => alg.sign_deterministic(sk, ctx, msg),
            Self::Fixed(b) => alg.sign(sk, ctx, msg, &mut FixedRng::new(b.clone())),
        }
    }
}

/// Decoded inputs of a verification.
struct ToVerify {
    alg: Box<dyn DynSig>,
    pk: Secret,
    ctx: Vec<u8>,
    msg: Arc<Vec<u8>>,
    sig: Secret,
}

fn ctx_text(n: usize) -> String {
    if n == 0 {
        "no context".into()
    } else {
        format!("context {n} B")
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

impl Session {
    /// Once per frame: a verdict on inputs that have changed since is cleared, a change
    /// that was edited over is forgotten, a finished action or measurement is taken in.
    pub fn sig_tick(&mut self) {
        self.take_work(false);
        let enc = self.enc;
        let s = &mut self.sig;
        if s.checked.as_ref().is_some_and(|c| !c.same(s)) {
            s.clear_verdict();
        }
        let changes = std::mem::take(&mut s.changes);
        s.changes = changes
            .into_iter()
            .filter(|c| s.value(c.target, enc).as_ref() == Some(&c.after))
            .collect();
        if s.job.as_ref().is_some_and(|j| j.handle.is_finished())
            && let Some(job) = s.job.take()
        {
            self.log_job(job);
        }
    }

    /// Selects the algorithm; clears keys and signature. Message and context stay.
    pub fn set_sig_alg(&mut self, alg: &str) {
        if alg == self.sig.alg {
            return;
        }
        let s = &mut self.sig;
        s.alg = alg.into();
        for f in [&mut s.pk, &mut s.sk, &mut s.signature] {
            f.clear();
        }
        s.expected = None;
        s.rnd_offered = false;
        if s.mode == SignMode::Fixed {
            s.mode = SignMode::Random;
        }
        s.changes.clear();
        s.clear_verdict();
        let sizes = s.sizes().map_or_else(String::new, |z| {
            format!(
                "pk {} B, sk {} B, sig {} B",
                z.public_key, z.secret_key, z.signature
            )
        });
        self.log.push("select", alg, sizes, None, false);
    }

    /// Checks field `w`: decodes, length, PEM label.
    #[must_use]
    pub fn sig_check(&self, w: SigField) -> Check {
        let s = &self.sig;
        let f = s.field(w);
        if f.is_empty() {
            return Check::Empty;
        }
        if let Some(label) = f.pem_label() {
            let want = codec::pem_label(&s.alg, f.kind);
            let want_exp = codec::pem_label(&s.alg, Kind::ExpandedSecretKey);
            if label != want && !(w == SigField::Sk && label == want_exp) {
                return Check::Bad(format!("PEM label \"{label}\", expected \"{want}\""));
            }
        }
        let n = match f.get(self.enc) {
            Ok(b) => b.len(),
            Err(e) => return Check::Bad(e),
        };
        let Ok(alg) = sig_by_name(&s.alg) else {
            return Check::Bad("unknown algorithm".into());
        };
        let z = alg.sizes();
        let (want, note) = match w {
            SigField::Pk => (z.public_key, String::new()),
            SigField::Sig => (z.signature, String::new()),
            SigField::Sk if Some(n) == z.expanded_secret_key => (n, " expanded".into()),
            SigField::Sk => (z.secret_key, format!(" {}", alg.secret_key_form())),
        };
        if n == want {
            return Check::Ok(format!("{n} B{note} ok"));
        }
        match z.expanded_secret_key {
            Some(e) if w == SigField::Sk => Check::Bad(format!("{n} B, expected {want} or {e}")),
            _ => Check::Bad(format!("{n} B, expected {want}")),
        }
    }

    /// Runs an action once and waits for it.
    #[cfg(any(test, feature = "shot"))]
    pub fn sig_run(&mut self, a: SigAction) {
        self.sig_wait();
        let r = self.prepare(a).map(with_large_stack);
        self.finish(a, r);
    }

    /// Generates a key pair.
    #[cfg(any(test, feature = "shot"))]
    pub fn sig_keygen(&mut self) {
        self.sig_run(SigAction::Keygen);
    }

    /// Signs the message.
    #[cfg(any(test, feature = "shot"))]
    pub fn sig_sign(&mut self) {
        self.sig_run(SigAction::Sign);
    }

    /// Verifies the signature and sets the verdict.
    #[cfg(any(test, feature = "shot"))]
    pub fn sig_verify(&mut self) {
        self.sig_run(SigAction::Verify);
    }

    /// Runs an action once on its own thread, so that the window keeps drawing. A fast
    /// one is finished when this returns; else [`Session::sig_tick`] takes the result.
    /// The inputs must not be edited while [`SigState::work`] is there.
    pub fn sig_start(&mut self, a: SigAction) {
        if self.sig.work.is_some() {
            return;
        }
        match self.prepare(a) {
            Err(e) => self.finish(a, Err(e)),
            Ok(f) => {
                let handle = std::thread::spawn(move || with_large_stack(f));
                let until = Instant::now() + AT_ONCE;
                while !handle.is_finished() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(1));
                }
                self.sig.work = Some(Work { action: a, handle });
                self.take_work(false);
            }
        }
    }

    /// Waits for a running action.
    fn sig_wait(&mut self) {
        self.take_work(true);
    }

    fn take_work(&mut self, wait: bool) {
        if self
            .sig
            .work
            .as_ref()
            .is_some_and(|w| wait || w.handle.is_finished())
            && let Some(w) = self.sig.work.take()
        {
            let r = w
                .handle
                .join()
                .map_err(|_| "the operation failed".to_string());
            self.finish(w.action, r);
        }
    }

    /// Reads the inputs of action `a`; the result does the work.
    fn prepare(&self, a: SigAction) -> Result<Prepared, String> {
        let s = &self.sig;
        if a == SigAction::Verify {
            let v = self.to_verify()?;
            return Ok(Box::new(move || {
                let (res, took) = log::timed(|| v.alg.verify(&v.pk, &v.ctx, &v.msg, &v.sig));
                Outcome::Verify {
                    res,
                    took,
                    msg: v.msg.len(),
                    ctx: v.ctx.len(),
                }
            }));
        }
        let alg = algorithm(&s.alg)?;
        if a == SigAction::Keygen {
            let (use_seed, seed) = (s.use_seed, s.seed.clone());
            seed_rng(use_seed, &seed)?;
            return Ok(Box::new(move || {
                let (res, took) = log::timed(|| {
                    let mut rng = seed_rng(use_seed, &seed)?;
                    alg.keygen(rng.as_mut()).map_err(|e| e.to_string())
                });
                Outcome::Keygen { res, took }
            }));
        }
        let sk = s.sk.get(self.enc)?;
        let ctx = s.ctx.bytes().map_err(|e| format!("context: {e}"))?;
        let msg = s.msg.bytes().map_err(|e| format!("message: {e}"))?;
        let rng = s.sign_rng()?;
        let want_pk = s.pk.is_empty();
        Ok(Box::new(move || {
            let (res, took) = log::timed(|| rng.sign(alg.as_ref(), &sk, &ctx, &msg));
            let pk = if want_pk && res.is_ok() {
                alg.public_key(&sk).ok()
            } else {
                None
            };
            Outcome::Sign {
                res,
                took,
                pk,
                msg: msg.len(),
                ctx: ctx.len(),
            }
        }))
    }

    /// Puts the result of action `a` into the fields and the log.
    fn finish(&mut self, a: SigAction, r: Result<Outcome, String>) {
        let name = self.sig.alg.clone();
        let r = match r {
            Ok(Outcome::Keygen { res, took }) => {
                res.map(|(sk, pk)| self.set_keys(&name, &sk, &pk, took))
            }
            Ok(Outcome::Sign {
                res,
                took,
                pk,
                msg,
                ctx,
            }) => res
                .map(|sig| self.set_signature(&name, &sig, pk, (msg, ctx), took))
                .map_err(|e| e.to_string()),
            Ok(Outcome::Verify {
                res: res @ (Ok(()) | Err(Error::BadSignature)),
                took,
                msg,
                ctx,
            }) => {
                return self.set_verdict(&name, res.is_ok(), (msg, ctx), took);
            }
            Ok(Outcome::Verify { res: Err(e), .. }) => Err(e.to_string()),
            Err(e) => Err(e),
        };
        match r {
            Err(e) if a == SigAction::Verify => {
                self.log
                    .push("verify", &name, format!("cannot check: {e}"), None, true);
                self.sig.verdict = Verdict::CannotCheck(e);
                self.sig.checked = Some(Inputs::of(&self.sig));
            }
            r => self.log_result(a.op(), &name, r),
        }
    }

    /// New keys. The old signature belongs to the old key: cleared.
    fn set_keys(&mut self, name: &str, sk: &[u8], pk: &[u8], took: Duration) -> Done {
        let s = &mut self.sig;
        s.pk.set(self.enc, name, pk);
        s.sk.set(self.enc, name, sk);
        s.signature.clear();
        s.changes
            .retain(|c| matches!(c.target, Target::Message | Target::Context));
        s.clear_verdict();
        let src = if s.use_seed { "seed" } else { "random" };
        done(
            format!(
                "{src}: pk {} B {}, sk {} B",
                pk.len(),
                log::prefix(pk),
                sk.len()
            ),
            took,
        )
    }

    /// A new signature, and the public key if it was computed for an empty field.
    fn set_signature(
        &mut self,
        name: &str,
        sig: &[u8],
        pk: Option<Vec<u8>>,
        (msg, ctx): (usize, usize),
        took: Duration,
    ) -> Done {
        let s = &mut self.sig;
        s.signature.set(self.enc, name, sig);
        s.changes.retain(|c| c.target != Target::Signature);
        s.clear_verdict();
        let mode = match s.mode {
            SignMode::Random => "random",
            SignMode::Deterministic => "deterministic",
            SignMode::Fixed => "fixed rnd",
        };
        let mut detail = format!(
            "{mode}: msg {msg} B, {}, sig {} B {}",
            ctx_text(ctx),
            sig.len(),
            log::prefix(sig)
        );
        if let Some(pk) = pk {
            s.pk.set(self.enc, name, &pk);
            detail += "; pk filled in from sk";
        }
        match s.expected_match(self.enc) {
            Some(true) => detail += "; equals the KAT file",
            Some(false) => detail += "; DIFFERS from the KAT file",
            None => {}
        }
        done(detail, took)
    }

    fn set_verdict(&mut self, name: &str, valid: bool, (msg, ctx): (usize, usize), took: Duration) {
        let about = |m: &str| format!("{m} {msg} B, {}", ctx_text(ctx));
        self.log.push_verdict(
            "verify",
            name,
            about("msg"),
            Some(Took::from_runs(&[took])),
            valid,
        );
        self.sig.verdict = if valid {
            Verdict::Valid(format!("{}, {name}", about("Message")))
        } else {
            let hint = if ctx == 0 {
                " If the signer used a context, enter it."
            } else {
                ""
            };
            Verdict::NotValid(format!(
                "The signature does not match this message, context and public key.{hint}"
            ))
        };
        self.sig.checked = Some(Inputs::of(&self.sig));
    }

    /// The decoded inputs, or why the check cannot be made.
    fn to_verify(&self) -> Result<ToVerify, String> {
        let s = &self.sig;
        for w in [SigField::Pk, SigField::Sig] {
            let what = w.title().to_lowercase();
            match self.sig_check(w) {
                Check::Empty => return Err(format!("{what} is empty")),
                Check::Bad(e) => return Err(format!("{what}: {e}")),
                Check::Ok(_) => {}
            }
        }
        if let Check::Bad(e) = s.check_ctx() {
            return Err(format!("context: {e}"));
        }
        Ok(ToVerify {
            alg: algorithm(&s.alg)?,
            pk: s.pk.get(self.enc)?,
            ctx: s.ctx.bytes()?,
            msg: s.msg.bytes().map_err(|e| format!("message: {e}"))?,
            sig: s.signature.get(self.enc)?,
        })
    }

    /// Changes one byte of the selected target. "Restore" takes it back.
    pub fn sig_change_byte(&mut self) {
        let (enc, name) = (self.enc, self.sig.alg.clone());
        let s = &mut self.sig;
        let t = s.target;
        let r = (|| {
            if s.is_changed(t) {
                return Err(format!(
                    "{} is already changed; restore it first",
                    t.label().to_lowercase()
                ));
            }
            let nothing = || {
                format!(
                    "{} is empty or malformed; nothing to change",
                    t.label().to_lowercase()
                )
            };
            let before = s.value(t, enc).ok_or_else(nothing)?;
            let changed = match &before {
                Value::Bytes(b) => {
                    let mut b = b.clone();
                    // The first byte of a public key is seed data in any case, so the key
                    // stays well-formed; the middle of a signature is never padding.
                    let c = flip(&mut b, |n| if t == Target::PublicKey { 0 } else { n / 2 });
                    c.map(|c| (Value::Bytes(b), c))
                }
                Value::Msg(m) => m.change_last().map(|(m, c)| (Value::Msg(m), c)),
                Value::Input(i) => i.change_last().map(|(i, c)| (Value::Input(i), c)),
            };
            let (after, c) = changed.ok_or_else(nothing)?;
            s.set_value(t, enc, after.clone());
            s.changes.push(Change {
                target: t,
                before,
                after,
            });
            s.clear_verdict();
            let detail = format!(
                "{}[{}] {:02x} -> {:02x}; verify to see",
                t.label().to_lowercase(),
                c.at,
                c.old,
                c.new
            );
            Ok(Done { detail, took: None })
        })();
        self.log_result("change", &name, r);
    }

    /// Takes every change of [`Session::sig_change_byte`] back.
    pub fn sig_restore(&mut self) {
        let (enc, name) = (self.enc, self.sig.alg.clone());
        let s = &mut self.sig;
        let changes = std::mem::take(&mut s.changes);
        let names: Vec<_> = changes
            .iter()
            .map(|c| c.target.label().to_lowercase())
            .collect();
        for c in changes {
            s.set_value(c.target, enc, c.before);
        }
        s.clear_verdict();
        self.log.push(
            "restore",
            &name,
            format!("{} as before", names.join(", ")),
            None,
            false,
        );
    }

    /// Selects how the message is given; text and hex keep the bytes.
    pub fn set_msg_source(&mut self, to: MsgSource) {
        let m = &mut self.sig.msg;
        let r = match to {
            MsgSource::File => {
                m.from_file = true;
                Ok(())
            }
            MsgSource::Text | MsgSource::Hex => m
                .input
                .set_hex(to == MsgSource::Hex)
                .map(|()| m.from_file = false),
        };
        if let Err(e) = r {
            self.log.push("message", &self.sig.alg, e, None, true);
        }
    }

    /// Switches the context between text and hex, keeping the bytes.
    pub fn set_ctx_hex(&mut self, hex: bool) {
        if let Err(e) = self.sig.ctx.set_hex(hex) {
            self.log.push("context", &self.sig.alg, e, None, true);
        }
    }

    /// Reads the message from a file: its bytes as they are (PEM is not decoded).
    pub fn load_msg(&mut self, path: &Path) {
        let name = file_name(path);
        let r = std::fs::read(path).map_err(|e| e.to_string()).map(|b| {
            let f = MsgFile::new(name.clone(), b);
            let detail = format!("message {} B, SHA-256 {}…", f.bytes.len(), f.sha256);
            self.sig.msg.file = Some(f);
            self.sig.msg.from_file = true;
            Done { detail, took: None }
        });
        self.log_result("load", &name, r);
        self.sig_tick();
    }

    /// Loads field `w` from a file and logs it.
    pub fn sig_load(&mut self, w: SigField, path: &Path) {
        let (enc, alg, name) = (self.enc, self.sig.alg.clone(), file_name(path));
        let r = self.sig.field_mut(w).load(path, enc, &alg).map(|label| {
            let n = self.sig.field(w).get(enc).map_or(0, |b| b.len());
            let fmt = label.map_or_else(|| "binary".into(), |l| format!("PEM \"{l}\""));
            Done {
                detail: format!("{fmt}, {n} B into {}", w.title().to_lowercase()),
                took: None,
            }
        });
        self.log_result("load", &name, r);
        if let Check::Bad(m) = self.sig_check(w) {
            self.log.push("check", &name, m, None, true);
        }
        self.sig_tick();
    }

    /// Saves field `w` to a file and logs it.
    pub fn sig_save(&mut self, w: SigField, path: &Path) {
        let r = self.sig.field(w).save(path, self.enc, &self.sig.alg);
        let r = r.map(|()| Done {
            detail: format!("{} saved", w.title().to_lowercase()),
            took: None,
        });
        self.log_result("save", &file_name(path), r);
    }

    /// Logs that all of field `w` was copied.
    pub fn sig_copied(&mut self, w: SigField) {
        let n = self.sig.field(w).get(self.enc).map_or(0, |b| b.len());
        let alg = self.sig.alg.clone();
        self.log.push(
            "copy",
            &alg,
            format!("{}: copied {n} B", w.title().to_lowercase()),
            None,
            false,
        );
    }

    /// Starts timing action `a` [`Session::repeat`] times on its own thread. Values on
    /// screen are not changed.
    pub fn sig_measure(&mut self, a: SigAction) {
        if self.sig.job.is_some() {
            return;
        }
        let name = self.sig.alg.clone();
        let total = self.repeat.max(1);
        match self.one_run(a) {
            Err(e) => self
                .log
                .push(&format!("{} ×{total}", a.op()), &name, e, None, true),
            Ok(run) => {
                let (finished, stop) = (
                    Arc::new(AtomicUsize::new(0)),
                    Arc::new(AtomicBool::new(false)),
                );
                let (f, st) = (finished.clone(), stop.clone());
                let handle = std::thread::spawn(move || {
                    with_large_stack(move || {
                        let mut runs = Vec::with_capacity(total);
                        while runs.len() < total && !st.load(Ordering::Relaxed) {
                            runs.push(run()?);
                            f.store(runs.len(), Ordering::Relaxed);
                        }
                        Ok(runs)
                    })
                });
                self.sig.job = Some(Job {
                    action: a,
                    total,
                    alg: name,
                    finished,
                    stop,
                    handle,
                });
            }
        }
    }

    /// One timed run of `a` on the current inputs.
    #[allow(clippy::type_complexity)]
    fn one_run(
        &self,
        a: SigAction,
    ) -> Result<Box<dyn Fn() -> Result<Duration, String> + Send>, String> {
        let s = &self.sig;
        let alg = algorithm(&s.alg)?;
        Ok(match a {
            SigAction::Keygen => {
                let (use_seed, seed) = (s.use_seed, s.seed.clone());
                seed_rng(use_seed, &seed)?;
                Box::new(move || {
                    let mut rng = seed_rng(use_seed, &seed)?;
                    let (res, t) = log::timed(|| alg.keygen(rng.as_mut()));
                    res.map(|_| t).map_err(|e| e.to_string())
                })
            }
            SigAction::Sign => {
                let sk = s.sk.get(self.enc)?;
                let ctx = s.ctx.bytes().map_err(|e| format!("context: {e}"))?;
                let msg = s.msg.bytes().map_err(|e| format!("message: {e}"))?;
                let rng = s.sign_rng()?;
                Box::new(move || {
                    let (res, t) = log::timed(|| rng.sign(alg.as_ref(), &sk, &ctx, &msg));
                    res.map(|_| t).map_err(|e| e.to_string())
                })
            }
            SigAction::Verify => {
                let v = self.to_verify().map_err(|e| format!("cannot check: {e}"))?;
                Box::new(move || {
                    let (res, t) = log::timed(|| v.alg.verify(&v.pk, &v.ctx, &v.msg, &v.sig));
                    res.map(|()| t).map_err(|e| format!("not measured: {e}"))
                })
            }
        })
    }

    fn log_job(&mut self, job: Job) {
        let r = job
            .handle
            .join()
            .unwrap_or_else(|_| Err("the measurement failed".into()));
        let op = format!("{} ×{}", job.action.op(), job.total);
        let r = r.and_then(|runs| {
            if runs.is_empty() {
                return Err("stopped before the first run ended".into());
            }
            let detail = if runs.len() < job.total {
                format!("stopped after {} runs", runs.len())
            } else {
                String::new()
            };
            Ok(Done {
                detail,
                took: Some(Took::from_runs(&runs)),
            })
        });
        self.log_result(&op, &job.alg, r);
    }

    /// Fills the Signature tab from signature KAT record `i` of the last run: seed,
    /// message, context, signing randomness, keys, and the signature to compare with.
    pub fn open_sig_kat_record(&mut self, i: usize) {
        let Some((alg, row)) = self
            .kat
            .as_ref()
            .and_then(|k| k.rows.get(i).map(|r| (k.alg.clone(), r.clone())))
        else {
            return;
        };
        let KatData::Sig(rec, got) = row.data else {
            return;
        };
        self.sig_wait();
        self.set_sig_alg(&alg);
        let enc = self.enc;
        let s = &mut self.sig;
        s.role = SigRole::Both;
        s.use_seed = true;
        s.seed = hex::encode(&rec.seed);
        s.mode = SignMode::Fixed;
        s.rnd_offered = true;
        s.rnd = hex::encode(&got.sign_input);
        s.msg = Message {
            input: ByteInput::from_hex_of(&rec.msg),
            ..Message::default()
        };
        s.ctx = ByteInput::from_hex_of(&got.context);
        s.pk.set(enc, &alg, &rec.pk);
        s.sk.set(enc, &alg, &rec.sk);
        s.signature.clear();
        s.expected = Some(
            rec.sig_sha256
                .map_or(Expected::Sig(rec.sig), Expected::Sha256),
        );
        s.changes.clear();
        s.clear_verdict();
        self.log.info(&format!(
            "KAT count {} opened in the Signature tab: Sign (KAT) reproduces the signature of the file",
            rec.count
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::kat_file;
    use calc_core::SIGNATURES;
    use std::path::PathBuf;

    fn repo() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// Keys and a signature of `alg`.
    fn signed(alg: &str) -> Session {
        let mut s = Session::default();
        s.set_sig_alg(alg);
        s.sig_keygen();
        s.sig_sign();
        assert!(!s.last_failed(), "{}", s.log.text(false));
        s
    }

    fn verify(s: &mut Session) -> Verdict {
        s.sig_tick();
        s.sig_verify();
        s.sig_tick();
        s.sig.verdict().clone()
    }

    fn finish_job(s: &mut Session) {
        while s.sig.job.is_some() {
            std::thread::sleep(Duration::from_millis(2));
            s.sig_tick();
        }
    }

    #[test]
    fn three_clicks_give_a_valid_signature() {
        for alg in SIGNATURES {
            let mut s = signed(alg);
            assert_eq!(
                *s.sig.verdict(),
                Verdict::NotChecked,
                "no automatic verification"
            );
            assert_eq!(
                verify(&mut s),
                Verdict::Valid(format!("Message 15 B, no context, {alg}"))
            );
            let e = s.log.last().unwrap();
            assert!(!e.error && e.line().ends_with("  VALID"), "{}", e.line());
        }
    }

    #[test]
    fn every_change_is_not_valid_and_restore_brings_it_back() {
        let mut s = signed("haetae-2");
        s.sig.ctx.text = "ctx".into();
        s.sig_sign();
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
        for t in [
            Target::Signature,
            Target::Message,
            Target::Context,
            Target::PublicKey,
        ] {
            s.sig.target = t;
            s.sig_change_byte();
            assert!(!s.last_failed() && s.sig.is_changed(t), "{t:?}");
            assert_eq!(*s.sig.verdict(), Verdict::NotChecked);
            assert!(matches!(verify(&mut s), Verdict::NotValid(_)), "{t:?}");
            assert!(!s.last_failed(), "not valid is not a program error");
            assert!(s.log.last().unwrap().line().ends_with("  NOT VALID"));
            s.sig_change_byte();
            assert!(s.last_failed(), "a second change would undo the first");
            s.sig_restore();
            assert!(!s.sig.can_restore());
            assert_eq!(*s.sig.verdict(), Verdict::NotChecked);
            assert!(
                matches!(verify(&mut s), Verdict::Valid(_)),
                "{t:?} restored"
            );
        }
        // Text stays text when the changed byte still is.
        s.sig.target = Target::Message;
        s.sig_change_byte();
        assert_eq!(
            s.sig.msg.input,
            ByteInput {
                hex: false,
                text: "message to sigo".into()
            }
        );
        // An edit replaces the change: there is nothing to restore any more.
        s.sig.msg.input.text = "other".into();
        s.sig_tick();
        assert!(!s.sig.can_restore());
        s.sig.msg.input.text.clear();
        s.sig_change_byte();
        assert!(s.last_failed() && s.log.last_text().contains("empty"));
    }

    #[test]
    fn a_verdict_never_outlives_its_inputs() {
        let edits: [fn(&mut Session); 6] = [
            |s| s.sig.msg.input.text.push('!'),
            |s| s.sig.ctx.text.push('c'),
            |s| s.sig.pk.text.set("00".into()),
            |s| s.sig.signature.clear(),
            |s| s.sig_sign(),
            |s| s.set_sig_alg("haetae-5"),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut s = signed("haetae-2");
            assert!(matches!(verify(&mut s), Verdict::Valid(_)));
            edit(&mut s);
            s.sig_tick();
            assert_eq!(*s.sig.verdict(), Verdict::NotChecked, "edit {i}");
        }
        // Showing the same bytes in another encoding is not a change.
        let mut s = signed("haetae-2");
        verify(&mut s);
        for enc in [Encoding::Pem, Encoding::Base64, Encoding::Hex] {
            s.set_encoding(enc);
            s.sig_tick();
            assert!(matches!(s.sig.verdict(), Verdict::Valid(_)));
        }
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
    }

    #[test]
    fn malformed_inputs_cannot_be_checked() {
        let cannot = |s: &mut Session, part: &str| {
            let v = verify(s);
            assert!(
                matches!(&v, Verdict::CannotCheck(m) if m.contains(part)),
                "{part}: {v:?}"
            );
            assert!(s.last_failed());
        };
        let mut s = Session::default();
        cannot(&mut s, "public key is empty");
        let mut s = signed("haetae-3");
        let sig = s.sig.signature.get(s.enc).unwrap();
        s.sig.signature.set(s.enc, "haetae-3", &sig[1..]);
        cannot(&mut s, "signature: 2348 B, expected 2349");
        s.sig.signature.set(s.enc, "haetae-3", &sig);
        s.sig.ctx = ByteInput::from_hex_of(&[0; 256]);
        assert!(matches!(s.sig.check_ctx(), Check::Bad(_)));
        cannot(&mut s, "context: 256 B, at most 255");
        s.sig.ctx = ByteInput {
            hex: true,
            text: "0".into(),
        };
        cannot(&mut s, "context");
        s.sig.ctx = ByteInput::default();
        s.set_msg_source(MsgSource::File);
        cannot(&mut s, "no message file");
        s.sig_sign();
        assert!(s.last_failed());
        s.set_msg_source(MsgSource::Text);
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
        s.sig.sk.clear();
        s.sig_sign();
        assert!(s.last_failed() && s.log.last_text().contains("empty"));
    }

    /// AIMer has one secret key format and no seed; a key whose parts do not fit has the
    /// right length, so the badge accepts it and signing says what is wrong.
    #[test]
    fn aimer_secret_keys() {
        let mut s = signed("aimer-192s");
        assert!(matches!(s.sig_check(SigField::Sk), Check::Ok(m) if m == "72 B pt|iv|ct ok"));
        let sk = s.sig.sk.get(s.enc).unwrap();
        s.sig.sk.set(s.enc, "aimer-192s", &sk[1..]);
        assert!(matches!(s.sig_check(SigField::Sk), Check::Bad(m) if m == "71 B, expected 72"));
        let mut bad = sk.clone();
        bad[70] ^= 1;
        s.sig.sk.set(s.enc, "aimer-192s", &bad);
        s.sig_sign();
        assert!(
            s.last_failed() && s.log.last_text().contains("secret key rejected"),
            "{}",
            s.log.last_text()
        );
        s.sig.sk.set(s.enc, "aimer-192s", &sk);
        s.sig.pk.clear();
        s.sig_sign();
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
        for t in [Target::Signature, Target::Message, Target::PublicKey] {
            s.sig.target = t;
            s.sig_change_byte();
            assert!(matches!(verify(&mut s), Verdict::NotValid(_)), "{t:?}");
            s.sig_restore();
        }
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
    }

    /// The buttons: the work is done on a thread, and the result arrives by itself.
    #[test]
    fn actions_run_without_blocking_the_window() {
        let mut s = Session::default();
        s.set_sig_alg("aimer-256s");
        let click = |s: &mut Session, a| {
            s.sig_start(a);
            while s.sig.work.is_some() {
                std::thread::sleep(Duration::from_millis(2));
                s.sig_tick();
            }
        };
        click(&mut s, SigAction::Keygen);
        let pk = s.sig.pk.text.as_str().to_string();
        assert!(!pk.is_empty(), "{}", s.log.text(false));
        s.sig_start(SigAction::Sign);
        assert!(s.sig.work.is_some(), "signing takes longer than one frame");
        click(&mut s, SigAction::Keygen);
        assert_eq!(
            s.sig.pk.text.as_str(),
            pk,
            "a click during the work is ignored"
        );
        assert_eq!(s.sig.signature.get(s.enc).unwrap().len(), 20_224);
        click(&mut s, SigAction::Verify);
        assert!(
            matches!(s.sig.verdict(), Verdict::Valid(_)),
            "{}",
            s.log.text(false)
        );
    }

    #[test]
    fn wrong_context_hints_only_when_empty() {
        let mut s = signed("haetae-2");
        s.sig.ctx.text = "c".into();
        s.sig_sign();
        s.sig.ctx.text.clear();
        assert!(matches!(verify(&mut s), Verdict::NotValid(m) if m.contains("used a context")));
        s.sig.ctx.text = "d".into();
        assert!(matches!(verify(&mut s), Verdict::NotValid(m) if !m.contains("used a context")));
    }

    #[test]
    fn text_and_hex_keep_the_bytes() {
        let mut s = Session::default();
        s.sig.msg.input.text = "한글\r\nline 2".into();
        let b = s.sig.msg.bytes().unwrap();
        assert_eq!(b.as_slice(), "한글\nline 2".as_bytes());
        s.set_msg_source(MsgSource::Hex);
        assert_eq!(
            (s.sig.msg.source(), s.sig.msg.bytes().unwrap()),
            (MsgSource::Hex, b.clone())
        );
        s.set_msg_source(MsgSource::Text);
        assert_eq!(s.sig.msg.bytes().unwrap(), b);
        s.sig.msg.input = ByteInput::from_hex_of(&[0xff, 0]);
        s.set_msg_source(MsgSource::Text);
        assert!(
            s.last_failed() && s.sig.msg.source() == MsgSource::Hex,
            "bytes that are not text stay hex"
        );
        s.sig.ctx.text = "ab".into();
        s.set_ctx_hex(true);
        assert_eq!(s.sig.ctx.text, "6162");
    }

    #[test]
    fn deterministic_repeats_and_random_does_not() {
        let mut s = signed("haetae-2");
        let sign = |s: &mut Session| {
            s.sig_sign();
            s.sig.signature.text.as_str().to_string()
        };
        assert_ne!(sign(&mut s), sign(&mut s));
        s.sig.mode = SignMode::Deterministic;
        let a = sign(&mut s);
        assert_eq!(a, sign(&mut s));
        // The expanded key signs the same, and an empty public key is filled in.
        let pk = s.sig.pk.text.as_str().to_string();
        let esk = sig_by_name("haetae-2")
            .unwrap()
            .expanded_secret_key(&s.sig.sk.get(s.enc).unwrap())
            .unwrap();
        s.sig.sk.set(s.enc, "haetae-2", &esk);
        s.sig.pk.clear();
        assert!(matches!(s.sig_check(SigField::Sk), Check::Ok(m) if m == "1408 B expanded ok"));
        assert_eq!(sign(&mut s), a);
        assert_eq!(s.sig.pk.text.as_str(), pk);
        assert!(s.log.last_text().contains("pk filled in"));
    }

    #[test]
    fn roles() {
        assert!(!SigRole::Verifier.fields().contains(&SigField::Sk));
        assert_eq!(SigRole::Verifier.actions(), &[SigAction::Verify]);
        assert!(
            !SigRole::Signer.verifies() && !SigRole::Signer.actions().contains(&SigAction::Verify)
        );
        assert_eq!(SigRole::Both.actions().len(), 3);
    }

    /// A verifier with the three files of the vector folder that the CLI made.
    #[test]
    fn verifies_files_made_by_the_cli() {
        let dir = repo().join("apps/kpqc-cli/testdata/haetae-2-cli");
        let mut s = Session::default();
        s.set_sig_alg("haetae-2");
        s.sig.role = SigRole::Verifier;
        s.sig_load(SigField::Pk, &dir.join("pk.pem"));
        s.sig_load(SigField::Sig, &dir.join("sig.pem"));
        s.sig.ctx.text = "context".into();
        assert_eq!(
            verify(&mut s),
            Verdict::Valid("Message 15 B, context 7 B, haetae-2".into())
        );
        // The secret key and the seed give the same values here.
        s.sig_load(SigField::Sk, &dir.join("sk.pem"));
        s.sig.mode = SignMode::Deterministic;
        let sig = s.sig.signature.text.as_str().to_string();
        s.sig_sign();
        assert_eq!(s.sig.signature.text.as_str(), sig);
        s.set_sig_alg("haetae-3");
        s.sig_load(SigField::Pk, &dir.join("pk.pem"));
        assert!(s.last_failed(), "wrong algorithm is flagged after load");
    }

    /// Binary files written by the `kpqc-calc` program itself, when it has been built next to
    /// this test (`cargo test --workspace` does), and the other way round.
    #[test]
    fn exchanges_binary_files_with_the_cli_program() {
        let exe = std::env::current_exe().unwrap();
        let kpqc = exe
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("kpqc-calc{}", std::env::consts::EXE_SUFFIX));
        if !kpqc.is_file() {
            eprintln!("SKIP: {} not built", kpqc.display());
            return;
        }
        let dir = std::env::temp_dir().join(format!("kpqc-gui-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cli = |args: &[&str]| {
            let o = std::process::Command::new(&kpqc)
                .current_dir(&dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        };
        std::fs::write(dir.join("m.bin"), [0, 13, 10, 255]).unwrap();
        for alg in ["haetae-3", "aimer-128s", "aimer-256f"] {
            cli(&[
                "sig", "keygen", "--alg", alg, "--sk-out", "key.bin", "--pk-out", "key.pub",
            ]);
            cli(&[
                "sig",
                "sign",
                "--alg",
                alg,
                "--sk",
                "@key.bin",
                "--msg",
                "@m.bin",
                "--sig-out",
                "s.bin",
            ]);
            let mut s = Session::default();
            s.set_sig_alg(alg);
            s.sig_load(SigField::Pk, &dir.join("key.pub"));
            s.sig_load(SigField::Sig, &dir.join("s.bin"));
            s.load_msg(&dir.join("m.bin"));
            assert!(
                matches!(verify(&mut s), Verdict::Valid(_)),
                "{}",
                s.log.text(false)
            );
            s.sig_load(SigField::Sk, &dir.join("key.bin"));
            s.sig_sign();
            for name in ["gui.pem", "gui.bin"] {
                s.sig_save(SigField::Sig, &dir.join(name));
                let sig = format!("@{name}");
                cli(&[
                    "sig", "verify", "--alg", alg, "--pk", "@key.pub", "--msg", "@m.bin", "--sig",
                    &sig,
                ]);
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_message_file_is_taken_as_it_is() {
        let p = std::env::temp_dir().join(format!("kpqc-gui-msg-{}.pem", std::process::id()));
        let raw = b"-----BEGIN X-----\r\nAA==\r\n-----END X-----\r\n";
        std::fs::write(&p, raw).unwrap();
        let mut s = signed("haetae-2");
        s.load_msg(&p);
        std::fs::remove_file(&p).unwrap();
        assert_eq!(s.sig.msg.bytes().unwrap().as_slice(), raw);
        assert_eq!(
            s.sig.msg.file.as_ref().unwrap().sha256,
            hex::encode(&codec::sha256(raw)[..8])
        );
        s.sig_sign();
        assert!(matches!(verify(&mut s), Verdict::Valid(_)));
        s.sig.target = Target::Message;
        s.sig_change_byte();
        assert!(matches!(verify(&mut s), Verdict::NotValid(_)));
        s.load_msg(Path::new("does/not/exist"));
        assert!(s.last_failed());
    }

    #[test]
    fn measuring_runs_in_the_background() {
        let mut s = signed("haetae-2");
        verify(&mut s);
        s.repeat = 3;
        let before = s.sig.signature.text.as_str().to_string();
        for a in SigRole::Both.actions() {
            s.sig_measure(*a);
            assert!(s.sig.job.is_some(), "{}", s.log.text(false));
            finish_job(&mut s);
            let e = s.log.last().unwrap();
            assert!(
                !e.error && e.op.ends_with("×3") && matches!(e.took, Some(Took::Repeated { .. })),
                "{}",
                e.line()
            );
        }
        assert_eq!(s.sig.signature.text.as_str(), before, "values are kept");
        assert!(matches!(s.sig.verdict(), Verdict::Valid(_)));

        s.repeat = 10_000;
        s.sig_measure(SigAction::Sign);
        while s.sig.job.as_ref().unwrap().progress() < 2 {
            std::thread::sleep(Duration::from_millis(1));
        }
        s.sig.job.as_ref().unwrap().stop();
        finish_job(&mut s);
        assert!(
            !s.last_failed() && s.log.last_text().contains("stopped after"),
            "{}",
            s.log.last_text()
        );

        s.sig_change_byte();
        s.sig_measure(SigAction::Verify);
        finish_job(&mut s);
        assert!(
            s.last_failed(),
            "a rejected signature is not timed as a valid one"
        );
        s.sig.sk.clear();
        s.sig_measure(SigAction::Sign);
        assert!(s.sig.job.is_none() && s.last_failed());
    }

    #[test]
    fn kat_record_opened_in_the_signature_tab_reproduces() {
        for alg in SIGNATURES {
            let rsp = repo().join(kat_file(alg).unwrap());
            if !rsp.is_file() {
                eprintln!("SKIP: {} not found", rsp.display());
                return;
            }
            let mut s = Session::default();
            s.run_kat(alg, &rsp, Some(2));
            assert_eq!(s.kat.as_ref().unwrap().passed(), 2, "{}", s.log.text(false));
            s.open_sig_kat_record(1);
            assert_eq!(s.sig.alg, *alg);
            let rnd = s.sig.sizes().unwrap().sign_random;
            assert_eq!(s.sig.check_rnd(), Check::Ok(format!("{rnd} B ok")));
            assert_eq!(s.sig.expected_match(s.enc), None);
            s.sig_sign();
            assert_eq!(
                s.sig.expected_match(s.enc),
                Some(true),
                "{}",
                s.log.text(false)
            );
            assert!(matches!(verify(&mut s), Verdict::Valid(_)));
            let pk = s.sig.pk.text.as_str().to_string();
            s.sig_keygen();
            assert_eq!(s.sig.pk.text.as_str(), pk, "the seed reproduces pk");
            s.sig.mode = SignMode::Random;
            s.sig_sign();
            assert_eq!(s.sig.expected_match(s.enc), Some(false));
        }
    }

    #[test]
    fn long_values_are_shortened_on_screen_only() {
        let mut s = SigState::default();
        let long: Vec<u8> = (0..31_360).map(|i| (i % 251) as u8).collect();
        for enc in [Encoding::Hex, Encoding::Base64, Encoding::Pem] {
            s.signature.set(enc, "x", &long);
            let (n, first) = s.shortened(SigField::Sig, enc).unwrap();
            assert_eq!((n, first), (31_360, hex::encode(&long[..256])));
            assert_eq!(s.signature.get(enc).unwrap().as_slice(), long.as_slice());
        }
        s.show_all = true;
        assert!(s.shortened(SigField::Sig, Encoding::Pem).is_none());
        s.show_all = false;
        s.signature.set(Encoding::Hex, "x", &long[..4096]);
        assert!(s.shortened(SigField::Sig, Encoding::Hex).is_none());
    }

    #[test]
    fn log_never_holds_the_secret_key() {
        let mut s = signed("haetae-2");
        s.sig.show_all = true;
        s.sig_copied(SigField::Sk);
        let sk = s.sig.sk.get(s.enc).unwrap();
        let text = s.log.text(false);
        assert!(!text.contains(&hex::encode(&sk[..8])));
        assert!(text.contains("copied 32 B"));
    }
}
