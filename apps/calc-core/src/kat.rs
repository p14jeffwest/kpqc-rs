//! Known-answer tests: reads NIST-style `.rsp` files (`count`, `seed`, `pk`, `sk`, `ct`,
//! `ss`) and replays each record with the NIST AES-256 CTR_DRBG.
//!
//! For each record: the DRBG is seeded with `seed`; key generation and encapsulation
//! draw from it as the C reference does. Then `pk`, `sk` (expanded form), `ct`, `ss`
//! are compared, and decapsulation of the file's `sk` and `ct` must give `ss`.
//!
//! Signature files (`msg`, `sig` or `sm`) work the same way: [`parse_sig_rsp`],
//! [`replay_sig`], [`run_sig_record`]. [`load_sig_kat`] also reads the short form of the
//! AIMer files, which holds the SHA-256 of each signature (ADR-0026 decision 5).

use crate::codec::sha256;
use crate::sig::KatContext;
use crate::{CalcRng, CtrDrbg, DynKem, DynSig, Error, Result};
use std::path::Path;

/// One `.rsp` record.
#[derive(Debug, Clone, Default)]
pub struct KatRecord {
    /// `count`.
    pub count: u32,
    /// DRBG entropy input (48 bytes).
    pub seed: Vec<u8>,
    /// Public key.
    pub pk: Vec<u8>,
    /// Secret key (expanded form).
    pub sk: Vec<u8>,
    /// Ciphertext.
    pub ct: Vec<u8>,
    /// Shared key.
    pub ss: Vec<u8>,
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::Invalid("odd-length hex in .rsp".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| Error::Invalid("bad hex in .rsp".into()))
        })
        .collect()
}

/// Parses a `.rsp` file.
///
/// # Errors
/// [`Error::Invalid`] for malformed numbers or hex.
pub fn parse_rsp(text: &str) -> Result<Vec<KatRecord>> {
    let mut out = Vec::new();
    let mut cur: Option<KatRecord> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k == "count" {
            out.extend(cur.take());
            let count = v
                .parse()
                .map_err(|_| Error::Invalid("bad count in .rsp".into()))?;
            cur = Some(KatRecord {
                count,
                ..KatRecord::default()
            });
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        match k {
            "seed" => r.seed = unhex(v)?,
            "pk" => r.pk = unhex(v)?,
            "sk" => r.sk = unhex(v)?,
            "ct" => r.ct = unhex(v)?,
            "ss" => r.ss = unhex(v)?,
            _ => {}
        }
    }
    out.extend(cur);
    Ok(out)
}

/// Result of one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatOutcome {
    /// `count`.
    pub count: u32,
    /// Names of the values that did not match (empty: pass).
    pub mismatches: Vec<&'static str>,
}

impl KatOutcome {
    /// All values matched.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// What the calculator computed for one record.
#[derive(Debug, Clone, Default)]
pub struct KatComputed {
    /// Public key from key generation.
    pub pk: Vec<u8>,
    /// Secret key from key generation, expanded form.
    pub sk: Vec<u8>,
    /// Ciphertext from encapsulation.
    pub ct: Vec<u8>,
    /// Shared key from encapsulation.
    pub ss: Vec<u8>,
    /// Shared key from decapsulating the file's `sk` and `ct` (empty if rejected).
    pub decap_ss: Vec<u8>,
    /// The bytes encapsulation drew from the DRBG (`m`).
    /// Feeding them as fixed input reproduces `ct` and `ss`.
    pub encap_input: Vec<u8>,
}

/// Records what an inner source hands out.
struct Recorder<'a> {
    inner: &'a mut dyn CalcRng,
    seen: Vec<u8>,
}

impl CalcRng for Recorder<'_> {
    fn fill(&mut self, dst: &mut [u8]) {
        self.inner.fill(dst);
        self.seen.extend_from_slice(dst);
    }
}

fn drbg(count: u32, seed: &[u8]) -> Result<CtrDrbg> {
    seed.try_into()
        .map(CtrDrbg::new)
        .map_err(|_| Error::Invalid(format!("count {count}: seed is not 48 bytes")))
}

/// Replays one record and returns the computed values.
///
/// # Errors
/// [`Error::Invalid`] if the seed is not 48 bytes; errors of `kem` for bad lengths.
pub fn replay(kem: &dyn DynKem, r: &KatRecord) -> Result<KatComputed> {
    let mut drbg = drbg(r.count, &r.seed)?;
    let (sk, pk) = kem.keygen(&mut drbg)?;
    let sk = kem.expanded_secret_key(&sk)?.to_vec();
    let mut rec = Recorder {
        inner: &mut drbg,
        seen: Vec::new(),
    };
    let (ct, ss) = kem.encap(&pk, &mut rec)?;
    let encap_input = rec.seen;
    // A rejected key or ciphertext (NTRU+ rejects explicitly) is a mismatch of this
    // record, not a reason to stop the file.
    let decap_ss = match kem.decap(&r.sk, &r.ct) {
        Ok(ss) => ss.to_vec(),
        Err(Error::Invalid(_)) => Vec::new(),
        Err(e) => return Err(e),
    };
    Ok(KatComputed {
        pk,
        sk,
        ct,
        ss: ss.to_vec(),
        decap_ss,
        encap_input,
    })
}

/// Names of the values in `got` that differ from the record.
#[must_use]
pub fn mismatches(r: &KatRecord, got: &KatComputed) -> Vec<&'static str> {
    [
        ("pk", got.pk == r.pk),
        ("sk", got.sk == r.sk),
        ("ct", got.ct == r.ct),
        ("ss", got.ss == r.ss),
        ("decap", got.decap_ss == r.ss),
    ]
    .into_iter()
    .filter(|(_, same)| !same)
    .map(|(n, _)| n)
    .collect()
}

/// Replays one record.
///
/// # Errors
/// [`Error::Invalid`] if the seed is not 48 bytes; errors of `kem` for bad lengths.
pub fn run_record(kem: &dyn DynKem, r: &KatRecord) -> Result<KatOutcome> {
    let got = replay(kem, r)?;
    Ok(KatOutcome {
        count: r.count,
        mismatches: mismatches(r, &got),
    })
}

/// One record of a signature `.rsp` file.
#[derive(Debug, Clone, Default)]
pub struct SigKatRecord {
    /// `count`.
    pub count: u32,
    /// DRBG entropy input (48 bytes).
    pub seed: Vec<u8>,
    /// Message.
    pub msg: Vec<u8>,
    /// Public key.
    pub pk: Vec<u8>,
    /// Secret key (C format).
    pub sk: Vec<u8>,
    /// Signature (empty if the file holds only its hash).
    pub sig: Vec<u8>,
    /// SHA-256 of the signature, if the file holds that instead of the signature.
    pub sig_sha256: Option<[u8; 32]>,
}

impl SigKatRecord {
    /// `sig` is the signature of this record.
    #[must_use]
    pub fn is_sig(&self, sig: &[u8]) -> bool {
        self.sig_sha256
            .map_or_else(|| self.sig == sig, |h| sha256(sig) == h)
    }
}

/// First words of the short form (after `#`).
const SHORT_HEAD: &str = "count drawn sig-sha256 pk sk";
/// The request file that belongs to the short form, in the same folder.
const SHORT_REQ: &str = "PQCsignKAT.req";

/// Reads a signature KAT file: a `.rsp` file ([`parse_sig_rsp`]), or the short form
/// ([`parse_short_sig_kat`]) with `PQCsignKAT.req` next to it.
///
/// # Errors
/// [`Error::Invalid`] if a file cannot be read or is malformed.
pub fn load_sig_kat(path: &Path) -> Result<Vec<SigKatRecord>> {
    let read = |p: &Path| {
        std::fs::read_to_string(p).map_err(|e| Error::Invalid(format!("{}: {e}", p.display())))
    };
    let text = read(path)?;
    let short = text
        .strip_prefix('#')
        .is_some_and(|t| t.trim_start().starts_with(SHORT_HEAD));
    if short {
        parse_short_sig_kat(&text, &read(&path.with_file_name(SHORT_REQ))?)
    } else {
        parse_sig_rsp(&text)
    }
}

/// Parses the short form: one line `count drawn sig-sha256 pk sk` per record. Seeds and
/// messages come from `req`, the text of the request file. `drawn` (the bytes the
/// generator drew) is not used: the calculator draws them itself, and they are part of
/// `sk` and of the signature.
///
/// # Errors
/// [`Error::Invalid`] for a malformed line or a record that is not in `req`.
pub fn parse_short_sig_kat(text: &str, req: &str) -> Result<Vec<SigKatRecord>> {
    let requests = parse_sig_fields(req)?;
    let record = |line: &str| {
        let bad = || {
            Error::Invalid(format!(
                "KAT file: malformed line \"{}...\"",
                line.chars().take(20).collect::<String>()
            ))
        };
        let f: Vec<&str> = line.split_whitespace().collect();
        let &[count, _drawn, hash, pk, sk] = f.as_slice() else {
            return Err(bad());
        };
        let count: u32 = count.parse().map_err(|_| bad())?;
        let hash = unhex(hash)?.try_into().map_err(|_| bad())?;
        let r = requests.iter().find(|r| r.count == count);
        let r = r.ok_or_else(|| Error::Invalid(format!("count {count}: not in {SHORT_REQ}")))?;
        Ok(SigKatRecord {
            pk: unhex(pk)?,
            sk: unhex(sk)?,
            sig_sha256: Some(hash),
            ..r.clone()
        })
    };
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(record)
        .collect()
}

/// Parses a signature `.rsp` file. The signature is `sig` (HAETAE), or the part of the
/// signed message `sm` next to the message (`msg || sig` in AIMer, `sig || msg` in others).
///
/// # Errors
/// [`Error::Invalid`] for malformed numbers or hex, or a record without a signature.
pub fn parse_sig_rsp(text: &str) -> Result<Vec<SigKatRecord>> {
    let out = parse_sig_fields(text)?;
    if let Some(r) = out.iter().find(|r| r.sig.is_empty()) {
        return Err(Error::Invalid(format!(
            "count {}: no signature; is this a KEM file?",
            r.count
        )));
    }
    Ok(out)
}

/// The `name = value` lines of a `.rsp` or `.req` file; values may be missing.
fn parse_sig_fields(text: &str) -> Result<Vec<SigKatRecord>> {
    let mut out: Vec<SigKatRecord> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k == "count" {
            let count = v
                .parse()
                .map_err(|_| Error::Invalid("bad count in .rsp".into()))?;
            out.push(SigKatRecord {
                count,
                ..SigKatRecord::default()
            });
            continue;
        }
        let Some(r) = out.last_mut() else { continue };
        match k {
            "seed" => r.seed = unhex(v)?,
            "msg" => r.msg = unhex(v)?,
            "pk" => r.pk = unhex(v)?,
            "sk" => r.sk = unhex(v)?,
            "sig" => r.sig = unhex(v)?,
            "sm" if !v.is_empty() => {
                let sm = unhex(v)?;
                let sig = sm
                    .strip_prefix(r.msg.as_slice())
                    .or_else(|| sm.strip_suffix(r.msg.as_slice()));
                r.sig = sig
                    .ok_or_else(|| {
                        Error::Invalid(format!("count {}: sm does not hold msg", r.count))
                    })?
                    .to_vec();
            }
            _ => {}
        }
    }
    Ok(out)
}

/// What the calculator computed for one signature record.
#[derive(Debug, Clone, Default)]
pub struct SigKatComputed {
    /// Public key from key generation.
    pub pk: Vec<u8>,
    /// Secret key from key generation, C format.
    pub sk: Vec<u8>,
    /// Signature.
    pub sig: Vec<u8>,
    /// SHA-256 of [`SigKatComputed::sig`].
    pub sig_sha256: [u8; 32],
    /// The file's `sig` verifies with the file's `pk`. If the file holds only the hash:
    /// the computed `sig` does.
    pub verified: bool,
    /// The context the KAT used.
    pub context: Vec<u8>,
    /// The bytes signing drew. Feeding them as fixed input reproduces `sig`.
    pub sign_input: Vec<u8>,
}

/// Replays one signature record. Needs stack ([`crate::sig::with_large_stack`]).
///
/// # Errors
/// [`Error::Invalid`] if the seed is not 48 bytes; errors of `alg`.
pub fn replay_sig(alg: &dyn DynSig, r: &SigKatRecord) -> Result<SigKatComputed> {
    let mut drbg = drbg(r.count, &r.seed)?;
    let (sk, pk) = alg.keygen(&mut drbg)?;
    let (context, sign_input, sig) = match alg.kat_context() {
        KatContext::Empty => {
            let mut rec = Recorder {
                inner: &mut drbg,
                seen: Vec::new(),
            };
            let sig = alg.sign(&sk, &[], &r.msg, &mut rec)?;
            (Vec::new(), rec.seen, sig)
        }
        KatContext::Drbg => {
            // The C generator draws the signing randomness before the context.
            let mut rnd = vec![0; alg.sizes().sign_random];
            drbg.fill(&mut rnd);
            let mut len = [0u8; 1];
            drbg.fill(&mut len);
            let mut ctx = vec![0; usize::from(len[0])];
            drbg.fill(&mut ctx);
            let sig = alg.sign(
                &sk,
                &ctx,
                &r.msg,
                &mut crate::rng::FixedRng::new(rnd.clone()),
            )?;
            (ctx, rnd, sig)
        }
    };
    let sk = match alg.expanded_secret_key(&sk) {
        Err(Error::Unsupported(_)) => sk,
        other => other?,
    };
    let file_sig = if r.sig_sha256.is_some() { &sig } else { &r.sig };
    let verified = alg.verify(&r.pk, &context, &r.msg, file_sig).is_ok();
    Ok(SigKatComputed {
        pk,
        sk: sk.to_vec(),
        sig_sha256: sha256(&sig),
        sig,
        verified,
        context,
        sign_input,
    })
}

/// Names of the values in `got` that differ from the record.
#[must_use]
pub fn sig_mismatches(r: &SigKatRecord, got: &SigKatComputed) -> Vec<&'static str> {
    [
        ("pk", got.pk == r.pk),
        ("sk", got.sk == r.sk),
        ("sig", r.is_sig(&got.sig)),
        ("verify", got.verified),
    ]
    .into_iter()
    .filter(|(_, same)| !same)
    .map(|(n, _)| n)
    .collect()
}

/// Replays one signature record.
///
/// # Errors
/// As for [`replay_sig`].
pub fn run_sig_record(alg: &dyn DynSig, r: &SigKatRecord) -> Result<KatOutcome> {
    let got = replay_sig(alg, r)?;
    Ok(KatOutcome {
        count: r.count,
        mismatches: sig_mismatches(r, &got),
    })
}
