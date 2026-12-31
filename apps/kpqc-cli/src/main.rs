//! `kpqc-calc`: the KpqC PQC calculator, command line.
//!
//! For testing and learning. Not independently audited, and not a KCMVP-validated
//! implementation. Design: `docs/calc/1-plan.md` sections 6 and 7.

#![forbid(unsafe_code)]

use calc_core::codec::{self, Encoding, Kind};
use calc_core::kat::{KatOutcome, load_sig_kat, parse_rsp, run_record, run_sig_record};
use calc_core::sig::with_large_stack;
use calc_core::{
    CalcRng, CtrDrbg, DynKem, DynSig, Error, OsRng, SIGNATURES, kem_by_name, kem_names, sig_by_name,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const ABOUT: &str = "KpqC PQC calculator (SMAUG-T, NTRU+, HAETAE, AIMer, ML-KEM, KCMVP-style hybrid KEM).\n\
For testing and learning. Not independently audited or KCMVP-validated.";

#[derive(Parser)]
#[command(name = "kpqc-calc", version, about = ABOUT)]
struct Cli {
    /// Text encoding of byte strings on the command line and in output.
    #[arg(long, global = true, value_enum, default_value_t = Format::Hex)]
    format: Format,
    /// Print results as JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    Hex,
    Base64,
    /// PEM-like text (`KPQC-CALC <alg> ...` labels, calculator-specific, not a standard).
    Pem,
}

#[derive(Subcommand)]
enum Cmd {
    /// KEM operations on any supported name (single or hybrid).
    Kem {
        #[command(subcommand)]
        op: KemOp,
    },
    /// Hybrid KEM (ECDH + PQC KEM + KDF, KCMVP guide Part 1 annex C.5 example).
    Hybrid {
        #[command(subcommand)]
        op: HybridOp,
    },
    /// Signature operations (HAETAE, AIMer).
    Sig {
        #[command(subcommand)]
        op: SigOp,
    },
    /// Replay a NIST-style .rsp KAT file (KEM or signature).
    Kat {
        /// Algorithm name.
        #[arg(long)]
        alg: String,
        /// The .rsp file, or the short AIMer form (baseline/aimer/kat/aimer-128f.txt), which
        /// holds the SHA-256 of each signature and needs PQCsignKAT.req in the same folder.
        #[arg(long)]
        rsp: PathBuf,
        /// Check only the first N records.
        #[arg(long)]
        count: Option<usize>,
    },
    /// List supported algorithm names and sizes.
    List,
}

#[derive(Args)]
struct Common {
    /// Deterministic run: 48-byte NIST CTR_DRBG seed (as in .rsp files). Testing only.
    #[arg(long)]
    seed: Option<String>,
}

#[derive(Subcommand)]
enum KemOp {
    /// Generate a key pair.
    Keygen {
        /// Algorithm name (see `kpqc-calc list`).
        #[arg(long)]
        alg: String,
        #[command(flatten)]
        out: KeyOut,
        #[command(flatten)]
        common: Common,
    },
    /// Encapsulate to a public key.
    Encap {
        /// Algorithm name.
        #[arg(long)]
        alg: String,
        #[command(flatten)]
        args: EncapArgs,
        #[command(flatten)]
        common: Common,
    },
    /// Decapsulate a ciphertext.
    Decap {
        /// Algorithm name.
        #[arg(long)]
        alg: String,
        #[command(flatten)]
        args: DecapArgs,
    },
}

#[derive(Args)]
struct HybridName {
    /// PQC KEM (for example smaug-t-3, ntru-plus-768, ml-kem-768).
    #[arg(long)]
    kem: String,
    /// Classical key establishment.
    #[arg(long, default_value = "p256")]
    ecdh: String,
    /// KDF: hkdf-sha256 or sp800-56c-onestep-sha256.
    #[arg(long, default_value = "hkdf-sha256")]
    kdf: String,
}

impl HybridName {
    fn name(&self) -> String {
        format!("{}+{}/{}", self.ecdh, self.kem, self.kdf)
    }
}

#[derive(Subcommand)]
enum HybridOp {
    /// Generate a hybrid key pair.
    Keygen {
        #[command(flatten)]
        name: HybridName,
        #[command(flatten)]
        out: KeyOut,
        #[command(flatten)]
        common: Common,
    },
    /// Hybrid encapsulation.
    Encap {
        #[command(flatten)]
        name: HybridName,
        #[command(flatten)]
        args: EncapArgs,
        #[command(flatten)]
        common: Common,
    },
    /// Hybrid decapsulation.
    Decap {
        #[command(flatten)]
        name: HybridName,
        #[command(flatten)]
        args: DecapArgs,
    },
}

#[derive(Args)]
struct KeyOut {
    /// Write the secret key to this file (binary) instead of printing it.
    #[arg(long)]
    sk_out: Option<PathBuf>,
    /// Write the public key to this file (binary).
    #[arg(long)]
    pk_out: Option<PathBuf>,
    /// Also print the expanded (C reference, KAT) secret key, where supported.
    #[arg(long)]
    expanded: bool,
}

#[derive(Args)]
struct EncapArgs {
    /// Public key: text in --format, or "@FILE" (binary or PEM-like; keep the quotes in PowerShell).
    #[arg(long)]
    pk: String,
    /// Write the ciphertext to this file (binary).
    #[arg(long)]
    ct_out: Option<PathBuf>,
}

#[derive(Args)]
struct DecapArgs {
    /// Secret key (seed or expanded form): text in --format, or "@FILE".
    #[arg(long)]
    sk: String,
    /// Ciphertext: text in --format, or "@FILE".
    #[arg(long)]
    ct: String,
}

#[derive(Subcommand)]
enum SigOp {
    /// Generate a key pair.
    Keygen {
        /// Algorithm name (see `kpqc-calc list`).
        #[arg(long)]
        alg: String,
        #[command(flatten)]
        out: KeyOut,
        #[command(flatten)]
        common: Common,
    },
    /// Sign a message.
    Sign {
        /// Algorithm name.
        #[arg(long)]
        alg: String,
        /// Secret key (short or expanded form): text in --format, or "@FILE".
        #[arg(long)]
        sk: String,
        #[command(flatten)]
        msg: MsgArgs,
        /// Sign without randomness: the same inputs always give the same signature.
        #[arg(long, conflicts_with = "seed")]
        deterministic: bool,
        /// Write the signature to this file (binary).
        #[arg(long)]
        sig_out: Option<PathBuf>,
        #[command(flatten)]
        common: Common,
    },
    /// Verify a signature. Exit code: 0 valid, 1 not valid, 2 malformed input.
    Verify {
        /// Algorithm name.
        #[arg(long)]
        alg: String,
        /// Public key: text in --format, or "@FILE".
        #[arg(long)]
        pk: String,
        #[command(flatten)]
        msg: MsgArgs,
        /// Signature: text in --format, or "@FILE".
        #[arg(long)]
        sig: String,
    },
}

#[derive(Args)]
struct MsgArgs {
    /// Message: text (UTF-8, as is), or "@FILE" (the bytes of the file, as is).
    #[arg(
        long,
        allow_hyphen_values = true,
        required_unless_present = "msg_hex",
        conflicts_with = "msg_hex"
    )]
    msg: Option<String>,
    /// Message in hex.
    #[arg(long, value_name = "HEX")]
    msg_hex: Option<String>,
    /// Context: text (UTF-8). Signer and verifier must use the same one. Default: empty.
    #[arg(long, allow_hyphen_values = true, conflicts_with = "ctx_hex")]
    ctx: Option<String>,
    /// Context in hex.
    #[arg(long, value_name = "HEX")]
    ctx_hex: Option<String>,
}

impl MsgArgs {
    fn message(&self) -> AnyResult<Vec<u8>> {
        match (&self.msg, &self.msg_hex) {
            (Some(m), _) => match m.strip_prefix('@') {
                Some(path) => std::fs::read(path).map_err(|e| format!("--msg: {path}: {e}")),
                None => Ok(m.as_bytes().to_vec()),
            },
            (None, h) => unhex("--msg-hex", h.as_deref().unwrap_or_default()),
        }
    }

    fn context(&self) -> AnyResult<Vec<u8>> {
        match (&self.ctx, &self.ctx_hex) {
            (Some(c), _) => Ok(c.as_bytes().to_vec()),
            (None, h) => unhex("--ctx-hex", h.as_deref().unwrap_or_default()),
        }
    }
}

fn unhex(what: &str, s: &str) -> AnyResult<Vec<u8>> {
    codec::decode_text(Encoding::Hex, s)
        .map(|b| b.to_vec())
        .map_err(|e| format!("{what}: {e}"))
}

type AnyResult<T> = Result<T, String>;

struct Out {
    format: Format,
    json: bool,
    alg: String,
    fields: Map<String, Value>,
    text: Vec<String>,
}

impl Out {
    fn new(cli: &Cli, alg: &str) -> Self {
        Self {
            format: cli.format,
            json: cli.json,
            alg: alg.to_string(),
            fields: Map::new(),
            text: Vec::new(),
        }
    }

    fn encoding(&self) -> Encoding {
        match self.format {
            Format::Hex => Encoding::Hex,
            Format::Base64 => Encoding::Base64,
            Format::Pem => Encoding::Pem,
        }
    }

    fn bytes(&mut self, key: &str, kind: Kind, bytes: &[u8]) {
        let enc = codec::encode(self.encoding(), &self.alg, kind, bytes);
        if self.format == Format::Pem && !self.json {
            self.text.push(enc.clone());
        } else {
            self.text.push(format!("{key} = {enc}"));
        }
        self.fields.insert(key.to_string(), Value::String(enc));
    }

    fn value(&mut self, key: &str, v: Value) {
        self.text.push(format!(
            "{key} = {}",
            v.as_str().map_or_else(|| v.to_string(), str::to_string)
        ));
        self.fields.insert(key.to_string(), v);
    }

    fn print(mut self) {
        if self.json {
            self.fields
                .insert("alg".into(), Value::String(self.alg.clone()));
            println!("{}", Value::Object(self.fields));
        } else {
            println!("alg = {}", self.alg);
            for l in &self.text {
                println!("{l}");
            }
        }
    }
}

fn input(format: Format, what: &str, s: &str) -> AnyResult<Zeroizing<Vec<u8>>> {
    let r = if let Some(path) = s.strip_prefix('@') {
        let raw = Zeroizing::new(std::fs::read(path).map_err(|e| format!("{what}: {path}: {e}"))?);
        codec::decode_file(&raw)
    } else {
        let enc = if format == Format::Hex {
            Encoding::Hex
        } else {
            Encoding::Base64
        };
        codec::decode_text(enc, s)
    };
    r.map_err(|e| format!("{what}: {e}"))
}

fn rng(common: &Common) -> AnyResult<Box<dyn CalcRng>> {
    match &common.seed {
        None => Ok(Box::new(OsRng)),
        Some(s) => {
            let b = hex::decode(s.trim()).map_err(|e| format!("--seed: hex: {e}"))?;
            let seed: [u8; 48] = b
                .as_slice()
                .try_into()
                .map_err(|_| format!("--seed: need 48 bytes, got {}", b.len()))?;
            eprintln!(
                "note: deterministic run (NIST CTR_DRBG seed). The same seed always gives the same keys; for testing."
            );
            Ok(Box::new(CtrDrbg::new(&seed)))
        }
    }
}

fn write_file(path: &PathBuf, bytes: &[u8]) -> AnyResult<()> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn warn_secret() {
    eprintln!(
        "note: the secret key is shown or saved in plain text. \
         These keys are for testing and learning."
    );
}

/// Key generation of a KEM or a signature algorithm.
trait Keygen {
    fn name(&self) -> &str;
    fn keygen(&self, rng: &mut dyn CalcRng) -> calc_core::Result<(calc_core::Secret, Vec<u8>)>;
    fn expanded(&self, sk: &[u8]) -> calc_core::Result<calc_core::Secret>;
}

impl Keygen for &dyn DynKem {
    fn name(&self) -> &str {
        DynKem::name(*self)
    }
    fn keygen(&self, rng: &mut dyn CalcRng) -> calc_core::Result<(calc_core::Secret, Vec<u8>)> {
        DynKem::keygen(*self, rng)
    }
    fn expanded(&self, sk: &[u8]) -> calc_core::Result<calc_core::Secret> {
        self.expanded_secret_key(sk)
    }
}

impl Keygen for &dyn DynSig {
    fn name(&self) -> &str {
        DynSig::name(*self)
    }
    fn keygen(&self, rng: &mut dyn CalcRng) -> calc_core::Result<(calc_core::Secret, Vec<u8>)> {
        DynSig::keygen(*self, rng)
    }
    fn expanded(&self, sk: &[u8]) -> calc_core::Result<calc_core::Secret> {
        self.expanded_secret_key(sk)
    }
}

fn keygen(cli: &Cli, alg: &dyn Keygen, out: &KeyOut, common: &Common) -> AnyResult<()> {
    let mut rng = rng(common)?;
    let (sk, pk) = alg.keygen(rng.as_mut()).map_err(|e| e.to_string())?;
    // First, so that no file is written if there is no such form.
    let esk = if out.expanded {
        Some(alg.expanded(&sk).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let mut o = Out::new(cli, alg.name());
    warn_secret();
    match &out.sk_out {
        Some(p) => {
            write_file(p, &sk)?;
            o.value("sk_file", Value::String(p.display().to_string()));
        }
        None => o.bytes("sk", Kind::SecretKey, &sk),
    }
    match &out.pk_out {
        Some(p) => {
            write_file(p, &pk)?;
            o.value("pk_file", Value::String(p.display().to_string()));
        }
        None => o.bytes("pk", Kind::PublicKey, &pk),
    }
    if let Some(esk) = esk {
        o.bytes("sk_expanded", Kind::ExpandedSecretKey, &esk);
    }
    o.print();
    Ok(())
}

fn encap(cli: &Cli, kem: &dyn DynKem, args: &EncapArgs, common: &Common) -> AnyResult<()> {
    let pk = input(cli.format, "--pk", &args.pk)?;
    let mut rng = rng(common)?;
    let (ct, ss) = kem.encap(&pk, rng.as_mut()).map_err(|e| e.to_string())?;
    let mut o = Out::new(cli, kem.name());
    match &args.ct_out {
        Some(p) => {
            write_file(p, &ct)?;
            o.value("ct_file", Value::String(p.display().to_string()));
        }
        None => o.bytes("ct", Kind::Ciphertext, &ct),
    }
    o.bytes("ss", Kind::SharedKey, &ss);
    o.print();
    Ok(())
}

fn decap(cli: &Cli, kem: &dyn DynKem, args: &DecapArgs) -> AnyResult<()> {
    let sk = input(cli.format, "--sk", &args.sk)?;
    let ct = input(cli.format, "--ct", &args.ct)?;
    let ss = kem.decap(&sk, &ct).map_err(|e| e.to_string())?;
    let mut o = Out::new(cli, kem.name());
    o.bytes("ss", Kind::SharedKey, &ss);
    o.print();
    Ok(())
}

fn sign(
    cli: &Cli,
    alg: &dyn DynSig,
    sk: &str,
    msg: &MsgArgs,
    deterministic: bool,
    sig_out: Option<&PathBuf>,
    common: &Common,
) -> AnyResult<()> {
    let sk = input(cli.format, "--sk", sk)?;
    let (ctx, msg) = (msg.context()?, msg.message()?);
    let sig = if deterministic {
        alg.sign_deterministic(&sk, &ctx, &msg)
    } else {
        alg.sign(&sk, &ctx, &msg, rng(common)?.as_mut())
    }
    .map_err(|e| e.to_string())?;
    let mut o = Out::new(cli, alg.name());
    match sig_out {
        Some(p) => {
            write_file(p, &sig)?;
            o.value("sig_file", Value::String(p.display().to_string()));
        }
        None => o.bytes("sig", Kind::Signature, &sig),
    }
    o.print();
    Ok(())
}

/// Prints the result; `Ok(false)` if the signature is well-formed but does not verify.
fn verify(cli: &Cli, alg: &dyn DynSig, pk: &str, msg: &MsgArgs, sig: &str) -> AnyResult<bool> {
    let pk = input(cli.format, "--pk", pk)?;
    let sig = input(cli.format, "--sig", sig)?;
    let (ctx, msg) = (msg.context()?, msg.message()?);
    let valid = match alg.verify(&pk, &ctx, &msg, &sig) {
        Ok(()) => true,
        Err(Error::BadSignature) => false,
        Err(e) => return Err(format!("cannot check: {e}")),
    };
    let mut o = Out::new(cli, alg.name());
    if cli.json {
        o.value("valid", Value::Bool(valid));
    } else {
        o.value(
            "result",
            Value::String(if valid { "valid" } else { "not valid" }.into()),
        );
    }
    o.print();
    if !valid && ctx.is_empty() {
        eprintln!("note: if the signer used a context, give it with --ctx or --ctx-hex.");
    }
    Ok(valid)
}

/// A function that replays record `i`, and the number of records in the file.
type Replay = (usize, Box<dyn Fn(usize) -> AnyResult<KatOutcome>>);

fn kat_replay(alg: &str, file: &Path) -> AnyResult<Replay> {
    let fail = |count: u32| move |e: Error| format!("count {count}: {e}");
    if SIGNATURES.contains(&alg) {
        let sig = sig_by_name(alg).map_err(|e| e.to_string())?;
        let recs = load_sig_kat(file).map_err(|e| e.to_string())?;
        let n = recs.len();
        return Ok((
            n,
            Box::new(move |i| run_sig_record(sig.as_ref(), &recs[i]).map_err(fail(recs[i].count))),
        ));
    }
    let kem = kem_by_name(alg).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let recs = parse_rsp(&text).map_err(|e| e.to_string())?;
    let n = recs.len();
    Ok((
        n,
        Box::new(move |i| run_record(kem.as_ref(), &recs[i]).map_err(fail(recs[i].count))),
    ))
}

fn kat(cli: &Cli, alg: &str, rsp: &Path, count: Option<usize>) -> AnyResult<bool> {
    let (all, replay) = kat_replay(alg, rsp)?;
    let n = count.unwrap_or(all).min(all);
    let mut failed = Vec::new();
    for i in 0..n {
        let o = replay(i)?;
        if !o.passed() {
            if !cli.json {
                eprintln!("FAIL count {}: {}", o.count, o.mismatches.join(", "));
            }
            failed.push(json!({ "count": o.count, "mismatches": o.mismatches }));
        }
    }
    let ok = failed.is_empty() && n > 0;
    if cli.json {
        println!(
            "{}",
            json!({ "alg": alg, "rsp": rsp.display().to_string(), "checked": n,
                    "passed": n - failed.len(), "failures": failed, "ok": ok })
        );
    } else {
        println!(
            "{}: {}/{} records passed ({})",
            alg,
            n - failed.len(),
            n,
            rsp.display()
        );
    }
    Ok(ok)
}

fn list(cli: &Cli) -> AnyResult<()> {
    let mut rows = Vec::new();
    for name in kem_names() {
        let s = kem_by_name(&name).map_err(|e| e.to_string())?.sizes();
        rows.push((name, s));
    }
    let mut sigs = Vec::new();
    for name in SIGNATURES {
        sigs.push((*name, sig_by_name(name).map_err(|e| e.to_string())?.sizes()));
    }
    if cli.json {
        let mut v: Vec<Value> = rows
            .iter()
            .map(|(n, s)| {
                json!({ "name": n, "kind": if n.contains('+') { "hybrid-kem" } else { "kem" },
                        "pk": s.public_key, "sk": s.secret_key, "sk_expanded": s.expanded_secret_key,
                        "ct": s.ciphertext, "ss": s.shared_key })
            })
            .collect();
        v.extend(sigs.iter().map(|(n, s)| {
            json!({ "name": n, "kind": "signature", "pk": s.public_key, "sk": s.secret_key,
                    "sk_expanded": s.expanded_secret_key, "sig": s.signature, "ctx_max": s.max_context })
        }));
        println!("{}", Value::Array(v));
    } else {
        println!(
            "{:<44} {:>6} {:>6} {:>8} {:>6} {:>4}",
            "name", "pk", "sk", "sk(exp)", "ct", "ss"
        );
        for (n, s) in rows {
            let exp = s
                .expanded_secret_key
                .map_or_else(|| "-".to_string(), |e| e.to_string());
            println!(
                "{n:<44} {:>6} {:>6} {exp:>8} {:>6} {:>4}",
                s.public_key, s.secret_key, s.ciphertext, s.shared_key
            );
        }
        println!(
            "\n{:<44} {:>6} {:>6} {:>8} {:>6}",
            "signature", "pk", "sk", "sk(exp)", "sig"
        );
        for (n, s) in sigs {
            let exp = s
                .expanded_secret_key
                .map_or_else(|| "-".to_string(), |e| e.to_string());
            println!(
                "{n:<44} {:>6} {:>6} {exp:>8} {:>6}",
                s.public_key, s.secret_key, s.signature
            );
        }
        println!(
            "\nsizes in bytes; sk = seed form (calculator format), sk(exp) = C/KAT form;\nAIMer has no key seed: its one format, sk = pt|iv|ct, is the C/KAT form"
        );
    }
    Ok(())
}

fn run(cli: &Cli) -> AnyResult<bool> {
    let by_name = |n: &str| kem_by_name(n).map_err(|e| e.to_string());
    let sig_named = |n: &str| sig_by_name(n).map_err(|e| e.to_string());
    match &cli.cmd {
        Cmd::Kem { op } => match op {
            KemOp::Keygen { alg, out, common } => {
                keygen(cli, &by_name(alg)?.as_ref(), out, common)?
            }
            KemOp::Encap { alg, args, common } => encap(cli, by_name(alg)?.as_ref(), args, common)?,
            KemOp::Decap { alg, args } => decap(cli, by_name(alg)?.as_ref(), args)?,
        },
        Cmd::Hybrid { op } => match op {
            HybridOp::Keygen { name, out, common } => {
                keygen(cli, &by_name(&name.name())?.as_ref(), out, common)?;
            }
            HybridOp::Encap { name, args, common } => {
                encap(cli, by_name(&name.name())?.as_ref(), args, common)?;
            }
            HybridOp::Decap { name, args } => decap(cli, by_name(&name.name())?.as_ref(), args)?,
        },
        Cmd::Sig { op } => match op {
            SigOp::Keygen { alg, out, common } => {
                keygen(cli, &sig_named(alg)?.as_ref(), out, common)?
            }
            SigOp::Sign {
                alg,
                sk,
                msg,
                deterministic,
                sig_out,
                common,
            } => {
                sign(
                    cli,
                    sig_named(alg)?.as_ref(),
                    sk,
                    msg,
                    *deterministic,
                    sig_out.as_ref(),
                    common,
                )?;
            }
            SigOp::Verify { alg, pk, msg, sig } => {
                return verify(cli, sig_named(alg)?.as_ref(), pk, msg, sig);
            }
        },
        Cmd::Kat { alg, rsp, count } => return kat(cli, alg, rsp, *count),
        Cmd::List => list(cli)?,
    }
    Ok(true)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The main thread of a Windows program has 1 MiB of stack, too little for signing
    // without optimization.
    match with_large_stack(|| run(&cli)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
