//! The Rust crate `crates/aimer-sig` as a [`Target`].
//!
//! Written by the verification window from `docs/aimer/3-test-design.md` section 9 and
//! appendix B, the name table of `docs/aimer/2-conversion-design.md` section 7 and the notes of
//! `docs/aimer/4-intervention-log.md` section 7 (ADR-0006).
//!
//! `Err` and `None` become the return value 1, as in C. Wrong lengths of the runner are
//! `BadInput`. The domain (`rep < tau`, `party < N`, `index < N`, S-box `j <= l`) is checked
//! here, as the C shim does, so that both refuse the same inputs.
//!
//! The public API has no multipart signing or verification with a context string (the traits use
//! the empty context). `api_sign_parts` and `api_verify_parts` with a context therefore use
//! `sign_with_context` / `verify_with_context` on the joined message, and check in addition that
//! the multipart traits agree with the single-message traits on the same parts. With the empty
//! context they call the multipart traits directly. Where the C shim compares two C paths, this
//! adapter compares the trait and inherent paths of the Rust API and reports a disagreement as a
//! panic (a failure).

use crate::target::{CallError, Target};
use crate::Param;
use aimer_sig::hazmat::{self as h, Tape};
use aimer_sig::signature::{
    Keypair, MultipartSigner, MultipartVerifier, RandomizedSigner, SignatureEncoding, Signer, Verifier,
};
use aimer_sig::{
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, ParameterSet, Signature, SigningKey,
    VerifyingKey,
};
use hybrid_array::Array;
use rand_core::{TryCryptoRng, TryRng};

pub struct RustImpl;

type Res<T> = Result<T, CallError>;

/// Reader of the canonical input form
pub(crate) struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn bytes(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.0.len() < n {
            return Err(CallError::BadInput);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn var(&mut self) -> Res<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
    fn parts(&mut self) -> Res<Vec<&'a [u8]>> {
        let n = self.u32()?;
        (0..n).map(|_| self.var()).collect()
    }
    fn take<T: Take>(&mut self) -> Res<T> {
        T::take(self)
    }
    /// a value below `bound`, one byte
    fn small(&mut self, bound: usize) -> Res<usize> {
        let x = self.u8()? as usize;
        if x < bound { Ok(x) } else { Err(CallError::BadInput) }
    }
    fn array<S: hybrid_array::ArraySize>(&mut self) -> Res<Array<u8, S>> {
        Ok(Array::try_from(self.bytes(S::USIZE)?).unwrap())
    }
    fn end(&self) -> Res<()> {
        if self.0.is_empty() { Ok(()) } else { Err(CallError::BadInput) }
    }
}

/// Fixed-size values of the canonical form: bytes, 64-bit words (field elements) and arrays
trait Take: Sized {
    fn take(r: &mut R) -> Res<Self>;
}
impl Take for u8 {
    fn take(r: &mut R) -> Res<u8> {
        r.u8()
    }
}
impl Take for u64 {
    fn take(r: &mut R) -> Res<u64> {
        Ok(u64::from_le_bytes(r.bytes(8)?.try_into().unwrap()))
    }
}
impl<T: Take, const N: usize> Take for [T; N] {
    fn take(r: &mut R) -> Res<[T; N]> {
        let mut v = Vec::with_capacity(N);
        for _ in 0..N {
            v.push(T::take(r)?);
        }
        match v.try_into() {
            Ok(a) => Ok(a),
            Err(_) => unreachable!(),
        }
    }
}

trait Put {
    fn put(&self, w: &mut Vec<u8>);
}
impl Put for u8 {
    fn put(&self, w: &mut Vec<u8>) {
        w.push(*self);
    }
}
impl Put for u64 {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend_from_slice(&self.to_le_bytes());
    }
}
impl<T: Put, const N: usize> Put for [T; N] {
    fn put(&self, w: &mut Vec<u8>) {
        for x in self {
            x.put(w);
        }
    }
}
impl<T: Put> Put for [T] {
    fn put(&self, w: &mut Vec<u8>) {
        for x in self {
            x.put(w);
        }
    }
}

/// Output builder
struct Out(Vec<u8>);
impl Out {
    fn new() -> Out {
        Out(Vec::new())
    }
    fn put<T: Put + ?Sized>(mut self, x: &T) -> Out {
        x.put(&mut self.0);
        self
    }
    fn u32(mut self, x: u32) -> Out {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
}

/// return value 0 and the output, or 1
fn ret(x: Option<Vec<u8>>) -> Vec<u8> {
    match x {
        Some(v) => [&[0u8][..], &v].concat(),
        None => vec![1],
    }
}

/// A disagreement between two Rust paths that must agree
fn self_check(ok: bool, what: &str) -> Res<()> {
    if ok { Ok(()) } else { Err(CallError::Panic(format!("Rust paths disagree: {what}"))) }
}

/// Gives out the input bytes in order, fails when they run out (C shim: `randombytes`)
/// Replays fixed bytes; fails when they run out
pub struct Replay<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}
#[derive(Debug)]
pub struct Empty;
impl std::fmt::Display for Empty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("replayed RNG is empty")
    }
}
impl std::error::Error for Empty {}
impl TryRng for Replay<'_> {
    type Error = Empty;
    fn try_next_u32(&mut self) -> Result<u32, Empty> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b).map(|()| u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Empty> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b).map(|()| u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Empty> {
        let src = self.data.get(self.pos..self.pos + out.len()).ok_or(Empty)?;
        out.copy_from_slice(src);
        self.pos += out.len();
        Ok(())
    }
}
impl TryCryptoRng for Replay<'_> {}

/// The same RNG, infallible (for the traits that take a `CryptoRng`); only given enough bytes
pub struct Enough<'a>(pub Replay<'a>);
impl TryRng for Enough<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.try_next_u32().expect("enough bytes"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.try_next_u64().expect("enough bytes"))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(out).expect("enough bytes");
        Ok(())
    }
}
impl TryCryptoRng for Enough<'_> {}

impl Target for RustImpl {
    fn name(&self) -> &str {
        "rust"
    }
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        let mut r = R(input);
        let out = match p {
            Param::P128f => call_128f(func, &mut r),
            Param::P128s => call_128s(func, &mut r),
            Param::P192f => call_192f(func, &mut r),
            Param::P192s => call_192s(func, &mut r),
            Param::P256f => call_256f(func, &mut r),
            Param::P256s => call_256s(func, &mut r),
        }?;
        r.end()?;
        Ok(out)
    }
}

/// Generic part: the public API, which does not need the array types of a parameter set
fn api<P: ParameterSet>(func: &str, r: &mut R) -> Res<Option<Vec<u8>>>
where
    Signature<P>: SignatureEncoding,
{
    Ok(Some(match func {
        "api_generate" => {
            let rb = r.var()?;
            let mut rng = Replay { data: rb, pos: 0 };
            ret(SigningKey::<P>::try_generate(&mut rng).ok().map(|k| {
                let vk = k.verifying_key();
                Out::new().put(vk.as_bytes()).put(&k.to_bytes()[..]).u32(rng.pos as u32).0
            }))
        }
        "api_sign_rng" | "api_sign_det" | "api_sign_parts" => {
            let rngp = func == "api_sign_rng";
            let sk = r.var()?;
            let rb = if rngp { Some(r.var()?) } else { None };
            let ctx = r.var()?;
            let parts = if func == "api_sign_parts" { Some(r.parts()?) } else { None };
            let msg = match &parts {
                Some(ps) => ps.concat(),
                None => r.var()?.to_vec(),
            };
            let Ok(key) = SigningKey::<P>::try_from(sk) else {
                return Ok(Some(vec![1]));
            };
            if let Some(rb) = rb {
                let mut rng = Replay { data: rb, pos: 0 };
                let Ok(sig) = key.try_sign_with_context_rng(&mut rng, ctx, &msg) else {
                    return Ok(Some(vec![1]));
                };
                let drawn = rng.pos;
                if ctx.is_empty() {
                    // the trait methods draw the same bytes
                    let s2 = key.try_sign_with_rng(&mut Replay { data: rb, pos: 0 }, &msg);
                    self_check(s2.ok().is_some_and(|s| s.as_bytes() == sig.as_bytes()), "try_sign_with_rng")?;
                    let s3 = key.sign_with_rng(&mut Enough(Replay { data: rb, pos: 0 }), &msg);
                    self_check(s3.as_bytes() == sig.as_bytes(), "sign_with_rng")?;
                }
                ret(Some(Out::new().put(sig.as_bytes()).u32(drawn as u32).0))
            } else {
                let res = match (&parts, ctx.is_empty()) {
                    (Some(ps), true) => key.try_multipart_sign(ps),
                    _ => key.sign_with_context(ctx, &msg),
                };
                let Ok(sig) = res else {
                    return Ok(Some(vec![1]));
                };
                if ctx.is_empty() {
                    self_check(key.sign(&msg).as_bytes() == sig.as_bytes(), "Signer::sign")?;
                    self_check(
                        key.sign_with_context(&[], &msg).map(|s| s.to_bytes().as_ref().to_vec()).ok()
                            == Some(sig.as_bytes().to_vec()),
                        "sign_with_context(empty)",
                    )?;
                }
                if let Some(ps) = &parts {
                    self_check(key.multipart_sign(ps).as_bytes() == key.sign(&msg).as_bytes(), "multipart_sign")?;
                }
                ret(Some(sig.as_bytes().to_vec()))
            }
        }
        "api_verify" | "api_verify_parts" => {
            let pk = r.var()?;
            let ctx = r.var()?;
            let parts = if func == "api_verify_parts" { Some(r.parts()?) } else { None };
            let msg = match &parts {
                Some(ps) => ps.concat(),
                None => r.var()?.to_vec(),
            };
            let s = r.var()?;
            let Ok(vk) = VerifyingKey::<P>::try_from(pk) else {
                return Ok(Some(vec![1]));
            };
            let Ok(sig) = Signature::<P>::try_from(s) else {
                return Ok(Some(vec![1]));
            };
            let ok = match (&parts, ctx.is_empty()) {
                (Some(ps), true) => vk.multipart_verify(ps, &sig).is_ok(),
                _ => vk.verify_with_context(ctx, &msg, &sig).is_ok(),
            };
            if ctx.is_empty() {
                self_check(vk.verify(&msg, &sig).is_ok() == ok, "Verifier::verify")?;
            }
            if let Some(ps) = &parts {
                self_check(
                    vk.multipart_verify(ps, &sig).is_ok() == vk.verify(&msg, &sig).is_ok(),
                    "multipart_verify",
                )?;
            }
            vec![u8::from(!ok)]
        }
        "sk_from_bytes" => {
            let sk = r.var()?;
            ret(SigningKey::<P>::try_from(sk).ok().map(|k| k.verifying_key().as_bytes().to_vec()))
        }
        "vk_from_bytes" => {
            let pk = r.var()?;
            ret(VerifyingKey::<P>::try_from(pk).ok().map(|v| v.to_bytes().to_vec()))
        }
        _ => return Ok(None),
    }))
}

macro_rules! call_set {
    ($fname:ident, $P:ty) => {
        fn $fname(func: &str, r: &mut R) -> Res<Vec<u8>> {
            type P = $P;
            let save = R(r.0);
            if let Some(out) = api::<P>(func, r)? {
                return Ok(out);
            }
            *r = save;
            let t = <P as ParameterSet>::T;
            let n = <P as ParameterSet>::N;
            let sk_of = |r: &mut R| r.array::<<P as ParameterSet>::SkSize>();
            Ok(match func {
                // ---- entry points
                "keypair_internal" => {
                    let pt = r.take()?;
                    let iv = r.take()?;
                    ret(h::keypair_internal::<P>(&pt, &iv).map(|ct| Out::new().put(&ct).0))
                }
                "sign_internal" => {
                    let sk = sk_of(r)?;
                    let rnd = r.take()?;
                    let ctx = r.var()?;
                    let m = r.var()?;
                    ret(h::sign_internal::<P>(&sk, &rnd, ctx, m).ok().map(|s| s.as_ref().to_vec()))
                }
                "sign_mu" => {
                    let sk = sk_of(r)?;
                    let rnd = r.take()?;
                    let mu = r.take()?;
                    h::sign_mu::<P>(&sk, &rnd, &mu).as_ref().to_vec()
                }
                "verify_internal" => {
                    let vk = r.array::<<P as ParameterSet>::VkSize>()?;
                    let ctx = r.var()?;
                    let m = r.var()?;
                    let s = r.var()?;
                    vec![u8::from(h::verify_internal::<P>(&vk, ctx, m, s).is_err())]
                }
                // ---- hashes
                "mu" => {
                    let vk = r.array::<<P as ParameterSet>::VkSize>()?;
                    let ctx = r.var()?;
                    let m = r.var()?;
                    ret(h::mu::<P>(&vk, ctx, m).map(|x| Out::new().put(&x).0))
                }
                "h3" => {
                    let pt = r.take()?;
                    let mu = r.take()?;
                    let rnd = r.take()?;
                    let (salt, roots) = h::h3::<P>(&pt, &mu, &rnd);
                    Out::new().put(&salt).put(&roots).0
                }
                "expand_h1" => {
                    let h1 = r.take()?;
                    let rep = r.small(t)?;
                    Out::new().put(&h::expand_h1::<P>(&h1, rep)).0
                }
                "expand_h2" => {
                    let h2 = r.take()?;
                    Out::new().put(&h::expand_h2::<P>(&h2)).0
                }
                "commit_and_expand_tape" => {
                    let salt = r.take()?;
                    let rep = r.small(t)?;
                    let party = r.small(n)?;
                    let seed = r.take()?;
                    let (c, tape) = h::commit_and_expand_tape::<P>(&salt, rep, party, &seed);
                    Out::new().put(&c).put(&tape.pt).put(&tape.y).put(&tape.a).put(&tape.c).0
                }
                // ---- field
                "gf_mul" | "gf_sqr" | "gf_inv" | "gf_from_bytes" | "gf_to_bytes" => {
                    let mut o = Out::new();
                    for _ in 0..16 {
                        o = match func {
                            "gf_mul" => {
                                let a = r.take()?;
                                let b = r.take()?;
                                o.put(&h::gf_mul::<P>(&a, &b))
                            }
                            "gf_sqr" => o.put(&h::gf_sqr::<P>(&r.take()?)),
                            "gf_inv" => o.put(&h::gf_inv::<P>(&r.take()?)),
                            "gf_from_bytes" => o.put(&h::gf_from_bytes::<P>(&r.take()?)),
                            _ => o.put(&h::gf_to_bytes::<P>(&r.take()?)),
                        };
                    }
                    o.0
                }
                "mul64" => {
                    let mut o = Out::new();
                    for _ in 0..64 {
                        let x: u64 = r.take()?;
                        let y: u64 = r.take()?;
                        let (hi, lo) = h::mul64(x, y);
                        o = o.put(&hi).put(&lo);
                    }
                    o.0
                }
                // ---- matrices
                "generate_linear" => {
                    let iv = r.take()?;
                    let (m, v) = h::generate_linear::<P>(&iv);
                    Out::new().put(&m).put(&v).0
                }
                "mat_vec_mul" => {
                    let v = r.take()?;
                    let m = Box::new(r.take()?);
                    Out::new().put(&h::mat_vec_mul::<P>(&v, &m)).0
                }
                "transpose" => {
                    let m = Box::new(r.take()?);
                    Out::new().put(&h::transpose::<P>(&m)).0
                }
                "parity64" => {
                    let s: [u64; 64] = r.take()?;
                    Out::new().put(&h::parity64(&s)).0
                }
                // ---- AIM3
                "sbox" => {
                    let l1 = <P as h::Internals>::GfL1::default_len();
                    let j = r.small(l1)?;
                    let mut o = Out::new();
                    for _ in 0..16 {
                        o = o.put(&h::sbox::<P>(&r.take()?, j));
                    }
                    o.0
                }
                "sbox_values" => {
                    let sk = sk_of(r)?;
                    let (x, y) = h::sbox_values::<P>(&sk);
                    Out::new().put(&x).put(&y).0
                }
                "mpc" => {
                    let iv = r.take()?;
                    let ct = r.take()?;
                    let tape = Tape::<P> { pt: r.take()?, y: r.take()?, a: r.take()?, c: r.take()? };
                    let party = r.small(n)?;
                    let (x, z, bb) = h::mpc::<P>(&iv, &ct, &tape, party);
                    Out::new().put(&x).put(&z).put(&bb).0
                }
                // ---- seed trees
                "expand_leaves" => {
                    let salt = r.take()?;
                    let rep = r.small(t)?;
                    let root = r.take()?;
                    Out::new().put(&h::expand_leaves::<P>(&salt, rep, &root)).0
                }
                "open_path" => {
                    let salt = r.take()?;
                    let rep = r.small(t)?;
                    let root = r.take()?;
                    let index = r.small(n)?;
                    let (path, hidden) = h::open_path::<P>(&salt, rep, &root, index);
                    Out::new().put(&path).put(&hidden).0
                }
                "reconstruct_leaves" => {
                    let salt = r.take()?;
                    let rep = r.small(t)?;
                    let path = r.take()?;
                    let index = r.small(n)?;
                    Out::new().put(&h::reconstruct_leaves::<P>(&salt, rep, &path, index)).0
                }
                // ---- signing phases
                "phase1" => {
                    let sk = sk_of(r)?;
                    let salt = r.take()?;
                    let roots = r.take()?;
                    let mu = r.take()?;
                    let (h1, deltas) = h::phase1::<P>(&sk, &salt, &roots, &mu);
                    Out::new().put(&h1).put(&deltas).0
                }
                "phase2" => {
                    let sk = sk_of(r)?;
                    let salt = r.take()?;
                    let roots = r.take()?;
                    let deltas = Box::new(r.take()?);
                    let h1 = r.take()?;
                    Out::new().put(&h::phase2::<P>(&sk, &salt, &roots, &deltas, &h1)).0
                }
                _ => return Err(CallError::Unsupported),
            })
        }
    };
}

/// Number of elements of an array type, for the domain of `sbox`
trait Len {
    fn default_len() -> usize;
}
impl<T, const N: usize> Len for [T; N] {
    fn default_len() -> usize {
        N
    }
}

call_set!(call_128f, Aimer128f);
call_set!(call_128s, Aimer128s);
call_set!(call_192f, Aimer192f);
call_set!(call_192s, Aimer192s);
call_set!(call_256f, Aimer256f);
call_set!(call_256s, Aimer256s);
