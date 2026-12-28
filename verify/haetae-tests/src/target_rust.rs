//! The Rust crate `crates/haetae-sig` as a [`Target`].
//!
//! Written by the verification window from the name table in `docs/haetae/4-intervention-log.md`
//! section 5 and the input forms of `verify/haetae-ref/csrc/shim_mode.c` (ADR-0006).
//!
//! `Err` and `None` become the return value 1, as in C. Wrong lengths of the runner are
//! `BadInput`. The input domain (ADR-0023 D-1) is not checked again here: the generators stay
//! inside it, and the differential tests and fuzz targets call C first, which refuses the rest.

use crate::codec::W;
use crate::target::{CallError, Target};
use crate::Param;
use haetae_sig::hazmat::{self as h, Fp96_76, ParameterSet, Poly, PolyVec};
use haetae_sig::{ExpandedSigningKey, Haetae2, Haetae3, Haetae5, Signature, SigningKey, VerifyingKey};
use hybrid_array::{Array, ArraySize};
use rand_core::{TryCryptoRng, TryRng};

pub struct RustImpl;

impl Target for RustImpl {
    fn name(&self) -> &str {
        "rust"
    }
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        match p {
            Param::M2 => call::<Haetae2>(func, input),
            Param::M3 => call::<Haetae3>(func, input),
            Param::M5 => call::<Haetae5>(func, input),
        }
    }
}

/// Reader of the canonical input form
struct R<'a>(&'a [u8]);
type Res<T> = Result<T, CallError>;

impl<'a> R<'a> {
    fn bytes(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.0.len() < n {
            return Err(CallError::BadInput);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> Res<[u8; N]> {
        Ok(self.bytes(N)?.try_into().unwrap())
    }
    fn array<S: ArraySize>(&mut self) -> Res<Array<u8, S>> {
        Ok(Array::try_from(self.bytes(S::USIZE)?).unwrap())
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.arr::<1>()?[0])
    }
    fn u16(&mut self) -> Res<u16> {
        self.arr().map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Res<u32> {
        self.arr().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Res<u64> {
        self.arr().map(u64::from_le_bytes)
    }
    fn var(&mut self) -> Res<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
    fn poly(&mut self) -> Res<Poly> {
        let b = self.bytes(1024)?;
        Ok(std::array::from_fn(|i| i32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())))
    }
    fn vec<S: ArraySize>(&mut self) -> Res<PolyVec<S>> {
        let mut v: PolyVec<S> = Array::from_fn(|_| [0; 256]);
        for p in v.iter_mut() {
            *p = self.poly()?;
        }
        Ok(v)
    }
    fn fp(&mut self) -> Res<Fp96_76> {
        Ok(Fp96_76 { limb48: [self.u64()?, self.u64()?] })
    }
    fn end(&self) -> Res<()> {
        if self.0.is_empty() { Ok(()) } else { Err(CallError::BadInput) }
    }
}

fn fp(w: W, x: &Fp96_76) -> W {
    w.u64(x.limb48[0]).u64(x.limb48[1])
}
fn polys(w: W, v: &[Poly]) -> W {
    v.iter().fold(w, |w, p| w.i32s(p))
}
/// return value 0 and the output, or 1
fn ret(x: Option<Vec<u8>>) -> Vec<u8> {
    match x {
        Some(v) => W::new().u8(0).bytes(&v).done(),
        None => vec![1],
    }
}

/// Gives out the input bytes in order, fails when they run out (C shim: `randombytes`)
struct Replay<'a> {
    data: &'a [u8],
    pos: usize,
}
#[derive(Debug)]
struct Empty;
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

fn load_sk<P: ParameterSet>(sk: &[u8]) -> Option<ExpandedSigningKey<P>> {
    ExpandedSigningKey::from_expanded_bytes(&Array::try_from(sk).ok()?).ok()
}

/// A batch: `n` elements read and written one after the other
fn batch(r: &mut R, n: usize, f: impl Fn(&mut R, W) -> Res<W>) -> Res<Vec<u8>> {
    let mut w = W::new();
    for _ in 0..n {
        w = f(r, w)?;
    }
    r.end()?;
    Ok(w.done())
}

fn call<P: ParameterSet>(func: &str, input: &[u8]) -> Res<Vec<u8>> {
    let mut rd = R(input);
    let r = &mut rd;
    // one polynomial in, one out
    macro_rules! unary {
        ($f:expr) => {{
            let a = r.poly()?;
            r.end()?;
            Ok(W::new().i32s(&$f(&a)).done())
        }};
    }
    macro_rules! binary {
        ($f:expr) => {{
            let (a, b) = (r.poly()?, r.poly()?);
            r.end()?;
            Ok(W::new().i32s(&$f(&a, &b)).done())
        }};
    }
    macro_rules! inplace {
        ($f:expr) => {{
            let mut a = r.poly()?;
            r.end()?;
            $f(&mut a);
            Ok(W::new().i32s(&a).done())
        }};
    }
    match func {
        "constants" => {
            r.end()?;
            Ok(h::constants::<P>().iter().fold(W::new(), |w, x| w.u64(*x as u64)).done())
        }
        // hash and streams
        "shake128" | "shake256" => {
            let (n, m) = (r.u16()? as usize, r.var()?);
            r.end()?;
            let mut o = vec![0; n];
            if func == "shake128" { h::shake128(&mut o, m) } else { h::shake256(&mut o, m) }
            Ok(o)
        }
        "stream128" => {
            let (s, n) = (r.arr()?, r.u16()?);
            r.end()?;
            Ok(h::stream128(&s, n).to_vec())
        }
        "stream256" => {
            let (s, n) = (r.arr()?, r.u16()?);
            r.end()?;
            Ok(h::stream256(&s, n).to_vec())
        }
        "mu" => {
            let (vk, c, m) = (r.array()?, r.var()?, r.var()?);
            r.end()?;
            h::mu::<P>(&vk, c, m).map(|x| x.to_vec()).ok_or(CallError::BadInput)
        }
        "seed_ybb" => {
            let (k, rnd, mu) = (r.arr()?, r.arr()?, r.arr()?);
            r.end()?;
            Ok(h::seed_ybb(&k, &rnd, &mu).to_vec())
        }
        // reduction, NTT, decomposition
        "montgomery_reduce" => batch(r, 64, |r, w| Ok(w.u32(h::montgomery_reduce(r.u64()? as i64) as u32))),
        "poly_caddq" => unary!(h::poly_caddq),
        "poly_freeze" => unary!(h::poly_freeze),
        "poly_freeze2q" => unary!(h::poly_freeze2q),
        "poly_reduce2q" => unary!(h::poly_reduce2q),
        "poly_ntt" => inplace!(h::poly_ntt),
        "poly_invntt_tomont" => inplace!(h::poly_invntt_tomont),
        "poly_pointwise_montgomery" => binary!(h::poly_pointwise_montgomery),
        "poly_highbits" => unary!(h::poly_highbits),
        "poly_lowbits" => unary!(h::poly_lowbits),
        "poly_highbits_hint" => unary!(h::poly_highbits_hint::<P>),
        "poly_lsb" => unary!(h::poly_lsb),
        "poly_fromcrt0" => unary!(h::poly_fromcrt0),
        "poly_fromcrt" => binary!(h::poly_fromcrt),
        "poly_decompose_vk" => {
            let a = r.poly()?;
            r.end()?;
            let (hi, lo) = h::poly_decompose_vk(&a);
            Ok(W::new().i32s(&hi).i32s(&lo).done())
        }
        "poly_compose" => binary!(h::poly_compose),
        "poly_cadd_dq2alpha" => unary!(h::poly_cadd_dq2alpha::<P>),
        "poly_csub_dq2alpha" => unary!(h::poly_csub_dq2alpha::<P>),
        "poly_cneg" => {
            let (mut a, b) = (r.poly()?, r.u8()?);
            r.end()?;
            h::poly_cneg(&mut a, b);
            Ok(W::new().i32s(&a).done())
        }
        // uniform sampling, challenge
        "poly_uniform" => {
            let (s, n) = (r.arr()?, r.u16()?);
            r.end()?;
            Ok(W::new().i32s(&h::poly_uniform(&s, n)).done())
        }
        "poly_uniform_eta" => {
            let (s, n) = (r.arr()?, r.u16()?);
            r.end()?;
            Ok(W::new().i32s(&h::poly_uniform_eta(&s, n)).done())
        }
        "rej_uniform" | "rej_eta" => {
            let (len, b) = (r.u16()? as usize, r.var()?);
            r.end()?;
            let mut a = vec![0; len];
            let c = if func == "rej_uniform" { h::rej_uniform(&mut a, b) } else { h::rej_eta(&mut a, b) };
            Ok(W::new().u32(c as u32).i32s(&a[..c]).done())
        }
        "poly_challenge" => {
            let (hb, mu) = (r.bytes(h::challenge_input_len::<P>())?, r.arr()?);
            r.end()?;
            Ok(W::new().i32s(&h::poly_challenge::<P>(hb, &mu)).done())
        }
        "pack_challenge_input" => {
            let (w1, lsb) = (r.vec()?, r.poly()?);
            r.end()?;
            let mut o = vec![0xa5; h::challenge_input_len::<P>()];
            h::pack_challenge_input::<P>(&mut o, &w1, &lsb);
            Ok(o)
        }
        // fixed point
        "fixpoint_mul" => batch(r, 16, |r, w| Ok(fp(w, &h::fixpoint_mul(&r.fp()?, &r.fp()?)))),
        "fixpoint_square" => batch(r, 16, |r, w| Ok(fp(w, &h::fixpoint_square(&r.fp()?)))),
        "fixpoint_square_rnd" => batch(r, 16, |r, w| Ok(fp(w, &h::fixpoint_square_rnd(&r.fp()?)))),
        "fixpoint_newton_invsqrt_scaled" => batch(r, 16, |r, w| Ok(fp(w, &h::fixpoint_newton_invsqrt_scaled::<P>(&r.fp()?)))),
        "fixpoint_mul_high" => batch(r, 16, |r, w| Ok(fp(w, &h::fixpoint_mul_high(&r.fp()?, r.u64()?)))),
        "fixpoint_mul_rnd13" => batch(r, 16, |r, w| Ok(w.u32(h::fixpoint_mul_rnd13(&r.fp()?, &r.fp()?, r.u8()?) as u32))),
        "smulh48" => batch(r, 64, |r, w| Ok(w.u64(h::smulh48(r.u64()? as i64, r.u64()?) as u64))),
        "smulh48_split32" => batch(r, 64, |r, w| Ok(w.u64(h::smulh48_split32(r.u64()? as i64, r.u64()?) as u64))),
        "mul64" => batch(r, 64, |r, w| Ok(h::mul64(r.u64()?, r.u64()?).iter().fold(w, |w, x| w.u64(*x)))),
        "mul64_split32" => batch(r, 64, |r, w| Ok(h::mul64_split32(r.u64()?, r.u64()?).iter().fold(w, |w, x| w.u64(*x)))),
        "sq64" => batch(r, 64, |r, w| Ok(h::sq64(r.u64()?).iter().fold(w, |w, x| w.u64(*x)))),
        "sq64_split32" => batch(r, 64, |r, w| Ok(h::sq64_split32(r.u64()?).iter().fold(w, |w, x| w.u64(*x)))),
        // Gaussian and hyperball samplers
        "sample_gauss83" => batch(r, 64, |r, w| Ok(w.u8(h::sample_gauss83(r.u64()?, r.u32()?) as u8))),
        "sample_gauss83_limb32" => batch(r, 64, |r, w| Ok(w.u8(h::sample_gauss83_limb32(r.u64()?, r.u32()?) as u8))),
        "approx_exp" => batch(r, 64, |r, w| Ok(w.u64(h::approx_exp(r.u64()?)))),
        "sample_gauss_sigma76" => batch(r, 16, |r, w| {
            let (a, x, sq) = h::sample_gauss_sigma76(&r.arr()?);
            Ok(fp(fp(w.u8(a), &x), &sq))
        }),
        "sample_gauss" => {
            let (len, last, mut sq, b) = (r.u16()? as usize, r.u8()? != 0, r.fp()?, r.var()?);
            r.end()?;
            let mut s = vec![Fp96_76 { limb48: [0; 2] }; 258];
            let c = h::sample_gauss(&mut s, &mut sq, b, len, last);
            let n = if last && c == len && c > 0 { c - 1 } else { c };
            Ok(fp(s[..n].iter().fold(W::new().u32(c as u32), fp), &sq).done())
        }
        "sample_gauss_n" => {
            let (seed, nonce, len) = (r.arr()?, r.u16()?, r.u16()?);
            r.end()?;
            if len != 256 && len != 257 {
                return Err(CallError::BadInput);
            }
            let zero = Fp96_76 { limb48: [0; 2] };
            let (mut s, mut signs, mut sq) = ([zero; 256], [0; 32], zero);
            h::sample_gauss_n(&mut s, &mut signs, &mut sq, &seed, nonce, len == 257);
            Ok(fp(s.iter().fold(W::new(), fp).bytes(&signs), &sq).done())
        }
        "sample_hyperball" => {
            let (seed, nonce) = (r.arr()?, r.u16()?);
            r.end()?;
            let (y1, y2, b, next) = h::sample_hyperball::<P>(&seed, nonce);
            Ok(polys(polys(W::new(), &y1), &y2).u8(b).u16(next).done())
        }
        "polyfix_round" => unary!(h::polyfix_round),
        "polyfix_add" => binary!(h::polyfix_add),
        "polyfix_sqnorm2" => {
            let (a, b) = (r.vec()?, r.vec()?);
            r.end()?;
            Ok(W::new().u64(h::polyfix_sqnorm2::<P>(&a, &b)).done())
        }
        "hyperball_accept" => {
            let n = r.u64()?;
            r.end()?;
            Ok(vec![h::hyperball_accept::<P>(n) as u8])
        }
        "sign_accept" => {
            let (n1, n2, b) = (r.u64()?, r.u64()?, r.u8()?);
            r.end()?;
            Ok(vec![h::sign_accept::<P>(n1, n2, b) as u8])
        }
        // key rejection
        "fft" => {
            let a = r.poly()?;
            r.end()?;
            Ok(h::fft(&a).iter().fold(W::new(), |w, x| w.i32s(&[x.0, x.1])).done())
        }
        "sk_singular_value" => {
            let (a, b) = (r.vec()?, r.vec()?);
            r.end()?;
            Ok(W::new().u64(h::sk_singular_value::<P>(&a, &b) as u64).done())
        }
        // encoding
        "encode_h" => {
            let v = r.vec()?;
            r.end()?;
            let mut o = vec![0; 256 * P::K];
            Ok(ret(h::encode_h::<P>(&mut o, &v).map(|n| o[..n].to_vec())))
        }
        "encode_hb_z1" => {
            let v = r.vec()?;
            r.end()?;
            let mut o = vec![0; 256 * P::L];
            Ok(ret(h::encode_hb_z1::<P>(&mut o, &v).map(|n| o[..n].to_vec())))
        }
        "decode_h" => {
            let b = r.var()?;
            r.end()?;
            Ok(ret(h::decode_h::<P>(b).map(|v| polys(W::new(), &v).done())))
        }
        "decode_hb_z1" => {
            let b = r.var()?;
            r.end()?;
            Ok(ret(h::decode_hb_z1::<P>(b).map(|v| polys(W::new(), &v).done())))
        }
        "pack_vk" => {
            let (s, b) = (r.arr()?, r.vec()?);
            r.end()?;
            Ok(h::pack_vk::<P>(&b, &s).to_vec())
        }
        "unpack_vk" => {
            let vk = r.array()?;
            r.end()?;
            Ok(ret(h::unpack_vk::<P>(&vk).map(|a| a.iter().fold(W::new(), |w, row| polys(w, row)).done())))
        }
        "pack_sk" => {
            let (vk, s0, s1, k) = (r.array()?, r.vec()?, r.vec()?, r.arr()?);
            r.end()?;
            Ok(h::pack_sk::<P>(&vk, &s0, &s1, &k).to_vec())
        }
        "unpack_sk" => {
            let sk = r.array()?;
            r.end()?;
            let (s0, s1, k) = h::unpack_sk::<P>(&sk);
            Ok(polys(polys(W::new(), &s0), &s1).bytes(&k).done())
        }
        "pack_sig" => {
            let (c, lb, hb, hint) = (r.poly()?, r.vec()?, r.vec()?, r.vec()?);
            r.end()?;
            Ok(ret(h::pack_sig::<P>(&c, &lb, &hb, &hint).map(|s| s.as_ref().to_vec())))
        }
        "unpack_sig" => {
            let s = r.bytes(P::SIG_BYTES)?;
            r.end()?;
            Ok(ret(h::unpack_sig::<P>(s).map(|(c, lb, hb, hint)| polys(polys(polys(W::new().i32s(&c), &lb), &hb), &hint).done())))
        }
        // key generation, signing, verification
        "keypair_internal" => {
            let s = r.arr()?;
            r.end()?;
            let sk = h::keypair_internal::<P>(&s);
            Ok(W::new().bytes(&sk[..P::VK_BYTES]).bytes(&sk).done())
        }
        "sign_internal" => {
            let (sk, rnd, c, m) = (r.array()?, r.arr()?, r.var()?, r.var()?);
            r.end()?;
            if c.len() > 255 {
                return Err(CallError::BadInput);
            }
            Ok(ret(h::sign_internal::<P>(&sk, &rnd, c, m).ok().map(|s| s.as_ref().to_vec())))
        }
        "sign_mu" => {
            let (sk, rnd, mu) = (r.array()?, r.arr()?, r.arr()?);
            r.end()?;
            Ok(ret(h::sign_mu::<P>(&sk, &rnd, &mu).ok().map(|s| s.as_ref().to_vec())))
        }
        "verify_internal" => {
            let (vk, c, m, s) = (r.array()?, r.var()?, r.var()?, r.var()?);
            r.end()?;
            if c.len() > 255 {
                return Err(CallError::BadInput);
            }
            Ok(vec![h::verify_internal::<P>(&vk, c, m, s).is_err() as u8])
        }
        // public API, no hazmat
        "vk_from_bytes" => {
            let b = r.var()?;
            r.end()?;
            Ok(ret(VerifyingKey::<P>::try_from(b).ok().map(|k| k.to_bytes().to_vec())))
        }
        "sk_from_expanded" => {
            let b = r.var()?;
            r.end()?;
            Ok(ret(load_sk::<P>(b).map(|k| haetae_sig::signature::Keypair::verifying_key(&k).to_bytes().to_vec())))
        }
        "api_generate" => {
            let s = r.var()?;
            r.end()?;
            let mut rng = Replay { data: s, pos: 0 };
            let k = SigningKey::<P>::try_generate(&mut rng).ok();
            let out = k.map(|k| {
                let vk = haetae_sig::signature::Keypair::verifying_key(&k).to_bytes();
                W::new().bytes(&vk).bytes(&k.to_expanded().to_expanded_bytes()[..]).bytes(&k.to_seed()).done()
            });
            Ok(W(ret(out)).u32(rng.pos as u32).done())
        }
        "api_sign_rng" => {
            let (sk, s, c, m) = (r.var()?, r.var()?, r.var()?, r.var()?);
            r.end()?;
            let mut rng = Replay { data: s, pos: 0 };
            let sig = load_sk::<P>(sk).and_then(|k| k.try_sign_with_context_rng(&mut rng, c, m).ok());
            Ok(W(ret(sig.map(|s| s.as_bytes().to_vec()))).u32(rng.pos as u32).done())
        }
        "api_sign_det" => {
            let (sk, c, m) = (r.var()?, r.var()?, r.var()?);
            r.end()?;
            let sig = load_sk::<P>(sk).and_then(|k| k.sign_with_context(c, m).ok());
            Ok(ret(sig.map(|s| s.as_bytes().to_vec())))
        }
        "api_verify" => {
            let (vk, c, m, s) = (r.var()?, r.var()?, r.var()?, r.var()?);
            r.end()?;
            let ok = VerifyingKey::<P>::try_from(vk)
                .ok()
                .zip(Signature::<P>::try_from(s).ok())
                .is_some_and(|(k, s)| k.verify_with_context(c, m, &s).is_ok());
            Ok(vec![!ok as u8])
        }
        _ => Err(CallError::Unsupported),
    }
}
