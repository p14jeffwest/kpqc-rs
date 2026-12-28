//! Functions under test (2-conversion-design.md sections 2 and 4, ADR-0023 D-2..D-4).
//!
//! Each function lists the kinds of its input arguments; the input bytes are the arguments
//! concatenated in order. [`crate::inputs`] builds random (T2) and boundary (T3) inputs from them.
//!
//! Input domain (ADR-0023 D-1): even T2 cases use a realistic distribution ([`Dist`]), odd cases
//! the widest range where the C code has no undefined behaviour ([`Dom`]).

use crate::{Param, DQ, Q};

/// Realistic coefficients (even T2 cases)
#[derive(Clone, Copy, Debug)]
pub enum Dist {
    /// uniform in [lo, hi]
    U(i32, i32),
    /// high bits of w: [0, 2(q-1)/alpha)
    W1,
    /// hint h: near 0 modulo 2(q-1)/alpha
    Hint,
    /// high bits of z1: near 0
    HbZ1,
}

/// Widest range without undefined behaviour (odd T2 cases, T3)
#[derive(Clone, Copy, Debug)]
pub enum Dom {
    R(i64, i64),
    /// [i32::MIN, i32::MAX - alpha/2]: decompose_hint adds alpha/2
    Hint,
    /// [i32::MIN + 2(q-1)/alpha, i32::MAX]: csubDQ2ALPHA subtracts it
    CsubLow,
}

pub const MIN: i64 = i32::MIN as i64;
pub const MAX: i64 = i32::MAX as i64;
const FULL: Dom = Dom::R(MIN, MAX);

impl Dom {
    pub fn bounds(self, p: Param) -> (i64, i64) {
        let pp = p.params();
        match self {
            Dom::R(a, b) => (a, b),
            Dom::Hint => (MIN, MAX - pp.alpha as i64 / 2),
            Dom::CsubLow => (MIN + pp.w1_max() as i64, MAX),
        }
    }
}

/// Number of polynomials
#[derive(Clone, Copy, Debug)]
pub enum Cnt {
    One,
    K,
    L,
    M,
}

/// One element of a batch
#[derive(Clone, Copy, Debug)]
pub enum Item {
    /// 96-bit value; even cases of the size of a Gaussian sample
    Fp,
    /// 96-bit value; even cases of the size of the sum of squares (Newton input)
    FpSum,
    /// 48-bit word
    U48,
    /// 63-bit word (operands of 2^63 and more: BUG-HAETAE-006)
    U63,
    /// signed word, |x| <= 2^62
    S62,
    /// 64-bit word
    U64,
    /// 19-bit word in a u32
    U19,
    /// 0 or 1 in a byte
    Bit,
    /// |x| <= i64::MAX - q 2^31
    Mont,
    /// n random bytes
    Rand(usize),
}

#[derive(Clone, Copy, Debug)]
pub enum Arg {
    /// fixed number of bytes
    Bytes(usize),
    /// packed w1 || LSB polynomial
    ChallengeInput,
    /// u16 nonce
    Nonce,
    /// u16 output length up to the maximum
    OutLen(usize),
    /// variable length bytes up to the maximum
    Var(usize),
    /// u16 value, one of the list
    OneOf(&'static [u16]),
    Polys(Cnt, Dist, Dom),
    /// n tuples
    Batch(usize, &'static [Item]),
    /// verification key: valid, random, or with one coefficient out of range
    Vk,
    /// signing key: valid (even cases) or random bytes after a valid vk
    Sk,
    /// valid signing key or a broken one, as variable-length bytes
    SkVar,
    /// context: variable length 0..=255
    Ctx,
    /// vk || ctx || message || signature, valid or broken
    Signed,
    /// a signature, valid or broken
    Sig,
    /// encoded h or hb(z1): valid or broken, variable length
    Coded(bool),
    /// sample_gauss: len, flag, sum of squares, buffer
    GaussBuf,
    /// squared norm near a bound (index of the bound in `constants`)
    Norm(usize),
    /// b in 0..4
    B2,
}

#[derive(Clone, Copy, Debug)]
pub struct FuncSpec {
    pub name: &'static str,
    /// C file, or "composite" for a rule of our own API built from C functions
    pub c_file: &'static str,
    /// Rust `hazmat` (or the public API) must provide it. Optional ones may be SKIP.
    pub required: bool,
    /// the C code does not depend on the mode: tested under mode 2 only
    pub common: bool,
    pub args: &'static [Arg],
    pub out: &'static str,
    /// T3 also feeds every value of this range (first polynomial argument)
    pub sweep: Option<(i32, i32)>,
    pub t2: usize,
}

impl FuncSpec {
    pub fn applies(&self, p: Param) -> bool {
        !self.common || p == Param::M2
    }
}

use Arg::*;
use Cnt::*;
use Dist::*;
use Item::*;

const fn req(name: &'static str, c_file: &'static str, args: &'static [Arg], out: &'static str) -> FuncSpec {
    FuncSpec { name, c_file, required: true, common: false, args, out, sweep: None, t2: 1000 }
}
const fn opt(name: &'static str, c_file: &'static str, args: &'static [Arg], out: &'static str) -> FuncSpec {
    FuncSpec { required: false, ..req(name, c_file, args, out) }
}
impl FuncSpec {
    const fn common(mut self) -> Self {
        self.common = true;
        self
    }
    const fn sweep(mut self, lo: i32, hi: i32) -> Self {
        self.sweep = Some((lo, hi));
        self
    }
    const fn t2(mut self, n: usize) -> Self {
        self.t2 = n;
        self
    }
}

const NTT_MAX: i64 = MAX - 8 * Q as i64;
const LOWZ: i64 = (1 << 23) - 1;
const SEED: Arg = Bytes(32);
const CRH: Arg = Bytes(64);
const RED: Dist = U(-Q + 1, Q - 1);
const YFIX: Dist = U(-(1 << 24), 1 << 24);
const ZRND: Dist = U(-2048, 2047);

pub const FUNCS: &[FuncSpec] = &[
    req("constants", "params.h, sign.c, fixpoint.c", &[], "27 x i64 (bounds, sizes)").t2(1),
    // hash and streams (a hash crate replaces fips202.c)
    opt("shake128", "fips202.c", &[OutLen(600), Var(600)], "bytes").common(),
    opt("shake256", "fips202.c", &[OutLen(600), Var(600)], "bytes").common(),
    opt("stream128", "symmetric-shake.c", &[SEED, Nonce], "2 blocks").common(),
    opt("stream256", "symmetric-shake.c", &[CRH, Nonce], "2 blocks").common(),
    req("mu", "sign.c", &[Vk, Ctx, Var(600)], "64 B"),
    req("seed_ybb", "sign.c", &[SEED, SEED, CRH], "64 B").common(),
    // reduction and NTT
    opt("montgomery_reduce", "reduce.c", &[Batch(64, &[Mont])], "i32 x 64").common(),
    opt("poly_caddq", "reduce.c", &[Polys(One, RED, FULL)], "poly").common(),
    req("poly_freeze", "poly.c", &[Polys(One, U(-2 * DQ, 2 * DQ), FULL)], "poly").common().sweep(-2 * DQ, 2 * DQ),
    req("poly_freeze2q", "poly.c", &[Polys(One, U(-2 * DQ, 2 * DQ), FULL)], "poly").common().sweep(-2 * DQ, 2 * DQ),
    req("poly_reduce2q", "poly.c", &[Polys(One, U(-2 * DQ, 2 * DQ), FULL)], "poly").common().sweep(-2 * DQ, 2 * DQ),
    req("poly_ntt", "poly.c", &[Polys(One, ZRND, Dom::R(-NTT_MAX, NTT_MAX))], "poly").common(),
    req("poly_invntt_tomont", "poly.c", &[Polys(One, RED, Dom::R(-LOWZ, LOWZ))], "poly").common(),
    opt("poly_pointwise_montgomery", "poly.c", &[Polys(One, RED, FULL), Polys(One, RED, FULL)], "poly").common(),
    // decomposition and CRT
    req("poly_highbits", "decompose.c", &[Polys(One, ZRND, Dom::R(MIN, MAX - 128))], "poly").common().sweep(-66000, 66000),
    req("poly_lowbits", "decompose.c", &[Polys(One, ZRND, Dom::R(MIN, MAX - 128))], "poly").common().sweep(-66000, 66000),
    req("poly_highbits_hint", "decompose.c", &[Polys(One, U(0, DQ - 1), Dom::Hint)], "poly").sweep(-1024, DQ + 1024),
    opt("poly_lsb", "poly.c", &[Polys(One, ZRND, FULL)], "poly").common(),
    req("poly_fromcrt0", "poly.c", &[Polys(One, U(0, Q - 1), Dom::R(MIN, MAX - Q as i64))], "poly").common().sweep(-Q, Q),
    req("poly_fromcrt", "poly.c", &[Polys(One, U(0, Q - 1), Dom::R(MIN, MAX - Q as i64)), Polys(One, ZRND, FULL)], "poly")
        .common()
        .sweep(-Q, Q),
    req("poly_decompose_vk", "decompose.c", &[Polys(One, U(0, Q - 1), Dom::R(MIN, MAX - 1))], "2 polys (high, low)")
        .common()
        .sweep(0, Q),
    opt("poly_compose", "poly.c", &[Polys(One, U(-9, 9), Dom::R(-(1 << 22), 1 << 22)), Polys(One, U(-128, 127), Dom::R(-(1 << 22), 1 << 22))], "poly").common(),
    opt("poly_cadd_dq2alpha", "polyvec.c", &[Polys(One, U(-600, 600), FULL)], "poly").sweep(-1100, 1100),
    opt("poly_csub_dq2alpha", "polyvec.c", &[Polys(One, U(-600, 1200), Dom::CsubLow)], "poly").sweep(-1100, 1100),
    opt("poly_cneg", "polyvec.c", &[Polys(One, ZRND, Dom::R(MIN + 1, MAX)), Batch(1, &[Bit])], "poly").common(),
    // uniform sampling, challenge
    req("poly_uniform", "poly.c", &[SEED, Nonce], "poly").common(),
    req("poly_uniform_eta", "poly.c", &[CRH, Nonce], "poly").common(),
    opt("rej_uniform", "sampler.c", &[OutLen(256), Var(850)], "u32 count, i32 x count").common(),
    opt("rej_eta", "sampler.c", &[OutLen(256), Var(140)], "u32 count, i32 x count").common(),
    req("poly_challenge", "poly.c", &[ChallengeInput, CRH], "poly"),
    req("pack_challenge_input", "packing.c", &[Polys(K, W1, Dom::R(0, LOWZ)), Polys(One, U(0, 1), FULL)], "packed w1, LSB"),
    // fixed point (batches; 96-bit values are fp96_76)
    req("fixpoint_mul", "fixpoint.c", &[Batch(16, &[Fp, Fp])], "fp x 16").common(),
    req("fixpoint_square", "fixpoint.c", &[Batch(16, &[Fp])], "fp x 16").common(),
    req("fixpoint_square_rnd", "fixpoint.c", &[Batch(16, &[Fp])], "fp x 16").common(),
    req("fixpoint_newton_invsqrt_scaled", "fixpoint.c", &[Batch(16, &[FpSum])], "fp x 16"),
    opt("fixpoint_mul_high", "fixpoint.c", &[Batch(16, &[Fp, U48])], "fp x 16").common(),
    req("fixpoint_mul_rnd13", "fixpoint.c", &[Batch(16, &[Fp, Fp, Bit])], "i32 x 16").common(),
    req("smulh48", "fixpoint.h", &[Batch(64, &[S62, U48])], "i64 x 64").common(),
    req("mul64", "fixpoint.h", &[Batch(64, &[U63, U63])], "2 x u64 (low, high) x 64").common(),
    req("sq64", "fixpoint.h", &[Batch(64, &[U63])], "2 x u64 (low, high) x 64").common(),
    // the forms for 32-bit targets (C without __int128, HAETAE_CDT_WORD32): same inputs and outputs
    req("smulh48_split32", "fixpoint.h", &[Batch(64, &[S62, U48])], "i64 x 64").common(),
    req("mul64_split32", "fixpoint.h", &[Batch(64, &[U63, U63])], "2 x u64 (low, high) x 64").common(),
    req("sq64_split32", "fixpoint.h", &[Batch(64, &[U63])], "2 x u64 (low, high) x 64").common(),
    req("sample_gauss83_limb32", "sampler.c", &[Batch(64, &[U64, U19])], "u8 x 64").common(),
    // Gaussian and hyperball sampling
    req("sample_gauss83", "sampler.c", &[Batch(64, &[U64, U19])], "u8 x 64").common(),
    req("approx_exp", "sampler.c", &[Batch(64, &[U48])], "u64 x 64").common(),
    req("sample_gauss_sigma76", "sampler.c", &[Batch(16, &[Rand(26)])], "(u8 accepted, fp value, fp square) x 16").common(),
    opt("sample_gauss", "sampler.c", &[GaussBuf], "u32 count, samples, fp sum").common(),
    req("sample_gauss_n", "sampler.c", &[CRH, Nonce, OneOf(&[256, 257])], "fp x 256, signs 32 B, fp sum").common(),
    req("sample_hyperball", "polyfix.c", &[CRH, Nonce], "y1, y2 (i32), u8 b, u16 next nonce").t2(500),
    req("polyfix_round", "polyfix.c", &[Polys(One, YFIX, Dom::R(MIN, MAX - 4096))], "poly").common().sweep(-20480, 20480),
    opt("polyfix_add", "polyfix.c", &[Polys(One, YFIX, Dom::R(-(1 << 30), 1 << 30)), Polys(One, U(-128, 128), Dom::R(-(1 << 16), 1 << 16))], "poly").common(),
    opt("polyfix_sqnorm2", "polyfix.c", &[Polys(L, YFIX, FULL), Polys(K, YFIX, FULL)], "u64"),
    req("hyperball_accept", "polyfix.c", &[Norm(8)], "u8 (1 = kept)"),
    req("sign_accept", "sign.c", &[Norm(9), Norm(8), B2], "u8 (1 = passes both norm tests)").t2(100),
    // key rejection
    req("fft", "fft.c", &[Polys(One, U(-2, 2), Dom::R(-64, 64))], "(re, im) i32 x 256").common(),
    req("sk_singular_value", "polyvec.c", &[Polys(M, U(-1, 1), Dom::R(-64, 64)), Polys(K, U(-2, 2), Dom::R(-64, 64))], "i64"),
    // encoding
    req("encode_h", "encoding.c", &[Polys(K, Hint, FULL)], "ret, bytes"),
    req("encode_hb_z1", "encoding.c", &[Polys(L, HbZ1, Dom::R(MIN, MAX - 9))], "ret, bytes"),
    req("decode_h", "encoding.c", &[Coded(true)], "ret, h"),
    req("decode_hb_z1", "encoding.c", &[Coded(false)], "ret, hb(z1)"),
    req("pack_vk", "packing.c", &[SEED, Polys(K, U(0, 32256), FULL)], "vk"),
    req("unpack_vk", "packing.c", &[Vk], "ret, A1 (K x L polys, NTT form)").t2(200),
    req("pack_sk", "packing.c", &[Vk, Polys(M, U(-1, 1), Dom::R(-127, 127)), Polys(K, U(-1, 1), Dom::R(-127, 127)), SEED], "sk"),
    req("unpack_sk", "packing.c", &[Sk], "s0, s1, key").t2(200),
    req("pack_sig", "packing.c", &[Polys(One, U(0, 1), Dom::R(0, 1)), Polys(L, U(-128, 127), FULL), Polys(L, HbZ1, Dom::R(MIN, MAX - 9)), Polys(K, Hint, FULL)], "ret, sig"),
    req("unpack_sig", "packing.c", &[Sig], "ret, c, low z1, high z1, h"),
    // key generation, signing, verification
    req("keypair_internal", "sign.c", &[SEED], "vk, sk").t2(500),
    req("sign_internal", "sign.c", &[Sk, SEED, Ctx, Var(300)], "ret, sig").t2(500),
    req("sign_mu", "sign.c", &[Sk, SEED, CRH], "ret, sig").t2(200),
    req("verify_internal", "sign.c", &[Signed], "ret").t2(500),
    // public API (rules of 2-conversion-design.md 2.2 to 2.4)
    req("vk_from_bytes", "composite", &[Vk], "ret, vk").t2(200),
    req("sk_from_expanded", "composite", &[SkVar], "ret, vk").t2(200),
    req("api_generate", "sign.c", &[SEED], "ret, vk, sk, seed, u32 bytes drawn").t2(100),
    req("api_sign_rng", "sign.c + composite", &[SkVar, SEED, Ctx, Var(300)], "ret, sig, u32 bytes drawn").t2(100),
    req("api_sign_det", "sign.c + composite", &[SkVar, Ctx, Var(300)], "ret, sig").t2(100),
    req("api_verify", "sign.c + composite", &[Signed], "ret").t2(200),
];

pub fn find(name: &str) -> &'static FuncSpec {
    FUNCS.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}"))
}
