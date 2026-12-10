//! Functions under test (2-conversion-design.md section 4, grades B and C, plus the composites
//! for rules of our own design and the hash substitution check).
//!
//! Each function lists the kinds of its input arguments ([`Arg`]). The input bytes are the
//! arguments concatenated in order ([`crate::codec`]). The generator ([`crate::inputs`]) builds
//! random (T2) and boundary (T3) inputs from the argument kinds alone.
//!
//! Input domain (ADR-0016 D-1): even T2 cases use a realistic distribution ([`Dist`]); odd cases
//! use the widest domain where the C code has no undefined behaviour ([`Dom`]).

use crate::{Param, Params};

/// Byte string length
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Len {
    Fixed(usize),
    /// 3n/2 (Encode_q of one polynomial)
    PolyBytes,
    /// n/8 (message m)
    Msg,
    /// n/4 (CBD / SOTP randomness)
    Buf,
    /// n/8 + 32 (input of H)
    HashH,
}

pub fn len_of(l: Len, p: &Params) -> usize {
    match l {
        Len::Fixed(n) => n,
        Len::PolyBytes => p.polybytes,
        Len::Msg => p.msg_bytes,
        Len::Buf => p.buf_bytes,
        Len::HashH => p.hash_h_in,
    }
}

/// Realistic coefficient distribution (even T2 cases)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dist {
    /// uniform in [-(q-1), q-1] (outputs of barrett/montgomery reduction, decoded values)
    Reduced,
    /// {-1, 0, 1} (CBD outputs)
    Ternary,
}

/// Widest UB-free domain (odd T2 cases, T3 patterns are filtered by it)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dom {
    /// all of i16
    Full,
    /// [-q, 2^15-1]: poly_tobytes shifts the adjusted value left (`t1 << 4`); below -q that is a
    /// left shift of a negative int (C11 6.5.7p4)
    GeNegQ,
    /// [-2^14, 2^14]: basemul/baseinv sum up to four i16 products in int32 before
    /// montgomery_reduce; larger values overflow int32 or break its precondition
    B14,
}

impl Dom {
    pub fn contains(self, v: i32) -> bool {
        match self {
            Dom::Full => (-32768..=32767).contains(&v),
            Dom::GeNegQ => (-crate::Q..=32767).contains(&v),
            Dom::B14 => (-16384..=16384).contains(&v),
        }
    }
    pub fn bounds(self) -> (i32, i32) {
        match self {
            Dom::Full => (-32768, 32767),
            Dom::GeNegQ => (-crate::Q, 32767),
            Dom::B14 => (-16384, 16384),
        }
    }
}

/// montgomery_reduce precondition |a| <= 2^31 - 1 - q*2^15 (C comment and overflow of `a - t*q`)
pub const MONT_MAX: i32 = i32::MAX - crate::Q * 32768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    Bytes(Len),
    /// u16 length + bytes (hash input). Maximum length
    VarBytes(usize),
    /// output length (u16)
    OutLen(usize),
    Poly(Dist, Dom),
    /// d coefficients (one NTT block)
    Block(Dist, Dom),
    /// zeta of a block (i16): even cases from the C table, odd cases any i16
    Zeta,
    /// 256 i16 values; T2 case i holds [256i, 256i+256) as i16 (exhaustive)
    I16Block,
    /// n i32 values in [-MONT_MAX, MONT_MAX]
    I32s(usize),
    /// n pairs of i16 (a, b)
    I16Pairs(usize),
    /// Encode_q bytes: canonical, random, or canonical with one coefficient >= q
    EncPoly,
    /// SOTP decoder input: polynomial a (n i16) || buf (n/4 bytes)
    Sotp,
    /// public key: valid, random, or valid with one coefficient >= q
    Pk,
    /// expanded (C format) secret key: valid or broken in one of several ways
    Sk,
    /// expanded secret key || ciphertext made with its public key
    SkCt,
    /// randombytes stream for crypto_kem_keypair (16 draws of 32 bytes)
    Stream,
}

#[derive(Clone, Copy, Debug)]
pub struct FuncSpec {
    pub name: &'static str,
    /// C file (original location, or "composite")
    pub c_file: &'static str,
    pub grade: &'static str,
    /// Rust hazmat must expose it (ADR-0016 D-4). Optional ones may be SKIP.
    pub required: bool,
    /// Parameter independent: tested under NTRU+768 only
    pub only768: bool,
    /// T3 adds a sweep of every value of the domain over the first polynomial argument
    pub sweep: bool,
    pub args: &'static [Arg],
    pub out: &'static str,
    /// number of T2 cases
    pub t2: usize,
}

impl FuncSpec {
    pub fn applies(&self, p: Param) -> bool {
        !self.only768 || p == Param::P768
    }
}

use Arg::*;
use Dist::*;
use Dom::*;

const fn f(
    name: &'static str,
    c_file: &'static str,
    grade: &'static str,
    required: bool,
    args: &'static [Arg],
    out: &'static str,
) -> FuncSpec {
    FuncSpec { name, c_file, grade, required, only768: false, sweep: false, args, out, t2: 1000 }
}
const fn common(mut s: FuncSpec, t2: usize) -> FuncSpec {
    s.only768 = true;
    s.t2 = t2;
    s
}
const fn sweep(mut s: FuncSpec) -> FuncSpec {
    s.sweep = true;
    s
}

pub const FUNCS: &[FuncSpec] = &[
    // hash substitution (fips202 is replaced by a crate, grade D)
    common(f("shake256", "fips202.c", "D", false, &[OutLen(600), VarBytes(600)], "outlen B"), 1000),
    f("hash_f", "symmetric.c", "B", true, &[Bytes(Len::PolyBytes)], "32 B"),
    f("hash_g", "symmetric.c", "B", true, &[Bytes(Len::PolyBytes)], "n/4 B"),
    f("hash_h", "symmetric.c", "B", true, &[Bytes(Len::HashH)], "32 + n/4 B"),
    // scalar and block functions (static in C; optional in hazmat)
    common(f("barrett_reduce", "poly.c", "B", false, &[I16Block], "i16 x 256"), 256),
    common(f("montgomery_reduce", "poly.c", "B", false, &[I32s(64)], "i16 x 64"), 1000),
    common(f("fqmul", "poly.c", "B", false, &[I16Pairs(64)], "i16 x 64"), 1000),
    common(f("fqinv", "poly.c", "C", false, &[I16Block], "i16 x 256"), 256),
    f("basemul", "poly.c", "B", false, &[Block(Reduced, B14), Block(Reduced, B14), Zeta], "block"),
    f("baseinv", "poly.c", "C", false, &[Block(Reduced, B14), Zeta], "ret || block"),
    // polynomial functions (required)
    sweep(f("poly_tobytes", "poly.c", "B", true, &[Poly(Reduced, GeNegQ)], "3n/2 B")),
    f("poly_frombytes", "poly.c", "B", true, &[EncPoly], "ret || poly"),
    f("poly_cbd1", "poly.c", "B", true, &[Bytes(Len::Buf)], "poly"),
    f("poly_sotp_encode", "poly.c", "B", true, &[Bytes(Len::Msg), Bytes(Len::Buf)], "poly"),
    f("poly_sotp_decode", "poly.c", "C", true, &[Sotp], "ret || msg (n/8 B, zero on failure)"),
    f("poly_ntt", "poly.c", "B", true, &[Poly(Reduced, Full)], "poly"),
    f("poly_invntt", "poly.c", "B", true, &[Poly(Reduced, Full)], "poly"),
    f("poly_basemul", "poly.c", "B", true, &[Poly(Reduced, B14), Poly(Reduced, B14)], "poly"),
    f("poly_baseinv", "poly.c", "C", true, &[Poly(Reduced, B14)], "ret || poly"),
    sweep(f("poly_add", "poly.c", "B", true, &[Poly(Reduced, Full), Poly(Reduced, Full)], "poly")),
    sweep(f("poly_sub", "poly.c", "B", true, &[Poly(Reduced, Full), Poly(Reduced, Full)], "poly")),
    sweep(f("poly_triple", "poly.c", "B", true, &[Poly(Ternary, Full)], "poly")),
    sweep(f("poly_crepmod3", "poly.c", "C", true, &[Poly(Reduced, Full)], "poly")),
    // key generation
    f("genf_derand", "kem.c", "B", false, &[Bytes(Len::Fixed(32))], "ret || f || finv"),
    f("geng_derand", "kem.c", "B", false, &[Bytes(Len::Fixed(32))], "ret || g || ginv"),
    f("kem_keypair_derand", "composite", "B", true, &[Bytes(Len::Fixed(32)), Bytes(Len::Fixed(32))], "ret || pk || sk"),
    f("kem_keypair_seed", "composite", "B", true, &[Bytes(Len::Fixed(64))], "pk || sk"),
    f("kem_keypair_rng", "kem.c", "B", true, &[Stream], "pk || sk || seed (64 B) || u32 bytes drawn"),
    // encapsulation, decapsulation
    f("kem_enc_derand", "kem.c", "B", true, &[Pk, Bytes(Len::Msg)], "ret || ct || ss"),
    f("kem_enc_rng", "kem.c", "B", true, &[Pk, Bytes(Len::Msg)], "ret || ct || ss || u32 bytes drawn"),
    f("kem_dec", "kem.c", "C", true, &[SkCt], "ret || ss (zero on failure)"),
    // public API checks (rules of 2-conversion-design.md 2.2-2.4, built from C functions)
    f("ek_from_bytes", "composite", "B", true, &[Pk], "ret || pk"),
    f("dk_from_expanded", "composite", "B", true, &[Sk], "ret || pk"),
    f("kem_dec_api", "composite", "C", true, &[SkCt], "ret || ss (zero on failure)"),
];

pub fn find(name: &str) -> Option<&'static FuncSpec> {
    FUNCS.iter().find(|f| f.name == name)
}
