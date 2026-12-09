//! Functions under test (grades B and C from 2-conversion-design.md section 4, plus hash substitution checks).
//!
//! Each function lists the kinds of its input arguments ([`Arg`]). The input bytes are the arguments
//! concatenated in order ([`crate::codec`]). The generator ([`crate::inputs`]) builds random (T2) and
//! boundary (T3) inputs from the argument kinds alone.

use crate::{Mode, Params};

/// 바이트열 길이
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Len {
    Fixed(usize),
    Msg,
    Cbd,
    Pk,
    PkeSk,
    Ct,
    /// 링 원소 바이트열: 다항식 수 × 비트 수 (Ring 참고)
    Ring(RingKind),
}

/// 직렬화 대상 링 원소
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingKind {
    Q,
    P,
    PPrime,
    QVec,
    PVec,
    QMat,
    /// pack_R2_<bits>
    Bits(u32),
}

/// 다항식 계수의 분포 (T2의 짝수 번째 사례에 쓰는 "실제와 비슷한" 분포. 홀수 번째는 항상 Any)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dist {
    /// u16 전체에서 균등
    Any,
    /// 하위 16−log q 비트가 0 (공개키 A, b의 C 내부 표현)
    QScaled,
    /// {−1, 0, 1} (비밀 s, 임시 r)
    Ternary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    Bytes(Len),
    /// u16 길이 + 바이트 (해시 입력). 최대 길이
    VarBytes(usize),
    /// 출력 길이 (u16)
    OutLen(usize),
    Poly(Dist),
    Vec(Dist),
    Mat(Dist),
    /// u16 n개 (리틀 엔디언)
    U16s(usize),
    /// 256개 u16 값의 덩어리. T2의 i번째 사례는 [256i, 256i+256)을 차례로 담는다 (전수 시험)
    U16Block,
    /// shl16의 시프트 양 (u8, 0..=16)
    Shift,
    /// vec_vec_mult_add의 mod (u8): 16−log p, 16−log q, 그 밖의 값
    ModShift,
    /// randombytes 실패 호출 번호 (i8: −1 = 실패 없음, 0, 1, 2)
    FailCall,
    /// expand_s_forced: 다항식별 hwt 실패 횟수 (u8 k개, 0..=3)
    Fails,
    /// 올바른 공개키 (짝수 사례) 또는 임의 바이트 (홀수 사례)
    Pk,
    /// KEM 비밀키(확장 형식) ‖ 그 키로 만든 암호문
    KemSkCt,
    /// PKE 비밀키 ‖ 그 키로 만든 암호문
    PkeSkCt,
}

#[derive(Clone, Copy, Debug)]
pub struct FuncSpec {
    pub name: &'static str,
    /// C 파일 (원본 위치)
    pub c_file: &'static str,
    /// Grade in 2-conversion-design (B, C; D for hash checks)
    pub grade: char,
    pub args: &'static [Arg],
    /// 출력 형식 (문서용)
    pub out: &'static str,
    /// T2 사례 수
    pub t2: usize,
    /// 특정 모드 전용 (None = 모든 모드)
    pub only: Option<Mode>,
    /// pack_R2_<bits>: 이 비트 수가 있는 모드에서만
    pub bits: u32,
}

impl FuncSpec {
    pub fn applies(&self, m: Mode) -> bool {
        if let Some(o) = self.only {
            if o != m {
                return false;
            }
        }
        self.bits == 0 || m.params().r2_bits.contains(&self.bits)
    }
}

use Arg::*;
use Dist::*;

const fn f(
    name: &'static str,
    c_file: &'static str,
    grade: char,
    args: &'static [Arg],
    out: &'static str,
) -> FuncSpec {
    FuncSpec { name, c_file, grade, args, out, t2: 1000, only: None, bits: 0 }
}
const fn t(mut s: FuncSpec) -> FuncSpec {
    s.only = Some(Mode::ModeT);
    s
}
const fn m1(mut s: FuncSpec) -> FuncSpec {
    s.only = Some(Mode::Mode1);
    s
}
const fn n(mut s: FuncSpec, t2: usize) -> FuncSpec {
    s.t2 = t2;
    s
}
const fn r2(name: &'static str, bits: u32, unpack: bool) -> FuncSpec {
    let mut s = if unpack {
        f(name, "packring.c", 'C', &[Bytes(Len::Ring(RingKind::Bits(0)))], "poly")
    } else {
        f(name, "packring.c", 'C', &[Poly(Any)], "bytes")
    };
    s.bits = bits;
    s
}

/// Full list, in the implementation order of 2-conversion-design.md section 5.
pub const FUNCS: &[FuncSpec] = &[
    // 1. 해시 (D 등급: 대체 라이브러리 sha3/shake와 C fips202가 같은지. 모드 무관이라 mode1에서만)
    m1(f("sha3_256", "fips202.c", 'D', &[VarBytes(600)], "32 B")),
    m1(f("sha3_512", "fips202.c", 'D', &[VarBytes(600)], "64 B")),
    m1(f("shake128", "fips202.c", 'D', &[OutLen(600), VarBytes(600)], "outlen B")),
    m1(f("shake256", "fips202.c", 'D', &[OutLen(600), VarBytes(600)], "outlen B")),
    f("hash_g", "hash.c", 'B', &[OutLen(200), VarBytes(300), VarBytes(300)], "outlen B"),
    // 2. 직렬화
    r2("pack_r2_3", 3, false),
    r2("unpack_r2_3", 3, true),
    r2("pack_r2_4", 4, false),
    r2("unpack_r2_4", 4, true),
    r2("pack_r2_5", 5, false),
    r2("unpack_r2_5", 5, true),
    r2("pack_r2_7", 7, false),
    r2("unpack_r2_7", 7, true),
    r2("pack_r2_8", 8, false),
    r2("unpack_r2_8", 8, true),
    r2("pack_r2_9", 9, false),
    r2("unpack_r2_9", 9, true),
    r2("pack_r2_10", 10, false),
    r2("unpack_r2_10", 10, true),
    r2("pack_r2_11", 11, false),
    r2("unpack_r2_11", 11, true),
    f("pack_ring", "pack.c", 'B', &[Poly(QScaled)], "bytes"),
    f("unpack_ring", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::Q))], "poly"),
    f("pack_ring_p", "pack.c", 'B', &[Poly(Any)], "bytes"),
    f("unpack_ring_p", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::P))], "poly"),
    f("pack_ring_p_prime", "pack.c", 'B', &[Poly(Any)], "bytes"),
    f("unpack_ring_p_prime", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::PPrime))], "poly"),
    f("pack_ring_vec", "pack.c", 'B', &[Vec(QScaled)], "bytes"),
    f("unpack_ring_vec", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::QVec))], "vec"),
    f("pack_ring_p_vec", "pack.c", 'B', &[Vec(Any)], "bytes"),
    f("unpack_ring_p_vec", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::PVec))], "vec"),
    f("pack_ring_mat", "pack.c", 'B', &[Mat(QScaled)], "bytes"),
    f("unpack_ring_mat", "pack.c", 'B', &[Bytes(Len::Ring(RingKind::QMat))], "mat"),
    f("pack_s_poly", "pack.c", 'C', &[Poly(Ternary)], "64 B"),
    f("unpack_s_poly", "pack.c", 'C', &[Bytes(Len::Fixed(64))], "poly"),
    f("pack_deck", "pack.c", 'C', &[Vec(Ternary)], "PKE sk"),
    f("unpack_deck", "pack.c", 'C', &[Bytes(Len::PkeSk)], "vec"),
    f("pack_enck", "pack.c", 'C', &[Bytes(Len::Fixed(32)), Vec(QScaled)], "pk"),
    f("unpack_enck", "pack.c", 'C', &[Bytes(Len::Pk)], "seed 32 B ‖ A mat ‖ b vec"),
    f("pack_ct", "pack.c", 'C', &[Vec(Any), Poly(Any)], "ct"),
    f("unpack_ct", "pack.c", 'C', &[Bytes(Len::Ct)], "c1 vec ‖ c2 poly"),
    // 3. 곱셈과 다항식 연산
    f("karatsuba_simple", "toomcook.c", 'B', &[U16s(64), U16s(64)], "u16 × 127"),
    f("toom_cook_4way", "toomcook.c", 'B', &[U16s(256), U16s(256)], "u16 × 512"),
    f("poly_mul_acc", "toomcook.c", 'B', &[Poly(Any), Poly(Ternary), Poly(Any)], "res + a·b"),
    f("poly_add", "poly.c", 'B', &[Poly(Any), Poly(Any)], "poly"),
    f("poly_sub", "poly.c", 'B', &[Poly(Any), Poly(Any)], "poly"),
    f("shl16", "poly.c", 'B', &[Shift, Poly(Any)], "poly (계수마다 shl16)"),
    f("vec_vec_mult", "poly.c", 'B', &[Poly(Any), Vec(Any), Vec(Ternary)], "r + Σ a·b"),
    f("vec_vec_mult_add", "poly.c", 'B', &[Poly(Any), Vec(Any), Vec(Ternary), ModShift], "poly"),
    f("matrix_vec_mult_add", "poly.c", 'B', &[Vec(Any), Mat(QScaled), Vec(Ternary)], "vec"),
    f("matrix_vec_mult_sub", "poly.c", 'B', &[Vec(Any), Mat(QScaled), Vec(Ternary)], "vec"),
    // 4. 샘플러
    f("load16_le", "hwt.c", 'B', &[Bytes(Len::Fixed(616))], "u16 × 308"),
    f("rej_sample_mod", "hwt.c", 'C', &[U16s(308)], "ret i8 ‖ (ret=0이면) si poly"),
    f("hwt", "hwt.c", 'C', &[Bytes(Len::Fixed(34))], "ret i8 ‖ (ret=0이면) poly"),
    f("hwt_stream", "hwt.c", 'C', &[Bytes(Len::Fixed(680))], "ret i8 ‖ (ret=0이면) poly"),
    f("load64_le", "dg.c", 'B', &[Bytes(Len::Fixed(320))], "u64 × 40"),
    f("d_gaussian_poly", "dg.c", 'B', &[Bytes(Len::Fixed(33))], "poly"),
    f("d_gaussian", "dg.c", 'B', &[Bytes(Len::Fixed(32))], "vec"),
    f("sp_cbd", "cbd.c", 'C', &[Bytes(Len::Cbd)], "poly"),
    // 5. D2, 반올림
    t(n(f("flipabs", "poly.c", 'C', &[U16Block], "u16 × 256"), 256)),
    t(f("d2_ecd", "poly.c", 'C', &[Bytes(Len::Msg)], "poly")),
    t(f("d2_dcd", "poly.c", 'C', &[Poly(Any)], "msg")),
    f("round1", "ciphertext.c", 'B', &[Vec(Any)], "vec"),
    f("round2", "ciphertext.c", 'B', &[Poly(Any)], "poly"),
    // 6. PKE
    f("expand_a", "key.c", 'B', &[Bytes(Len::Fixed(32))], "mat"),
    f("expand_s", "key.c", 'B', &[Bytes(Len::Fixed(32))], "vec"),
    f("expand_s_forced", "key.c", 'B', &[Bytes(Len::Fixed(32)), Fails], "vec ‖ hwt 호출 수 u32"),
    f("expand_b", "key.c", 'B', &[Mat(QScaled), Vec(Ternary), Bytes(Len::Fixed(32))], "vec"),
    f("gen_pub_key", "key.c", 'B', &[Bytes(Len::Fixed(32)), Vec(Ternary), Bytes(Len::Fixed(32))], "A mat ‖ b vec"),
    f("expand_r", "indcpa.c", 'B', &[Bytes(Len::Fixed(32))], "vec"),
    f("compute_c1", "ciphertext.c", 'B', &[Mat(QScaled), Vec(Ternary)], "vec"),
    f("compute_c2", "ciphertext.c", 'B', &[Bytes(Len::Msg), Vec(QScaled), Vec(Ternary)], "poly"),
    f("indcpa_keypair", "indcpa.c", 'C', &[Bytes(Len::Fixed(32))], "pk ‖ PKE sk"),
    f("indcpa_enc", "indcpa.c", 'C', &[Pk, Bytes(Len::Msg), Bytes(Len::Fixed(32))], "ct"),
    f("indcpa_dec", "indcpa.c", 'C', &[PkeSkCt], "msg"),
    // 7. KEM
    f("kem_keypair_internal", "kem.c", 'C', &[Bytes(Len::Fixed(32)), Bytes(Len::Fixed(32))], "pk ‖ sk"),
    f("kem_enc_internal", "kem.c", 'C', &[Pk, Bytes(Len::Msg)], "ct ‖ ss"),
    f("kem_dec", "kem.c", 'C', &[KemSkCt], "ss"),
    f("kem_keypair_rng", "kem.c", 'C', &[FailCall, Bytes(Len::Fixed(64))], "ret i8 ‖ (ret=0이면) pk ‖ sk"),
    f("kem_enc_rng", "kem.c", 'C', &[Pk, FailCall, Bytes(Len::Msg)], "ret i8 ‖ (ret=0이면) ct ‖ ss"),
];

pub fn find(name: &str) -> Option<&'static FuncSpec> {
    FUNCS.iter().find(|f| f.name == name)
}

/// 바이트열 길이를 모드 파라미터로 푼다.
pub fn len_of(l: Len, p: &Params, bits: u32) -> usize {
    match l {
        Len::Fixed(n) => n,
        Len::Msg => p.msg_bytes,
        Len::Cbd => p.cbdseed_bytes,
        Len::Pk => p.pk_bytes,
        Len::PkeSk => p.pke_sk_bytes,
        Len::Ct => p.ct_bytes,
        Len::Ring(r) => ring_bytes(r, p, bits),
    }
}

pub fn ring_bytes(r: RingKind, p: &Params, bits: u32) -> usize {
    match r {
        RingKind::Q => p.pkpoly_bytes,
        RingKind::P => p.ctpoly1_bytes,
        RingKind::PPrime => p.ctpoly2_bytes,
        RingKind::QVec => p.k * p.pkpoly_bytes,
        RingKind::PVec => p.k * p.ctpoly1_bytes,
        RingKind::QMat => p.k * p.k * p.pkpoly_bytes,
        RingKind::Bits(0) => bits as usize * 32,
        RingKind::Bits(b) => b as usize * 32,
    }
}
