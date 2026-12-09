//! SMAUG-T v1.2.1 C 참조 코드의 FFI 래퍼 (검증 전용, 공개하지 않음).
//!
//! - 4개 모드를 한 바이너리에 담는다. C 심볼은 모드별 namespace(`smaugt_mode1_…`)가 붙고,
//!   함수 표 `smaugt_ref_vt_<mode>`(`csrc/shim.h`)로 모은다.
//! - `unsafe`는 이 크레이트에만 둔다. 밖으로는 길이를 검사하는 안전한 함수만 낸다.
//! - 다항식은 `[i16; 256]`(C `poly`), 벡터는 `Vec<Poly>`(길이 k), 행렬은 `Vec<Poly>`(길이 k·k, 행 우선)이다.
//! - 전역 상태를 쓰는 함수(randombytes 주입, hwt 주입)는 내부 잠금으로 직렬화한다.

use core::ffi::c_int;
use std::sync::Mutex;

pub const N: usize = 256;
pub type Poly = [i16; N];

type P16 = *const i16;
type M16 = *mut i16;
type P8 = *const u8;
type M8 = *mut u8;

#[repr(C)]
struct VTable {
    mode: i32,
    k: i32,
    log_q: i32,
    log_p: i32,
    log_p_prime: i32,
    hs: i32,
    msg_bytes: i32,
    cbdseed_bytes: i32,
    pk_bytes: i32,
    kem_sk_bytes: i32,
    pke_sk_bytes: i32,
    ct_bytes: i32,
    pkpoly_bytes: i32,
    ctpoly1_bytes: i32,
    ctpoly2_bytes: i32,
    hwtseed_bytes: i32,
    dg_seed_len: i32,

    hash_g: unsafe extern "C" fn(M8, usize, P8, usize, P8, usize),
    load16_le: unsafe extern "C" fn(*mut u16, usize, P8),
    rej_sample_mod: unsafe extern "C" fn(M16, *const u16) -> c_int,
    hwt: unsafe extern "C" fn(M16, P8) -> c_int,
    hwt_stream: unsafe extern "C" fn(M16, P8, P8, usize) -> c_int,
    load64_le: unsafe extern "C" fn(*mut u64, usize, P8),
    d_gaussian_poly: unsafe extern "C" fn(M16, P8) -> c_int,
    d_gaussian: unsafe extern "C" fn(M16, P8),
    sp_cbd: unsafe extern "C" fn(M16, P8),
    expand_a: unsafe extern "C" fn(M16, P8),
    expand_s: unsafe extern "C" fn(M16, P8),
    expand_s_forced: unsafe extern "C" fn(M16, P8, P8, *mut u32),
    expand_b: unsafe extern "C" fn(M16, P16, P16, P8),
    gen_pub_key: unsafe extern "C" fn(M16, M16, P8, P16, P8),
    expand_r: unsafe extern "C" fn(M16, P8),
    indcpa_keypair: unsafe extern "C" fn(M8, M8, P8),
    indcpa_enc: unsafe extern "C" fn(M8, P8, P8, P8) -> c_int,
    indcpa_dec: unsafe extern "C" fn(M8, P8, P8),
    round1: unsafe extern "C" fn(M16),
    round2: unsafe extern "C" fn(M16),
    compute_c1: unsafe extern "C" fn(M16, P16, P16),
    compute_c2: unsafe extern "C" fn(M16, P8, P16, P16),
    kem_keypair_internal: unsafe extern "C" fn(M8, M8, M8, M8) -> c_int,
    kem_keypair: unsafe extern "C" fn(M8, M8) -> c_int,
    kem_enc_internal: unsafe extern "C" fn(M8, M8, P8, P8) -> c_int,
    kem_enc: unsafe extern "C" fn(M8, M8, P8) -> c_int,
    kem_dec_internal: unsafe extern "C" fn(M8, P8, P8) -> c_int,
    kem_dec: unsafe extern "C" fn(M8, P8, P8) -> c_int,
    verify: unsafe extern "C" fn(P8, P8, usize) -> c_int,
    cmov: unsafe extern "C" fn(M8, P8, usize, u8),
    flipabs: Option<unsafe extern "C" fn(u16) -> u16>,
    d2_ecd: Option<unsafe extern "C" fn(M16, P8)>,
    d2_dcd: Option<unsafe extern "C" fn(M8, P16)>,
    poly_add: unsafe extern "C" fn(M16, P16, P16),
    poly_sub: unsafe extern "C" fn(M16, P16, P16),
    shl16: unsafe extern "C" fn(i16, u32) -> i16,
    vec_vec_mult: unsafe extern "C" fn(M16, P16, P16),
    vec_vec_mult_add: unsafe extern "C" fn(M16, P16, P16, u8),
    matrix_vec_mult_add: unsafe extern "C" fn(M16, P16, P16),
    matrix_vec_mult_sub: unsafe extern "C" fn(M16, P16, P16),
    karatsuba_simple: unsafe extern "C" fn(*const u16, *const u16, *mut u16),
    toom_cook_4way: unsafe extern "C" fn(*const u16, *const u16, *mut u16),
    poly_mul_acc: unsafe extern "C" fn(P16, P16, M16),
    pack_enck: unsafe extern "C" fn(M8, P8, P16),
    unpack_enck: unsafe extern "C" fn(M8, M16, M16, P8),
    pack_deck: unsafe extern "C" fn(M8, P16),
    unpack_deck: unsafe extern "C" fn(M16, P8),
    pack_s_poly: unsafe extern "C" fn(M8, P16),
    unpack_s_poly: unsafe extern "C" fn(M16, P8),
    pack_ct: unsafe extern "C" fn(M8, P16, P16),
    unpack_ct: unsafe extern "C" fn(M16, M16, P8),
    pack_ring: unsafe extern "C" fn(M8, P16),
    unpack_ring: unsafe extern "C" fn(M16, P8),
    pack_ring_p: unsafe extern "C" fn(M8, P16),
    unpack_ring_p: unsafe extern "C" fn(M16, P8),
    pack_ring_p_prime: unsafe extern "C" fn(M8, P16),
    unpack_ring_p_prime: unsafe extern "C" fn(M16, P8),
    pack_ring_vec: unsafe extern "C" fn(M8, P16),
    unpack_ring_vec: unsafe extern "C" fn(M16, P8),
    pack_ring_p_vec: unsafe extern "C" fn(M8, P16),
    unpack_ring_p_vec: unsafe extern "C" fn(M16, P8),
    pack_ring_mat: unsafe extern "C" fn(M8, P16),
    unpack_ring_mat: unsafe extern "C" fn(M16, P8),
    r2_bits: [i32; 3],
    pack_r2: [unsafe extern "C" fn(M8, P16); 3],
    unpack_r2: [unsafe extern "C" fn(M16, P8); 3],
}

// SAFETY: 함수 표는 상수 데이터(함수 포인터와 정수)뿐이다.
unsafe impl Sync for VTable {}

unsafe extern "C" {
    static smaugt_ref_vt_mode1: VTable;
    static smaugt_ref_vt_mode3: VTable;
    static smaugt_ref_vt_mode5: VTable;
    static smaugt_ref_vt_modet: VTable;
    fn smaugt_ref_rng_set(buf: P8, len: usize, fail_call: i32);
    fn smaugt_ref_rng_calls() -> u32;
    fn smaugt_ref_kat_drbg(seed48: P8, out: M8, lens: *const usize, n: usize);
    fn smaugt_sha3_256(h: M8, input: P8, inlen: usize);
    fn smaugt_sha3_512(h: M8, input: P8, inlen: usize);
    fn smaugt_shake128(out: M8, outlen: usize, input: P8, inlen: usize);
    fn smaugt_shake256(out: M8, outlen: usize, input: P8, inlen: usize);
}

/// 전역 상태(randombytes 주입, hwt 주입)를 쓰는 C 호출을 직렬화한다.
static GLOBAL: Mutex<()> = Mutex::new(());
fn lock() -> std::sync::MutexGuard<'static, ()> {
    GLOBAL.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Mode1,
    Mode3,
    Mode5,
    ModeT,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Mode1, Mode::Mode3, Mode::Mode5, Mode::ModeT];
    pub fn name(self) -> &'static str {
        match self {
            Mode::Mode1 => "mode1",
            Mode::Mode3 => "mode3",
            Mode::Mode5 => "mode5",
            Mode::ModeT => "modet",
        }
    }
    pub fn from_name(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == s)
    }
}

/// 모드의 파라미터 (C `params.h`, `hwt.h`, `dg.h`에서 읽은 값).
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub k: usize,
    pub log_q: u32,
    pub log_p: u32,
    pub log_p_prime: u32,
    pub hs: usize,
    pub msg_bytes: usize,
    pub cbdseed_bytes: usize,
    pub pk_bytes: usize,
    pub kem_sk_bytes: usize,
    pub pke_sk_bytes: usize,
    pub ct_bytes: usize,
    pub pkpoly_bytes: usize,
    pub ctpoly1_bytes: usize,
    pub ctpoly2_bytes: usize,
    pub hwtseed_bytes: usize,
    pub dg_seed_len: usize,
    /// 이 모드에 컴파일된 pack_R2_<bits>의 비트 수 (q, p, p' 순)
    pub r2_bits: [u32; 3],
}

/// 한 모드의 C 참조 구현.
#[derive(Clone, Copy)]
pub struct Ref {
    vt: &'static VTable,
    pub mode: Mode,
    pub p: Params,
}

fn zp() -> Poly {
    [0; N]
}
fn flat(v: &[Poly]) -> Vec<i16> {
    v.iter().flat_map(|p| p.iter().copied()).collect()
}
fn unflat(v: &[i16]) -> Vec<Poly> {
    v.chunks_exact(N).map(|c| c.try_into().unwrap()).collect()
}

/// 키 생성·캡슐화에서 randombytes가 실패하면 C가 돌려주는 값 (-1)
pub const RNG_FAIL: i32 = -1;

impl Ref {
    pub fn new(mode: Mode) -> Ref {
        // SAFETY: 링크된 정적 함수 표를 읽기만 한다.
        let vt: &'static VTable = unsafe {
            match mode {
                Mode::Mode1 => &*core::ptr::addr_of!(smaugt_ref_vt_mode1),
                Mode::Mode3 => &*core::ptr::addr_of!(smaugt_ref_vt_mode3),
                Mode::Mode5 => &*core::ptr::addr_of!(smaugt_ref_vt_mode5),
                Mode::ModeT => &*core::ptr::addr_of!(smaugt_ref_vt_modet),
            }
        };
        let u = |x: i32| x as usize;
        let p = Params {
            k: u(vt.k),
            log_q: vt.log_q as u32,
            log_p: vt.log_p as u32,
            log_p_prime: vt.log_p_prime as u32,
            hs: u(vt.hs),
            msg_bytes: u(vt.msg_bytes),
            cbdseed_bytes: u(vt.cbdseed_bytes),
            pk_bytes: u(vt.pk_bytes),
            kem_sk_bytes: u(vt.kem_sk_bytes),
            pke_sk_bytes: u(vt.pke_sk_bytes),
            ct_bytes: u(vt.ct_bytes),
            pkpoly_bytes: u(vt.pkpoly_bytes),
            ctpoly1_bytes: u(vt.ctpoly1_bytes),
            ctpoly2_bytes: u(vt.ctpoly2_bytes),
            hwtseed_bytes: u(vt.hwtseed_bytes),
            dg_seed_len: u(vt.dg_seed_len),
            r2_bits: vt.r2_bits.map(|b| b as u32),
        };
        Ref { vt, mode, p }
    }

    fn vec_len(&self, v: &[Poly]) {
        assert_eq!(v.len(), self.p.k, "다항식 벡터 길이");
    }
    fn mat_len(&self, a: &[Poly]) {
        assert_eq!(a.len(), self.p.k * self.p.k, "행렬 크기");
    }

    // ---- hash.c ----
    /// G = SHAKE256(in1 ‖ in2) (C: `shake256_absorb_twice_squeeze`)
    pub fn hash_g(&self, in1: &[u8], in2: &[u8], outlen: usize) -> Vec<u8> {
        let mut out = vec![0u8; outlen];
        unsafe {
            (self.vt.hash_g)(out.as_mut_ptr(), outlen, in1.as_ptr(), in1.len(), in2.as_ptr(), in2.len())
        };
        out
    }

    // ---- hwt.c ----
    pub fn load16_le(&self, input: &[u8]) -> Vec<u16> {
        assert!(input.len() % 2 == 0);
        let mut out = vec![0u16; input.len() / 2];
        unsafe { (self.vt.load16_le)(out.as_mut_ptr(), out.len(), input.as_ptr()) };
        out
    }
    /// 반환: (C 반환값 0/-1, si). 실패해도 si는 C가 쓴 그대로 (일부만 쓰였을 수 있음, 처음은 0).
    pub fn rej_sample_mod(&self, rand: &[u16]) -> (i32, Poly) {
        assert_eq!(rand.len(), self.p.hwtseed_bytes / 2);
        let mut si = zp();
        let r = unsafe { (self.vt.rej_sample_mod)(si.as_mut_ptr(), rand.as_ptr()) };
        (r, si)
    }
    /// 반환: (C 반환값, res). res는 0으로 초기화해 넘긴다 (C 주석: "assumed to be already initialized").
    pub fn hwt(&self, seed34: &[u8; 34]) -> (i32, Poly) {
        let mut res = zp();
        let r = unsafe { (self.vt.hwt)(res.as_mut_ptr(), seed34.as_ptr()) };
        (r, res)
    }
    /// hwt의 SHAKE256 출력을 `stream`으로 바꿔 부른다. 모자란 바이트는 0.
    pub fn hwt_stream(&self, seed34: &[u8; 34], stream: &[u8]) -> (i32, Poly) {
        let _g = lock();
        let mut res = zp();
        let r = unsafe {
            (self.vt.hwt_stream)(res.as_mut_ptr(), seed34.as_ptr(), stream.as_ptr(), stream.len())
        };
        (r, res)
    }

    // ---- dg.c ----
    pub fn load64_le(&self, input: &[u8]) -> Vec<u64> {
        assert_eq!(input.len(), self.p.dg_seed_len * 8);
        let mut out = vec![0u64; self.p.dg_seed_len];
        unsafe { (self.vt.load64_le)(out.as_mut_ptr(), out.len(), input.as_ptr()) };
        out
    }
    pub fn d_gaussian_poly(&self, seed33: &[u8; 33]) -> Poly {
        let mut op = zp();
        unsafe { (self.vt.d_gaussian_poly)(op.as_mut_ptr(), seed33.as_ptr()) };
        op
    }
    pub fn d_gaussian(&self, seed32: &[u8; 32]) -> Vec<Poly> {
        let mut op = vec![0i16; self.p.k * N];
        unsafe { (self.vt.d_gaussian)(op.as_mut_ptr(), seed32.as_ptr()) };
        unflat(&op)
    }

    // ---- cbd.c ----
    pub fn sp_cbd(&self, buf: &[u8]) -> Poly {
        assert_eq!(buf.len(), self.p.cbdseed_bytes);
        let mut r = zp();
        unsafe { (self.vt.sp_cbd)(r.as_mut_ptr(), buf.as_ptr()) };
        r
    }

    // ---- key.c ----
    pub fn expand_a(&self, seed32: &[u8; 32]) -> Vec<Poly> {
        let mut a = vec![0i16; self.p.k * self.p.k * N];
        unsafe { (self.vt.expand_a)(a.as_mut_ptr(), seed32.as_ptr()) };
        unflat(&a)
    }
    pub fn expand_s(&self, seed32: &[u8; 32]) -> Vec<Poly> {
        let mut s = vec![0i16; self.p.k * N];
        unsafe { (self.vt.expand_s)(s.as_mut_ptr(), seed32.as_ptr()) };
        unflat(&s)
    }
    /// 다항식 i마다 hwt를 fails[i]번 실패시킨 expand_s. 반환: (s, hwt 호출 수)
    pub fn expand_s_forced(&self, seed32: &[u8; 32], fails: &[u8]) -> (Vec<Poly>, u32) {
        assert_eq!(fails.len(), self.p.k);
        let _g = lock();
        let mut s = vec![0i16; self.p.k * N];
        let mut calls = 0u32;
        unsafe { (self.vt.expand_s_forced)(s.as_mut_ptr(), seed32.as_ptr(), fails.as_ptr(), &mut calls) };
        (unflat(&s), calls)
    }
    pub fn expand_b(&self, a: &[Poly], s: &[Poly], e_seed: &[u8; 32]) -> Vec<Poly> {
        self.mat_len(a);
        self.vec_len(s);
        let mut b = vec![0i16; self.p.k * N];
        unsafe { (self.vt.expand_b)(b.as_mut_ptr(), flat(a).as_ptr(), flat(s).as_ptr(), e_seed.as_ptr()) };
        unflat(&b)
    }
    /// 반환: (A, b)
    pub fn gen_pub_key(&self, pk_seed: &[u8; 32], s: &[Poly], err_seed: &[u8; 32]) -> (Vec<Poly>, Vec<Poly>) {
        self.vec_len(s);
        let k = self.p.k;
        let mut a = vec![0i16; k * k * N];
        let mut b = vec![0i16; k * N];
        unsafe {
            (self.vt.gen_pub_key)(a.as_mut_ptr(), b.as_mut_ptr(), pk_seed.as_ptr(), flat(s).as_ptr(), err_seed.as_ptr())
        };
        (unflat(&a), unflat(&b))
    }

    // ---- indcpa.c ----
    pub fn expand_r(&self, seed32: &[u8; 32]) -> Vec<Poly> {
        let mut r = vec![0i16; self.p.k * N];
        unsafe { (self.vt.expand_r)(r.as_mut_ptr(), seed32.as_ptr()) };
        unflat(&r)
    }
    /// 반환: (pk, PKE 비밀키)
    pub fn indcpa_keypair(&self, seed32: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut pk = vec![0u8; self.p.pk_bytes];
        let mut sk = vec![0u8; self.p.pke_sk_bytes];
        unsafe { (self.vt.indcpa_keypair)(pk.as_mut_ptr(), sk.as_mut_ptr(), seed32.as_ptr()) };
        (pk, sk)
    }
    pub fn indcpa_enc(&self, pk: &[u8], mu: &[u8], seed32: &[u8; 32]) -> Vec<u8> {
        assert_eq!(pk.len(), self.p.pk_bytes);
        assert_eq!(mu.len(), self.p.msg_bytes);
        let mut ct = vec![0u8; self.p.ct_bytes];
        unsafe { (self.vt.indcpa_enc)(ct.as_mut_ptr(), pk.as_ptr(), mu.as_ptr(), seed32.as_ptr()) };
        ct
    }
    /// seed = NULL 경로: 난수를 randombytes에서 받는다. 반환: (C 반환값, ct)
    pub fn indcpa_enc_rng(&self, pk: &[u8], mu: &[u8], rng: &[u8], fail_call: i32) -> (i32, Vec<u8>) {
        assert_eq!(pk.len(), self.p.pk_bytes);
        assert_eq!(mu.len(), self.p.msg_bytes);
        let _g = lock();
        let mut ct = vec![0u8; self.p.ct_bytes];
        let r = unsafe {
            smaugt_ref_rng_set(rng.as_ptr(), rng.len(), fail_call);
            let r = (self.vt.indcpa_enc)(ct.as_mut_ptr(), pk.as_ptr(), mu.as_ptr(), core::ptr::null());
            smaugt_ref_rng_set(core::ptr::null(), 0, -1);
            r
        };
        (r, ct)
    }
    pub fn indcpa_dec(&self, sk: &[u8], ct: &[u8]) -> Vec<u8> {
        assert_eq!(sk.len(), self.p.pke_sk_bytes);
        assert_eq!(ct.len(), self.p.ct_bytes);
        let mut mu = vec![0u8; self.p.msg_bytes];
        unsafe { (self.vt.indcpa_dec)(mu.as_mut_ptr(), sk.as_ptr(), ct.as_ptr()) };
        mu
    }

    // ---- ciphertext.c ----
    pub fn round1(&self, v: &[Poly]) -> Vec<Poly> {
        self.vec_len(v);
        let mut x = flat(v);
        unsafe { (self.vt.round1)(x.as_mut_ptr()) };
        unflat(&x)
    }
    pub fn round2(&self, p: &Poly) -> Poly {
        let mut x = *p;
        unsafe { (self.vt.round2)(x.as_mut_ptr()) };
        x
    }
    /// c1은 0에서 시작한다 (indcpa_enc와 같음. computeC1은 누적한다).
    pub fn compute_c1(&self, a: &[Poly], r: &[Poly]) -> Vec<Poly> {
        self.mat_len(a);
        self.vec_len(r);
        let mut c1 = vec![0i16; self.p.k * N];
        unsafe { (self.vt.compute_c1)(c1.as_mut_ptr(), flat(a).as_ptr(), flat(r).as_ptr()) };
        unflat(&c1)
    }
    pub fn compute_c2(&self, mu: &[u8], b: &[Poly], r: &[Poly]) -> Poly {
        assert_eq!(mu.len(), self.p.msg_bytes);
        self.vec_len(b);
        self.vec_len(r);
        let mut c2 = zp();
        unsafe { (self.vt.compute_c2)(c2.as_mut_ptr(), mu.as_ptr(), flat(b).as_ptr(), flat(r).as_ptr()) };
        c2
    }

    // ---- kem.c ----
    /// 반환: (pk, sk 확장 형식)
    pub fn kem_keypair_internal(&self, d: &[u8; 32], seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut pk = vec![0u8; self.p.pk_bytes];
        let mut sk = vec![0u8; self.p.kem_sk_bytes];
        let (mut d, mut seed) = (*d, *seed);
        unsafe {
            (self.vt.kem_keypair_internal)(pk.as_mut_ptr(), sk.as_mut_ptr(), d.as_mut_ptr(), seed.as_mut_ptr())
        };
        (pk, sk)
    }
    /// randombytes를 `rng`로 주입한 crypto_kem_keypair. fail_call번째 호출(0부터)이 실패한다 (-1이면 실패 없음).
    /// 반환: (C 반환값, pk, sk). 실패하면 pk, sk는 C가 쓰지 않으므로 0이다.
    pub fn kem_keypair_rng(&self, rng: &[u8], fail_call: i32) -> (i32, Vec<u8>, Vec<u8>) {
        let _g = lock();
        let mut pk = vec![0u8; self.p.pk_bytes];
        let mut sk = vec![0u8; self.p.kem_sk_bytes];
        let r = unsafe {
            smaugt_ref_rng_set(rng.as_ptr(), rng.len(), fail_call);
            let r = (self.vt.kem_keypair)(pk.as_mut_ptr(), sk.as_mut_ptr());
            smaugt_ref_rng_set(core::ptr::null(), 0, -1);
            r
        };
        (r, pk, sk)
    }
    /// 반환: (ct, ss)
    pub fn kem_enc_internal(&self, pk: &[u8], mu: &[u8]) -> (Vec<u8>, [u8; 32]) {
        assert_eq!(pk.len(), self.p.pk_bytes);
        assert_eq!(mu.len(), self.p.msg_bytes);
        let mut ct = vec![0u8; self.p.ct_bytes];
        let mut ss = [0u8; 32];
        unsafe { (self.vt.kem_enc_internal)(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr(), mu.as_ptr()) };
        (ct, ss)
    }
    /// 반환: (C 반환값, ct, ss)
    pub fn kem_enc_rng(&self, pk: &[u8], rng: &[u8], fail_call: i32) -> (i32, Vec<u8>, [u8; 32]) {
        assert_eq!(pk.len(), self.p.pk_bytes);
        let _g = lock();
        let mut ct = vec![0u8; self.p.ct_bytes];
        let mut ss = [0u8; 32];
        let r = unsafe {
            smaugt_ref_rng_set(rng.as_ptr(), rng.len(), fail_call);
            let r = (self.vt.kem_enc)(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr());
            smaugt_ref_rng_set(core::ptr::null(), 0, -1);
            r
        };
        (r, ct, ss)
    }
    pub fn kem_dec_internal(&self, sk: &[u8], ct: &[u8]) -> [u8; 32] {
        assert_eq!(sk.len(), self.p.kem_sk_bytes);
        assert_eq!(ct.len(), self.p.ct_bytes);
        let mut ss = [0u8; 32];
        unsafe { (self.vt.kem_dec_internal)(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
        ss
    }
    pub fn kem_dec(&self, sk: &[u8], ct: &[u8]) -> [u8; 32] {
        assert_eq!(sk.len(), self.p.kem_sk_bytes);
        assert_eq!(ct.len(), self.p.ct_bytes);
        let mut ss = [0u8; 32];
        unsafe { (self.vt.kem_dec)(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
        ss
    }

    // ---- verify.c (D 등급) ----
    pub fn verify(&self, a: &[u8], b: &[u8]) -> i32 {
        assert_eq!(a.len(), b.len());
        unsafe { (self.vt.verify)(a.as_ptr(), b.as_ptr(), a.len()) }
    }
    pub fn cmov(&self, r: &[u8], x: &[u8], b: u8) -> Vec<u8> {
        assert_eq!(r.len(), x.len());
        let mut out = r.to_vec();
        unsafe { (self.vt.cmov)(out.as_mut_ptr(), x.as_ptr(), x.len(), b) };
        out
    }

    // ---- poly.c ----
    pub fn has_d2(&self) -> bool {
        self.vt.d2_ecd.is_some()
    }
    pub fn flipabs(&self, x: u16) -> u16 {
        unsafe { (self.vt.flipabs.expect("TiMER 전용"))(x) }
    }
    pub fn d2_ecd(&self, msg: &[u8]) -> Poly {
        assert_eq!(msg.len(), self.p.msg_bytes);
        let mut r = zp();
        unsafe { (self.vt.d2_ecd.expect("TiMER 전용"))(r.as_mut_ptr(), msg.as_ptr()) };
        r
    }
    pub fn d2_dcd(&self, x: &Poly) -> Vec<u8> {
        let mut m = vec![0u8; self.p.msg_bytes];
        unsafe { (self.vt.d2_dcd.expect("TiMER 전용"))(m.as_mut_ptr(), x.as_ptr()) };
        m
    }
    pub fn poly_add(&self, a: &Poly, b: &Poly) -> Poly {
        let mut r = zp();
        unsafe { (self.vt.poly_add)(r.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
        r
    }
    pub fn poly_sub(&self, a: &Poly, b: &Poly) -> Poly {
        let mut r = zp();
        unsafe { (self.vt.poly_sub)(r.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
        r
    }
    pub fn shl16(&self, a: i16, s: u32) -> i16 {
        unsafe { (self.vt.shl16)(a, s) }
    }
    /// r += Σ a[i]·b[i] (누적)
    pub fn vec_vec_mult(&self, r: &Poly, a: &[Poly], b: &[Poly]) -> Poly {
        self.vec_len(a);
        self.vec_len(b);
        let mut out = *r;
        unsafe { (self.vt.vec_vec_mult)(out.as_mut_ptr(), flat(a).as_ptr(), flat(b).as_ptr()) };
        out
    }
    pub fn vec_vec_mult_add(&self, r: &Poly, a: &[Poly], b: &[Poly], m: u8) -> Poly {
        self.vec_len(a);
        self.vec_len(b);
        let mut out = *r;
        unsafe { (self.vt.vec_vec_mult_add)(out.as_mut_ptr(), flat(a).as_ptr(), flat(b).as_ptr(), m) };
        out
    }
    pub fn matrix_vec_mult_add(&self, r: &[Poly], a: &[Poly], b: &[Poly]) -> Vec<Poly> {
        self.vec_len(r);
        self.mat_len(a);
        self.vec_len(b);
        let mut out = flat(r);
        unsafe { (self.vt.matrix_vec_mult_add)(out.as_mut_ptr(), flat(a).as_ptr(), flat(b).as_ptr()) };
        unflat(&out)
    }
    pub fn matrix_vec_mult_sub(&self, r: &[Poly], a: &[Poly], b: &[Poly]) -> Vec<Poly> {
        self.vec_len(r);
        self.mat_len(a);
        self.vec_len(b);
        let mut out = flat(r);
        unsafe { (self.vt.matrix_vec_mult_sub)(out.as_mut_ptr(), flat(a).as_ptr(), flat(b).as_ptr()) };
        unflat(&out)
    }

    // ---- toomcook.c ----
    pub fn karatsuba_simple(&self, a: &[u16; 64], b: &[u16; 64]) -> [u16; 127] {
        let mut r = [0u16; 127];
        unsafe { (self.vt.karatsuba_simple)(a.as_ptr(), b.as_ptr(), r.as_mut_ptr()) };
        r
    }
    /// 결과 버퍼는 0에서 시작한다 (poly_mul_acc와 같음).
    pub fn toom_cook_4way(&self, a: &[u16; 256], b: &[u16; 256]) -> Vec<u16> {
        let mut r = vec![0u16; 512];
        unsafe { (self.vt.toom_cook_4way)(a.as_ptr(), b.as_ptr(), r.as_mut_ptr()) };
        r
    }
    /// res += a·b mod (x^256 + 1)
    pub fn poly_mul_acc(&self, a: &Poly, b: &Poly, res: &Poly) -> Poly {
        let mut r = *res;
        unsafe { (self.vt.poly_mul_acc)(a.as_ptr(), b.as_ptr(), r.as_mut_ptr()) };
        r
    }

    // ---- pack.c ----
    pub fn pack_enck(&self, seed: &[u8; 32], b: &[Poly]) -> Vec<u8> {
        self.vec_len(b);
        let mut out = vec![0u8; self.p.pk_bytes];
        unsafe { (self.vt.pack_enck)(out.as_mut_ptr(), seed.as_ptr(), flat(b).as_ptr()) };
        out
    }
    /// 반환: (seed, A, b). C는 A를 seed에서 다시 만든다.
    pub fn unpack_enck(&self, pk: &[u8]) -> ([u8; 32], Vec<Poly>, Vec<Poly>) {
        assert_eq!(pk.len(), self.p.pk_bytes);
        let k = self.p.k;
        let mut seed = [0u8; 32];
        let mut a = vec![0i16; k * k * N];
        let mut b = vec![0i16; k * N];
        unsafe { (self.vt.unpack_enck)(seed.as_mut_ptr(), a.as_mut_ptr(), b.as_mut_ptr(), pk.as_ptr()) };
        (seed, unflat(&a), unflat(&b))
    }
    pub fn pack_deck(&self, s: &[Poly]) -> Vec<u8> {
        self.vec_len(s);
        let mut out = vec![0u8; self.p.pke_sk_bytes];
        unsafe { (self.vt.pack_deck)(out.as_mut_ptr(), flat(s).as_ptr()) };
        out
    }
    pub fn unpack_deck(&self, sk: &[u8]) -> Vec<Poly> {
        assert_eq!(sk.len(), self.p.pke_sk_bytes);
        let mut s = vec![0i16; self.p.k * N];
        unsafe { (self.vt.unpack_deck)(s.as_mut_ptr(), sk.as_ptr()) };
        unflat(&s)
    }
    pub fn pack_s_poly(&self, s: &Poly) -> [u8; 64] {
        let mut out = [0u8; 64];
        unsafe { (self.vt.pack_s_poly)(out.as_mut_ptr(), s.as_ptr()) };
        out
    }
    pub fn unpack_s_poly(&self, b: &[u8; 64]) -> Poly {
        let mut s = zp();
        unsafe { (self.vt.unpack_s_poly)(s.as_mut_ptr(), b.as_ptr()) };
        s
    }
    pub fn pack_ct(&self, c1: &[Poly], c2: &Poly) -> Vec<u8> {
        self.vec_len(c1);
        let mut out = vec![0u8; self.p.ct_bytes];
        unsafe { (self.vt.pack_ct)(out.as_mut_ptr(), flat(c1).as_ptr(), c2.as_ptr()) };
        out
    }
    pub fn unpack_ct(&self, ct: &[u8]) -> (Vec<Poly>, Poly) {
        assert_eq!(ct.len(), self.p.ct_bytes);
        let mut c1 = vec![0i16; self.p.k * N];
        let mut c2 = zp();
        unsafe { (self.vt.unpack_ct)(c1.as_mut_ptr(), c2.as_mut_ptr(), ct.as_ptr()) };
        (unflat(&c1), c2)
    }

    /// 링 원소 직렬화. `which`: 아래 [`Ring`] 참고.
    pub fn pack_ring(&self, which: Ring, v: &[Poly]) -> Vec<u8> {
        let (n, len) = self.ring_shape(which);
        assert_eq!(v.len(), n);
        let mut out = vec![0u8; len];
        let f = match which {
            Ring::Q => self.vt.pack_ring,
            Ring::P => self.vt.pack_ring_p,
            Ring::PPrime => self.vt.pack_ring_p_prime,
            Ring::QVec => self.vt.pack_ring_vec,
            Ring::PVec => self.vt.pack_ring_p_vec,
            Ring::QMat => self.vt.pack_ring_mat,
            Ring::R2(i) => self.vt.pack_r2[i],
        };
        unsafe { f(out.as_mut_ptr(), flat(v).as_ptr()) };
        out
    }
    pub fn unpack_ring(&self, which: Ring, bytes: &[u8]) -> Vec<Poly> {
        let (n, len) = self.ring_shape(which);
        assert_eq!(bytes.len(), len);
        let mut v = vec![0i16; n * N];
        let f = match which {
            Ring::Q => self.vt.unpack_ring,
            Ring::P => self.vt.unpack_ring_p,
            Ring::PPrime => self.vt.unpack_ring_p_prime,
            Ring::QVec => self.vt.unpack_ring_vec,
            Ring::PVec => self.vt.unpack_ring_p_vec,
            Ring::QMat => self.vt.unpack_ring_mat,
            Ring::R2(i) => self.vt.unpack_r2[i],
        };
        unsafe { f(v.as_mut_ptr(), bytes.as_ptr()) };
        unflat(&v)
    }
    /// (다항식 수, 바이트 수)
    pub fn ring_shape(&self, which: Ring) -> (usize, usize) {
        let k = self.p.k;
        match which {
            Ring::Q => (1, self.p.pkpoly_bytes),
            Ring::P => (1, self.p.ctpoly1_bytes),
            Ring::PPrime => (1, self.p.ctpoly2_bytes),
            Ring::QVec => (k, k * self.p.pkpoly_bytes),
            Ring::PVec => (k, k * self.p.ctpoly1_bytes),
            Ring::QMat => (k * k, k * k * self.p.pkpoly_bytes),
            Ring::R2(i) => (1, self.p.r2_bits[i] as usize * N / 8),
        }
    }
}

/// 링 원소 직렬화 함수 선택. `R2(i)`는 이 모드에 컴파일된 `pack_R2_<r2_bits[i]>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ring {
    Q,
    P,
    PPrime,
    QVec,
    PVec,
    QMat,
    R2(usize),
}

// ---- fips202.c (모드 무관, D 등급: 대체 라이브러리와 같은지 확인용) ----
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut h = [0u8; 32];
    unsafe { smaugt_sha3_256(h.as_mut_ptr(), input.as_ptr(), input.len()) };
    h
}
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut h = [0u8; 64];
    unsafe { smaugt_sha3_512(h.as_mut_ptr(), input.as_ptr(), input.len()) };
    h
}
pub fn shake128(input: &[u8], outlen: usize) -> Vec<u8> {
    let mut o = vec![0u8; outlen];
    unsafe { smaugt_shake128(o.as_mut_ptr(), outlen, input.as_ptr(), input.len()) };
    o
}
pub fn shake256(input: &[u8], outlen: usize) -> Vec<u8> {
    let mut o = vec![0u8; outlen];
    unsafe { smaugt_shake256(o.as_mut_ptr(), outlen, input.as_ptr(), input.len()) };
    o
}

/// randombytes 마지막 주입 이후의 호출 수 (시험 진단용)
pub fn rng_calls() -> u32 {
    unsafe { smaugt_ref_rng_calls() }
}

/// KAT 생성기의 DRBG. `seed48`로 초기화하고 `lens` 길이로 차례로 뽑아 이어 붙인다.
pub fn kat_drbg(seed48: &[u8; 48], lens: &[usize]) -> Vec<u8> {
    let _g = lock();
    let mut out = vec![0u8; lens.iter().sum()];
    unsafe { smaugt_ref_kat_drbg(seed48.as_ptr(), out.as_mut_ptr(), lens.as_ptr(), lens.len()) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_match_design() {
        // table in 2-conversion-design.md section 1
        let want = [(2, 672, 832, 672), (3, 1088, 1312, 992), (4, 1440, 1728, 1376), (2, 672, 832, 608)];
        for (m, w) in Mode::ALL.into_iter().zip(want) {
            let p = Ref::new(m).p;
            assert_eq!((p.k, p.pk_bytes, p.kem_sk_bytes, p.ct_bytes), w, "{m:?}");
        }
    }

    #[test]
    fn roundtrip_kem_all_modes() {
        for m in Mode::ALL {
            let r = Ref::new(m);
            let (pk, sk) = r.kem_keypair_internal(&[1; 32], &[2; 32]);
            let (ct, ss) = r.kem_enc_internal(&pk, &vec![3; r.p.msg_bytes]);
            assert_eq!(r.kem_dec(&sk, &ct), ss, "{m:?}");
        }
    }
}
