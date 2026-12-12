//! NTRU+ C reference code (main 0c64867, ADR-0014) through FFI. Verification only.
//!
//! `unsafe` is confined to this crate. Every safe wrapper checks buffer lengths against the
//! parameters reported by C itself, so a wrong length panics instead of reaching C.
//! The injected `randombytes` and the KAT DRBG are global state; [`Ref::with_rng`] and
//! [`kat_stream`] hold a process-wide lock.

#![allow(clippy::missing_safety_doc)]

use std::sync::Mutex;

type H = unsafe extern "C" fn(*mut u8, *const u8);

#[repr(C)]
pub struct Vtable {
    pub n: i32,
    pub q: i32,
    pub d: i32,
    pub polybytes: i32,
    pub pk_bytes: i32,
    pub sk_bytes: i32,
    pub ct_bytes: i32,
    pub ss_bytes: i32,
    hash_f: H,
    hash_g: H,
    hash_h: H,
    barrett_reduce: unsafe extern "C" fn(i16) -> i16,
    montgomery_reduce: unsafe extern "C" fn(i32) -> i16,
    fqmul: unsafe extern "C" fn(i16, i16) -> i16,
    fqinv: unsafe extern "C" fn(i16) -> i16,
    baseinv: unsafe extern "C" fn(*mut i16, *const i16, i16) -> i32,
    basemul: unsafe extern "C" fn(*mut i16, *const i16, *const i16, i16),
    zetas: *const i16,
    poly_tobytes: unsafe extern "C" fn(*mut u8, *const i16),
    poly_frombytes: unsafe extern "C" fn(*mut i16, *const u8) -> i32,
    poly_cbd1: unsafe extern "C" fn(*mut i16, *const u8),
    poly_sotp_encode: unsafe extern "C" fn(*mut i16, *const u8, *const u8),
    poly_sotp_decode: unsafe extern "C" fn(*mut u8, *const i16, *const u8) -> i32,
    poly_ntt: unsafe extern "C" fn(*mut i16),
    poly_invntt: unsafe extern "C" fn(*mut i16),
    poly_baseinv: unsafe extern "C" fn(*mut i16, *const i16) -> i32,
    poly_basemul: unsafe extern "C" fn(*mut i16, *const i16, *const i16),
    poly_add: unsafe extern "C" fn(*mut i16, *const i16, *const i16),
    poly_sub: unsafe extern "C" fn(*mut i16, *const i16, *const i16),
    poly_triple: unsafe extern "C" fn(*mut i16),
    poly_crepmod3: unsafe extern "C" fn(*mut i16),
    genf_derand: unsafe extern "C" fn(*mut i16, *mut i16, *const u8) -> i32,
    geng_derand: unsafe extern "C" fn(*mut i16, *mut i16, *const u8) -> i32,
    enc_derand: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8) -> i32,
    kem_keypair: unsafe extern "C" fn(*mut u8, *mut u8) -> i32,
    kem_enc: unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> i32,
    kem_dec: unsafe extern "C" fn(*mut u8, *const u8, *const u8) -> i32,
    keypair_derand: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8) -> i32,
    keypair_seed: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *mut u32, *mut u32),
    dk_from_expanded: unsafe extern "C" fn(*mut u8, *const u8) -> i32,
}

// The table is immutable static data in C.
unsafe impl Sync for Vtable {}

unsafe extern "C" {
    static ntrup_ref_vt_768: Vtable;
    static ntrup_ref_vt_864: Vtable;
    static ntrup_ref_vt_1152: Vtable;
    fn ntrup_ref_rng_set(buf: *const u8, len: usize);
    fn ntrup_ref_rng_used() -> usize;
    fn ntrup_ref_rng_exhausted() -> i32;
    fn ntrup_ref_kat_init(seed48: *const u8);
    fn ntrup_ref_kat_bytes(out: *mut u8, len: usize);
    fn ntrup_ref_shake256(out: *mut u8, outlen: usize, inp: *const u8, inlen: usize);
}

static RNG_LOCK: Mutex<()> = Mutex::new(());
static KAT_LOCK: Mutex<()> = Mutex::new(());

/// One parameter set of the C reference code.
#[derive(Clone, Copy)]
pub struct Ref {
    vt: &'static Vtable,
}

/// Parameter set by `n` (768, 864, 1152).
pub fn param(n: usize) -> Ref {
    // SAFETY: the tables are initialized static data in the linked C objects.
    let vt = unsafe {
        match n {
            768 => &*std::ptr::addr_of!(ntrup_ref_vt_768),
            864 => &*std::ptr::addr_of!(ntrup_ref_vt_864),
            1152 => &*std::ptr::addr_of!(ntrup_ref_vt_1152),
            _ => panic!("unknown NTRU+ parameter set {n}"),
        }
    };
    Ref { vt }
}

pub fn shake256(out_len: usize, input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    // SAFETY: lengths come from the slices.
    unsafe { ntrup_ref_shake256(out.as_mut_ptr(), out_len, input.as_ptr(), input.len()) };
    out
}

/// KAT DRBG: initialize with the 48-byte seed, then one `randombytes` call per entry of `lens`
/// (the DRBG state advances per call, so the split matters).
pub fn kat_stream(seed48: &[u8; 48], mut next_len: impl FnMut(&[u8]) -> Option<usize>) -> Vec<Vec<u8>> {
    let _g = KAT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<Vec<u8>> = Vec::new();
    // SAFETY: fixed 48-byte seed; output buffers sized by the caller's lengths.
    unsafe { ntrup_ref_kat_init(seed48.as_ptr()) };
    let mut last: Vec<u8> = Vec::new();
    while let Some(l) = next_len(&last) {
        let mut b = vec![0u8; l];
        unsafe { ntrup_ref_kat_bytes(b.as_mut_ptr(), l) };
        last = b.clone();
        out.push(b);
    }
    out
}

fn chk(b: &[u8], n: i32, what: &str) {
    assert_eq!(b.len(), n as usize, "{what}: length");
}
fn chkp(p: &[i16], n: i32, what: &str) {
    assert_eq!(p.len(), n as usize, "{what}: coefficient count");
}

impl Ref {
    pub fn n(&self) -> usize {
        self.vt.n as usize
    }
    pub fn q(&self) -> i32 {
        self.vt.q
    }
    pub fn d(&self) -> usize {
        self.vt.d as usize
    }
    pub fn polybytes(&self) -> usize {
        self.vt.polybytes as usize
    }
    pub fn pk_bytes(&self) -> usize {
        self.vt.pk_bytes as usize
    }
    pub fn sk_bytes(&self) -> usize {
        self.vt.sk_bytes as usize
    }
    pub fn ct_bytes(&self) -> usize {
        self.vt.ct_bytes as usize
    }
    pub fn ss_bytes(&self) -> usize {
        self.vt.ss_bytes as usize
    }
    pub fn zetas(&self) -> Vec<i16> {
        let k = self.n() / self.d();
        // SAFETY: the C table has n/d entries.
        unsafe { std::slice::from_raw_parts(self.vt.zetas, k).to_vec() }
    }

    pub fn hash_f(&self, pk: &[u8]) -> Vec<u8> {
        chk(pk, self.vt.polybytes, "hash_f");
        let mut o = vec![0u8; 32];
        unsafe { (self.vt.hash_f)(o.as_mut_ptr(), pk.as_ptr()) };
        o
    }
    pub fn hash_g(&self, x: &[u8]) -> Vec<u8> {
        chk(x, self.vt.polybytes, "hash_g");
        let mut o = vec![0u8; self.n() / 4];
        unsafe { (self.vt.hash_g)(o.as_mut_ptr(), x.as_ptr()) };
        o
    }
    pub fn hash_h(&self, x: &[u8]) -> Vec<u8> {
        chk(x, (self.n() / 8 + 32) as i32, "hash_h");
        let mut o = vec![0u8; 32 + self.n() / 4];
        unsafe { (self.vt.hash_h)(o.as_mut_ptr(), x.as_ptr()) };
        o
    }

    pub fn barrett_reduce(&self, a: i16) -> i16 {
        unsafe { (self.vt.barrett_reduce)(a) }
    }
    /// Caller keeps |a| <= 2^31 - 1 - q*2^15 (C precondition; outside it C overflows).
    pub fn montgomery_reduce(&self, a: i32) -> i16 {
        unsafe { (self.vt.montgomery_reduce)(a) }
    }
    pub fn fqmul(&self, a: i16, b: i16) -> i16 {
        unsafe { (self.vt.fqmul)(a, b) }
    }
    pub fn fqinv(&self, a: i16) -> i16 {
        unsafe { (self.vt.fqinv)(a) }
    }
    /// Returns (ret, r). On failure C leaves r unwritten (here: zeros).
    pub fn baseinv(&self, a: &[i16], zeta: i16) -> (i32, Vec<i16>) {
        chkp(a, self.vt.d, "baseinv");
        let mut r = vec![0i16; self.d()];
        let ret = unsafe { (self.vt.baseinv)(r.as_mut_ptr(), a.as_ptr(), zeta) };
        (ret, r)
    }
    pub fn basemul(&self, a: &[i16], b: &[i16], zeta: i16) -> Vec<i16> {
        chkp(a, self.vt.d, "basemul");
        chkp(b, self.vt.d, "basemul");
        let mut r = vec![0i16; self.d()];
        unsafe { (self.vt.basemul)(r.as_mut_ptr(), a.as_ptr(), b.as_ptr(), zeta) };
        r
    }

    pub fn poly_tobytes(&self, a: &[i16]) -> Vec<u8> {
        chkp(a, self.vt.n, "tobytes");
        let mut r = vec![0u8; self.polybytes()];
        unsafe { (self.vt.poly_tobytes)(r.as_mut_ptr(), a.as_ptr()) };
        r
    }
    pub fn poly_frombytes(&self, a: &[u8]) -> (i32, Vec<i16>) {
        chk(a, self.vt.polybytes, "frombytes");
        let mut r = vec![0i16; self.n()];
        let ret = unsafe { (self.vt.poly_frombytes)(r.as_mut_ptr(), a.as_ptr()) };
        (ret, r)
    }
    pub fn poly_cbd1(&self, buf: &[u8]) -> Vec<i16> {
        chk(buf, (self.n() / 4) as i32, "cbd1");
        let mut r = vec![0i16; self.n()];
        unsafe { (self.vt.poly_cbd1)(r.as_mut_ptr(), buf.as_ptr()) };
        r
    }
    pub fn poly_sotp_encode(&self, msg: &[u8], buf: &[u8]) -> Vec<i16> {
        chk(msg, (self.n() / 8) as i32, "sotp_encode msg");
        chk(buf, (self.n() / 4) as i32, "sotp_encode buf");
        let mut r = vec![0i16; self.n()];
        unsafe { (self.vt.poly_sotp_encode)(r.as_mut_ptr(), msg.as_ptr(), buf.as_ptr()) };
        r
    }
    pub fn poly_sotp_decode(&self, a: &[i16], buf: &[u8]) -> (i32, Vec<u8>) {
        chkp(a, self.vt.n, "sotp_decode");
        chk(buf, (self.n() / 4) as i32, "sotp_decode buf");
        let mut m = vec![0u8; self.n() / 8];
        let ret = unsafe { (self.vt.poly_sotp_decode)(m.as_mut_ptr(), a.as_ptr(), buf.as_ptr()) };
        (ret, m)
    }
    fn inplace(&self, f: unsafe extern "C" fn(*mut i16), a: &[i16]) -> Vec<i16> {
        chkp(a, self.vt.n, "poly");
        let mut r = a.to_vec();
        unsafe { f(r.as_mut_ptr()) };
        r
    }
    pub fn poly_ntt(&self, a: &[i16]) -> Vec<i16> {
        self.inplace(self.vt.poly_ntt, a)
    }
    pub fn poly_invntt(&self, a: &[i16]) -> Vec<i16> {
        self.inplace(self.vt.poly_invntt, a)
    }
    pub fn poly_triple(&self, a: &[i16]) -> Vec<i16> {
        self.inplace(self.vt.poly_triple, a)
    }
    pub fn poly_crepmod3(&self, a: &[i16]) -> Vec<i16> {
        self.inplace(self.vt.poly_crepmod3, a)
    }
    pub fn poly_baseinv(&self, a: &[i16]) -> (i32, Vec<i16>) {
        chkp(a, self.vt.n, "poly_baseinv");
        let mut r = vec![0i16; self.n()];
        let ret = unsafe { (self.vt.poly_baseinv)(r.as_mut_ptr(), a.as_ptr()) };
        (ret, r)
    }
    fn binop(&self, f: unsafe extern "C" fn(*mut i16, *const i16, *const i16), a: &[i16], b: &[i16]) -> Vec<i16> {
        chkp(a, self.vt.n, "poly");
        chkp(b, self.vt.n, "poly");
        let mut r = vec![0i16; self.n()];
        unsafe { f(r.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
        r
    }
    pub fn poly_basemul(&self, a: &[i16], b: &[i16]) -> Vec<i16> {
        self.binop(self.vt.poly_basemul, a, b)
    }
    pub fn poly_add(&self, a: &[i16], b: &[i16]) -> Vec<i16> {
        self.binop(self.vt.poly_add, a, b)
    }
    pub fn poly_sub(&self, a: &[i16], b: &[i16]) -> Vec<i16> {
        self.binop(self.vt.poly_sub, a, b)
    }

    /// (ret, f, finv) in the NTT domain
    pub fn genf_derand(&self, coins: &[u8; 32]) -> (i32, Vec<i16>, Vec<i16>) {
        let (mut f, mut fi) = (vec![0i16; self.n()], vec![0i16; self.n()]);
        let ret = unsafe { (self.vt.genf_derand)(f.as_mut_ptr(), fi.as_mut_ptr(), coins.as_ptr()) };
        (ret, f, fi)
    }
    pub fn geng_derand(&self, coins: &[u8; 32]) -> (i32, Vec<i16>, Vec<i16>) {
        let (mut g, mut gi) = (vec![0i16; self.n()], vec![0i16; self.n()]);
        let ret = unsafe { (self.vt.geng_derand)(g.as_mut_ptr(), gi.as_mut_ptr(), coins.as_ptr()) };
        (ret, g, gi)
    }
    /// (ret, ct, ss)
    pub fn enc_derand(&self, pk: &[u8], coins: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
        chk(pk, self.vt.pk_bytes, "enc_derand pk");
        chk(coins, (self.n() / 8) as i32, "enc_derand coins");
        let (mut ct, mut ss) = (vec![0u8; self.ct_bytes()], vec![0u8; self.ss_bytes()]);
        let ret = unsafe { (self.vt.enc_derand)(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr(), coins.as_ptr()) };
        (ret, ct, ss)
    }
    /// (ret, ss)
    pub fn kem_dec(&self, sk: &[u8], ct: &[u8]) -> (i32, Vec<u8>) {
        chk(sk, self.vt.sk_bytes, "dec sk");
        chk(ct, self.vt.ct_bytes, "dec ct");
        let mut ss = vec![0u8; self.ss_bytes()];
        let ret = unsafe { (self.vt.kem_dec)(ss.as_mut_ptr(), ct.as_ptr(), sk.as_ptr()) };
        (ret, ss)
    }
    /// crypto_kem_keypair with randombytes fed from `stream`. Returns (ret, pk, sk, bytes used).
    /// Panics if the stream ran out (generator bug).
    pub fn kem_keypair_stream(&self, stream: &[u8]) -> (i32, Vec<u8>, Vec<u8>, usize) {
        let (mut pk, mut sk) = (vec![0u8; self.pk_bytes()], vec![0u8; self.sk_bytes()]);
        let (ret, used) = self.with_rng(stream, || unsafe { (self.vt.kem_keypair)(pk.as_mut_ptr(), sk.as_mut_ptr()) });
        (ret, pk, sk, used)
    }
    /// crypto_kem_enc with randombytes fed from `stream`. Returns (ret, ct, ss, bytes used).
    pub fn kem_enc_stream(&self, pk: &[u8], stream: &[u8]) -> (i32, Vec<u8>, Vec<u8>, usize) {
        chk(pk, self.vt.pk_bytes, "enc pk");
        let (mut ct, mut ss) = (vec![0u8; self.ct_bytes()], vec![0u8; self.ss_bytes()]);
        let (ret, used) =
            self.with_rng(stream, || unsafe { (self.vt.kem_enc)(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_ptr()) });
        (ret, ct, ss, used)
    }
    fn with_rng(&self, stream: &[u8], f: impl FnOnce() -> i32) -> (i32, usize) {
        let _g = RNG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { ntrup_ref_rng_set(stream.as_ptr(), stream.len()) };
        let ret = f();
        let used = unsafe { ntrup_ref_rng_used() };
        let ex = unsafe { ntrup_ref_rng_exhausted() };
        unsafe { ntrup_ref_rng_set(std::ptr::null(), 0) };
        assert_eq!(ex, 0, "injected randombytes stream ran out ({} bytes given)", stream.len());
        (ret, used)
    }

    /// composite: (ret, pk, sk)
    pub fn keypair_derand(&self, coins_f: &[u8; 32], coins_g: &[u8; 32]) -> (i32, Vec<u8>, Vec<u8>) {
        let (mut pk, mut sk) = (vec![0u8; self.pk_bytes()], vec![0u8; self.sk_bytes()]);
        let ret = unsafe {
            (self.vt.keypair_derand)(pk.as_mut_ptr(), sk.as_mut_ptr(), coins_f.as_ptr(), coins_g.as_ptr())
        };
        (ret, pk, sk)
    }
    /// composite (KeyInit rule): (pk, sk, re-derivations of f, of g)
    pub fn keypair_seed(&self, seed: &[u8; 64]) -> (Vec<u8>, Vec<u8>, u32, u32) {
        let (mut pk, mut sk) = (vec![0u8; self.pk_bytes()], vec![0u8; self.sk_bytes()]);
        let (mut nf, mut ng) = (0u32, 0u32);
        unsafe { (self.vt.keypair_seed)(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr(), &mut nf, &mut ng) };
        (pk, sk, nf, ng)
    }
    /// composite (from_expanded_bytes checks): (ret, pk)
    pub fn dk_from_expanded(&self, sk: &[u8]) -> (i32, Vec<u8>) {
        chk(sk, self.vt.sk_bytes, "dk_from_expanded");
        let mut pk = vec![0u8; self.pk_bytes()];
        let ret = unsafe { (self.vt.dk_from_expanded)(pk.as_mut_ptr(), sk.as_ptr()) };
        (ret, pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_match_c() {
        for (n, d, pk, sk) in [(768, 4, 1152, 2336), (864, 3, 1296, 2624), (1152, 4, 1728, 3488)] {
            let r = param(n);
            assert_eq!((r.n(), r.d(), r.q(), r.pk_bytes(), r.sk_bytes(), r.ct_bytes()), (n, d, 3457, pk, sk, pk));
        }
    }

    #[test]
    fn roundtrip() {
        let r = param(768);
        let (ret, pk, sk) = r.keypair_derand(&[1; 32], &[2; 32]);
        assert_eq!(ret, 0);
        let (ret, ct, ss) = r.enc_derand(&pk, &[3; 96]);
        assert_eq!(ret, 0);
        assert_eq!(r.kem_dec(&sk, &ct), (0, ss));
        assert_eq!(r.dk_from_expanded(&sk), (0, pk));
    }
}
