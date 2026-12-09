//! SMAUG-T verification runner (3-test-design.md).
//!
//! Every comparison is "function name + input bytes -> output bytes" ([`target::Target`]).
//! Inputs come from fixed seeds ([`inputs`]); the outputs of the C reference code are locked in
//! `baseline/smaug-t/` ([`baseline`]). The same inputs go to another implementation (Rust `hazmat`)
//! and the outputs are compared.

pub mod baseline;
pub mod catalog;
pub mod codec;
pub mod exceptions;
pub mod inputs;
pub mod kat;
pub mod rng;
pub mod suites;
pub mod stack_direct;
pub mod target;

#[cfg(feature = "c-ref")]
pub mod target_c;
#[cfg(feature = "rust-impl")]
pub mod target_rust;
#[cfg(all(feature = "c-ref", feature = "rust-impl"))]
pub mod fuzzing;

pub const N: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
    /// Parameters (2-conversion-design.md section 1, C `params.h`). The tests in `target_c` check they match C.
    pub fn params(self) -> Params {
        let (k, log_q, log_p, log_p_prime, hs, msg_bytes, cbdseed_bytes) = match self {
            Mode::Mode1 => (2, 10, 8, 5, 70, 32, 96),
            Mode::Mode3 => (3, 11, 9, 4, 88, 32, 64),
            Mode::Mode5 => (4, 11, 9, 7, 87, 32, 128),
            Mode::ModeT => (2, 10, 8, 3, 70, 16, 96),
        };
        let pkpoly_bytes = log_q as usize * N / 8;
        let ctpoly1_bytes = log_p as usize * N / 8;
        let ctpoly2_bytes = log_p_prime as usize * N / 8;
        let pke_sk_bytes = 64 * k;
        let pk_bytes = 32 + k * pkpoly_bytes;
        Params {
            k,
            log_q,
            log_p,
            log_p_prime,
            hs,
            msg_bytes,
            cbdseed_bytes,
            pk_bytes,
            pke_sk_bytes,
            kem_sk_bytes: pke_sk_bytes + 32 + pk_bytes,
            ct_bytes: k * ctpoly1_bytes + ctpoly2_bytes,
            pkpoly_bytes,
            ctpoly1_bytes,
            ctpoly2_bytes,
            hwtseed_bytes: 616,
            dg_seed_len: 40,
            r2_bits: [log_q, log_p, log_p_prime],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub k: usize,
    pub log_q: u32,
    pub log_p: u32,
    pub log_p_prime: u32,
    pub hs: usize,
    pub msg_bytes: usize,
    pub cbdseed_bytes: usize,
    pub pk_bytes: usize,
    pub pke_sk_bytes: usize,
    pub kem_sk_bytes: usize,
    pub ct_bytes: usize,
    pub pkpoly_bytes: usize,
    pub ctpoly1_bytes: usize,
    pub ctpoly2_bytes: usize,
    pub hwtseed_bytes: usize,
    pub dg_seed_len: usize,
    /// 이 모드의 pack_R2_<bits> (q, p, p')
    pub r2_bits: [u32; 3],
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}
