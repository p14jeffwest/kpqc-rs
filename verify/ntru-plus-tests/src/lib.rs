//! NTRU+ verification runner (docs/ntru-plus/3-test-design.md).
//!
//! Every comparison is "function name + input bytes -> output bytes" ([`target::Target`]).
//! Inputs come from fixed seeds ([`inputs`], [`suites`]); the outputs of the C reference code
//! (main 0c64867, ADR-0014) are locked in `baseline/ntru-plus/` ([`baseline`]). The same inputs go
//! to another implementation (Rust `hazmat`) and the outputs are compared.

pub mod baseline;
pub mod catalog;
pub mod codec;
pub mod inputs;
pub mod kat;
pub mod rng;
pub mod suites;
pub mod target;

#[cfg(feature = "c-ref")]
pub mod target_c;

#[cfg(feature = "rust-impl")]
compile_error!(
    "crates/ntru-plus does not exist yet. At stage 4/5 the verify window uncomments the ntru-plus \
     dependency in verify/ntru-plus-tests/Cargo.toml, sets rust-impl = [\"dep:ntru-plus\"] and wires \
     src/target_rust.rs (docs/ntru-plus/3-test-design.md section 9)."
);

pub const Q: i32 = 3457;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Param {
    P768,
    P864,
    P1152,
}

impl Param {
    pub const ALL: [Param; 3] = [Param::P768, Param::P864, Param::P1152];
    pub fn name(self) -> &'static str {
        match self {
            Param::P768 => "768",
            Param::P864 => "864",
            Param::P1152 => "1152",
        }
    }
    pub fn from_name(s: &str) -> Option<Param> {
        Param::ALL.into_iter().find(|p| p.name() == s || format!("NTRU+{}", p.name()) == s)
    }
    /// Sizes (2-conversion-design.md section 1, C `params.h`). `target_c` tests check them against C.
    pub fn params(self) -> Params {
        let (n, d) = match self {
            Param::P768 => (768, 4),
            Param::P864 => (864, 3),
            Param::P1152 => (1152, 4),
        };
        let polybytes = 3 * n / 2;
        Params {
            n,
            d,
            polybytes,
            pk_bytes: polybytes,
            ct_bytes: polybytes,
            sk_bytes: 2 * polybytes + 32,
            msg_bytes: n / 8,
            buf_bytes: n / 4,
            hash_h_in: n / 8 + 32,
            hash_h_out: 32 + n / 4,
            kat_sk_name: match self {
                Param::P768 => 2336,
                Param::P864 => 2624,
                Param::P1152 => 3488,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub n: usize,
    pub d: usize,
    pub polybytes: usize,
    pub pk_bytes: usize,
    pub ct_bytes: usize,
    pub sk_bytes: usize,
    /// m of encapsulation (n/8)
    pub msg_bytes: usize,
    /// SOTP/CBD randomness (n/4)
    pub buf_bytes: usize,
    pub hash_h_in: usize,
    pub hash_h_out: usize,
    /// file name of the official KAT (PQCkemKAT_<sk bytes>.rsp)
    pub kat_sk_name: usize,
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
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// SHAKE256 from the `sha3` crate (input building only, independent of both implementations).
pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut h = sha3::Shake256::default();
    h.update(input);
    let mut r = h.finalize_xof();
    let mut out = vec![0u8; out_len];
    r.read(&mut out);
    out
}
