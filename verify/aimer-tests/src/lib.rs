//! AIMer verification runner (docs/aimer/3-test-design.md).
//!
//! Every comparison is "function name + input bytes -> output bytes" ([`target::Target`]).
//! Inputs come from fixed seeds ([`inputs`], [`suites`]) or from searches with the C code
//! ([`search`]); the outputs of the C reference code (v3.0, 1453a7c, ADR-0024) are locked in
//! `baseline/aimer/` ([`baseline`]). The same inputs go to another implementation (Rust
//! `hazmat`) and the outputs are compared.

pub mod baseline;
pub mod catalog;
pub mod codec;
pub mod inputs;
pub mod kat;
pub mod measure;
pub mod rng;
pub mod suites;
pub mod target;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
pub mod vg;

#[cfg(feature = "c-ref")]
pub mod search;
#[cfg(feature = "c-ref")]
pub mod target_c;
#[cfg(feature = "rust-impl")]
pub mod target_rust;
#[cfg(all(feature = "c-ref", feature = "rust-impl"))]
pub mod fuzzing;

/// The six parameter sets, in the order of the C builds (verify/aimer-ref)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Param {
    P128f,
    P128s,
    P192f,
    P192s,
    P256f,
    P256s,
}

impl Param {
    pub const ALL: [Param; 6] = [Param::P128f, Param::P128s, Param::P192f, Param::P192s, Param::P256f, Param::P256s];
    pub fn name(self) -> &'static str {
        ["128f", "128s", "192f", "192s", "256f", "256s"][self as usize]
    }
    /// folder name of the official KAT and `ParameterSet::NAME`
    pub fn full_name(self) -> String {
        format!("aimer-{}", self.name())
    }
    pub fn from_name(s: &str) -> Option<Param> {
        Param::ALL.into_iter().find(|p| p.name() == s || p.full_name() == s)
    }
    /// 2-conversion-design.md section 2.1; `cargo test` checks them against C `params`.
    pub fn params(self) -> Params {
        let i = self as usize;
        let bits = [128, 128, 192, 192, 256, 256][i];
        let l = if bits == 256 { 3 } else { 2 };
        let n = if i % 2 == 0 { 16 } else { 256 };
        let b = bits / 8;
        let logn = if n == 16 { 4 } else { 8 };
        let p = Params {
            bits,
            b,
            w: bits / 64,
            l,
            t: [33, 17, 49, 25, 65, 33][i],
            n,
            logn,
            prefix: [0x00, 0x10, 0x20, 0x30, 0x40, 0x50][i],
            exps: match bits {
                128 => &[3, 7, 11],
                192 => &[11, 23, 47],
                _ => &[3, 7, 11, 19],
            },
            vk_bytes: 2 * b,
            sk_bytes: 3 * b,
            sig_bytes: [6944, 4704, 15408, 10320, 31360, 20224][i],
        };
        assert_eq!(p.sig_bytes, 5 * b + p.t * p.proof_bytes());
        p
    }
    /// The signing and verification functions of the s sets are about ten times slower; the
    /// runner uses fewer cases for them
    pub fn slow(self) -> bool {
        self as usize % 2 == 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub bits: usize,
    /// λ/8: field element, seed, salt, iv
    pub b: usize,
    /// 64-bit words of a field element
    pub w: usize,
    pub l: usize,
    pub t: usize,
    pub n: usize,
    pub logn: usize,
    pub prefix: u8,
    pub exps: &'static [u32],
    pub vk_bytes: usize,
    pub sk_bytes: usize,
    pub sig_bytes: usize,
}

impl Params {
    /// commitment, h1, h2, mu
    pub fn h(&self) -> usize {
        2 * self.b
    }
    pub fn tape_bytes(&self) -> usize {
        (2 * self.l + 3) * self.b
    }
    /// delta_pt, delta_ys, delta_c of one repetition
    pub fn delta_bytes(&self) -> usize {
        (self.l + 2) * self.b
    }
    pub fn matrix_bytes(&self) -> usize {
        self.bits * self.b
    }
    pub fn proof_bytes(&self) -> usize {
        self.logn * self.b + self.h() + self.tape_bytes()
    }
    /// offset of repetition `rep` in a signature (after salt, h1, h2)
    pub fn proof_at(&self, rep: usize) -> usize {
        5 * self.b + rep * self.proof_bytes()
    }
    /// SHAKE rate: SHAKE128 for 128, SHAKE256 otherwise
    pub fn rate(&self) -> usize {
        if self.bits == 128 { 168 } else { 136 }
    }
}

/// Byte ranges of the fields of one repetition in a signature (sign.h `proof_t`)
pub const PROOF_FIELDS: [&str; 6] = ["reveal_path", "missing_commitment", "delta_pt", "delta_ys", "delta_c", "missing_alpha"];
impl Params {
    pub fn proof_field(&self, f: usize) -> (usize, usize) {
        let b = self.b;
        let sizes = [self.logn * b, self.h(), b, self.l * b, b, (self.l + 1) * b];
        let start: usize = sizes[..f].iter().sum();
        (start, sizes[f])
    }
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
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// Worker threads: `AIMER_THREADS`, default 2 (other long jobs share this machine)
pub fn threads() -> usize {
    std::env::var("AIMER_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(2)
}

/// Maps in parallel and keeps the order, so results do not depend on the number of threads.
/// The C code of an unoptimised or sanitized build needs far more than the default stack.
pub fn par_map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let mut out: Vec<(usize, U)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads().min(items.len().max(1)))
            .map(|_| {
                std::thread::Builder::new()
                    .stack_size(64 << 20)
                    .spawn_scoped(s, || {
                        let mut v = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(x) = items.get(i) else { return v };
                            v.push((i, f(x)));
                        }
                    })
                    .unwrap()
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}
