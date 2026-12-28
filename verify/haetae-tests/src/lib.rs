//! HAETAE verification runner (docs/haetae/3-test-design.md).
//!
//! Every comparison is "function name + input bytes -> output bytes" ([`target::Target`]).
//! Inputs come from fixed seeds ([`inputs`], [`suites`]) or from searches with the C code
//! ([`search`]); the outputs of the C reference code (1.2.1, ADR-0019) are locked in
//! `baseline/haetae/` ([`baseline`]). The same inputs go to another implementation (Rust
//! `hazmat`) and the outputs are compared.

pub mod baseline;
pub mod catalog;
pub mod codec;
#[cfg(all(feature = "c-ref", feature = "rust-impl"))]
pub mod fuzzing;
pub mod inputs;
pub mod kat;
pub mod measure;
pub mod rng;
pub mod suites;
pub mod target;
pub mod vg;

#[cfg(feature = "c-ref")]
pub mod search;
#[cfg(feature = "c-ref")]
pub mod target_c;
#[cfg(feature = "rust-impl")]
pub mod target_rust;

pub const N: usize = 256;
pub const Q: i32 = 64513;
pub const DQ: i32 = 2 * Q;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Param {
    M2,
    M3,
    M5,
}

impl Param {
    pub const ALL: [Param; 3] = [Param::M2, Param::M3, Param::M5];
    pub fn mode(self) -> u8 {
        [2, 3, 5][self as usize]
    }
    pub fn name(self) -> &'static str {
        ["2", "3", "5"][self as usize]
    }
    pub fn from_name(s: &str) -> Option<Param> {
        Param::ALL.into_iter().find(|p| p.name() == s)
    }
    /// Sizes (2-conversion-design.md section 1, C `params.h`); `cargo test` checks them against C.
    pub fn params(self) -> Params {
        let i = self as usize;
        let (k, l) = [(2, 4), (3, 6), (4, 7)][i];
        Params {
            k,
            l,
            m: l - 1,
            alpha: [512, 512, 256][i],
            vk_bytes: [992, 1472, 2080][i],
            sk_bytes: [1408, 2112, 2752][i],
            sig_bytes: [1474, 2349, 2948][i],
            q_bits: [15, 15, 16][i],
            s1_bits: [3, 3, 2][i],
            m_h: [13, 17, 33][i],
            m_hb: [13, 17, 19][i],
            base_h: [7, 127, 358][i],
            base_hb: [132, 376, 501][i],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub k: usize,
    pub l: usize,
    pub m: usize,
    /// ALPHA_HINT
    pub alpha: i32,
    pub vk_bytes: usize,
    pub sk_bytes: usize,
    pub sig_bytes: usize,
    /// bits of one verification key coefficient
    pub q_bits: usize,
    /// bits of one coefficient of s1 in the signing key (s0 has 2)
    pub s1_bits: usize,
    /// alphabet sizes of the two rANS codes
    pub m_h: i32,
    pub m_hb: i32,
    pub base_h: usize,
    pub base_hb: usize,
}

impl Params {
    /// packed w1 (9 bits per coefficient) and the LSB polynomial
    pub fn challenge_input(&self) -> usize {
        288 * self.k + 32
    }
    /// number of high-bits values of w (2(q-1)/alpha)
    pub fn w1_max(&self) -> i32 {
        (DQ - 2) / self.alpha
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

/// Worker threads: `HAETAE_THREADS`, or the number of CPUs
pub fn threads() -> usize {
    std::env::var("HAETAE_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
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
