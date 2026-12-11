//! Shared part of T7 coverage-guided fuzzing (cargo-fuzz) for NTRU+. Targets live in
//! `verify/fuzz-ntru-plus/fuzz_targets/`.
//!
//! Every target feeds the same input to C and Rust and compares ([`differential`]). There is no
//! exception table (3-test-design.md section 2 rule 4): API rejections are already the C failure
//! output of the same function. A panic on either side is caught by libFuzzer.

use crate::target::Target;
use crate::target_c::CRef;
use crate::target_rust::RustImpl;
use crate::{hex, Param};

/// Picks the parameter set from the first byte and returns the rest.
pub fn split_param(data: &[u8]) -> Option<(Param, &[u8])> {
    let (&m, rest) = data.split_first()?;
    Some((Param::ALL[m as usize % 3], rest))
}

/// Takes the next byte as a selector (0 if the input is empty).
pub fn split_sel(data: &[u8]) -> (u8, &[u8]) {
    match data.split_first() {
        Some((&s, rest)) => (s, rest),
        None => (0, data),
    }
}

/// Fits the length to `n` (pads with zeros or truncates).
pub fn fit(data: &[u8], n: usize) -> Vec<u8> {
    let mut v = data[..data.len().min(n)].to_vec();
    v.resize(n, 0);
    v
}

/// Compares C and Rust; panics on a difference (libFuzzer keeps the input).
pub fn differential(p: Param, func: &str, input: &[u8]) -> Vec<u8> {
    let c = CRef.call(p, func, input);
    let r = RustImpl.call(p, func, input);
    match (c, r) {
        (Ok(a), Ok(b)) => {
            assert!(a == b, "difference: {} {func} input {}", p.name(), hex(input));
            a
        }
        (a, b) => panic!("different result kinds: {} {func}: C {:?} / Rust {:?}", p.name(), a.err(), b.err()),
    }
}

/// A valid key pair from a 64-byte seed (C `kem_keypair_seed`, compared with Rust `KeyInit`).
/// Returns (pk, sk).
pub fn keypair(p: Param, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let pp = p.params();
    let out = differential(p, "kem_keypair_seed", &fit(seed, 64));
    let (pk, sk) = out.split_at(pp.pk_bytes);
    (pk.to_vec(), sk.to_vec())
}
