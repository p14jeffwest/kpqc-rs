//! Public API: key generation, compared with C.
//!
//! Input: param 1 B || sel 1 B || ...
//! - sel % 3 = 0: `KeyInit` from a 64-byte seed (C composite `kem_keypair_seed`, re-derivation
//!   with SHAKE256(0xFF || coins), ADR-0016 D-2)
//! - sel % 3 = 1: `hazmat::keypair_derand` from coins_f || coins_g (C `crypto_kem_keypair_derand`)
//! - sel % 3 = 2: `Generate` with a replayed RNG (C `crypto_kem_keypair` with injected
//!   randombytes). The 512-byte stream is SHAKE256 of the input so that it never runs out on
//!   repeated non-invertible draws (the C injection stops the process then)
#![no_main]
use libfuzzer_sys::fuzz_target;
use ntru_plus_tests::fuzzing::{differential, fit, split_param, split_sel};

fuzz_target!(|data: &[u8]| {
    let Some((p, rest)) = split_param(data) else { return };
    let (sel, rest) = split_sel(rest);
    match sel % 3 {
        0 => {
            differential(p, "kem_keypair_seed", &fit(rest, 64));
        }
        1 => {
            differential(p, "kem_keypair_derand", &fit(rest, 64));
        }
        _ => {
            differential(p, "kem_keypair_rng", &ntru_plus_tests::shake256(rest, 512));
        }
    }
});
