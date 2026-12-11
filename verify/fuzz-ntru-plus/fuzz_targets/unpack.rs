//! Serialization: decode arbitrary bytes (compared with C), re-encode, and check the round trip.
//!
//! Input: param 1 B || sel 1 B || bytes
//! - sel % 4 = 0: `poly_frombytes` (3n/2 B); on success `poly_tobytes` must give the input back
//! - sel % 4 = 1: `ek_from_bytes` (public key); on success the encoding is the input
//! - sel % 4 = 2: `dk_from_expanded` on raw bytes (expanded secret key)
//! - sel % 4 = 3: `dk_from_expanded` on a valid key (from the first 64 bytes as seed) XOR the
//!   rest of the input: reaches the F(pk) check and the success path
#![no_main]
use libfuzzer_sys::fuzz_target;
use ntru_plus_tests::fuzzing::{differential, fit, keypair, split_param, split_sel};

fuzz_target!(|data: &[u8]| {
    let Some((p, rest)) = split_param(data) else { return };
    let (sel, rest) = split_sel(rest);
    let pp = p.params();
    match sel % 4 {
        0 => {
            let bytes = fit(rest, pp.polybytes);
            let out = differential(p, "poly_frombytes", &bytes);
            if out[0] == 0 {
                let back = differential(p, "poly_tobytes", &out[1..]);
                assert_eq!(back, bytes, "round trip differs: {}", p.name());
            }
        }
        1 => {
            let bytes = fit(rest, pp.pk_bytes);
            let out = differential(p, "ek_from_bytes", &bytes);
            if out[0] == 0 {
                assert_eq!(out[1..], bytes[..], "ek round trip differs: {}", p.name());
            }
        }
        2 => {
            differential(p, "dk_from_expanded", &fit(rest, pp.sk_bytes));
        }
        _ => {
            let (pk, mut sk) = keypair(p, &rest[..rest.len().min(64)]);
            let flips = rest.get(64..).unwrap_or(&[]);
            for (s, x) in sk.iter_mut().zip(flips) {
                *s ^= x;
            }
            let out = differential(p, "dk_from_expanded", &sk);
            if flips.iter().all(|&x| x == 0) {
                assert_eq!(out, [&[0u8][..], &pk].concat(), "valid key not accepted: {}", p.name());
            }
        }
    }
});
