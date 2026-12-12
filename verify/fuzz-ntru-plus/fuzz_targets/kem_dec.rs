//! Public API: expanded secret key loading (`from_expanded_bytes`) + decapsulation, compared with C
//! as `kem_dec_api` (TryDecapsulate) and `kem_dec` (hazmat `decapsulate_c` = C `crypto_kem_dec`).
//!
//! Input: param 1 B || sel 1 B || ...
//! - sel bit 0 = 0: valid key from a 64-byte seed; = 1: raw secret key bytes (sk_bytes)
//! - sel bit 1 = 1 (valid key only): ct = encapsulation with the next n/8 bytes as m, then XOR the
//!   rest of the input into ct (reaches the success path and near misses); = 0: raw ct bytes
#![no_main]
use libfuzzer_sys::fuzz_target;
use ntru_plus_tests::fuzzing::{differential, fit, keypair, split_param, split_sel};

fuzz_target!(|data: &[u8]| {
    let Some((p, rest)) = split_param(data) else { return };
    let (sel, rest) = split_sel(rest);
    let pp = p.params();
    let ct = |pk: Option<&[u8]>, rest: &[u8]| -> Vec<u8> {
        match pk {
            Some(pk) if sel & 2 != 0 => {
                let m = fit(rest, pp.msg_bytes);
                let out = differential(p, "kem_enc_derand", &[pk, &m].concat());
                let mut ct = out[1..1 + pp.ct_bytes].to_vec();
                for (c, x) in ct.iter_mut().zip(rest.iter().skip(pp.msg_bytes)) {
                    *c ^= x;
                }
                ct
            }
            _ => fit(rest, pp.ct_bytes),
        }
    };
    let (sk, ct) = if sel & 1 == 0 {
        let (pk, sk) = keypair(p, &rest[..rest.len().min(64)]);
        let rest = rest.get(64..).unwrap_or(&[]);
        (sk, ct(Some(&pk), rest))
    } else {
        let sk = fit(rest, pp.sk_bytes);
        let rest = rest.get(pp.sk_bytes..).unwrap_or(&[]);
        (sk, ct(None, rest))
    };
    let input = [sk, ct].concat();
    let api = differential(p, "kem_dec_api", &input);
    let raw = differential(p, "kem_dec", &input);
    // a key that loads gives the same result through both paths
    if sel & 1 == 0 {
        assert_eq!(api, raw, "kem_dec_api != kem_dec for a valid key: {}", p.name());
    }
});
