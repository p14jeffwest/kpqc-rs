//! Public API: public key loading (`EncapsulationKey::from_bytes` / `TryKeyInit`) + encapsulation,
//! compared with C as `ek_from_bytes`, `kem_enc_derand` and `kem_enc_rng` (m through the RNG).
//!
//! Input: param 1 B || sel 1 B || ...
//! - sel bit 0 = 0: valid pk from a 64-byte seed, then m (n/8 B)
//! - sel bit 0 = 1: raw pk bytes (3n/2) then m. Random 12-bit fields are mostly >= q, so this
//!   side mostly tests the rejection (BUG-NTRU-001)
#![no_main]
use libfuzzer_sys::fuzz_target;
use ntru_plus_tests::fuzzing::{differential, fit, keypair, split_param, split_sel};

fuzz_target!(|data: &[u8]| {
    let Some((p, rest)) = split_param(data) else { return };
    let (sel, rest) = split_sel(rest);
    let pp = p.params();
    let (pk, rest) = if sel & 1 == 0 {
        (keypair(p, &rest[..rest.len().min(64)]).0, rest.get(64..).unwrap_or(&[]))
    } else {
        (fit(rest, pp.pk_bytes), rest.get(pp.pk_bytes..).unwrap_or(&[]))
    };
    differential(p, "ek_from_bytes", &pk);
    let input = [pk, fit(rest, pp.msg_bytes)].concat();
    let a = differential(p, "kem_enc_derand", &input);
    let b = differential(p, "kem_enc_rng", &input);
    // the RNG path draws m once and gives the same ct || ss
    assert_eq!(a[..], b[..a.len()], "kem_enc_rng != kem_enc_derand: {}", p.name());
});
