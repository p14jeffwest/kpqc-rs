//! Signing. Input: set 1 B || sel 1 B || rnd B bytes || context length 1 B || context || message
//! - sel bits 0-1: key of the pool. Bit 2: change bytes of the key (rejected unless the change
//!   is undone). Bit 3: context longer than 255 bytes. Bit 4: the RNG runs out
//! - `api_sign_rng` gives the C result, and the signature verifies, also in parts
//! - bit 5: `api_sign_det`; bit 6: `api_sign_parts` with the message cut at fuzzed places, which
//!   is the signature of the whole message
#![no_main]
use aimer_tests::codec::W;
use aimer_tests::fuzzing::{pool, same, Data};
use libfuzzer_sys::fuzz_target;

/// Cuts `m` at up to 7 places taken from `d` (empty parts too)
fn cut<'a>(d: &mut Data, m: &'a [u8]) -> Vec<&'a [u8]> {
    let mut at: Vec<usize> = (0..d.u8() % 8).map(|_| if m.is_empty() { 0 } else { d.u16() % (m.len() + 1) }).collect();
    at.sort_unstable();
    let mut parts = Vec::new();
    let mut prev = 0;
    for a in at.into_iter().chain([m.len()]) {
        parts.push(&m[prev..a]);
        prev = a;
    }
    parts
}

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let b = p.params().b;
    let key = &pool(p).keys[sel as usize & 3];
    let mut sk = key.sk.clone();
    if sel & 4 != 0 {
        d.edit(&mut sk);
    }
    let rnd = d.take(if sel & 16 != 0 { b - 1 } else { b });
    let n = d.u8() as usize + if sel & 8 != 0 { 256 } else { 0 };
    let ctx = d.take(n);
    let (cuts, msg) = (d.take(16), d.rest());
    let ok = n <= 255 && sk == key.sk;
    let s = same(p, "api_sign_rng", W::new().var(&sk).var(&rnd).var(&ctx).var(msg));
    assert_eq!(s[0] == 0, ok && rnd.len() == b);
    let mut cd = Data(&cuts);
    if s[0] == 0 {
        let sig = &s[1..s.len() - 4];
        assert_eq!(same(p, "api_verify", W::new().var(&key.pk).var(&ctx).var(msg).var(sig)), [0]);
        let parts = cut(&mut cd, msg);
        assert_eq!(same(p, "api_verify_parts", W::new().var(&key.pk).var(&ctx).parts(&parts).var(sig)), [0]);
    }
    if sel & 32 != 0 {
        let s = same(p, "api_sign_det", W::new().var(&sk).var(&ctx).var(msg));
        assert_eq!(s[0] == 0, ok);
        if sel & 64 != 0 {
            let parts = cut(&mut cd, msg);
            assert_eq!(same(p, "api_sign_parts", W::new().var(&sk).var(&ctx).parts(&parts)), s);
        }
    }
});
