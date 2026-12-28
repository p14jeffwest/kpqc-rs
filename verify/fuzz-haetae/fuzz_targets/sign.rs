//! Signing. Input: mode 1 B || sel 1 B || rnd 32 B || context length 1 B || context || message
//! - sel bits 0-1: key of the pool. Bit 2: change K in the key (accepted: K has no redundancy).
//!   Bit 3: context longer than 255 bytes. Bit 4: the RNG runs out
//! - `api_sign_rng` and `api_sign_det` give the C result, and the signature verifies
#![no_main]
use haetae_tests::codec::W;
use haetae_tests::fuzzing::{pool, same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let key = &pool(p).keys[sel as usize & 3];
    let mut sk = key.sk.clone();
    if sel & 4 != 0 {
        let n = sk.len();
        let k = d.take(32);
        sk[n - 32..].iter_mut().zip(&k).for_each(|(a, b)| *a ^= b);
    }
    let rnd = d.take(if sel & 16 != 0 { 31 } else { 32 });
    let n = d.u8() as usize + if sel & 8 != 0 { 256 } else { 0 };
    let ctx = d.take(n);
    let msg = d.rest();
    let ok = n <= 255;
    let s = same(p, "api_sign_rng", W::new().var(&sk).var(&rnd).var(&ctx).var(msg));
    assert_eq!(s[0] == 0, ok && rnd.len() == 32);
    if s[0] == 0 {
        let sig = &s[1..s.len() - 4];
        assert_eq!(same(p, "api_verify", W::new().var(&key.vk).var(&ctx).var(msg).var(sig)), [0]);
    }
    if sel & 32 != 0 {
        same(p, "api_sign_det", W::new().var(&sk).var(&ctx).var(msg));
    }
});
