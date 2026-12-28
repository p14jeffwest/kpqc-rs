//! Key generation. Input: mode 1 B || seed 32 B || sel 1 B. One path per input (keys are slow):
//! - sel % 4 = 0: `api_generate` (`SigningKey::try_generate`) with replayed bytes; the result is
//!   the C key, the seed, and 32 bytes drawn
//! - 1: `keypair_internal`, and the key passes the import checks
//! - 2: `keypair_internal`, and a signature made with the key verifies
//! - 3: `api_generate` with fewer bytes than it needs: an error, as in C
#![no_main]
use haetae_tests::codec::W;
use haetae_tests::fuzzing::{same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let p = d.param();
    let seed = d.take(32);
    let sel = d.u8() as usize;
    if sel % 4 == 0 {
        let o = same(p, "api_generate", W::new().var(&seed));
        assert_eq!((o[0], &o[o.len() - 36..]), (0, &[&seed[..], &[32, 0, 0, 0]].concat()[..]));
        return;
    }
    if sel % 4 == 3 {
        assert_eq!(same(p, "api_generate", W::new().var(&seed[..sel / 8])), [1, 0, 0, 0, 0]);
        return;
    }
    let both = same(p, "keypair_internal", W::new().bytes(&seed));
    let (vk, sk) = both.split_at(p.params().vk_bytes);
    if sel % 4 == 1 {
        assert_eq!(same(p, "sk_from_expanded", W::new().var(sk)), [&[0], vk].concat());
    } else {
        let sig = same(p, "api_sign_det", W::new().var(sk).var(&[]).var(&seed));
        assert_eq!(same(p, "api_verify", W::new().var(vk).var(&[]).var(&seed).var(&sig[1..])), [0]);
    }
});
