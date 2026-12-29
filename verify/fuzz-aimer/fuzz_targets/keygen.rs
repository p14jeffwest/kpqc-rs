//! Key generation. Input: set 1 B || sel 1 B || pt B bytes || iv B bytes. One path per input:
//! - sel % 4 = 0: `api_generate` (`SigningKey::try_generate`) with replayed bytes pt || iv; the
//!   result is the C key, and 2 B bytes were drawn (or a zero S-box input: an error, as in C)
//! - 1: `keypair_internal`, and the key passes the import check with the same verification key
//! - 2: `keypair_internal`, and a signature made with the key verifies
//! - 3: `api_generate` with fewer bytes than it needs: an error, as in C
#![no_main]
use aimer_tests::codec::W;
use aimer_tests::fuzzing::{same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8() as usize);
    let b = p.params().b;
    let (pt, iv) = (d.take(b), d.take(b));
    let seed = [&pt[..], &iv[..]].concat();
    match sel % 4 {
        0 => {
            let o = same(p, "api_generate", W::new().var(&seed));
            if o[0] == 0 {
                assert_eq!(&o[o.len() - 4..], &(2 * b as u32).to_le_bytes());
            }
        }
        3 => assert_eq!(same(p, "api_generate", W::new().var(&seed[..sel / 4 % (2 * b)])), [1]),
        _ => {
            let o = same(p, "keypair_internal", W::new().bytes(&pt).bytes(&iv));
            if o[0] != 0 {
                return;
            }
            let sk = [&seed[..], &o[1..]].concat();
            let vk = &sk[b..];
            if sel % 4 == 1 {
                assert_eq!(same(p, "sk_from_bytes", W::new().var(&sk)), [&[0], vk].concat());
            } else {
                let sig = same(p, "api_sign_det", W::new().var(&sk).var(&[]).var(&seed));
                assert_eq!(sig[0], 0);
                assert_eq!(same(p, "api_verify", W::new().var(vk).var(&[]).var(&seed).var(&sig[1..])), [0]);
            }
        }
    }
});
