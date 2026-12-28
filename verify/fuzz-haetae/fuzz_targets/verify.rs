//! Verification of attacker-controlled data. Input: mode 1 B || sel 1 B || ...
//! - signature: a real one with changed bytes, one put together from changed parts (so that both
//!   codes stay well formed and the later checks are reached), or raw bytes of any length
//! - verification key: right, changed, or raw. Context and message: right or changed
//! - `verify_internal` and `api_verify` give the C result; they agree when the lengths are right
#![no_main]
use haetae_tests::codec::{i32s, W};
use haetae_tests::fuzzing::{differential, pool, same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let (g, pp) = (pool(p), p.params());
    let s = &g.sigs[d.u8() as usize % g.sigs.len()];
    let (mut vk, mut ctx, mut msg, mut sig) = (g.keys[s.key].vk.clone(), s.ctx.clone(), s.msg.clone(), s.sig.clone());
    match sel >> 2 & 3 {
        1 => d.edit(&mut vk),
        2 => ctx = d.take(sel as usize),
        3 => msg = d.take(sel as usize),
        _ => {}
    }
    match sel & 3 {
        0 => d.edit(&mut sig),
        1 | 2 => {
            // c, low z1, high z1, h with small changes, packed again
            let parts = same(p, "unpack_sig", W::new().bytes(&sig));
            let mut v = i32s(&parts[1..]);
            for _ in 0..d.u8() % 32 {
                let at = u16::from_le_bytes([d.u8(), d.u8()]) as usize % v.len();
                let x = d.u8() as i8 as i32;
                v[at] = if at < 256 { x & 1 } else { v[at].wrapping_add(x) };
            }
            match differential(p, "pack_sig", &W::new().i32s(&v).done()) {
                Some(o) if o[0] == 0 => sig = o[1..].to_vec(),
                _ => return,
            }
        }
        _ => sig = d.rest().to_vec(),
    }
    let a = same(p, "verify_internal", W::new().bytes(&vk).var(&ctx).var(&msg).var(&sig));
    let b = same(p, "api_verify", W::new().var(&vk).var(&ctx).var(&msg).var(&sig));
    assert_eq!(a, b);
    if sig.len() == pp.sig_bytes && sig == s.sig && vk == g.keys[s.key].vk && ctx == s.ctx && msg == s.msg {
        assert_eq!(a, [0]);
    }
});
