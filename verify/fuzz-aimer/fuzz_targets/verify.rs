//! Verification of attacker-controlled data. Input: set 1 B || sel 1 B || signature 1 B || ...
//! - signature: a real one with changed bytes anywhere, with changed bytes in one part (head,
//!   or the sibling seeds, hidden commitment, delta or hidden alpha of one repetition), cut or
//!   made longer, or raw bytes of any length
//! - verification key, context, message: right or changed
//! - `verify_internal`, `api_verify` and `api_verify_parts` give the C result and agree
#![no_main]
use aimer_tests::codec::W;
use aimer_tests::fuzzing::{pool, same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let (g, pp) = (pool(p), p.params());
    let s = &g.sigs[d.u8() as usize % g.sigs.len()];
    let (mut vk, mut ctx, mut msg, mut sig) = (g.keys[s.key].pk.clone(), s.ctx.clone(), s.msg.clone(), s.sig.clone());
    match sel >> 2 & 3 {
        1 => d.edit(&mut vk),
        2 => {
            let n = d.u8() as usize;
            ctx = d.take(n);
        }
        3 => msg = d.take(sel as usize),
        _ => {}
    }
    let b = pp.b;
    let (head, proof) = (5 * b, (pp.logn + 2 + (pp.l + 2) + (pp.l + 1)) * b);
    match sel & 3 {
        0 => d.edit(&mut sig),
        1 => {
            let part = d.u8() % 5;
            let (start, len) = if part == 0 {
                (0, head)
            } else {
                let at = head + d.u8() as usize % pp.t * proof;
                let parts = [(0, pp.logn * b), (pp.logn * b, 2 * b), ((pp.logn + 2) * b, (pp.l + 2) * b), ((pp.l + pp.logn + 4) * b, (pp.l + 1) * b)];
                let (o, n) = parts[part as usize - 1];
                (at + o, n)
            };
            d.edit_in(&mut sig, start, len);
        }
        2 => {
            let n = d.u16();
            if n & 1 == 0 {
                sig.truncate(n / 2 % sig.len());
            } else {
                sig.extend(d.take(n / 2 % 64 + 1));
            }
        }
        _ => sig = d.rest().to_vec(),
    }
    let a = same(p, "verify_internal", W::new().bytes(&vk).var(&ctx).var(&msg).var(&sig));
    let c = same(p, "api_verify", W::new().var(&vk).var(&ctx).var(&msg).var(&sig));
    assert_eq!(a, c);
    let mid = msg.len() / 2;
    let e = same(p, "api_verify_parts", W::new().var(&vk).var(&ctx).parts(&[&msg[..mid], &[], &msg[mid..]]).var(&sig));
    assert_eq!(a, e);
    let intact = sig == s.sig && vk == g.keys[s.key].pk && ctx == s.ctx && msg == s.msg;
    assert_eq!(a == [0], intact, "accepted a changed signature, or rejected the original");
});
