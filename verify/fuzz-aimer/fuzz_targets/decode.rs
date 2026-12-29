//! Key import and the seed tree. Input: set 1 B || sel 1 B || bytes
//! - sel % 4 = 0: `sk_from_bytes` of a pool key with changed bytes: accepted only if unchanged
//! - 1: `sk_from_bytes` and `vk_from_bytes` of raw bytes of any length
//! - 2: `vk_from_bytes` of a pool key with changed bytes: any bytes of the right length are a key
//! - 3: `open_path` then `reconstruct_leaves` with fuzzed salt, repetition, root and hidden
//!   index: the leaves are those of `expand_leaves`, except the hidden one, which is zero
#![no_main]
use aimer_tests::codec::W;
use aimer_tests::fuzzing::{differential, pool, same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let (g, pp) = (pool(p), p.params());
    let key = &g.keys[sel as usize / 64];
    match sel % 4 {
        0 => {
            let mut k = key.sk.clone();
            d.edit(&mut k);
            let o = same(p, "sk_from_bytes", W::new().var(&k));
            assert_eq!(o[0] == 0, k == key.sk);
        }
        1 => {
            let k = d.rest();
            let o = same(p, "sk_from_bytes", W::new().var(k));
            assert!(o[0] != 0 || k.len() == pp.sk_bytes);
            let o = same(p, "vk_from_bytes", W::new().var(k));
            assert_eq!(o[0] == 0, k.len() == pp.vk_bytes);
        }
        2 => {
            let mut k = key.pk.clone();
            d.edit(&mut k);
            assert_eq!(same(p, "vk_from_bytes", W::new().var(&k)), [&[0], &k[..]].concat());
        }
        _ => {
            let b = pp.b;
            let (salt, rep, root, index) = (d.take(b), d.u8() as usize % pp.t, d.take(b), d.u8() as usize % pp.n);
            let open = same(p, "open_path", W::new().bytes(&salt).u8(rep as u8).bytes(&root).u8(index as u8));
            let mut path = open[..pp.logn * b].to_vec();
            let all = same(p, "expand_leaves", W::new().bytes(&salt).u8(rep as u8).bytes(&root));
            assert_eq!(&open[pp.logn * b..], &all[index * b..(index + 1) * b]);
            let back = same(p, "reconstruct_leaves", W::new().bytes(&salt).u8(rep as u8).bytes(&path).u8(index as u8));
            for i in 0..pp.n {
                let want = if i == index { vec![0; b] } else { all[i * b..(i + 1) * b].to_vec() };
                assert_eq!(back[i * b..(i + 1) * b], want, "leaf {i}");
            }
            // a changed path changes the leaves outside the hidden one's subtrees only
            d.edit(&mut path);
            differential(p, "reconstruct_leaves", &W::new().bytes(&salt).u8(rep as u8).bytes(&path).u8(index as u8).done());
        }
    }
});
