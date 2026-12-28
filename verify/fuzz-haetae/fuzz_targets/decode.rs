//! Decoders on arbitrary bytes, with round trips. Input: mode 1 B || sel 1 B || bytes
#![no_main]
use haetae_tests::codec::W;
use haetae_tests::fuzzing::{pool, same, Data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, sel) = (d.param(), d.u8());
    let (g, pp) = (pool(p), p.params());
    let raw = sel & 16 != 0;
    match sel % 6 {
        // a code that decodes is the one that the encoder makes
        n @ (0 | 1) => {
            let (dec, enc, base, at) = if n == 0 { ("decode_h", "encode_h", pp.base_h, 1) } else { ("decode_hb_z1", "encode_hb_z1", pp.base_hb, 0) };
            let mut b = d.0.to_vec();
            if !raw {
                let s = &g.sigs[sel as usize / 32].sig;
                let lens = 32 + 256 * pp.l;
                let len = |i: usize| s[lens + i] as usize + if i == 0 { pp.base_hb } else { pp.base_h };
                let start = lens + 2 + if at == 1 { len(0) } else { 0 };
                b = s[start..start + s[lens + at] as usize + base].to_vec();
                d.edit(&mut b);
            }
            let o = same(p, dec, W::new().var(&b));
            if o[0] == 0 {
                assert_eq!(same(p, enc, W::new().bytes(&o[1..])), [&[0], &b[..]].concat(), "not canonical");
            }
        }
        2 => {
            let mut s = g.sigs[d.u8() as usize % g.sigs.len()].sig.clone();
            if raw { s = d.take(pp.sig_bytes) } else { d.edit(&mut s) }
            let o = same(p, "unpack_sig", W::new().bytes(&s));
            if o[0] == 0 {
                assert_eq!(same(p, "pack_sig", W::new().bytes(&o[1..])), [&[0], &s[..]].concat(), "not canonical");
            }
        }
        3 => {
            let mut k = g.keys[sel as usize / 64].vk.clone();
            if raw { k = d.rest().to_vec() } else { d.edit(&mut k) }
            let o = same(p, "vk_from_bytes", W::new().var(&k));
            if k.len() == pp.vk_bytes {
                assert_eq!(same(p, "unpack_vk", W::new().bytes(&k))[0], o[0]);
            }
        }
        4 => {
            let mut k = g.keys[sel as usize / 64].sk.clone();
            if raw { k = d.rest().to_vec() } else { d.edit(&mut k) }
            let o = same(p, "sk_from_expanded", W::new().var(&k));
            // only K can change unnoticed
            let n = pp.sk_bytes - 32;
            if !raw {
                assert_eq!(o[0] == 0, k[..n] == g.keys[sel as usize / 64].sk[..n]);
            }
        }
        _ => {
            let k = d.take(pp.sk_bytes);
            same(p, "unpack_sk", W::new().bytes(&k));
        }
    }
});
