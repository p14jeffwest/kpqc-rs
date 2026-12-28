//! Test groups: (file name, function, cases) of T2 to T5. T1 is in [`crate::kat`], the groups found
//! by searching with C are in [`crate::search`], the accumulated vector in [`accumulate`].

use crate::catalog::{find, FUNCS};
use crate::codec::W;
use crate::inputs::{Case, Gen, HASH_LENS, SIG_BREAKS, SK_BREAKS, VK_BREAKS};
use crate::kat;
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{sha256, Param, N};
use std::path::Path;

pub struct Group {
    pub id: String,
    pub func: &'static str,
    pub cases: Vec<Case>,
}

pub const SUITES: [&str; 4] = ["T2", "T3", "T4", "T5"];

fn group(id: &str, func: &str, cases: Vec<Case>) -> Group {
    let mut seen = std::collections::HashSet::new();
    assert!(cases.iter().all(|c| seen.insert(c.0.as_str())), "duplicate label in {id}");
    Group { id: id.into(), func: find(func).name, cases }
}

pub fn groups(suite: &str, g: &Gen, baseline: &Path) -> Vec<Group> {
    let label = |f: &str| format!("{suite}/{}/{f}", g.param.name());
    let funcs = || FUNCS.iter().filter(|f| f.applies(g.param));
    match suite {
        "T2" => funcs().map(|f| group(f.name, f.name, g.t2(f, &label(f.name)))).collect(),
        "T3" => funcs()
            .map(|f| group(f.name, f.name, g.t3(f, &label(f.name))))
            .filter(|x| !x.cases.is_empty())
            .collect(),
        "T4" => malformed(g, &mut Rng::from_label(&label(""))),
        "T5" => exceptional(g, &mut Rng::from_label(&label("")), baseline),
        _ => panic!("unknown suite {suite}"),
    }
}

/// T4: inputs of wrong form
fn malformed(g: &Gen, r: &mut Rng) -> Vec<Group> {
    let p = &g.p;
    let mut out = Vec::new();
    // expanded signing keys: import rules of 2-conversion-design.md 2.2
    let sks: Vec<(String, Vec<u8>)> = (0..SK_BREAKS * 8)
        .map(|i| {
            let (n, sk) = g.bad_sk(r, i % SK_BREAKS);
            (format!("{i}:{n}"), sk)
        })
        .collect();
    let map = |v: &[(String, Vec<u8>)], f: &dyn Fn(&[u8]) -> W| -> Vec<Case> { v.iter().map(|(l, x)| (l.clone(), f(x).done())).collect() };
    out.push(group("sk_from_expanded-bad", "sk_from_expanded", map(&sks, &|x| W::new().var(x))));
    let fit: Vec<_> = sks.iter().filter(|x| x.1.len() == p.sk_bytes).cloned().collect();
    out.push(group("unpack_sk-bad", "unpack_sk", map(&fit, &|x| W::new().bytes(x))));
    let few: Vec<_> = sks[..2 * SK_BREAKS].to_vec();
    out.push(group("api_sign_rng-bad-sk", "api_sign_rng", map(&few, &|x| W::new().var(x).var(&[7; 32]).var(b"c").var(b"message"))));
    out.push(group("api_sign_det-bad-sk", "api_sign_det", map(&few, &|x| W::new().var(x).var(b"c").var(b"message"))));

    // verification keys
    let good = g.keys[0].vk.clone();
    let mut vks: Vec<(String, Vec<u8>)> = (0..VK_BREAKS * 6)
        .map(|i| {
            let (n, vk) = g.bad_vk(r, i % VK_BREAKS);
            (format!("{i}:{n}"), vk)
        })
        .collect();
    for n in [0, 1, 31, 32, p.vk_bytes - 1] {
        vks.push((format!("len{n}"), good[..n].to_vec()));
    }
    vks.push((format!("len{}", p.vk_bytes + 1), [&good[..], &[0]].concat()));
    vks.push(("signing-key".into(), g.keys[0].sk.clone()));
    out.push(group("vk_from_bytes-bad", "vk_from_bytes", map(&vks, &|x| W::new().var(x))));
    let s = &g.sigs[0];
    out.push(group("api_verify-bad-vk", "api_verify", map(&vks, &|x| W(g.signed("api_verify", x, &s.ctx, &s.msg, &s.sig)))));
    // the internal function gets keys of the right length only; it checks the range itself
    let fit: Vec<_> = vks.iter().filter(|x| x.1.len() == p.vk_bytes).cloned().collect();
    out.push(group("verify_internal-bad-vk", "verify_internal", map(&fit, &|x| W(g.signed("verify_internal", x, &s.ctx, &s.msg, &s.sig)))));

    // signatures: the rules of specification section 5.4 and wrong lengths
    let mut sigs: Vec<(usize, String, Vec<u8>)> = Vec::new();
    for (i, s) in g.sigs.iter().enumerate() {
        for how in 0..SIG_BREAKS {
            let (n, b) = g.bad_sig(r, &s.sig, how);
            sigs.push((i, format!("{i}:{n}"), b));
        }
        // the border between the two codes moved by one byte, the total size unchanged
        let at = 32 + N * p.l;
        for d in [1u8, 255] {
            let mut b = s.sig.clone();
            b[at] = b[at].wrapping_add(d);
            b[at + 1] = b[at + 1].wrapping_sub(d);
            sigs.push((i, format!("{i}:border{d}"), b));
        }
    }
    out.push(group("unpack_sig-bad", "unpack_sig", sigs.iter().map(|(_, l, b)| (l.clone(), b.clone())).collect()));
    for n in [0, 1, 32, p.sig_bytes - 1] {
        sigs.push((0, format!("len{n}"), g.sigs[0].sig[..n].to_vec()));
    }
    sigs.push((0, "len+1".into(), [&g.sigs[0].sig[..], &[0]].concat()));
    sigs.push((0, "len*2".into(), [&g.sigs[0].sig[..], &g.sigs[0].sig].concat()));
    for f in ["verify_internal", "api_verify"] {
        let c = |(i, l, b): &(usize, String, Vec<u8>)| {
            let s = &g.sigs[*i];
            (l.clone(), g.signed(f, &g.keys[s.key].vk, &s.ctx, &s.msg, b))
        };
        out.push(group(&format!("{f}-bad-sig"), f, sigs.iter().map(c).collect()));
    }

    // the two codes: every truncation, extension, and each byte of the initial state
    for (dec, enc, h) in [("decode_h", "encode_h", true), ("decode_hb_z1", "encode_hb_z1", false)] {
        let n = if h { p.k } else { p.l } * N;
        let v: Vec<i32> = (0..n).map(|_| (r.below(3) as i32 - 1).rem_euclid(if h { p.w1_max() } else { i32::MAX })).collect();
        let v: Vec<i32> = if h { v } else { v.iter().map(|&x| if x > 1 { -1 } else { x }).collect() };
        let b = g.build(enc, &W::new().i32s(&v).done())[1..].to_vec();
        assert!(b.len() > 8);
        let mut cases: Vec<Case> = (0..=b.len()).map(|k| (format!("len{k}"), W::new().var(&b[..k]).done())).collect();
        for k in 1..=4 {
            cases.push((format!("+{k}"), W::new().var(&[&b[..], &vec![0; k]].concat()).done()));
        }
        for at in 0..4 {
            for x in 0..=255u8 {
                let mut c = b.clone();
                c[at] = x;
                cases.push((format!("state{at}={x:02x}"), W::new().var(&c).done()));
            }
        }
        out.push(group(&format!("{dec}-bad"), dec, cases));
    }

    // context longer than 255 bytes, failing random number generator
    let (sk, m) = (&g.keys[0].sk, b"message");
    let ctxs: Vec<Vec<u8>> = [0, 1, 254, 255, 256, 257, 511, 512, 1000].iter().map(|&n| vec![0x61; n]).collect();
    let by_ctx = |f: &dyn Fn(&[u8]) -> Vec<u8>| -> Vec<Case> { ctxs.iter().map(|c| (format!("ctx{}", c.len()), f(c))).collect() };
    out.push(group("api_sign_rng-ctx", "api_sign_rng", by_ctx(&|c| W::new().var(sk).var(&[9; 32]).var(c).var(m).done())));
    out.push(group("api_sign_det-ctx", "api_sign_det", by_ctx(&|c| W::new().var(sk).var(c).var(m).done())));
    let mut v = by_ctx(&|c| {
        // signed with the first 255 bytes: a verifier that cuts or wraps the length would accept
        let short = &c[..c.len().min(255)];
        let s = g.build("sign_internal", &W::new().bytes(sk).bytes(&[0; 32]).var(short).var(m).done());
        g.signed("api_verify", &g.keys[0].vk, c, m, &s[1..])
    });
    v.push(("ctx256-as-0".into(), {
        // length byte 256 mod 256 = 0: signature for empty context and message ctx || m
        let c = vec![0x61; 256];
        let s = g.build("sign_internal", &W::new().bytes(sk).bytes(&[0; 32]).var(b"").var(&[&c[..], m].concat()).done());
        g.signed("api_verify", &g.keys[0].vk, &c, m, &s[1..])
    }));
    out.push(group("api_verify-ctx", "api_verify", v));
    let lens = [0usize, 1, 31, 32, 33];
    out.push(group("api_generate-rng", "api_generate", lens.iter().map(|&n| (format!("rng{n}"), W::new().var(&vec![5; n]).done())).collect()));
    out.push(group("api_sign_rng-rng", "api_sign_rng", lens.iter().map(|&n| (format!("rng{n}"), W::new().var(sk).var(&vec![5; n]).var(b"").var(m).done())).collect()));
    out
}

/// T5: special paths that need no search
fn exceptional(g: &Gen, r: &mut Rng, baseline: &Path) -> Vec<Group> {
    let mut out = Vec::new();
    // deterministic signing of the KAT messages: rnd = 0^32 (BUG-HAETAE-001)
    let (rsp, ki) = kat::load(g.param, &baseline.join("kat")).expect("KAT files");
    out.push(group("api_sign_det-kat", "api_sign_det", rsp.iter().zip(&ki).map(|(e, i)| (format!("{}", e.count), W::new().var(&e.sk).var(&i.ctx).var(&e.msg).done())).collect()));
    // one flipped bit anywhere in the signature, the message or the context
    let mut flips = Vec::new();
    for i in 0..600 {
        let s = &g.sigs[i % g.sigs.len()];
        let mut sig = s.sig.clone();
        let bit = r.below(8 * sig.len() as u64) as usize;
        sig[bit / 8] ^= 1 << (bit % 8);
        flips.push((format!("{i}:sig{bit}"), g.signed("verify_internal", &g.keys[s.key].vk, &s.ctx, &s.msg, &sig)));
    }
    for (i, s) in g.sigs.iter().enumerate().filter(|x| !x.1.msg.is_empty() && !x.1.ctx.is_empty()) {
        let (mut m, mut c) = (s.msg.clone(), s.ctx.clone());
        *m.last_mut().unwrap() ^= 0x80;
        c[0] ^= 1;
        flips.push((format!("{i}:msg"), g.signed("verify_internal", &g.keys[s.key].vk, &s.ctx, &m, &s.sig)));
        flips.push((format!("{i}:ctx"), g.signed("verify_internal", &g.keys[s.key].vk, &c, &s.msg, &s.sig)));
    }
    out.push(group("verify_internal-bitflip", "verify_internal", flips));
    // message and context lengths around the SHAKE256 block limits (mu absorbs vk || pre || m)
    let mut lens = Vec::new();
    for c in [0usize, 1, 134, 135, 136, 255] {
        for m in HASH_LENS.iter().copied().chain([5000]) {
            lens.push((format!("ctx{c},msg{m}"), W::new().bytes(&g.keys[1].sk).bytes(&[1; 32]).var(&vec![2; c]).var(&vec![3; m]).done()));
        }
    }
    out.push(group("sign_internal-lengths", "sign_internal", lens));
    out.push(group("sk_singular_value-ties", "sk_singular_value", sv_ties(g)));
    out
}

/// Singular value: flat and tied spectra, saturation (BUG-HAETAE-003 d)
pub fn sv_ties(g: &Gen) -> Vec<Case> {
    let (n0, n1) = (N * g.p.m, N * g.p.k);
    let mut sv = Vec::new();
    for v in [0, 1, -1, 2, 5, 11, 12, 16, 32, 64, -64] {
        for (name, step) in [("one", n0 + n1), ("constant", N), ("all", 1), ("half", 2), ("sixteenth", 16)] {
            let c: Vec<i32> = (0..n0 + n1).map(|i| if i % step == 0 { v } else { 0 }).collect();
            sv.push((format!("{name}={v}"), W::new().i32s(&c).done()));
        }
    }
    sv
}

/// Encoded size limits: vectors whose code has exactly the smallest and largest size that the size
/// bytes can express, one byte less and more, and signatures that fill or exceed the total size.
pub fn size_limits(g: &Gen) -> Vec<Case> {
    let p = &g.p;
    let total = p.sig_bytes - 32 - N * p.l - 2;
    let sized = |h: bool, want: usize| -> Option<Vec<i32>> {
        let n = if h { p.k } else { p.l } * N;
        (1..=(if h { p.m_h } else { p.m_hb }) / 2).find_map(|v| {
            // the size grows with the number c of coefficients that have the rarer value v
            let size = |c: usize| {
                let x: Vec<i32> = (0..n).map(|i| if i < c { v } else { 0 }).collect();
                (g.build(if h { "encode_h" } else { "encode_hb_z1" }, &W::new().i32s(&x).done()).len() - 1, x)
            };
            if size(0).0 > want {
                return None;
            }
            let (mut lo, mut hi) = (0, n);
            while lo < hi {
                let m = (lo + hi) / 2;
                let s = size(m).0;
                if s >= want || s == 0 { hi = m } else { lo = m + 1 }
            }
            (lo.saturating_sub(40)..=(lo + 40).min(n)).map(size).find(|x| x.0 == want).map(|x| x.1)
        })
    };
    // the smallest code of each kind (all coefficients 0)
    let least = |h: bool| {
        let n = if h { p.k } else { p.l } * N;
        g.build(if h { "encode_h" } else { "encode_hb_z1" }, &W::new().i32s(&vec![0; n]).done()).len() - 1
    };
    let (lhb, lh) = (least(false), least(true));
    println!("  {} smallest codes: hb(z1) {lhb} (base {}), h {lh} (base {}); room for both {total}", g.param.name(), p.base_hb, p.base_h);
    let mut want = vec![("smallest".to_string(), lhb, lh)];
    for d in [-1i64, 0, 255, 256] {
        want.push((format!("hb=base{d:+}"), (p.base_hb as i64 + d) as usize, lh.max(p.base_h)));
        want.push((format!("h=base{d:+}"), lhb.max(p.base_hb), (p.base_h as i64 + d) as usize));
    }
    for d in [-1i64, 0, 1] {
        let h = p.base_h.max(lh) + 20;
        want.push((format!("total{d:+}"), (total as i64 + d) as usize - h, h));
    }
    let mut out = Vec::new();
    for (l, hb, h) in want {
        let (Some(a), Some(b)) = (sized(false, hb), sized(true, h)) else {
            println!("  {} pack_sig sizes {l}: out of reach (no input has a code of this size)", g.param.name());
            continue;
        };
        out.push((l, W::new().i32s(&[0; N]).i32s(&vec![0; N * p.l]).i32s(&a).i32s(&b).done()));
    }
    out
}

pub const ACC_LANES: usize = 8;
pub const ACC_CHECKPOINTS: [usize; 2] = [100, 1000];

/// Accumulated vector: a chain of key generation, signing and verification, each step seeded by the
/// hash of everything before it. Independent lanes run in parallel.
pub fn accumulate(t: &dyn Target, p: Param, lane: usize, checkpoints: &[usize]) -> Result<Vec<(usize, [u8; 32])>, String> {
    let call = |f: &str, i: Vec<u8>| call_guarded(t, p, f, &i).map_err(|e| format!("{f}: {e:?}"));
    let mut h = sha256(format!("ACC/{}/{lane}", p.name()).as_bytes());
    let mut out = Vec::new();
    for i in 1..=checkpoints.iter().copied().max().unwrap_or(0) {
        let mut r = Rng::from_seed(u64::from_le_bytes(h[..8].try_into().unwrap()));
        let (cl, ml) = (r.below(256) as usize, r.below(500) as usize);
        let (rnd, ctx, msg) = (r.bytes(32), r.bytes(cl), r.bytes(ml));
        let key = call("keypair_internal", h.to_vec())?;
        let (vk, sk) = key.split_at(p.params().vk_bytes);
        let sig = call("sign_internal", W::new().bytes(sk).bytes(&rnd).var(&ctx).var(&msg).done())?;
        let ok = call("verify_internal", W::new().bytes(vk).var(&ctx).var(&msg).var(&sig[1..]).done())?;
        h = sha256(&[&h[..], &key, &sig, &ok].concat());
        if checkpoints.contains(&i) {
            out.push((i, h));
        }
    }
    Ok(out)
}
