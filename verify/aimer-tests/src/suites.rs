//! Test groups: (file name, function, cases) of T2 to T5. T1 is in [`crate::kat`], the groups found
//! by searching with C are in [`crate::search`], the accumulated vector in [`accumulate`].

use crate::catalog::{find, FUNCS};
use crate::codec::W;
use crate::inputs::{gf2, Case, Gen};
use crate::kat;
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{sha256, Param, PROOF_FIELDS};
use std::path::Path;

pub struct Group {
    pub id: String,
    pub func: &'static str,
    pub cases: Vec<Case>,
}

pub const SUITES: [&str; 4] = ["T2", "T3", "T4", "T5"];

pub fn group(id: &str, func: &str, cases: Vec<Case>) -> Group {
    let mut seen = std::collections::HashSet::new();
    assert!(cases.iter().all(|c| seen.insert(c.0.as_str())), "duplicate label in {id}");
    Group { id: id.into(), func: find(func).name, cases }
}

pub fn groups(suite: &str, g: &Gen, baseline: &Path) -> Vec<Group> {
    let label = |f: &str| format!("{suite}/{}/{f}", g.param.name());
    let funcs = || FUNCS.iter().filter(|f| f.applies(g.param));
    match suite {
        "T2" => funcs().map(|f| group(f.name, f.name, g.t2(f, &label(f.name)))).collect(),
        "T3" => funcs().map(|f| group(f.name, f.name, g.t3(f, &label(f.name)))).filter(|x| !x.cases.is_empty()).collect(),
        "T4" => malformed(g, &mut Rng::from_label(&label(""))),
        "T5" => exceptional(g, &mut Rng::from_label(&label("")), baseline),
        _ => panic!("unknown suite {suite}"),
    }
}

fn flip(x: &[u8], bit: usize) -> Vec<u8> {
    let mut y = x.to_vec();
    y[bit / 8] ^= 1 << (bit % 8);
    y
}

/// T4: inputs of wrong form
fn malformed(g: &Gen, r: &mut Rng) -> Vec<Group> {
    let p = &g.p;
    let b = p.b;
    let mut out = Vec::new();

    // signing keys: SigningKey::from_bytes recomputes ct (2-conversion-design.md 2.4)
    let mut sks: Vec<(String, Vec<u8>)> = Vec::new();
    for (i, k) in g.keys.iter().enumerate() {
        for (part, at) in [("pt", 0), ("iv", b), ("ct", 2 * b)] {
            sks.push((format!("{i}:{part}-first"), flip(&k.sk, 8 * at)));
            sks.push((format!("{i}:{part}-last"), flip(&k.sk, 8 * (at + b) - 1)));
        }
        sks.push((format!("{i}:any"), flip(&k.sk, r.below(8 * p.sk_bytes as u64) as usize)));
        sks.push((format!("{i}:other-ct"), [&k.sk[..2 * b], &g.keys[(i + 1) % 4].sk[2 * b..]].concat()));
    }
    let k0 = &g.keys[0].sk;
    for n in [0, 1, p.sk_bytes - 1] {
        sks.push((format!("len{n}"), k0[..n].to_vec()));
    }
    sks.push((format!("len{}", p.sk_bytes + 1), [&k0[..], &[0]].concat()));
    sks.push(("verifying-key".into(), g.keys[0].pk.clone()));
    let var = |v: &[(String, Vec<u8>)], f: &dyn Fn(&[u8]) -> W| -> Vec<Case> { v.iter().map(|(l, x)| (l.clone(), f(x).done())).collect() };
    out.push(group("sk_from_bytes-bad", "sk_from_bytes", var(&sks, &|x| W::new().var(x))));
    let few: Vec<_> = sks.iter().filter(|x| x.0.starts_with("0:") || x.0.starts_with("len") || x.0 == "verifying-key").cloned().collect();
    out.push(group("api_sign_det-bad-sk", "api_sign_det", var(&few, &|x| W::new().var(x).var(b"c").var(b"message"))));
    out.push(group("api_sign_rng-bad-sk", "api_sign_rng", var(&few, &|x| W::new().var(x).var(&[7; 64][..b]).var(b"c").var(b"message"))));

    // verifying keys: any 2λ/8 bytes are a key, only the length is checked
    let pk0 = &g.keys[0].pk;
    let mut vks: Vec<(String, Vec<u8>)> = [0, 1, p.vk_bytes - 1].iter().map(|&n| (format!("len{n}"), pk0[..n].to_vec())).collect();
    vks.push((format!("len{}", p.vk_bytes + 1), [&pk0[..], &[0]].concat()));
    vks.push(("signing-key".into(), k0.clone()));
    let mut flipped: Vec<(String, Vec<u8>)> = Vec::new();
    for (part, at) in [("iv", 0), ("ct", b)] {
        flipped.push((format!("{part}-first"), flip(pk0, 8 * at)));
        flipped.push((format!("{part}-last"), flip(pk0, 8 * (at + b) - 1)));
    }
    flipped.push(("other-key".into(), g.keys[1].pk.clone()));
    out.push(group("vk_from_bytes-bad", "vk_from_bytes", var(&[vks.clone(), flipped.clone()].concat(), &|x| W::new().var(x))));
    let s0 = &g.sigs[0];
    let vin = |var_pk: bool, pk: &[u8], sig: &[u8]| g.verify_input(var_pk, pk, &s0.ctx, &s0.msg, sig);
    let mut all = vks.clone();
    all.extend(flipped.clone());
    out.push(group("api_verify-bad-vk", "api_verify", all.iter().map(|(l, x)| (l.clone(), vin(true, x, &s0.sig))).collect()));
    out.push(group("verify_internal-bad-vk", "verify_internal", flipped.iter().map(|(l, x)| (l.clone(), vin(false, x, &s0.sig))).collect()));

    // signatures: every byte string of the right length is well formed; a changed bit in each field
    let nsig = if g.param.slow() { 2 } else { 4 };
    let mut sigs: Vec<(usize, String, Vec<u8>)> = Vec::new();
    for (i, s) in g.sigs.iter().enumerate().take(nsig) {
        for (name, at) in [("salt", 0), ("h1", b), ("h2", 3 * b)] {
            sigs.push((i, format!("{i}:{name}"), flip(&s.sig, 8 * at + r.below(8) as usize)));
        }
        for rep in [0, p.t - 1] {
            for (fi, fname) in PROOF_FIELDS.iter().enumerate() {
                let (start, len) = p.proof_field(fi);
                let at = p.proof_at(rep) + start + r.below(len as u64) as usize;
                sigs.push((i, format!("{i}:rep{rep}:{fname}"), flip(&s.sig, 8 * at + r.below(8) as usize)));
            }
        }
        sigs.push((i, format!("{i}:last-bit"), flip(&s.sig, 8 * p.sig_bytes - 1)));
        sigs.push((i, format!("{i}:random"), r.bytes(p.sig_bytes)));
        sigs.push((i, format!("{i}:other-signature"), g.sigs[(i + 1) % 4].sig.clone()));
    }
    for n in [0, 1, p.sig_bytes - 1] {
        sigs.push((0, format!("len{n}"), s0.sig[..n].to_vec()));
    }
    sigs.push((0, "len+1".into(), [&s0.sig[..], &[0]].concat()));
    sigs.push((0, "len*2".into(), [&s0.sig[..], &s0.sig].concat()));
    for (f, var_pk) in [("verify_internal", false), ("api_verify", true)] {
        let c = |(i, l, sig): &(usize, String, Vec<u8>)| {
            let s = &g.sigs[*i];
            (l.clone(), g.verify_input(var_pk, &g.keys[s.key].pk, &s.ctx, &s.msg, sig))
        };
        out.push(group(&format!("{f}-bad-sig"), f, sigs.iter().map(c).collect()));
    }

    // contexts longer than 255 bytes
    let (sk, pk, m) = (&g.keys[0].sk, &g.keys[0].pk, b"message".as_slice());
    let ctxs: Vec<Vec<u8>> = [0, 1, 254, 255, 256, 257, 511, 512, 1000].iter().map(|&n| vec![0x61; n]).collect();
    let by_ctx = |f: &dyn Fn(&[u8]) -> Vec<u8>| -> Vec<Case> { ctxs.iter().map(|c| (format!("ctx{}", c.len()), f(c))).collect() };
    let zero = vec![0u8; b];
    out.push(group("sign_internal-ctx", "sign_internal", by_ctx(&|c| W::new().bytes(sk).bytes(&zero).var(c).var(m).done())));
    out.push(group("mu-ctx", "mu", by_ctx(&|c| W::new().bytes(pk).var(c).var(m).done())));
    out.push(group("api_sign_rng-ctx", "api_sign_rng", by_ctx(&|c| W::new().var(sk).var(&[9; 64][..b]).var(c).var(m).done())));
    out.push(group("api_sign_det-ctx", "api_sign_det", by_ctx(&|c| W::new().var(sk).var(c).var(m).done())));
    let signed = |c: &[u8]| {
        // signed with the first 255 bytes: a verifier that cuts the context would accept
        let short = &c[..c.len().min(255)];
        let sig = g.sign(sk, &zero, short, m);
        (sig, c.to_vec())
    };
    let mut vc: Vec<(String, Vec<u8>, Vec<u8>, Vec<u8>)> = ctxs.iter().map(|c| {
        let (sig, c) = signed(c);
        (format!("ctx{}", c.len()), c, m.to_vec(), sig)
    }).collect();
    // length byte 256 mod 256 = 0: signature for the empty context and message ctx || m
    let c256 = vec![0x61; 256];
    vc.push(("ctx256-as-0".into(), c256.clone(), m.to_vec(), g.sign(sk, &zero, b"", &[&c256[..], m].concat())));
    out.push(group("api_verify-ctx", "api_verify", vc.iter().map(|(l, c, m, s)| (l.clone(), g.verify_input(true, pk, c, m, s))).collect()));
    out.push(group("verify_internal-ctx", "verify_internal", vc.iter().map(|(l, c, m, s)| (l.clone(), g.verify_input(false, pk, c, m, s))).collect()));

    // random number generator that runs out
    let lens = [0, 1, b - 1, b, b + 1, b + b / 2, 2 * b - 1, 2 * b];
    out.push(group("api_generate-rng", "api_generate", lens.iter().map(|&n| (format!("rng{n}"), W::new().var(&r.bytes(n)).done())).collect()));
    let lens = [0, 1, b - 1, b, b + 1];
    out.push(group("api_sign_rng-rng", "api_sign_rng", lens.iter().map(|&n| (format!("rng{n}"), W::new().var(sk).var(&vec![5; n]).var(b"").var(m).done())).collect()));
    out
}

/// A signing key whose S-box input `j` (< ℓ) is zero: pt·A_j = b_j (2-conversion-design.md 7).
/// Returns (pt, iv). The last S-box cannot be reached this way (3-test-design.md section 4, T5).
pub fn zero_input_key(g: &Gen, r: &mut Rng, j: usize) -> (Vec<u8>, Vec<u8>) {
    loop {
        let iv = r.bytes(g.p.b);
        let (ms, vs) = (g.matrices(&iv), g.vectors(&iv));
        if let Some(pt) = gf2::solve(&ms[j], &vs[j], g.p.bits) {
            return (pt, iv);
        }
    }
}

/// T5: special paths that need no search
fn exceptional(g: &Gen, r: &mut Rng, baseline: &Path) -> Vec<Group> {
    let p = &g.p;
    let b = p.b;
    let mut out = Vec::new();
    // deterministic signing of the KAT messages: rho = 0 (no official KAT exists for it)
    let k = kat::load(g.param, &baseline.join("kat")).expect("KAT files");
    out.push(group("api_sign_det-kat", "api_sign_det", k.iter().map(|e| (format!("{}", e.count), W::new().var(&e.sk).var(b"").var(&e.msg).done())).collect()));

    // one flipped bit anywhere in the signature, the message or the context
    let n = if g.param.slow() { 60 } else { 300 };
    let mut flips = Vec::new();
    for i in 0..n {
        let s = &g.sigs[i % g.sigs.len()];
        let bit = r.below(8 * s.sig.len() as u64) as usize;
        flips.push((format!("{i}:sig{bit}"), g.verify_input(false, &g.keys[s.key].pk, &s.ctx, &s.msg, &flip(&s.sig, bit))));
    }
    for (i, s) in g.sigs.iter().enumerate().filter(|x| !x.1.msg.is_empty() && !x.1.ctx.is_empty()) {
        let (mut m, mut c) = (s.msg.clone(), s.ctx.clone());
        *m.last_mut().unwrap() ^= 0x80;
        c[0] ^= 1;
        flips.push((format!("{i}:msg"), g.verify_input(false, &g.keys[s.key].pk, &s.ctx, &m, &s.sig)));
        flips.push((format!("{i}:ctx"), g.verify_input(false, &g.keys[s.key].pk, &c, &s.msg, &s.sig)));
    }
    out.push(group("verify_internal-bitflip", "verify_internal", flips));

    // context and message lengths around the hash block borders
    let (cs, ms): (&[usize], Vec<usize>) = if g.param.slow() {
        (&[0, 255], vec![0, p.rate(), 5000])
    } else {
        (&[0, 1, 135, 136, 255], vec![0, 1, p.rate() - 1, p.rate(), p.rate() + 1, 2 * p.rate(), 5000])
    };
    let mut lens = Vec::new();
    for &c in cs {
        for &m in &ms {
            lens.push((format!("ctx{c},msg{m}"), W::new().bytes(&g.keys[1].sk).bytes(&vec![1; b]).var(&vec![2; c]).var(&vec![3; m]).done()));
        }
    }
    out.push(group("sign_internal-lengths", "sign_internal", lens));

    // the message in parts gives the same signature as in one piece (Multipart traits)
    let msg: Vec<u8> = (0..400).map(|i| i as u8).collect();
    let rt = p.rate();
    let mut splits: Vec<(String, Vec<Vec<u8>>)> = vec![
        ("whole".into(), vec![msg.clone()]),
        ("empty+whole".into(), vec![vec![], msg.clone()]),
        ("whole+empty".into(), vec![msg.clone(), vec![]]),
        ("no-parts-empty-msg".into(), vec![]),
        ("empty-part".into(), vec![vec![]]),
        ("bytes".into(), msg[..40].iter().map(|&x| vec![x]).chain([msg[40..].to_vec()]).collect()),
        ("many-empty".into(), [vec![vec![]; 5], vec![msg.clone()], vec![vec![]; 5]].concat()),
    ];
    for at in [1, rt - 1, rt, rt + 1, 2 * rt - 7] {
        splits.push((format!("at{at}"), vec![msg[..at].to_vec(), msg[at..].to_vec()]));
    }
    let sk = &g.keys[2].sk;
    let parts_in = |ps: &[Vec<u8>]| -> W {
        let refs: Vec<&[u8]> = ps.iter().map(|x| x.as_slice()).collect();
        W::new().var(sk).var(b"ctx").parts(&refs)
    };
    out.push(group("api_sign_parts-split", "api_sign_parts", splits.iter().map(|(l, ps)| (l.clone(), parts_in(ps).done())).collect()));
    let sig = g.sign(sk, &vec![0; b], b"ctx", &msg);
    let pk = &g.keys[2].pk;
    let verify_parts = |ps: &[Vec<u8>], s: &[u8]| {
        let refs: Vec<&[u8]> = ps.iter().map(|x| x.as_slice()).collect();
        W::new().var(pk).var(b"ctx").parts(&refs).var(s).done()
    };
    let mut vp: Vec<Case> = splits.iter().filter(|x| x.1.concat() == msg).map(|(l, ps)| (l.clone(), verify_parts(ps, &sig))).collect();
    vp.push(("at1-flipped".into(), verify_parts(&[msg[..1].to_vec(), flip(&msg[1..], 0)], &sig)));
    vp.push(("missing-byte".into(), verify_parts(&[msg[..1].to_vec(), msg[2..].to_vec()], &sig)));
    out.push(group("api_verify_parts-split", "api_verify_parts", vp));

    // keys with a zero S-box input (AIMER-COMMENT-003): every input S-box j < ℓ
    let mut zk: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    for j in 0..p.l {
        for k in 0..2 {
            let (pt, iv) = zero_input_key(g, r, j);
            zk.push((format!("j{j}:{k}"), pt, iv));
        }
    }
    let mut kp: Vec<Case> = zk.iter().map(|(l, pt, iv)| (l.clone(), W::new().bytes(pt).bytes(iv).done())).collect();
    // the neighbours (one bit of pt changed) are ordinary keys
    kp.extend(zk.iter().map(|(l, pt, iv)| (format!("{l}:neighbour"), W::new().bytes(&flip(pt, 0)).bytes(iv).done())));
    out.push(group("keypair_internal-zero", "keypair_internal", kp));
    let zsk: Vec<(String, Vec<u8>)> = zk.iter().flat_map(|(l, pt, iv)| [(format!("{l}:ct=0"), [&pt[..], iv, &vec![0; b]].concat()), (format!("{l}:ct=rand"), [&pt[..], iv, &r.bytes(b)].concat())]).collect();
    out.push(group("sk_from_bytes-zero", "sk_from_bytes", zsk.iter().map(|(l, x)| (l.clone(), W::new().var(x).done())).collect()));
    out.push(group("api_sign_det-zero-key", "api_sign_det", zsk.iter().take(2).map(|(l, x)| (l.clone(), W::new().var(x).var(b"").var(b"m").done())).collect()));
    // sign_internal does not check its key: the result is still defined (inverse of 0 is 0)
    out.push(group("sign_internal-zero-key", "sign_internal", zsk.iter().take(2).map(|(l, x)| (l.clone(), W::new().bytes(x).bytes(&vec![0; b]).var(b"").var(b"m").done())).collect()));
    out.push(group("sbox_values-zero", "sbox_values", zsk.iter().map(|(l, x)| (l.clone(), x.clone())).collect()));
    // key generation draws again after a zero S-box input
    let good = [r.bytes(b), r.bytes(b)].concat();
    let z0 = [&zk[0].1[..], &zk[0].2].concat();
    let zl = [&zk[zk.len() - 1].1[..], &zk[zk.len() - 1].2].concat();
    let retry: Vec<(String, Vec<u8>)> = vec![
        ("zero,good".into(), [&z0[..], &good].concat()),
        ("zero,zero,good".into(), [&z0[..], &zl, &good].concat()),
        ("zero,then-empty".into(), z0.clone()),
        ("zero,pt-only".into(), [&z0[..], &good[..b]].concat()),
        ("good,zero".into(), [&good[..], &z0].concat()),
    ];
    out.push(group("api_generate-retry", "api_generate", retry.iter().map(|(l, x)| (l.clone(), W::new().var(x).done())).collect()));
    out
}

pub const ACC_LANES: usize = 4;
pub const ACC_CHECKPOINTS: [usize; 2] = [10, 100];

/// Accumulated vector: a chain of key generation, signing and verification, each step seeded by the
/// hash of everything before it. Independent lanes run in parallel.
pub fn accumulate(t: &dyn Target, p: Param, lane: usize, checkpoints: &[usize]) -> Result<Vec<(usize, [u8; 32])>, String> {
    let call = |f: &str, i: Vec<u8>| call_guarded(t, p, f, &i).map_err(|e| format!("{f}: {e:?}"));
    let pp = p.params();
    let mut h = sha256(format!("ACC/{}/{lane}", p.name()).as_bytes());
    let mut out = Vec::new();
    for i in 1..=checkpoints.iter().copied().max().unwrap_or(0) {
        let mut r = Rng::from_seed(u64::from_le_bytes(h[..8].try_into().unwrap()));
        let (cl, ml) = (r.below(256) as usize, r.below(500) as usize);
        let (pt, iv, rnd, ctx, msg) = (r.bytes(pp.b), r.bytes(pp.b), r.bytes(pp.b), r.bytes(cl), r.bytes(ml));
        let key = call("keypair_internal", W::new().bytes(&pt).bytes(&iv).done())?;
        let sk = [&pt[..], &iv, key.get(1..).unwrap_or(&[])].concat();
        let sig = if key[0] == 0 { call("sign_internal", W::new().bytes(&sk).bytes(&rnd).var(&ctx).var(&msg).done())? } else { vec![1] };
        let ok = if key[0] == 0 { call("verify_internal", W::new().bytes(&sk[pp.b..]).var(&ctx).var(&msg).var(&sig[1..]).done())? } else { vec![1] };
        h = sha256(&[&h[..], &key, &sig, &ok].concat());
        if checkpoints.contains(&i) {
            out.push((i, h));
        }
    }
    Ok(out)
}
