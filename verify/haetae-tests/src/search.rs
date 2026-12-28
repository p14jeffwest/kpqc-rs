//! Inputs that must be searched for with the C code: rare paths and exact boundaries.
//!
//! Only `gen` runs this. The results are stored in full (`baseline/haetae/T5S/<mode>/`), so a check
//! needs no search. The C helpers `x_*` of the shim only find and label inputs; the expected
//! outputs come from the original functions like all others.

use crate::codec::{i32s, i64s, W};
use crate::inputs::{Case, Gen};
use crate::rng::Rng;
use crate::suites::{self, size_limits, Group};
use crate::target_c::c;
use crate::{par_map, threads, Param, N};
use std::collections::BTreeMap;

/// Runs `f` over chunk numbers in parallel rounds until `done` says so or `budget` chunks are used.
/// Whole rounds of a fixed size are merged in order, so the result does not depend on the threads.
fn rounds<T: Send>(budget: usize, f: impl Fn(usize) -> T + Sync, mut done: impl FnMut(T) -> bool) -> usize {
    const ROUND: usize = 32;
    let _ = threads();
    for r in 0..budget.div_ceil(ROUND) {
        let ids: Vec<usize> = (r * ROUND..(r + 1) * ROUND).collect();
        let mut stop = false;
        for x in par_map(&ids, |&i| f(i)) {
            stop |= done(x);
        }
        if stop {
            return (r + 1) * ROUND;
        }
    }
    budget
}

/// Cases by reason, at most `max` each
struct Found {
    max: usize,
    /// reasons that do not keep the search going
    optional: Vec<&'static str>,
    m: BTreeMap<String, Vec<Vec<u8>>>,
}
impl Found {
    fn new(max: usize, names: &[&str], optional: Vec<&'static str>) -> Found {
        Found { max, optional, m: names.iter().map(|n| (n.to_string(), vec![])).collect() }
    }
    fn add(&mut self, name: &str, input: &[u8]) {
        let max = self.max;
        let v = self.m.get_mut(name).unwrap();
        if v.len() < max {
            v.push(input.to_vec());
        }
    }
    fn full(&self) -> bool {
        self.m.iter().all(|(k, v)| v.len() >= self.max || self.optional.contains(&k.as_str()))
    }
    fn summary(&self) -> String {
        self.m.iter().map(|(k, v)| format!("{k} {}", v.len())).collect::<Vec<_>>().join(", ")
    }
    fn cases(self, prefix: &str) -> Vec<Case> {
        self.m.into_iter().flat_map(|(k, v)| v.into_iter().enumerate().map(move |(i, x)| (format!("{prefix}{k}:{i}"), x))).collect()
    }
}

pub fn groups(g: &Gen) -> Vec<Group> {
    let mut out = Vec::new();
    let mut push = |id: &str, func: &'static str, cases: Vec<Case>| {
        if !cases.is_empty() {
            out.push(Group { id: id.into(), func, cases })
        }
    };
    let p = g.param;
    if p == Param::M2 {
        push("sample_gauss83-cdt", "sample_gauss83", cdt());
        push("sample_gauss83_limb32-cdt", "sample_gauss83_limb32", cdt());
        push("sample_gauss_sigma76-threshold", "sample_gauss_sigma76", thresholds());
    }
    push("keypair_internal-paths", "keypair_internal", keygen(g));
    push("sign_internal-paths", "sign_internal", signing(g));
    push("sign_internal-nonces", "sign_internal", exhausted(g));
    push("pack_sig-sizes", "pack_sig", size_limits(g));
    // the synthetic singular value cases must tell the tie rules of 1.2.0 and 1.2.1 apart
    let differ = suites::sv_ties(g).iter().filter(|(_, x)| c(p, "x_sv_old_tie", x)[..8] != c(p, "sk_singular_value", x)).count();
    println!("  {} sk_singular_value-ties: {differ} cases where the 1.2.0 rule gives another value", p.name());
    assert!(differ > 0);
    let (codes, sigs) = final_state(g);
    push("decode_h-final-state", "decode_h", codes.iter().filter(|x| x.0).map(|x| x.1.clone()).collect());
    push("decode_hb_z1-final-state", "decode_hb_z1", codes.iter().filter(|x| !x.0).map(|x| x.1.clone()).collect());
    push("verify_internal-final-state", "verify_internal", sigs);
    push("verify_internal-norm", "verify_internal", exact_norm(g));
    out
}

/// Each entry of the cumulative table, and the values just below and above it
fn cdt() -> Vec<Case> {
    let t = c(Param::M2, "x_cdt", &[]);
    let v: Vec<u128> = t.chunks(12).map(|e| u64::from_le_bytes(e[..8].try_into().unwrap()) as u128 | (u32::from_le_bytes(e[8..].try_into().unwrap()) as u128) << 64).collect();
    let mut words: Vec<u128> = v.iter().flat_map(|&x| [x.saturating_sub(1), x, (x + 1).min((1 << 83) - 1)]).collect();
    while words.len() % 64 != 0 {
        words.push(0);
    }
    let cases: Vec<Case> = words
        .chunks(64)
        .enumerate()
        .map(|(i, ws)| (format!("{i}"), ws.iter().fold(W::new(), |w, x| w.u64(*x as u64).u32((x >> 64) as u32)).done()))
        .collect();
    // the output changes at every entry, so the vectors do sit on the boundaries
    let o: Vec<u8> = cases.iter().flat_map(|x| c(Param::M2, "sample_gauss83", &x.1)).collect();
    let steps = (0..v.len()).filter(|i| o[3 * i] != o[3 * i + 2]).count();
    println!("  CDT entries {}, output changes at {steps}", v.len());
    cases
}

/// Gaussian candidates whose 48-bit rejection value is next to the acceptance threshold
fn thresholds() -> Vec<Case> {
    let mut r = Rng::from_label("T5S/threshold");
    let accept = |b: &[u8]| c(Param::M2, "sample_gauss_sigma76", &b.repeat(16))[0] == 1;
    let set = |b: &[u8], v: u64| {
        let mut b = b.to_vec();
        b[11..17].copy_from_slice(&v.to_le_bytes()[..6]);
        b
    };
    let mut all = Vec::new();
    while all.len() < 16 * 60 {
        let b = r.bytes(26);
        let (mut lo, mut hi) = (0u64, 1u64 << 48); // first rejected value
        while lo < hi {
            let m = (lo + hi) / 2;
            if accept(&set(&b, m)) { lo = m + 1 } else { hi = m }
        }
        for d in -2i64..2 {
            all.push(set(&b, (lo as i64 + d).clamp(0, (1 << 48) - 1) as u64));
        }
    }
    all.chunks(16).enumerate().map(|(i, x)| (format!("{i}"), x.concat())).collect()
}

/// Keys by the path of key rejection
fn keygen(g: &Gen) -> Vec<Case> {
    let p = g.param;
    let bound = g.consts[10];
    let per = (g.p.k + g.p.m) as u32; // nonces per candidate
    let names = ["first-candidate", "counter>=256", "bound-1", "bound", "bound+1", "margin", "tie-rule"];
    // Only mode 5 has a margin (the bound here already has it subtracted). There N mod TAU = 0, so the
    // value is (128 S + 32) >> 6 = 2 S, always even, and the bound is odd: no key hits it exactly.
    let optional = if p == Param::M5 { vec!["tie-rule", "bound"] } else { vec!["tie-rule", "margin"] };
    assert!(p != Param::M5 || bound % 2 == 1);
    let mut f = Found::new(2, &names, optional);
    let (mut keys, mut cands, mut ties, mut near) = (0u64, 0u64, 0u64, 0u64);
    let t0 = std::time::Instant::now();
    let used = rounds(
        2560,
        |i| {
            let mut r = Rng::from_label(&format!("T5S/{}/keygen/{i}", p.name()));
            (0..100)
                .map(|_| {
                    let s = r.bytes(32);
                    // ties of the minimum are so rare that only the first 6,400 seeds are examined
                    let t = c(p, "x_keygen_trace", &[&s[..], &[(i < 64) as u8]].concat());
                    (s, u32::from_le_bytes(t[..4].try_into().unwrap()), t[4], i64s(&t[5..]))
                })
                .collect::<Vec<_>>()
        },
        |chunk| {
            for (s, rejected, tie, sv) in chunk {
                assert!(p != Param::M5 || sv.iter().all(|v| v % 2 == 0));
                keys += 1;
                cands += rejected as u64 + 1;
                if rejected == 0 {
                    f.add("first-candidate", &s);
                }
                if rejected * per + per > 256 {
                    f.add("counter>=256", &s);
                }
                for (n, d) in [("bound-1", -1), ("bound", 0), ("bound+1", 1)] {
                    if sv.contains(&(bound + d)) {
                        f.add(n, &s);
                    }
                }
                near += sv.iter().filter(|v| (*v - bound).abs() <= 50).count() as u64;
                // mode 5: rejected by the margin alone
                if sv.iter().any(|v| *v > bound && *v <= bound + g.consts[11]) {
                    f.add("margin", &s);
                }
                ties += (tie >> 1) as u64;
                if tie & 1 != 0 {
                    f.add("tie-rule", &s);
                }
            }
            f.full()
        },
    );
    println!("  {} keys: {keys} seeds ({used} chunks), {cands} candidates, seeds with a tie {ties}/6400, candidates within 50 of the bound {near}, {:.0}s: {}", p.name(), t0.elapsed().as_secs_f32(), f.summary());
    f.cases("")
}

/// Signatures by the reasons of their restarts
fn signing(g: &Gen) -> Vec<Case> {
    let p = g.param;
    let per = (g.p.k + g.p.l) as u32;
    let names = ["no-restart", "z-norm", "2z-y-norm", "size", "size-then-other", "ball-resampled", "nonce>=256"];
    let mut f = Found::new(2, &names, vec![]);
    let (mut n, mut att, mut balls) = (0u64, 0u64, 0u64);
    let mut why = [0u64; 8];
    let t0 = std::time::Instant::now();
    rounds(
        1600,
        |i| {
            let mut r = Rng::from_label(&format!("T5S/{}/sign/{i}", p.name()));
            (0..100)
                .map(|_| {
                    let input = W::new().bytes(&g.keys[r.below(4) as usize].sk).bytes(&r.bytes(32)).var(&[]).var(&r.bytes(8)).done();
                    let t = c(p, "x_sign_trace", &input);
                    let w = |i: usize| u32::from_le_bytes(t[i..i + 4].try_into().unwrap());
                    (input, w(1), w(5), t[9..].to_vec())
                })
                .collect::<Vec<_>>()
        },
        |chunk| {
            for (input, a, b, reasons) in chunk {
                n += 1;
                att += a as u64;
                balls += b as u64;
                reasons.iter().for_each(|x| why[*x as usize] += 1);
                let only = |x: u8| a == 2 && reasons[0] == x;
                let size = reasons.iter().position(|x| *x == 4);
                for (name, hit) in [
                    ("no-restart", a == 1 && b == 1),
                    ("z-norm", only(1)),
                    ("2z-y-norm", only(2)),
                    ("size", only(4)),
                    ("size-then-other", size.is_some_and(|i| i + 2 < reasons.len())),
                    ("ball-resampled", a == 1 && b > 1),
                    ("nonce>=256", b * per + a > 256),
                ] {
                    if hit {
                        f.add(name, &input);
                    }
                }
            }
            f.full()
        },
    );
    println!("  {} signatures: {n}, attempts {att}, ball candidates {balls}, reasons (bits: 1 z, 2 2z-y, 4 size) {why:?}, {:.0}s: {}", p.name(), t0.elapsed().as_secs_f32(), f.summary());
    f.cases("")
}

/// Signing keys with s far out of range: every attempt fails until the 2^16 nonces are used up
fn exhausted(g: &Gen) -> Vec<Case> {
    let p = &g.p;
    let mut out = Vec::new();
    for (name, all) in [("all-low", true), ("s0-low", false)] {
        let mut sk = g.keys[0].sk.clone();
        let end = p.sk_bytes - 32;
        let from = p.vk_bytes;
        let mid = from + 64 * p.m;
        sk[from..if all { end } else { mid }].fill(0xff);
        let input = W::new().bytes(&sk).bytes(&[0; 32]).var(b"").var(b"m").done();
        let t = c(g.param, "x_sign_trace", &input);
        println!("  {} {name}: ret {}, attempts {}", g.param.name(), t[0], u32::from_le_bytes(t[1..5].try_into().unwrap()));
        out.push((name.to_string(), input));
    }
    out
}

/// rANS encoder with a free start value: the decoder ends in the state `x`.
fn rans(syms: &[(u16, u16)], mut x: u32) -> Vec<u8> {
    let mut rev = Vec::new();
    for &(start, freq) in syms.iter().rev() {
        let f = freq as u32;
        while x >= (1 << 21) * f {
            rev.push(x as u8);
            x >>= 8;
        }
        x = ((x / f) << 10) + x % f + start as u32;
    }
    rev.extend(x.to_be_bytes());
    rev.reverse();
    rev
}

/// Codes that decode completely but end in a state other than 2^23 or have a wrong number of
/// symbols (rules of specification section 5.4), alone and inside a signature.
fn final_state(g: &Gen) -> (Vec<(bool, Case)>, Vec<Case>) {
    let p = &g.p;
    let t: Vec<(u16, u16)> = c(g.param, "x_rans_tables", &[]).chunks(4).map(|x| (u16::from_le_bytes([x[0], x[1]]), u16::from_le_bytes([x[2], x[3]]))).collect();
    let (thb, th) = t.split_at(p.m_hb as usize);
    let (mut codes, mut sigs) = (Vec::new(), Vec::new());
    let low = 1u32 << 23;
    for (i, s) in g.sigs.iter().enumerate().take(6) {
        let o = c(g.param, "unpack_sig", &s.sig);
        let v = i32s(&o[1..]);
        let hb: Vec<_> = v[N * (1 + p.l)..N * (1 + 2 * p.l)].iter().map(|x| thb[(x + p.m_hb / 2) as usize]).collect();
        let h: Vec<_> = v[N * (1 + 2 * p.l)..].iter().map(|&x| th[(if x > p.m_h / 2 { x - (p.w1_max() - p.m_h) } else { x }) as usize]).collect();
        let at = 34 + N * p.l;
        let nhb = s.sig[at - 2] as usize + p.base_hb;
        let nh = s.sig[at - 1] as usize + p.base_h;
        // the encoder here gives the code of C for the regular start value
        assert_eq!(rans(&hb, low), s.sig[at..at + nhb], "rANS encoder, hb(z1)");
        assert_eq!(rans(&h, low), s.sig[at + nhb..at + nhb + nh], "rANS encoder, h");
        for (name, x, drop) in [("regular", low, 0), ("state+1", low + 1, 0), ("state+256", low + 256, 0), ("state-top", (1 << 31) - 1, 0), ("one-symbol-less", low, 1)] {
            let (chb, ch) = (rans(&hb[..hb.len() - drop], x), rans(&h[..h.len() - drop], x));
            codes.push((false, (format!("{i}:{name}"), W::new().var(&chb).done())));
            codes.push((true, (format!("{i}:{name}"), W::new().var(&ch).done())));
            for (part, a, b) in [("hb", &chb[..], &s.sig[at + nhb..at + nhb + nh]), ("h", &s.sig[at..at + nhb], &ch[..])] {
                let (Some(sa), Some(sb)) = (a.len().checked_sub(p.base_hb), b.len().checked_sub(p.base_h)) else { continue };
                if at + a.len() + b.len() > p.sig_bytes || sa > 255 || sb > 255 {
                    continue;
                }
                let mut sig = s.sig[..at - 2].to_vec();
                sig.extend([sa as u8, sb as u8]);
                sig.extend(a);
                sig.extend(b);
                sig.resize(p.sig_bytes, 0);
                sigs.push((format!("{i}:{part}:{name}"), g.signed("verify_internal", &g.keys[s.key].vk, &s.ctx, &s.msg, &sig)));
            }
        }
    }
    (codes, sigs)
}

/// Valid signatures whose squared norm in verification is exactly B2^2 - 1, B2^2 and B2^2 + 1.
/// They are made with the signing key, without the rejection steps, from a y of larger norm.
fn exact_norm(g: &Gen) -> Vec<Case> {
    let p = g.param;
    let b2 = g.consts[7];
    let sk = &g.keys[0].sk;
    let mut out = Vec::new();
    for (name, target) in [("B2-1", b2 - 1), ("B2", b2), ("B2+1", b2 + 1)] {
        for n in 0..2 {
            let t0 = std::time::Instant::now();
            let mut r = Rng::from_label(&format!("T5S/{}/norm/{name}/{n}", p.name()));
            let seed = r.bytes(64);
            let run = |extra: f64, from: u64, tries: u64, target: i64| {
                let o = c(p, "x_forge_norm", &W::new().bytes(sk).bytes(&seed).u64(target as u64).bytes(&extra.to_le_bytes()).u64(from).u64(tries).done());
                (o[0] == 1, u64::from_le_bytes(o[1..9].try_into().unwrap()), o[9..o.len() - 8].to_vec(), f64::from_le_bytes(o[o.len() - 8..].try_into().unwrap()))
            };
            // aim the mean norm at the target; it moves with every change of y, so keep the best try
            // whose norms can have the parity of the target
            let (mut next, mut extra, mut best) = (0.0, 0.0, f64::MAX);
            for _ in 0..24 {
                let o = run(next, 0, 0, 0);
                let miss = target as f64 - o.3;
                if miss.abs() < best && o.1 >> (32 + (target & 1)) & 1 == 1 {
                    (extra, best) = (next, miss.abs());
                }
                next += miss;
            }
            let mut hit = None;
            rounds(640, |i| run(extra, i as u64 * 20000, 20000, target), |x| {
                if x.0 && hit.is_none() {
                    hit = Some((x.1, x.2));
                }
                hit.is_some()
            });
            let Some((ctr, sig)) = hit else {
                println!("  {} norm {name}: not found (mean norm {best:.0} away)", p.name());
                continue;
            };
            let input = g.signed("verify_internal", &g.keys[0].vk, &[], &ctr.to_le_bytes(), &sig);
            let t = c(p, "x_verify_trace", &input);
            let norm = i64s(&t[1..9])[0];
            assert!(norm == target && t[9] == 0, "forged signature: norm {norm}, want {target}, other checks {}", t[9]);
            println!("  {} norm {name}: counter {ctr}, verification returns {}, {:.0}s", p.name(), t[0], t0.elapsed().as_secs_f32());
            out.push((format!("{name}:{n}"), input));
        }
        assert!(out.iter().any(|x| x.0.starts_with(&format!("{name}:"))), "mode {}: no signature with norm {name}", p.name());
    }
    out
}
