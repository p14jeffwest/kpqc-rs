//! Test groups: the (file name, function, cases) lists of T2-T5. T1 (KAT) is in [`crate::kat`],
//! the accumulated vector in [`accumulate`].

use crate::catalog::{find, FUNCS};
use crate::codec::{R, W};
use crate::inputs::{pack12, set_coeff, unpack12, Case, Gen, SK_BREAKS, STREAM_BYTES};
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{hex, shake256, unhex, Param, Q};
use std::path::Path;

pub struct Group {
    /// baseline file name (without extension)
    pub id: String,
    pub func: &'static str,
    pub cases: Vec<Case>,
}

pub const SUITES: [&str; 4] = ["T2", "T3", "T4", "T5"];

/// Coins for which f (or g) is not invertible, found by searching with C at generation time
/// (`ntrup-verify gen`) and stored in `T5/<param>/noninvertible-coins.txt`. The search needs C,
/// so the other runs read the file.
#[derive(Default, Debug, Clone)]
pub struct NonInv {
    pub f: Vec<[u8; 32]>,
    pub g: Vec<[u8; 32]>,
    /// f not invertible, and not invertible again after one KeyInit re-derivation
    pub ff: Vec<[u8; 32]>,
    /// search budget per kind (tries), for the record
    pub tries: u64,
}

pub const NONINV_FILE: &str = "noninvertible-coins.txt";

impl NonInv {
    pub fn render(&self) -> String {
        let mut s = String::from("# coins whose f (or g) is not invertible (kem.c genf_derand/geng_derand, searched with C)\n");
        s += &format!("tries {}\n", self.tries);
        for (k, v) in [("f", &self.f), ("g", &self.g), ("ff", &self.ff)] {
            for c in v {
                s += &format!("{k} {}\n", hex(c));
            }
        }
        s
    }
    pub fn parse(text: &str) -> NonInv {
        let mut n = NonInv::default();
        for l in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let (k, v) = l.split_once(' ').unwrap();
            if k == "tries" {
                n.tries = v.parse().unwrap();
                continue;
            }
            let c: [u8; 32] = unhex(v).unwrap().try_into().unwrap();
            match k {
                "f" => n.f.push(c),
                "g" => n.g.push(c),
                "ff" => n.ff.push(c),
                _ => panic!("{k}"),
            }
        }
        n
    }
    pub fn read(baseline: &Path, p: Param) -> NonInv {
        let path = baseline.join("T5").join(p.name()).join(NONINV_FILE);
        let t = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e} (made by `ntrup-verify gen`)", path.display()));
        NonInv::parse(&t)
    }
}

/// KeyInit re-derivation (2-conversion-design.md 2.1): SHAKE256(0xFF || coins)[0..32]
pub fn rederive(c: &[u8; 32]) -> [u8; 32] {
    shake256(&[&[0xffu8][..], c].concat(), 32).try_into().unwrap()
}

pub fn groups(suite: &str, p: Param, builder: &dyn Target, baseline: &Path) -> Vec<Group> {
    let g = Gen::new(p, builder);
    match suite {
        "T2" => FUNCS.iter().filter(|f| f.applies(p)).map(|f| Group { id: f.name.into(), func: f.name, cases: g.t2(f) }).collect(),
        "T3" => FUNCS.iter().filter(|f| f.applies(p)).map(|f| Group { id: f.name.into(), func: f.name, cases: g.t3(f) }).collect(),
        "T4" => t4(&g),
        "T5" => t5(&g, &NonInv::read(baseline, p)),
        _ => panic!("unknown suite {suite}"),
    }
}

fn grp(id: &str, func: &'static str, cases: Vec<Case>) -> Group {
    assert!(find(func).is_some(), "{func}");
    Group { id: id.into(), func, cases }
}

/// Broken secret keys shared by the T4 sk groups: (label, sk)
pub fn bad_sks(g: &Gen, sk: &[u8], other_sk: &[u8], rng: &mut Rng) -> Vec<(String, Vec<u8>)> {
    let p = &g.p;
    let pb = p.polybytes;
    let mut v: Vec<(String, Vec<u8>)> = vec![("valid".into(), sk.to_vec())];
    for rep in 0..2 {
        for (k, nm) in SK_BREAKS.iter().enumerate() {
            v.push((format!("{nm}-{rep}"), g.break_sk(sk, k, rng)));
        }
    }
    let mut put = |name: &str, f: &dyn Fn(&mut Vec<u8>)| {
        let mut s = sk.to_vec();
        f(&mut s);
        v.push((name.to_string(), s));
    };
    put("f-q@0", &|s| { let v = set_coeff(&s[..pb], 0, Q as u16); s[..pb].copy_from_slice(&v) });
    put("f-4095@last", &|s| { let v = set_coeff(&s[..pb], p.n - 1, 4095); s[..pb].copy_from_slice(&v) });
    put("hinv-q@0", &|s| { let v = set_coeff(&s[pb..2 * pb], 0, Q as u16); s[pb..2 * pb].copy_from_slice(&v) });
    put("hinv-4095@last", &|s| { let v = set_coeff(&s[pb..2 * pb], p.n - 1, 4095); s[pb..2 * pb].copy_from_slice(&v) });
    put("hinv-zero", &|s| s[pb..2 * pb].fill(0));
    put("fpk-first^01", &|s| s[2 * pb] ^= 1);
    put("fpk-last^80", &|s| s[2 * pb + 31] ^= 0x80);
    put("hinv-other-key", &|s| s[pb..2 * pb].copy_from_slice(&other_sk[pb..2 * pb]));
    put("f-other-key", &|s| s[..pb].copy_from_slice(&other_sk[..pb]));
    put("fpk-other-key", &|s| s[2 * pb..].copy_from_slice(&other_sk[2 * pb..]));
    put("all-zero", &|s| s.fill(0));
    put("all-ff", &|s| s.fill(0xff));
    for i in 0..8 {
        v.push((format!("random{i}"), rng.bytes(p.sk_bytes)));
    }
    v
}

/// T4: malformed inputs the public API takes as bytes (3-test-requirements.md section 6,
/// BUG-NTRU-001: non-canonical encodings)
fn t4(g: &Gen) -> Vec<Group> {
    let p = g.p;
    let n = p.n;
    let mut rng = Rng::from_label(&format!("T4/{}", g.param.name()));
    let (pk, sk) = g.keypair(&rng.bytes(64));
    let (ct, _) = g.enc(&pk, &rng.bytes(p.msg_bytes));
    let (_, sk2) = g.keypair(&rng.bytes(64));
    let coins = rng.bytes(p.msg_bytes);

    // public keys
    let mut pks: Vec<(String, Vec<u8>)> = vec![("valid".into(), pk.clone())];
    for j in [0usize, 1, n / 2, n - 1] {
        for v in [Q as u16, 4095] {
            pks.push((format!("pk-one@{j}={v}"), set_coeff(&pk, j, v)));
        }
    }
    pks.push(("pk-all-q".into(), pack12(&vec![Q as u16; n])));
    pks.push(("pk-all-q-1".into(), pack12(&vec![(Q - 1) as u16; n])));
    pks.push(("pk-ff".into(), vec![0xff; p.pk_bytes]));
    pks.push(("pk-zero".into(), vec![0; p.pk_bytes]));
    for i in 0..16 {
        pks.push((format!("pk-random{i}"), rng.bytes(p.pk_bytes)));
    }
    let enc_pk = pks.iter().map(|(l, k)| (l.clone(), [k.as_slice(), &coins].concat())).collect();

    // ciphertexts
    let mut cts: Vec<(String, Vec<u8>)> = vec![("valid".into(), ct.clone())];
    for j in [0usize, 1, n / 2, n - 1] {
        for v in [Q as u16, 4095] {
            cts.push((format!("ct-one@{j}={v}"), set_coeff(&ct, j, v)));
        }
    }
    cts.push(("ct-00".into(), vec![0; p.ct_bytes]));
    cts.push(("ct-ff".into(), vec![0xff; p.ct_bytes]));
    cts.push(("ct-all-q-1".into(), pack12(&vec![(Q - 1) as u16; n])));
    for i in 0..16 {
        cts.push((format!("ct-random{i}"), rng.bytes(p.ct_bytes)));
    }
    let dec_ct = cts.iter().map(|(l, c)| (l.clone(), [sk.as_slice(), c].concat())).collect();

    // secret keys
    let sks = bad_sks(g, &sk, &sk2, &mut rng);
    let dec_sk: Vec<Case> = sks.iter().map(|(l, s)| (l.clone(), [s.as_slice(), &ct].concat())).collect();

    // Decode_q: one coefficient >= q at every position, and every 12-bit value at the first two
    // positions (both nibble alignments)
    let base = {
        let c: Vec<u16> = (0..n).map(|_| rng.below(Q as u64) as u16).collect();
        pack12(&c)
    };
    let mut fb = Vec::new();
    for j in 0..n {
        fb.push((format!("q@{j}"), set_coeff(&base, j, Q as u16)));
    }
    for j in [0usize, 1] {
        for v in 0..4096u16 {
            fb.push((format!("p{j}={v}"), set_coeff(&base, j, v)));
        }
    }
    let _ = unpack12;

    vec![
        grp("kem_enc_derand-bad-pk", "kem_enc_derand", enc_pk),
        grp("ek_from_bytes-bad-pk", "ek_from_bytes", pks),
        grp("kem_dec-bad-ct", "kem_dec", dec_ct),
        grp("kem_dec-bad-sk", "kem_dec", dec_sk.clone()),
        grp("kem_dec_api-bad-sk", "kem_dec_api", dec_sk),
        grp("dk_from_expanded-bad-sk", "dk_from_expanded", sks),
        grp("poly_frombytes-noncanonical", "poly_frombytes", fb),
    ]
}

/// bit j of the u2 half of the SOTP randomness (buf[n/8..], poly_sotp_decode)
fn u2_bit(buf: &[u8], n: usize, j: usize) -> i16 {
    ((buf[n / 8 + j / 8] >> (j % 8)) & 1) as i16
}

/// Decryption intermediates of crypto_kem_dec computed with the builder:
/// (m0 = crepmod3(invntt(c*f)), r1 bytes, buf1 = G(r1 bytes))
pub fn dec_trace(g: &Gen, sk: &[u8], ct: &[u8]) -> (Vec<i16>, Vec<u8>, Vec<u8>) {
    let p = &g.p;
    let pb = p.polybytes;
    let dec = |b: &[u8]| {
        let o = g.build("poly_frombytes", b);
        assert_eq!(o[0], 0);
        R::new(&o[1..]).i16s(p.n).unwrap()
    };
    let (c, f, hinv) = (dec(ct), dec(&sk[..pb]), dec(&sk[pb..2 * pb]));
    let m0 = g.poly_call("poly_crepmod3", &[&g.poly_call("poly_invntt", &[&g.poly_call("poly_basemul", &[&c, &f])])]);
    let m1 = g.poly_call("poly_ntt", &[&m0]);
    let r1 = g.poly_call("poly_basemul", &[&g.poly_call("poly_sub", &[&c, &m1]), &hinv]);
    let r1b = g.build("poly_tobytes", &W::new().i16s(&r1).done());
    let buf1 = g.build("hash_g", &r1b);
    (m0, r1b, buf1)
}

/// ePrint 2023/1188 vectors: c' = c + NTT(delta * x^j) with delta = +2 where m0_j = -1 and the u2
/// bit is 1, delta = -2 where m0_j = +1 and the bit is 0. Then c' - NTT(m0') = c - NTT(m0), so the
/// re-encryption check passes, and an SOTP decoder that masks with `& 1` instead of rejecting
/// non-binary values recovers the original m: it would accept. The binary check of
/// poly_sotp_decode (`fail |= t2; fail >>= 1`) is the only thing that rejects these.
/// Returns (label, sk || ct') and asserts the properties above with the builder.
pub fn malleable(g: &Gen, rng: &mut Rng, keys: usize, per_key: usize) -> Vec<Case> {
    let p = &g.p;
    let n = p.n;
    let mut out = Vec::new();
    for k in 0..keys {
        let (pk, sk) = g.keypair(&rng.bytes(64));
        let m = rng.bytes(p.msg_bytes);
        let (ct, ss) = g.enc(&pk, &m);
        let (m0, r1b, buf1) = dec_trace(g, &sk, &ct);
        let c = R::new(&g.build("poly_frombytes", &ct)[1..]).i16s(n).unwrap();
        let mut found = 0;
        let start = rng.below(n as u64) as usize;
        for s in 0..n {
            if found >= per_key {
                break;
            }
            let j = (start + s * 37) % n;
            let bit = u2_bit(&buf1, n, j);
            let delta = match (m0[j], bit) {
                (-1, 1) => 2i16,
                (1, 0) => -2,
                _ => continue,
            };
            // want plus and minus cases alternately
            if (found % 2 == 0) != (delta > 0) && s < n / 2 {
                continue;
            }
            let mut e = vec![0i16; n];
            e[j] = delta;
            let c2 = g.poly_call("poly_add", &[&c, &g.poly_call("poly_ntt", &[&e])]);
            let ct2 = g.build("poly_tobytes", &W::new().i16s(&c2).done());
            let (m0b, r1b2, buf1b) = dec_trace(g, &sk, &ct2);
            // m0' differs from m0 only at j, by delta (no wrap-around elsewhere)
            let mut want = m0.clone();
            want[j] += delta;
            if m0b != want || r1b2 != r1b {
                continue;
            }
            assert_eq!(buf1b, buf1);
            // the binary check fires
            let sd = g.build("poly_sotp_decode", &W::new().i16s(&m0b).bytes(&buf1).done());
            assert_eq!(sd[0], 1, "sotp_decode must reject the non-binary intermediate");
            assert!(sd[1..].iter().all(|&x| x == 0), "message must be cleared on failure");
            // a decoder with `& 1` would recover the original m
            let mut model = vec![0u8; p.msg_bytes];
            for i in 0..n {
                let t2 = (u2_bit(&buf1, n, i) + m0b[i]) as u16;
                model[i / 8] |= ((t2 & 1) as u8) << (i % 8);
            }
            for (x, b) in model.iter_mut().zip(&buf1[..p.msg_bytes]) {
                *x ^= b;
            }
            assert_eq!(model, m, "the `& 1` decoder model must recover m");
            // and the reference rejects
            let d = g.build("kem_dec", &[sk.as_slice(), &ct2].concat());
            assert_eq!(d, [vec![1u8], vec![0u8; 32]].concat(), "kem_dec must reject");
            let _ = &ss;
            out.push((format!("k{k}-j{j}-d{delta:+}"), [sk.clone(), ct2].concat()));
            found += 1;
        }
    }
    out
}

/// T5: exceptional paths and ML-KEM style tests (3-test-requirements.md section 8)
fn t5(g: &Gen, ni: &NonInv) -> Vec<Group> {
    let p = g.p;
    let n = p.n;
    let mut rng = Rng::from_label(&format!("T5/{}", g.param.name()));
    let mut out = Vec::new();

    // decapsulation failure: every bit of a valid ciphertext flipped
    let (pk, sk) = g.keypair(&rng.bytes(64));
    let (ct, _) = g.enc(&pk, &rng.bytes(p.msg_bytes));
    let mut flips = Vec::new();
    for b in 0..p.ct_bytes * 8 {
        let mut c = ct.clone();
        c[b / 8] ^= 1 << (b % 8);
        flips.push((format!("bit{b}"), [sk.clone(), c].concat()));
    }
    out.push(grp("kem_dec-bitflip", "kem_dec", flips));

    // re-encryption comparison: valid, first/last byte, one bit
    let mut re = vec![("valid".to_string(), [sk.clone(), ct.clone()].concat())];
    for (nm, idx, x) in [("first^ff", 0, 0xffu8), ("last^ff", p.ct_bytes - 1, 0xff), ("first^01", 0, 1), ("last^80", p.ct_bytes - 1, 0x80)] {
        let mut c = ct.clone();
        c[idx] ^= x;
        re.push((nm.to_string(), [sk.clone(), c].concat()));
    }
    out.push(grp("kem_dec-reenc", "kem_dec", re));

    // SOTP non-binary intermediates (ePrint 2023/1188), function level
    let mut nb = Vec::new();
    for k in 0..4 {
        let m = rng.bytes(p.msg_bytes);
        let buf = rng.bytes(p.buf_bytes);
        let a = R::new(&g.build("poly_sotp_encode", &[m, buf.clone()].concat())).i16s(n).unwrap();
        nb.push((format!("m{k}-valid"), W::new().i16s(&a).bytes(&buf).done()));
        for j in [0usize, 1, 7, 8, n / 2, n - 1] {
            for (t, lab) in [(2i16, "t2=2"), (-1, "t2=-1")] {
                let mut a2 = a.clone();
                a2[j] = t - u2_bit(&buf, n, j);
                nb.push((format!("m{k}-j{j}-{lab}"), W::new().i16s(&a2).bytes(&buf).done()));
            }
        }
        let all: Vec<i16> = (0..n).map(|j| 2 - u2_bit(&buf, n, j)).collect();
        nb.push((format!("m{k}-all-t2=2"), W::new().i16s(&all).bytes(&buf).done()));
    }
    out.push(grp("poly_sotp_decode-nonbinary", "poly_sotp_decode", nb));

    // the same at KEM level: ciphertexts that only the binary check rejects
    out.push(grp("kem_dec-sotp-malleable", "kem_dec", malleable(g, &mut rng, 4, 8)));

    // non-invertible f and g (key generation retry, KeyInit re-derivation)
    // invertible f and g coins, picked with the required kem_keypair_derand (no optional function)
    let (gf, gg): ([u8; 32], [u8; 32]) = loop {
        let (a, b) = (rng.bytes(32), rng.bytes(32));
        if g.build("kem_keypair_derand", &[a.as_slice(), &b].concat())[0] == 0 {
            break (a.try_into().unwrap(), b.try_into().unwrap());
        }
    };
    let mut gen_f = vec![("good".to_string(), gf.to_vec())];
    gen_f.extend(ni.f.iter().enumerate().map(|(i, c)| (format!("bad{i}"), c.to_vec())));
    let mut gen_g = vec![("good".to_string(), gg.to_vec())];
    gen_g.extend(ni.g.iter().enumerate().map(|(i, c)| (format!("bad{i}"), c.to_vec())));
    out.push(grp("genf_derand-noninv", "genf_derand", gen_f));
    out.push(grp("geng_derand-noninv", "geng_derand", gen_g));

    // the same polynomials through poly_baseinv (f = NTT(3 cbd1(SHAKE256(coins)) + 1), g = NTT(3 cbd1(..)))
    let poly_of = |c: &[u8; 32], is_f: bool| -> Vec<i16> {
        let buf = shake256(c, p.buf_bytes);
        let mut a = R::new(&g.build("poly_cbd1", &buf)).i16s(n).unwrap();
        a = g.poly_call("poly_triple", &[&a]);
        if is_f {
            a[0] += 1;
        }
        g.poly_call("poly_ntt", &[&a])
    };
    let mut bi = vec![("f-good".to_string(), W::new().i16s(&poly_of(&gf, true)).done())];
    bi.extend(ni.f.iter().enumerate().map(|(i, c)| (format!("f-bad{i}"), W::new().i16s(&poly_of(c, true)).done())));
    bi.extend(ni.g.iter().enumerate().map(|(i, c)| (format!("g-bad{i}"), W::new().i16s(&poly_of(c, false)).done())));
    out.push(grp("poly_baseinv-noninv", "poly_baseinv", bi));

    let mut kd = vec![("good-good".to_string(), [gf, gg].concat())];
    for (i, c) in ni.f.iter().enumerate() {
        kd.push((format!("badf{i}-good"), [*c, gg].concat()));
    }
    for (i, c) in ni.g.iter().enumerate() {
        kd.push((format!("good-badg{i}"), [gf, *c].concat()));
    }
    out.push(grp("kem_keypair_derand-noninv", "kem_keypair_derand", kd));

    // Generate: f draws until invertible, then g draws (kem.c crypto_kem_keypair; F-4)
    let pad = |v: Vec<u8>, rng: &mut Rng| {
        let mut v = v;
        let rest = STREAM_BYTES - v.len();
        v.extend(rng.bytes(rest));
        v
    };
    let mut st = vec![("no-retry".to_string(), pad([gf, gg].concat(), &mut rng))];
    if let Some(bf) = ni.f.first() {
        st.push(("f-retry1".into(), pad([*bf, gf, gg].concat(), &mut rng)));
    }
    if let Some(bg) = ni.g.first() {
        st.push(("g-retry1".into(), pad([gf, *bg, gg].concat(), &mut rng)));
    }
    if !ni.f.is_empty() && !ni.g.is_empty() {
        let mut v: Vec<u8> = ni.f.iter().take(4).flatten().copied().collect();
        v.extend(gf);
        v.extend(ni.g.iter().take(4).flatten().copied());
        v.extend(gg);
        st.push(("f-and-g-retries".into(), pad(v, &mut rng)));
    }
    out.push(grp("kem_keypair_rng-retry", "kem_keypair_rng", st));

    // KeyInit: a non-invertible half is re-derived with SHAKE256(0xFF || coins) (D-2)
    let mut ks = vec![("good-good".to_string(), [gf, gg].concat())];
    if let Some(bf) = ni.f.first() {
        ks.push(("badf-good".into(), [*bf, gg].concat()));
    }
    if let Some(bg) = ni.g.first() {
        ks.push(("good-badg".into(), [gf, *bg].concat()));
    }
    if let (Some(bf), Some(bg)) = (ni.f.first(), ni.g.first()) {
        ks.push(("badf-badg".into(), [*bf, *bg].concat()));
    }
    for (i, c) in ni.ff.iter().enumerate() {
        ks.push((format!("badf-twice{i}-good"), [*c, gg].concat()));
    }
    out.push(grp("kem_keypair_seed-rederive", "kem_keypair_seed", ks));
    out
}

/// Accumulated vector (ML-KEM style). Deterministic inputs; per iteration: KeyInit keygen from a
/// 64-byte seed, encapsulation, decapsulation (must match), decapsulation of a random and of a
/// one-bit-flipped ciphertext. pk || sk || ct || ss || dec outputs are absorbed into SHA-256.
/// Returns the SHA-256 value at each checkpoint (iteration count).
pub fn accumulate(t: &dyn Target, p: Param, checkpoints: &[usize]) -> Result<Vec<(usize, [u8; 32])>, String> {
    use sha2::Digest;
    let pp = p.params();
    let mut rng = Rng::from_label(&format!("ACC/{}", p.name()));
    let mut h = sha2::Sha256::new();
    let mut res = Vec::new();
    let max = *checkpoints.iter().max().unwrap_or(&0);
    let call = |f: &str, i: &[u8]| call_guarded(t, p, f, i).map_err(|e| format!("{f}: {e:?}"));
    for it in 1..=max {
        let kp = call("kem_keypair_seed", &rng.bytes(64))?;
        let (pk, sk) = kp.split_at(pp.pk_bytes);
        let enc = call("kem_enc_derand", &[pk, &rng.bytes(pp.msg_bytes)].concat())?;
        if enc[0] != 0 {
            return Err(format!("iteration {it}: encapsulation failed"));
        }
        let (ct, ss) = enc[1..].split_at(pp.ct_bytes);
        let d1 = call("kem_dec", &[sk, ct].concat())?;
        if d1[0] != 0 || &d1[1..] != ss {
            return Err(format!("iteration {it}: decapsulation differs"));
        }
        let d2 = call("kem_dec", &[sk, &rng.bytes(pp.ct_bytes)].concat())?;
        let mut c3 = ct.to_vec();
        let b = rng.below((pp.ct_bytes * 8) as u64) as usize;
        c3[b / 8] ^= 1 << (b % 8);
        let d3 = call("kem_dec", &[sk, &c3].concat())?;
        h.update(&kp);
        h.update(&enc);
        h.update(&d2);
        h.update(&d3);
        if checkpoints.contains(&it) {
            res.push((it, h.clone().finalize().into()));
        }
    }
    Ok(res)
}

pub const ACC_CHECKPOINTS: [usize; 3] = [100, 1000, 30000];
