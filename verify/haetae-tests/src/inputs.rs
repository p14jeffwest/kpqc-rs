//! Input generation: T2 (random) and T3 (boundary values).
//!
//! - Seed: FNV-1a of the label `"<suite>/<mode>/<function>"` ([`crate::rng`]).
//! - T2: even case i uses a realistic distribution, odd case i the widest range without undefined
//!   behaviour (ADR-0023 D-1). Keys and signatures are valid in some cases and broken in others.
//! - T3: boundary patterns of each argument, and a sweep over every value for some functions.
//!
//! Valid keys and signatures are made by the builder ([`Target`]). C is the builder when the
//! baseline is generated. When Rust is tested without C, Rust is the builder; if it differs from
//! C the inputs differ, and `inputs-sha256` shows it on the spot.

use crate::catalog::{Arg, Cnt, Dist, Dom, FuncSpec, Item};
use crate::codec::{get_bits, i64s, set_bits, W};
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{Param, Params, DQ, N, Q};

pub type Case = (String, Vec<u8>);

pub struct Key {
    pub vk: Vec<u8>,
    pub sk: Vec<u8>,
}
pub struct Signature {
    pub key: usize,
    pub ctx: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

pub struct Gen<'a> {
    pub param: Param,
    pub p: Params,
    pub builder: &'a dyn Target,
    pub keys: Vec<Key>,
    pub sigs: Vec<Signature>,
    /// output of `constants`
    pub consts: Vec<i64>,
}

/// SHAKE256 rate 136, SHAKE128 rate 168
pub const HASH_LENS: [usize; 16] = [0, 1, 31, 32, 33, 135, 136, 137, 167, 168, 169, 271, 272, 273, 335, 600];
pub const NONCES: [u16; 9] = [0, 1, 255, 256, 257, 0x7fff, 0x8000, 0xfffe, 0xffff];

impl<'a> Gen<'a> {
    pub fn new(param: Param, builder: &'a dyn Target) -> Gen<'a> {
        let mut g = Gen { param, p: param.params(), builder, keys: vec![], sigs: vec![], consts: vec![] };
        g.consts = i64s(&g.build("constants", &[]));
        let mut rng = Rng::from_label(&format!("POOL/{}", param.name()));
        for _ in 0..4 {
            g.keys.push(g.keypair(&rng.bytes(32)));
        }
        for i in 0..12 {
            let (cl, ml) = (rng.below(40) as usize, rng.below(200) as usize);
            let (ctx, msg, rnd) = (rng.bytes(cl), rng.bytes(ml), rng.bytes(32));
            let out = g.build("sign_internal", &W::new().bytes(&g.keys[i % 4].sk).bytes(&rnd).var(&ctx).var(&msg).done());
            assert_eq!(out[0], 0);
            g.sigs.push(Signature { key: i % 4, ctx, msg, sig: out[1..].to_vec() });
        }
        g
    }
    pub fn build(&self, func: &str, input: &[u8]) -> Vec<u8> {
        call_guarded(self.builder, self.param, func, input).unwrap_or_else(|e| panic!("builder {func}: {e:?}"))
    }
    pub fn keypair(&self, seed: &[u8]) -> Key {
        let o = self.build("keypair_internal", seed);
        Key { vk: o[..self.p.vk_bytes].to_vec(), sk: o[self.p.vk_bytes..].to_vec() }
    }

    fn cnt(&self, c: Cnt) -> usize {
        match c {
            Cnt::One => 1,
            Cnt::K => self.p.k,
            Cnt::L => self.p.l,
            Cnt::M => self.p.m,
        }
    }

    fn coeff(&self, r: &mut Rng, d: Dist) -> i32 {
        // small value with a distribution that falls off like the real one: sum of three terms
        let near = |r: &mut Rng, h: i32| {
            let x = (0..3).map(|_| r.below(h as u64 + 1) as i32).sum::<i32>() - 3 * h / 2;
            x.clamp(-h, h)
        };
        match d {
            Dist::U(lo, hi) => lo + r.below((hi - lo + 1) as u64) as i32,
            Dist::W1 => r.below(self.p.w1_max() as u64) as i32,
            Dist::Hint => near(r, (self.p.m_h - 1) / 4).rem_euclid(self.p.w1_max()),
            Dist::HbZ1 => near(r, (self.p.m_hb - 1) / 4),
        }
    }

    /// key broken in the way `how` (0..[`VK_BREAKS`]); the label names the way
    pub fn bad_vk(&self, r: &mut Rng, how: usize) -> (&'static str, Vec<u8>) {
        let mut vk = self.keys[r.below(4) as usize].vk.clone();
        // modes 2, 3: b1 <= (q-1)/2 = 32256; mode 5: b < q
        let max = if self.p.q_bits == 15 { (Q - 1) as u32 / 2 } else { Q as u32 - 1 };
        let pos = match how {
            0 | 2 => 0,
            1 | 3 => N * self.p.k - 1,
            _ => r.below((N * self.p.k) as u64) as usize,
        };
        let v = if how < 2 { max + 1 } else if how < 4 { (1 << self.p.q_bits) - 1 } else { max + 1 + r.below(200) as u32 };
        set_bits(&mut vk, 256 + pos * self.p.q_bits, self.p.q_bits, v);
        (["first=max+1", "last=max+1", "first=all-ones", "last=all-ones", "random-over"][how], vk)
    }

    /// signature broken in the way `how` (0..[`SIG_BREAKS`])
    pub fn bad_sig(&self, r: &mut Rng, sig: &[u8], how: usize) -> (&'static str, Vec<u8>) {
        let mut s = sig.to_vec();
        let at = 32 + N * self.p.l;
        let hb = s[at] as usize + self.p.base_hb;
        let h = s[at + 1] as usize + self.p.base_h;
        let end = at + 2 + hb + h;
        let name = match how {
            0 => { s[at] = s[at].wrapping_add(1); "hb-size+1" }
            1 => { s[at] = s[at].wrapping_sub(1); "hb-size-1" }
            2 => { s[at + 1] = s[at + 1].wrapping_add(1); "h-size+1" }
            3 => { s[at + 1] = s[at + 1].wrapping_sub(1); "h-size-1" }
            4 => { s[at] = 255; s[at + 1] = 255; "sizes-over" }
            // the state is below 2^23 when byte 3 and the top bit of byte 2 are 0
            5 => { s[at + 5] = 0; s[at + 4] &= 0x7f; "hb-state-low" }
            6 => { s[at + 5] |= 0x80; "hb-state-high" }
            7 => { s[at + 2 + hb + 3] = 0; s[at + 2 + hb + 2] &= 0x7f; "h-state-low" }
            8 => { s[at + 2 + hb + 3] |= 0x80; "h-state-high" }
            9 => { s[at + 1 + hb] ^= 1; "hb-last-byte" }
            10 => { s[end - 1] ^= 1; "h-last-byte" }
            11 => { if end < s.len() { s[end] = 1 } else { s[end - 1] ^= 2 } "padding-first" }
            12 => { if end < s.len() { *s.last_mut().unwrap() = 0x80 } else { s[end - 1] ^= 4 } "padding-last" }
            13 => { s[r.below(32) as usize] ^= 1 << r.below(8); "challenge-bit" }
            14 => { s[32 + r.below((N * self.p.l) as u64) as usize] ^= 1 << r.below(8); "low-bits" }
            15 => { let n = r.below(s.len() as u64) as usize; s[n] ^= 1 << r.below(8); "any-bit" }
            _ => { s = r.bytes(s.len()); "random" }
        };
        assert_ne!(s, sig, "{name} did not change the signature");
        (name, s)
    }

    /// expanded signing key broken in the way `how` (0..[`SK_BREAKS`])
    pub fn bad_sk(&self, r: &mut Rng, how: usize) -> (&'static str, Vec<u8>) {
        let pp = &self.p;
        let mut sk = self.keys[r.below(4) as usize].sk.clone();
        let s0 = 8 * pp.vk_bytes;
        let s1 = s0 + 2 * N * pp.m;
        let (n0, n1) = ((N * pp.m) as u64, (N * pp.k) as u64);
        let bad1 = |r: &mut Rng| if pp.s1_bits == 3 { 5 + r.below(3) as u32 } else { 3 };
        let name = match how {
            0 => { set_bits(&mut sk, s0, 2, 3); "s0-first-range" }
            1 => { set_bits(&mut sk, s1 - 2, 2, 3); "s0-last-range" }
            2 => { let b = bad1(r); set_bits(&mut sk, s1, pp.s1_bits, b); "s1-first-range" }
            3 => { let b = bad1(r); set_bits(&mut sk, s1 + (n1 as usize - 1) * pp.s1_bits, pp.s1_bits, b); "s1-last-range" }
            4 => { let at = s0 + 2 * r.below(n0) as usize; let v = get_bits(&sk, at, 2); set_bits(&mut sk, at, 2, (v + 1) % 3); "s0-other-value" }
            5 => { let at = s1 + pp.s1_bits * r.below(n1) as usize; let v = get_bits(&sk, at, pp.s1_bits);
                   let m = if pp.s1_bits == 3 { 5 } else { 3 }; set_bits(&mut sk, at, pp.s1_bits, (v + 1) % m); "s1-other-value" }
            6 => { sk[r.below(32) as usize] ^= 1; "vk-seed" }
            7 => { let at = 256 + pp.q_bits * r.below(n1) as usize; sk[at / 8] ^= 1 << (at % 8); "vk-coefficient" }
            8 => { let v = self.bad_vk(r, 4).1; sk[..pp.vk_bytes].copy_from_slice(&v); "vk-range" }
            9 => { let o = &self.keys[r.below(4) as usize].vk; sk = [&o[..], &self.keypair(&r.bytes(32)).sk[pp.vk_bytes..]].concat(); "vk-of-other-key" }
            // the signing seed K has no redundancy: such a key is accepted (2-conversion-design.md 2.2)
            10 => { let n = sk.len(); sk[n - 1 - r.below(32) as usize] ^= 1; "K-changed" }
            11 => { sk.pop(); "short" }
            12 => { sk.push(0); "long" }
            13 => { sk.clear(); "empty" }
            _ => { let n = pp.vk_bytes; let x = r.bytes(sk.len() - n); sk[n..].copy_from_slice(&x); "random-secret" }
        };
        (name, sk)
    }

    pub fn signed(&self, func: &str, vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
        let w = if func == "api_verify" { W::new().var(vk) } else { W::new().bytes(vk) };
        w.var(ctx).var(msg).var(sig).done()
    }

    fn item(&self, w: W, r: &mut Rng, it: Item, real: bool) -> W {
        const M48: u64 = (1 << 48) - 1;
        let x = r.next_u64();
        // odd cases: also a random bit length, so that small and large values appear
        let short = |x: u64, max: u32, r: &mut Rng| x >> (64 - 1 - r.below(max as u64) as u32);
        match it {
            // a sample is (x + y/2^72) / 16 with x up to 165: limb1 (unit 2^-28) < 2^32
            Item::Fp if real => w.u64(x & M48).u64(r.next_u64() >> 32),
            // sum of 256 (K+L) squares of standard deviation 1: limb1 near 256(K+L) 2^28
            Item::FpSum if real => w.u64(x & M48).u64((1000 + r.below(3000)) << 28 | (r.next_u64() >> 36)),
            Item::Fp | Item::FpSum => w.u64(short(x, 48, r)).u64(short(r.next_u64(), 48, r)),
            Item::U48 if real => w.u64(x & M48),
            Item::U48 => w.u64(short(x, 48, r)),
            Item::U63 if real => w.u64(x & M48),
            Item::U63 => w.u64(short(x, 63, r)),
            Item::S62 => {
                let v = if real { x >> 16 } else { short(x, 62, r) } as i64;
                w.u64(if r.u8() & 1 == 0 { v } else { -v } as u64)
            }
            Item::U64 => w.u64(if real { x } else { short(x, 64, r) }),
            // the CDT falls off fast: small high words reach the tail of the table
            Item::U19 => w.u32(if real { x >> 45 } else { short(x, 19, r) } as u32),
            Item::Bit => w.u8((x & 1) as u8),
            Item::Mont => {
                let lim = i64::MAX - ((Q as i64) << 31);
                let v = if real { ((x >> 32) as i64 - (1 << 31)) * (Q as i64) / 2 } else { (short(x, 63, r) as i64).min(lim) };
                w.u64(if r.u8() & 1 == 0 { v } else { -v } as u64)
            }
            Item::Rand(n) => {
                let b = r.bytes(n);
                w.bytes(&b)
            }
        }
    }

    fn arg(&self, w: W, r: &mut Rng, func: &str, a: &Arg, i: usize) -> W {
        let real = i % 2 == 0;
        let pick = |r: &mut Rng, n: usize| r.below(n as u64) as usize;
        let var_vk = func == "vk_from_bytes";
        match *a {
            Arg::Bytes(n) => {
                let b = r.bytes(n);
                if func.starts_with("api_") { w.var(&b) } else { w.bytes(&b) }
            }
            Arg::ChallengeInput => {
                let b = r.bytes(self.p.challenge_input());
                w.bytes(&b)
            }
            Arg::Nonce => w.u16(if real { r.below(600) as u16 } else { r.u16() }),
            Arg::OutLen(m) => w.u16(r.below(m as u64 + 1) as u16),
            Arg::Var(m) => {
                let n = pick(r, m + 1);
                let b = r.bytes(n);
                w.var(&b)
            }
            Arg::Ctx => {
                let n = if real { pick(r, 20) } else { pick(r, 256) };
                let b = r.bytes(n);
                w.var(&b)
            }
            Arg::OneOf(l) => w.u16(l[i % l.len()]),
            Arg::Polys(c, dist, dom) => {
                let n = self.cnt(c) * N;
                let (lo, hi) = dom.bounds(self.param);
                let v: Vec<i32> = (0..n)
                    .map(|_| if real { self.coeff(r, dist) } else { (lo + ((r.next_u64() >> 1) % (hi - lo + 1) as u64) as i64) as i32 })
                    .collect();
                w.i32s(&v)
            }
            Arg::Batch(n, items) => (0..n).fold(w, |w, _| items.iter().fold(w, |w, &it| self.item(w, r, it, real))),
            Arg::Vk => {
                let vk = match i % 4 {
                    0 | 1 => self.keys[pick(r, 4)].vk.clone(),
                    2 => self.bad_vk(r, 4).1,
                    _ => r.bytes(self.p.vk_bytes),
                };
                if var_vk { w.var(&vk) } else { w.bytes(&vk) }
            }
            // Broken signing keys go to C as they are (ADR-0023 D-2). Signing with one can use up
            // all 2^16 nonces, so only few cases have one.
            Arg::Sk if i % 10 == 9 => {
                let how = pick(r, 11);
                w.bytes(&self.bad_sk(r, how).1)
            }
            Arg::Sk => {
                let sk = if real { self.keys[pick(r, 4)].sk.clone() } else { self.keypair(&r.bytes(32)).sk };
                w.bytes(&sk)
            }
            Arg::SkVar => {
                let sk = if real { self.keypair(&r.bytes(32)).sk } else {
                    let how = pick(r, SK_BREAKS);
                    self.bad_sk(r, how).1
                };
                w.var(&sk)
            }
            Arg::Signed => {
                let s = &self.sigs[pick(r, self.sigs.len())];
                let (mut vk, mut ctx, mut msg) = (self.keys[s.key].vk.clone(), s.ctx.clone(), s.msg.clone());
                let mut sig = s.sig.clone();
                match i % 6 {
                    0 | 1 => {}
                    2 => msg.push(0),
                    3 => ctx.push(1),
                    4 => vk = self.keys[(s.key + 1) % 4].vk.clone(),
                    _ => {
                        let how = pick(r, SIG_BREAKS);
                        sig = self.bad_sig(r, &sig, how).1
                    }
                }
                W(self.signed(func, &vk, &ctx, &msg, &sig)) // the only argument
            }
            Arg::Sig => {
                let s = &self.sigs[pick(r, self.sigs.len())].sig;
                let how = pick(r, SIG_BREAKS);
                let b = if real { s.clone() } else { self.bad_sig(r, s, how).1 };
                w.bytes(&b)
            }
            Arg::Coded(h) => {
                let n = if h { self.p.k } else { self.p.l } * N;
                let d = if h { Dist::Hint } else { Dist::HbZ1 };
                let v: Vec<i32> = (0..n).map(|_| self.coeff(r, d)).collect();
                let enc = self.build(if h { "encode_h" } else { "encode_hb_z1" }, &W::new().i32s(&v).done());
                let mut b = enc[1..].to_vec();
                if !real && !b.is_empty() {
                    let at = pick(r, b.len());
                    match i % 8 {
                        1 | 3 => b[at] ^= 1 << r.below(8),
                        5 => b.truncate(at),
                        _ => b.extend_from_slice(&r.bytes(1 + at % 5)),
                    }
                }
                w.var(&b)
            }
            Arg::GaussBuf => {
                let bl = pick(r, 26 * 60);
                let len = if real { 1 + pick(r, 257) } else { 1 + pick(r, 30) };
                let buf = r.bytes(bl);
                let last = r.u8() & 1;
                self.item(w.u16(len as u16).u8(last), r, Item::Fp, real).var(&buf)
            }
            Arg::Norm(k) => {
                let b = self.consts[k];
                w.u64((b + if real { r.below(1 << 20) as i64 - (1 << 19) } else { r.below(9) as i64 - 4 }) as u64)
            }
            Arg::B2 => w.u8(r.u8() & 3),
        }
    }

    /// the forms for 32-bit targets get the same inputs as the main form
    fn rng(label: &str) -> Rng {
        Rng::from_label(label.trim_end_matches("_split32").trim_end_matches("_limb32"))
    }

    pub fn t2(&self, f: &FuncSpec, label: &str) -> Vec<Case> {
        let mut r = Self::rng(label);
        (0..f.t2).map(|i| (format!("{i}"), f.args.iter().fold(W::new(), |w, a| self.arg(w, &mut r, f.name, a, i)).done())).collect()
    }

    /// Boundary values of a coefficient range
    fn edge_coeffs(&self, dom: Dom) -> Vec<i64> {
        let (lo, hi) = dom.bounds(self.param);
        let (q, dq, a, w1) = (Q as i64, DQ as i64, self.p.alpha as i64, self.p.w1_max() as i64);
        let mut v = vec![lo, lo + 1, hi - 1, hi];
        for c in [0, 128, 256, 4096, 8192, 12288, a / 2, a, dq - a / 2, dq - a, q / 2, q, dq, 2 * dq, w1 / 2, w1, 1 << 15, 1 << 16, 1 << 23, 1 << 30,
            self.p.m_h as i64 / 2, w1 - self.p.m_h as i64 / 2, self.p.m_hb as i64 / 2, self.p.m_hb as i64] {
            for d in -2..=2 {
                v.extend([c + d, -c + d]);
            }
        }
        v.retain(|x| (lo..=hi).contains(x));
        v.sort();
        v.dedup();
        v
    }

    fn edge_items(it: Item) -> Vec<Vec<u8>> {
        let word = |bits: u32| {
            let top = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
            let mut v = vec![0, 1, 2, 3, top, top - 1, top / 2, top / 2 + 1];
            for s in [16, 24, 28, 32, 47] {
                v.extend([(1u64 << s) - 1, 1 << s, (1 << s) + 1]);
            }
            v.retain(|x| *x <= top);
            v.sort();
            v.dedup();
            v
        };
        let le = |v: Vec<u64>| v.into_iter().map(|x| x.to_le_bytes().to_vec()).collect::<Vec<_>>();
        match it {
            Item::Fp | Item::FpSum => {
                let few = [0u64, 1, 1 << 24, (1 << 28) - 1, 1 << 28, 1 << 32, 1536 << 28, 2816 << 28, (1 << 47) - 1, 1 << 47, (1 << 48) - 1];
                few.iter().flat_map(|&a| few.iter().map(move |&b| W::new().u64(a).u64(b).done())).collect()
            }
            Item::U48 => le(word(48)),
            Item::U63 => le(word(63)),
            Item::U64 => le(word(64)),
            Item::U19 => word(19).into_iter().map(|x| (x as u32).to_le_bytes().to_vec()).collect(),
            Item::Bit => vec![vec![0], vec![1]],
            Item::S62 | Item::Mont => {
                let lim = if matches!(it, Item::Mont) { i64::MAX - ((Q as i64) << 31) } else { 1 << 62 };
                let mut v: Vec<i64> = word(62).into_iter().map(|x| x as i64).chain([lim, lim - 1, Q as i64, (Q as i64) << 31, 1 << 31]).collect();
                v.retain(|x| *x <= lim);
                v.iter().flat_map(|&x| [x, -x]).map(|x| x.to_le_bytes().to_vec()).collect()
            }
            // every split "field all zero / all ones" of a Gaussian candidate, see sampler.c
            Item::Rand(n) => (0u32..64)
                .map(|m| {
                    let cut = [0, 8, 11, 12, 17, 23, n];
                    let mut b = vec![0u8; n];
                    for f in 0..6 {
                        if m >> f & 1 == 1 {
                            b[cut[f]..cut[f + 1]].fill(0xff);
                        }
                    }
                    b
                })
                .collect(),
        }
    }

    pub fn t3(&self, f: &FuncSpec, label: &str) -> Vec<Case> {
        let mut r = Self::rng(label);
        let mut out: Vec<Case> = Vec::new();
        // the typical value of each argument, by position
        let typical: Vec<Vec<u8>> = f.args.iter().map(|a| self.arg(W::new(), &mut r, f.name, a, 0).done()).collect();
        let with = |k: usize, b: Vec<u8>| {
            let mut v = typical.clone();
            v[k] = b;
            v.concat()
        };
        for (k, a) in f.args.iter().enumerate() {
            let mut add = |name: String, b: Vec<u8>| out.push((format!("a{k}:{name}"), with(k, b)));
            match *a {
                Arg::Bytes(n) => {
                    for (s, x) in [("zero", 0u8), ("ones", 0xff), ("55", 0x55)] {
                        add(s.into(), self.wrap(f.name, &vec![x; n]));
                    }
                }
                Arg::ChallengeInput => {
                    for x in [0u8, 0xff] {
                        add(format!("{x:02x}"), vec![x; self.p.challenge_input()]);
                    }
                }
                Arg::Nonce => NONCES.iter().for_each(|n| add(format!("nonce{n}"), n.to_le_bytes().to_vec())),
                Arg::OutLen(m) => HASH_LENS.iter().filter(|x| **x <= m).for_each(|&n| add(format!("out{n}"), (n as u16).to_le_bytes().to_vec())),
                Arg::Var(m) => HASH_LENS.iter().filter(|x| **x <= m).for_each(|&n| add(format!("len{n}"), W::new().var(&vec![0xa5; n]).done())),
                Arg::Ctx => [0, 1, 254, 255].iter().for_each(|&n| add(format!("ctx{n}"), W::new().var(&vec![0x3c; n]).done())),
                Arg::Polys(c, _, dom) => {
                    let n = self.cnt(c) * N;
                    let e = self.edge_coeffs(dom);
                    for x in &e {
                        add(format!("all={x}"), W::new().i32s(&vec![*x as i32; n]).done());
                    }
                    for s in 0..4 {
                        // all boundary values mixed, in four different orders
                        let v: Vec<i32> = (0..n).map(|i| e[(i * [1, 7, 11, 13][s] + s) % e.len()] as i32).collect();
                        add(format!("mixed{s}"), W::new().i32s(&v).done());
                    }
                    let (lo, hi) = dom.bounds(self.param);
                    let v: Vec<i32> = (0..n).map(|i| if i % 2 == 0 { lo } else { hi } as i32).collect();
                    add("lo-hi".into(), W::new().i32s(&v).done());
                }
                Arg::Vk => (0..VK_BREAKS).for_each(|h| {
                    let (l, v) = self.bad_vk(&mut r, h);
                    add(l.into(), self.wrap(f.name, &v));
                }),
                _ => {}
            }
        }
        if let [Arg::Batch(n, items)] = f.args {
            let mut tuples: Vec<Vec<u8>> = vec![vec![]];
            for it in *items {
                let e = Self::edge_items(*it);
                tuples = tuples.iter().flat_map(|t| e.iter().map(move |x| [t.as_slice(), x].concat())).collect();
            }
            // two 96-bit arguments give 121 x 121 tuples: a fixed sample of them is enough
            if tuples.len() > 8000 {
                tuples = (0..8000).map(|_| tuples[r.below(tuples.len() as u64) as usize].clone()).collect();
            }
            while tuples.len() % n != 0 {
                tuples.push(tuples[0].clone());
            }
            out = tuples.chunks(*n).enumerate().map(|(i, c)| (format!("batch{i}"), c.concat())).collect();
        }
        if let Some((lo, hi)) = f.sweep {
            for (i, s) in (lo..=hi).step_by(N).enumerate() {
                let v: Vec<i32> = (s..s + N as i32).map(|x| x.min(hi)).collect();
                out.push((format!("sweep{s}"), with(0, W::new().i32s(&v).done())));
                let _ = i;
            }
        }
        match f.name {
            "hyperball_accept" | "sign_accept" => {
                out.clear();
                let (b0, b1) = (self.consts[8], self.consts[9]);
                let ds = [-2i64, -1, 0, 1, 2];
                if f.name == "hyperball_accept" {
                    out.extend(ds.iter().map(|d| (format!("B0{d:+}"), ((b0 + d) as u64).to_le_bytes().to_vec())));
                    out.extend([0u64, 1, 1 << 61].map(|x| (format!("{x}"), x.to_le_bytes().to_vec())));
                } else {
                    for (n1, d1) in ds.iter().map(|d| (b1 + d, format!("B1{d:+}"))).chain([(0, "0".into())]) {
                        for (n2, d2) in ds.iter().map(|d| (b0 + d, format!("B0{d:+}"))).chain([(0, "0".into())]) {
                            for b in 0..4 {
                                out.push((format!("{d1},{d2},b{b}"), W::new().u64(n1 as u64).u64(n2 as u64).u8(b).done()));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        // the same label twice would hide a case
        out.iter_mut().enumerate().for_each(|(i, c)| c.0 = format!("{i}:{}", c.0));
        out
    }

    fn wrap(&self, func: &str, b: &[u8]) -> Vec<u8> {
        if func.starts_with("api_") || func == "vk_from_bytes" { W::new().var(b).done() } else { b.to_vec() }
    }
}

pub const VK_BREAKS: usize = 5;
pub const SIG_BREAKS: usize = 17;
pub const SK_BREAKS: usize = 15;
