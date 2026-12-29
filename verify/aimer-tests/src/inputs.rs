//! Input generation: T2 (random) and T3 (boundary values).
//!
//! - Seed: FNV-1a of the label `"<suite>/<set>/<function>"` ([`crate::rng`]).
//! - T2: random inputs; keys and signatures are valid in some cases and not in others, matrices
//!   come from `generate_linear` in some cases and are random in others.
//! - T3: boundary patterns of each argument (2-conversion-design.md section 7, last item).
//!
//! Valid keys, signatures, matrices and tree paths are made by the builder ([`Target`]). C is the
//! builder when the baseline is generated. When Rust is tested without C, Rust is the builder; if
//! it differs from C the inputs differ, and `inputs-sha256` shows it on the spot.

use crate::catalog::FuncSpec;
use crate::codec::W;
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{Param, Params};

pub type Case = (String, Vec<u8>);

pub struct Key {
    pub pk: Vec<u8>,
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
}

impl<'a> Gen<'a> {
    pub fn new(param: Param, builder: &'a dyn Target) -> Gen<'a> {
        let mut g = Gen { param, p: param.params(), builder, keys: vec![], sigs: vec![] };
        let mut rng = Rng::from_label(&format!("POOL/{}", param.name()));
        while g.keys.len() < 4 {
            let (pt, iv) = (rng.bytes(g.p.b), rng.bytes(g.p.b));
            if let Some(sk) = g.sk_of(&pt, &iv) {
                g.keys.push(Key { pk: sk[g.p.b..].to_vec(), sk });
            }
        }
        for i in 0..4 {
            let (cl, ml) = (rng.below(40) as usize, rng.below(200) as usize);
            let (ctx, msg, rnd) = (rng.bytes(cl), rng.bytes(ml), rng.bytes(g.p.b));
            let sig = g.sign(&g.keys[i].sk, &rnd, &ctx, &msg);
            g.sigs.push(Signature { key: i, ctx, msg, sig });
        }
        g
    }
    pub fn build(&self, func: &str, input: &[u8]) -> Vec<u8> {
        call_guarded(self.builder, self.param, func, input).unwrap_or_else(|e| panic!("builder {func}: {e:?}"))
    }
    /// pt || iv || ct, or None if an S-box input is zero
    pub fn sk_of(&self, pt: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
        let o = self.build("keypair_internal", &W::new().bytes(pt).bytes(iv).done());
        (o[0] == 0).then(|| [pt, iv, &o[1..]].concat())
    }
    pub fn sign(&self, sk: &[u8], rnd: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let o = self.build("sign_internal", &W::new().bytes(sk).bytes(rnd).var(ctx).var(msg).done());
        assert_eq!(o[0], 0);
        o[1..].to_vec()
    }
    pub fn fresh_sk(&self, r: &mut Rng) -> Vec<u8> {
        loop {
            let (pt, iv) = (r.bytes(self.p.b), r.bytes(self.p.b));
            if let Some(sk) = self.sk_of(&pt, &iv) {
                return sk;
            }
        }
    }
    /// input of verify_internal or api_verify (`var_pk`) for these parts
    pub fn verify_input(&self, var_pk: bool, pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
        let w = if var_pk { W::new().var(pk) } else { W::new().bytes(pk) };
        w.var(ctx).var(msg).var(sig).done()
    }

    fn ctx(&self, r: &mut Rng) -> Vec<u8> {
        let n = if r.below(4) == 0 { r.below(256) } else { r.below(16) };
        r.bytes(n as usize)
    }
    fn msg(&self, r: &mut Rng) -> Vec<u8> {
        let n = if r.below(8) == 0 { r.below(3000) } else { r.below(300) };
        r.bytes(n as usize)
    }
    /// valid key for even i, any bytes for odd i (sign_internal does not check its key)
    fn any_sk(&self, r: &mut Rng, i: usize) -> Vec<u8> {
        if i % 2 == 0 { self.fresh_sk(r) } else { r.bytes(self.p.sk_bytes) }
    }
    fn field(&self, r: &mut Rng, sparse: bool) -> Vec<u8> {
        let mut x = vec![0u8; self.p.b];
        if sparse {
            for _ in 0..1 + r.below(3) {
                let bit = r.below(self.p.bits as u64) as usize;
                x[bit / 8] ^= 1 << (bit % 8);
            }
        } else {
            r.fill(&mut x);
        }
        x
    }
    fn word(r: &mut Rng, sparse: bool) -> u64 {
        if sparse { (1u64 << r.below(64)) ^ (1u64 << r.below(64)) } else { r.next_u64() }
    }
    /// split a message into 1..=5 parts at random places (empty parts included)
    fn split(r: &mut Rng, msg: &[u8]) -> Vec<Vec<u8>> {
        let k = 1 + r.below(5) as usize;
        let mut cuts: Vec<usize> = (0..k - 1).map(|_| r.below(msg.len() as u64 + 1) as usize).collect();
        cuts.sort();
        let mut out = Vec::new();
        let mut at = 0;
        for c in cuts.into_iter().chain([msg.len()]) {
            out.push(msg[at..c].to_vec());
            at = c;
        }
        out
    }
    /// the 2ℓ matrices of `generate_linear(iv)`
    pub fn matrices(&self, iv: &[u8]) -> Vec<Vec<u8>> {
        let o = self.build("generate_linear", iv);
        o.chunks(self.p.matrix_bytes()).take(2 * self.p.l).map(|c| c.to_vec()).collect()
    }
    /// vectors b of `generate_linear(iv)`
    pub fn vectors(&self, iv: &[u8]) -> Vec<Vec<u8>> {
        let o = self.build("generate_linear", iv);
        o[2 * self.p.l * self.p.matrix_bytes()..].chunks(self.p.b).map(|c| c.to_vec()).collect()
    }

    /// (pk, ctx, msg, sig) for verification: valid, or broken in one of three ways
    fn verify_case(&self, r: &mut Rng, i: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let k = &self.keys[i % 4];
        let (ctx, msg, rnd) = (self.ctx(r), self.msg(r), r.bytes(self.p.b));
        let mut sig = self.sign(&k.sk, &rnd, &ctx, &msg);
        let mut msg2 = msg.clone();
        let mut pk = k.pk.clone();
        match i % 8 {
            1 | 5 => {
                let bit = r.below(8 * sig.len() as u64) as usize;
                sig[bit / 8] ^= 1 << (bit % 8);
            }
            3 => msg2.push(0),
            7 => pk = self.keys[(i + 1) % 4].pk.clone(),
            _ => {}
        }
        if i % 8 == 3 && r.below(2) == 0 {
            sig = r.bytes(sig.len());
        }
        (pk, ctx, msg2, sig)
    }

    fn rng(label: &str) -> Rng {
        Rng::from_label(label)
    }

    pub fn t2(&self, f: &FuncSpec, label: &str) -> Vec<Case> {
        let mut r = Gen::rng(label);
        (0..f.t2_cases(self.param)).map(|i| (format!("{i}"), self.t2_one(f.name, &mut r, i))).collect()
    }

    fn t2_one(&self, name: &str, r: &mut Rng, i: usize) -> Vec<u8> {
        let p = &self.p;
        let (b, h) = (p.b, p.h());
        let sparse = i % 2 == 1;
        match name {
            "params" => vec![],
            "keypair_internal" => W::new().bytes(&r.bytes(b)).bytes(&r.bytes(b)).done(),
            "sign_internal" => {
                let sk = self.any_sk(r, i);
                W::new().bytes(&sk).bytes(&r.bytes(b)).var(&self.ctx(r)).var(&self.msg(r)).done()
            }
            "sign_mu" => {
                let sk = self.any_sk(r, i);
                W::new().bytes(&sk).bytes(&r.bytes(b)).bytes(&r.bytes(h)).done()
            }
            "verify_internal" | "api_verify" => {
                let (pk, ctx, msg, sig) = self.verify_case(r, i);
                self.verify_input(name == "api_verify", &pk, &ctx, &msg, &sig)
            }
            "api_verify_parts" => {
                let (pk, ctx, msg, sig) = self.verify_case(r, i);
                let parts = Gen::split(r, &msg);
                let refs: Vec<&[u8]> = parts.iter().map(|x| x.as_slice()).collect();
                W::new().var(&pk).var(&ctx).parts(&refs).var(&sig).done()
            }
            "mu" => W::new().bytes(&r.bytes(p.vk_bytes)).var(&self.ctx(r)).var(&self.msg(r)).done(),
            "h3" => W::new().bytes(&r.bytes(b)).bytes(&r.bytes(h)).bytes(&r.bytes(b)).done(),
            "expand_h1" => W::new().bytes(&r.bytes(h)).u8(r.below(p.t as u64) as u8).done(),
            "expand_h2" => r.bytes(h),
            "commit_and_expand_tape" => {
                let party = if i % 4 == 3 { p.n - 1 } else { r.below(p.n as u64) as usize };
                W::new().bytes(&r.bytes(b)).u8(r.below(p.t as u64) as u8).u8(party as u8).bytes(&r.bytes(b)).done()
            }
            "gf_mul" => (0..32).fold(W::new(), |w, _| w.bytes(&self.field(r, sparse))).done(),
            "gf_sqr" | "gf_inv" | "gf_from_bytes" | "gf_to_bytes" => (0..16).fold(W::new(), |w, _| w.bytes(&self.field(r, sparse))).done(),
            "mul64" => (0..128).fold(W::new(), |w, _| w.u64(Gen::word(r, sparse))).done(),
            "generate_linear" => r.bytes(b),
            "mat_vec_mul" | "transpose" => {
                let m = if i % 2 == 0 {
                    let ms = self.matrices(&r.bytes(b));
                    ms[r.below(ms.len() as u64) as usize].clone()
                } else {
                    r.bytes(p.matrix_bytes())
                };
                if name == "transpose" { m } else { W::new().bytes(&self.field(r, i % 4 == 3)).bytes(&m).done() }
            }
            "parity64" => (0..64).fold(W::new(), |w, _| w.u64(Gen::word(r, sparse))).done(),
            "sbox" => (0..16).fold(W::new().u8((i % (p.l + 1)) as u8), |w, _| w.bytes(&self.field(r, i % 4 == 3))).done(),
            "sbox_values" => self.any_sk(r, i),
            "mpc" => {
                let party = if i % 4 == 3 { p.n - 1 } else { r.below(p.n as u64) as usize };
                W::new().bytes(&r.bytes(b)).bytes(&r.bytes(b)).bytes(&r.bytes(p.tape_bytes())).u8(party as u8).done()
            }
            "expand_leaves" => W::new().bytes(&r.bytes(b)).u8(r.below(p.t as u64) as u8).bytes(&r.bytes(b)).done(),
            "open_path" => W::new().bytes(&r.bytes(b)).u8(r.below(p.t as u64) as u8).bytes(&r.bytes(b)).u8(r.below(p.n as u64) as u8).done(),
            "reconstruct_leaves" => {
                let (salt, rep, root, index) = (r.bytes(b), r.below(p.t as u64) as u8, r.bytes(b), r.below(p.n as u64) as u8);
                let path = if i % 2 == 0 {
                    let o = self.build("open_path", &W::new().bytes(&salt).u8(rep).bytes(&root).u8(index).done());
                    o[..p.logn * b].to_vec()
                } else {
                    r.bytes(p.logn * b)
                };
                W::new().bytes(&salt).u8(rep).bytes(&path).u8(index).done()
            }
            "phase1" => {
                let sk = self.any_sk(r, i);
                W::new().bytes(&sk).bytes(&r.bytes(b)).bytes(&r.bytes(p.t * b)).bytes(&r.bytes(h)).done()
            }
            "phase2" => {
                let sk = self.any_sk(r, i);
                let (salt, roots) = (r.bytes(b), r.bytes(p.t * b));
                let o = self.build("phase1", &W::new().bytes(&sk).bytes(&salt).bytes(&roots).bytes(&r.bytes(h)).done());
                let h1 = if i % 4 < 2 { o[..h].to_vec() } else { r.bytes(h) };
                W::new().bytes(&sk).bytes(&salt).bytes(&roots).bytes(&o[h..]).bytes(&h1).done()
            }
            "api_generate" => W::new().var(&r.bytes(if i % 8 == 7 { 4 * b } else { 2 * b })).done(),
            "api_sign_rng" => {
                let sk = &self.keys[i % 4].sk;
                W::new().var(sk).var(&r.bytes(b)).var(&self.ctx(r)).var(&self.msg(r)).done()
            }
            "api_sign_det" => W::new().var(&self.keys[i % 4].sk).var(&self.ctx(r)).var(&self.msg(r)).done(),
            "api_sign_parts" => {
                let (ctx, msg) = (self.ctx(r), self.msg(r));
                let parts = Gen::split(r, &msg);
                let refs: Vec<&[u8]> = parts.iter().map(|x| x.as_slice()).collect();
                W::new().var(&self.keys[i % 4].sk).var(&ctx).parts(&refs).done()
            }
            "sk_from_bytes" => {
                let mut sk = self.fresh_sk(r);
                if i % 2 == 1 {
                    let bit = r.below(8 * sk.len() as u64) as usize;
                    sk[bit / 8] ^= 1 << (bit % 8);
                }
                W::new().var(&sk).done()
            }
            "vk_from_bytes" => W::new().var(&r.bytes(p.vk_bytes)).done(),
            _ => panic!("no T2 inputs for {name}"),
        }
    }

    /// Boundary field elements: 0, 1, the top bit, all ones, the bits on both sides of each word
    /// border, alternating bits, the low part of the reduction polynomial
    pub fn edge_fields(&self) -> Vec<(String, Vec<u8>)> {
        let (b, n) = (self.p.b, self.p.bits);
        let bit = |k: usize| {
            let mut x = vec![0u8; b];
            x[k / 8] |= 1 << (k % 8);
            x
        };
        let mut v = vec![("zero".to_string(), vec![0u8; b]), ("one".into(), bit(0)), (format!("bit{}", n - 1), bit(n - 1)), ("ones".into(), vec![0xff; b])];
        for k in (64..n).step_by(64) {
            v.push((format!("bit{}", k - 1), bit(k - 1)));
            v.push((format!("bit{k}"), bit(k)));
        }
        v.push(("x55".into(), vec![0x55; b]));
        v.push(("xaa".into(), vec![0xaa; b]));
        let mut red = vec![0u8; b];
        let low: u16 = if n == 256 { 0x425 } else { 0x87 }; // X^10+X^5+X^2+1, X^7+X^2+X+1
        red[..2].copy_from_slice(&low.to_le_bytes());
        v.push(("reduction".into(), red));
        let mut top1 = bit(n - 1);
        top1[0] |= 1;
        v.push(("top+one".into(), top1));
        v
    }

    fn edge_matrices(&self) -> Vec<(String, Vec<u8>)> {
        let (b, n) = (self.p.b, self.p.bits);
        let set = |m: &mut Vec<u8>, i: usize, j: usize| m[i * b + j / 8] ^= 1 << (j % 8);
        let mut v = vec![("zero".to_string(), vec![0u8; n * b]), ("ones".into(), vec![0xff; n * b])];
        let mut id = vec![0u8; n * b];
        let mut upper = vec![0u8; n * b];
        for i in 0..n {
            set(&mut id, i, i);
            for j in i..n {
                set(&mut upper, i, j);
            }
        }
        v.push(("identity".into(), id));
        v.push(("upper".into(), upper));
        let mut bits = vec![(0, 0), (0, n - 1), (n - 1, 0), (n - 1, n - 1), (63, 64), (64, 63), (n - 64, n - 65)];
        bits.dedup_by(|a, b| a == b);
        bits.sort();
        bits.dedup();
        for (i, j) in bits {
            let mut m = vec![0u8; n * b];
            set(&mut m, i, j);
            v.push((format!("bit{i},{j}"), m));
        }
        v
    }

    pub fn t3(&self, f: &FuncSpec, label: &str) -> Vec<Case> {
        let p = &self.p;
        let (b, h) = (p.b, p.h());
        let mut r = Gen::rng(label);
        let mut v: Vec<Case> = Vec::new();
        let fill = |x: u8, n: usize| vec![x; n];
        // pack labelled items into cases of `per` items; the last case is padded with zeros
        let pack = |items: Vec<(String, Vec<u8>)>, per: usize, head: Vec<u8>| -> Vec<Case> {
            items
                .chunks(per)
                .enumerate()
                .map(|(k, c)| {
                    let mut w = W::new().bytes(&head);
                    for x in c {
                        w = w.bytes(&x.1);
                    }
                    for _ in c.len()..per {
                        w = w.bytes(&vec![0u8; c[0].1.len()]);
                    }
                    (format!("{k}:{}", c.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(",")), w.done())
                })
                .collect()
        };
        let e = self.edge_fields();
        let reps = [0, p.t - 1];
        let k0 = &self.keys[0];
        match f.name {
            "keypair_internal" => {
                for (a, pt) in [("pt=0", fill(0, b)), ("pt=ff", fill(0xff, b)), ("pt=top", e[2].1.clone())] {
                    for (c, iv) in [("iv=0", fill(0, b)), ("iv=ff", fill(0xff, b))] {
                        v.push((format!("{a},{c}"), W::new().bytes(&pt).bytes(&iv).done()));
                    }
                }
            }
            "sign_internal" => {
                // mu absorbs prefix, vk, context length byte, context, message: lengths around
                // the first and second block border
                let blocks: &[usize] = if self.param.slow() { &[1] } else { &[1, 2] };
                for &c in &[0usize, 255] {
                    for &k in blocks {
                        for d in [-1i64, 0, 1] {
                            let m = (k * p.rate()) as i64 + d - (2 + p.vk_bytes + c) as i64;
                            if m >= 0 {
                                let input = W::new().bytes(&k0.sk).bytes(&fill(0, b)).var(&fill(0x63, c)).var(&fill(0x6d, m as usize));
                                v.push((format!("ctx{c},msg{m}"), input.done()));
                            }
                        }
                    }
                }
                v.push(("rnd=ff".into(), W::new().bytes(&k0.sk).bytes(&fill(0xff, b)).var(b"").var(b"").done()));
            }
            "sign_mu" => {
                for (a, mu) in [("mu=0", fill(0, h)), ("mu=ff", fill(0xff, h))] {
                    v.push((a.into(), W::new().bytes(&k0.sk).bytes(&fill(0, b)).bytes(&mu).done()));
                }
            }
            "mu" => {
                for &c in &[0usize, 1, 255] {
                    for k in 1..=2 {
                        for d in [-1i64, 0, 1] {
                            let m = (k * p.rate()) as i64 + d - (2 + p.vk_bytes + c) as i64;
                            if m >= 0 {
                                v.push((format!("ctx{c},msg{m}"), W::new().bytes(&k0.pk).var(&fill(0x63, c)).var(&fill(0x6d, m as usize)).done()));
                            }
                        }
                    }
                }
            }
            "h3" => {
                for x in 0..8u8 {
                    let g = |bit: u8, n: usize| fill(if x & bit != 0 { 0xff } else { 0 }, n);
                    v.push((format!("pattern{x}"), W::new().bytes(&g(1, b)).bytes(&g(2, h)).bytes(&g(4, b)).done()));
                }
            }
            "expand_h1" => {
                for rep in [0, 1, p.t - 1] {
                    for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                        v.push((format!("h1={a},rep{rep}"), W::new().bytes(&fill(x, h)).u8(rep as u8).done()));
                    }
                }
            }
            "expand_h2" => {
                for (a, x) in [("0", 0u8), ("ff", 0xff), ("80", 0x80)] {
                    v.push((format!("h2={a}"), fill(x, h)));
                }
            }
            "commit_and_expand_tape" => {
                for rep in reps {
                    for party in [0, 1, p.n - 2, p.n - 1] {
                        for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                            v.push((format!("rep{rep},party{party},seed={a}"), W::new().bytes(&fill(x, b)).u8(rep as u8).u8(party as u8).bytes(&fill(x, b)).done()));
                        }
                    }
                }
            }
            "gf_mul" => {
                let pairs: Vec<(String, Vec<u8>)> = e.iter().flat_map(|x| e.iter().map(move |y| (format!("{}*{}", x.0, y.0), [x.1.clone(), y.1.clone()].concat()))).collect();
                v = pack(pairs, 16, vec![]);
            }
            "gf_sqr" | "gf_inv" | "gf_from_bytes" | "gf_to_bytes" => v = pack(e.clone(), 16, vec![]),
            "mul64" => {
                let ws: [u64; 9] = [0, 1, 2, 1 << 63, u64::MAX, 1 << 32, (1 << 32) - 1, 0x5555_5555_5555_5555, 0x8000_0000_0000_0001];
                let pairs: Vec<(String, Vec<u8>)> = ws.iter().flat_map(|&x| ws.iter().map(move |&y| (format!("{x:x}*{y:x}"), W::new().u64(x).u64(y).done()))).collect();
                v = pack(pairs, 64, vec![]);
            }
            "generate_linear" => {
                for (a, x) in [("0", 0u8), ("ff", 0xff), ("01", 1), ("80", 0x80)] {
                    v.push((format!("iv={a}"), fill(x, b)));
                }
            }
            "mat_vec_mul" => {
                for (mn, m) in self.edge_matrices() {
                    for (vn, x) in e.iter().take(6) {
                        v.push((format!("{mn}*{vn}"), W::new().bytes(x).bytes(&m).done()));
                    }
                }
            }
            "transpose" => v = self.edge_matrices(),
            "parity64" => {
                let pats: Vec<(&str, Vec<u64>)> = vec![
                    ("zero", vec![0; 64]),
                    ("ones", vec![u64::MAX; 64]),
                    ("diagonal", (0..64).map(|j| 1u64 << j).collect()),
                    ("odd-rows", (0..64).map(|j| if j % 2 == 1 { u64::MAX } else { 0 }).collect()),
                    ("row=j", (0..64).map(|j| j as u64).collect()),
                    ("low-j-bits", (0..64).map(|j| if j == 0 { 0 } else { u64::MAX >> (64 - j) }).collect()),
                    ("first-row", (0..64).map(|j| if j == 0 { u64::MAX } else { 0 }).collect()),
                    ("last-row", (0..64).map(|j| if j == 63 { 1 } else { 0 }).collect()),
                    ("x55", vec![0x5555_5555_5555_5555; 64]),
                ];
                for (n, s) in pats {
                    v.push((n.into(), s.iter().fold(W::new(), |w, &x| w.u64(x)).done()));
                }
            }
            "sbox" => {
                for j in 0..=p.l {
                    for (k, c) in pack(e.clone(), 16, vec![j as u8]) {
                        v.push((format!("j{j}/{k}"), c));
                    }
                }
            }
            "sbox_values" => {
                v.push(("sk=0".into(), fill(0, p.sk_bytes)));
                v.push(("sk=ff".into(), fill(0xff, p.sk_bytes)));
                v.push(("pool0".into(), k0.sk.clone()));
            }
            "mpc" => {
                for party in [0, p.n - 2, p.n - 1] {
                    for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                        v.push((format!("party{party},tape={a}"), W::new().bytes(&k0.pk[..b]).bytes(&fill(x, b)).bytes(&fill(x, p.tape_bytes())).u8(party as u8).done()));
                    }
                }
            }
            "expand_leaves" => {
                for rep in reps {
                    for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                        v.push((format!("rep{rep},root={a}"), W::new().bytes(&fill(x, b)).u8(rep as u8).bytes(&fill(x, b)).done()));
                    }
                }
            }
            "open_path" | "reconstruct_leaves" => {
                let root = r.bytes(b);
                for rep in reps {
                    for index in [0, 1, p.n / 2 - 1, p.n / 2, p.n - 2, p.n - 1] {
                        let o = W::new().bytes(&fill(0, b)).u8(rep as u8).bytes(&root).u8(index as u8).done();
                        if f.name == "open_path" {
                            v.push((format!("rep{rep},index{index}"), o));
                        } else {
                            let path = self.build("open_path", &o)[..p.logn * b].to_vec();
                            v.push((format!("rep{rep},index{index}"), W::new().bytes(&fill(0, b)).u8(rep as u8).bytes(&path).u8(index as u8).done()));
                        }
                    }
                }
            }
            "phase1" => {
                for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                    v.push((format!("all={a}"), W::new().bytes(&k0.sk).bytes(&fill(x, b)).bytes(&fill(x, p.t * b)).bytes(&fill(x, h)).done()));
                }
            }
            "phase2" => {
                for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                    let (salt, roots) = (fill(x, b), fill(x, p.t * b));
                    let o = self.build("phase1", &W::new().bytes(&k0.sk).bytes(&salt).bytes(&roots).bytes(&fill(x, h)).done());
                    for (c, h1) in [("h1", o[..h].to_vec()), ("h1=0", fill(0, h)), ("h1=ff", fill(0xff, h))] {
                        v.push((format!("all={a},{c}"), W::new().bytes(&k0.sk).bytes(&salt).bytes(&roots).bytes(&o[h..]).bytes(&h1).done()));
                    }
                }
            }
            "sk_from_bytes" => {
                for (i, k) in self.keys.iter().enumerate() {
                    v.push((format!("pool{i}"), W::new().var(&k.sk).done()));
                }
            }
            "vk_from_bytes" => {
                for (a, x) in [("0", 0u8), ("ff", 0xff)] {
                    v.push((format!("vk={a}"), W::new().var(&fill(x, p.vk_bytes)).done()));
                }
            }
            _ => {}
        }
        v
    }
}

/// GF(2) linear algebra for building inputs (zero S-box inputs). Rows are n-bit vectors in
/// field element byte form.
pub mod gf2 {
    fn get(x: &[u8], i: usize) -> bool {
        x[i / 8] >> (i % 8) & 1 == 1
    }
    fn xor(a: &mut [u8], b: &[u8]) {
        a.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
    }
    /// v with v·M = t (v·M = XOR of rows M[i] for the bits i of v), if one exists
    pub fn solve(m: &[u8], t: &[u8], n: usize) -> Option<Vec<u8>> {
        let b = n / 8;
        // rows with the combination of original rows that makes them
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
            .map(|i| {
                let mut c = vec![0u8; b];
                c[i / 8] |= 1 << (i % 8);
                (m[i * b..(i + 1) * b].to_vec(), c)
            })
            .collect();
        let mut pivots: Vec<(usize, usize)> = Vec::new(); // (column, row)
        let mut next = 0;
        for col in 0..n {
            let Some(k) = (next..n).find(|&k| get(&rows[k].0, col)) else { continue };
            rows.swap(next, k);
            let (pr, pc) = rows[next].clone();
            for (k, row) in rows.iter_mut().enumerate() {
                if k != next && get(&row.0, col) {
                    xor(&mut row.0, &pr);
                    xor(&mut row.1, &pc);
                }
            }
            pivots.push((col, next));
            next += 1;
        }
        let mut rest = t.to_vec();
        let mut v = vec![0u8; b];
        for &(col, k) in &pivots {
            if get(&rest, col) {
                xor(&mut rest, &rows[k].0);
                xor(&mut v, &rows[k].1);
            }
        }
        rest.iter().all(|&x| x == 0).then_some(v)
    }
}
