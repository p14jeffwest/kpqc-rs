//! Input generation: T2 (random) and T3 (boundary and extreme values).
//!
//! - Seed: FNV-1a of the label `"<suite>/<param>/<function>"` ([`crate::rng`]).
//! - T2: even case i uses a realistic distribution ([`Dist`]); odd case i uses the widest UB-free
//!   domain ([`Dom`], ADR-0016 D-1). Key and ciphertext arguments are valid in some cases (made by
//!   the builder implementation) and broken or random in the others.
//! - T3: one argument is replaced by a boundary pattern; the other arguments keep a fixed typical
//!   value.
//!
//! Valid keys and ciphertexts are made by the builder ([`Target`]). When the baseline is generated,
//! C is the builder. When Rust is tested without C, Rust is the builder; if it differs from C, the
//! inputs differ and `inputs-sha256` catches it on the spot.

use crate::catalog::{len_of, Arg, Dist, Dom, FuncSpec, MONT_MAX};
use crate::codec::{R, W};
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{Param, Params, Q};

pub type Case = (String, Vec<u8>);

pub struct Gen<'a> {
    pub param: Param,
    pub p: Params,
    pub builder: &'a dyn Target,
}

/// Hash length boundaries (SHAKE256 rate 136)
pub const HASH_LENS: [usize; 12] = [0, 1, 31, 32, 33, 135, 136, 137, 271, 272, 273, 600];

/// 12-bit packing of coefficients in [0, 4096) (Encode_q layout of poly_tobytes; used to build
/// canonical and non-canonical encodings without calling an implementation).
pub fn pack12(c: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(c.len() * 3 / 2);
    for pair in c.chunks_exact(2) {
        let (a, b) = (pair[0] & 0xfff, pair[1] & 0xfff);
        out.push(a as u8);
        out.push(((a >> 8) | (b << 4)) as u8);
        out.push((b >> 4) as u8);
    }
    out
}

pub fn unpack12(b: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(b.len() * 2 / 3);
    for t in b.chunks_exact(3) {
        out.push(t[0] as u16 | ((t[1] as u16 & 0x0f) << 8));
        out.push((t[1] >> 4) as u16 | ((t[2] as u16) << 4));
    }
    out
}

/// Encoding with coefficient `pos` replaced by `v` (v < 4096)
pub fn set_coeff(enc: &[u8], pos: usize, v: u16) -> Vec<u8> {
    let mut c = unpack12(enc);
    c[pos] = v;
    pack12(&c)
}

fn uniform(rng: &mut Rng, lo: i32, hi: i32) -> i16 {
    (lo + rng.below((hi - lo + 1) as u64) as i32) as i16
}

impl<'a> Gen<'a> {
    pub fn new(param: Param, builder: &'a dyn Target) -> Gen<'a> {
        Gen { param, p: param.params(), builder }
    }

    pub fn build(&self, func: &str, input: &[u8]) -> Vec<u8> {
        call_guarded(self.builder, self.param, func, input)
            .unwrap_or_else(|e| panic!("builder ({}) failed on {func}: {e:?}", self.builder.name()))
    }

    /// (pk, sk) from a 64-byte seed (KeyInit path: never fails)
    pub fn keypair(&self, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self.build("kem_keypair_seed", seed);
        let (pk, sk) = out.split_at(self.p.pk_bytes);
        (pk.to_vec(), sk.to_vec())
    }
    /// (ct, ss); pk must be valid
    pub fn enc(&self, pk: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self.build("kem_enc_derand", &[pk, m].concat());
        assert_eq!(out[0], 0, "encapsulation with a valid key failed");
        let (ct, ss) = out[1..].split_at(self.p.ct_bytes);
        (ct.to_vec(), ss.to_vec())
    }
    pub fn poly_call(&self, func: &str, polys: &[&[i16]]) -> Vec<i16> {
        let mut w = W::new();
        for p in polys {
            w.i16s(p);
        }
        let out = self.build(func, &w.done());
        R::new(&out).i16s(self.p.n).unwrap()
    }

    fn poly(&self, rng: &mut Rng, n: usize, even: bool, dist: Dist, dom: Dom) -> Vec<i16> {
        (0..n)
            .map(|_| {
                if even {
                    match dist {
                        Dist::Reduced => uniform(rng, -(Q - 1), Q - 1),
                        Dist::Ternary => [-1i16, 1, 0, 0][rng.below(4) as usize],
                    }
                } else {
                    let (lo, hi) = dom.bounds();
                    uniform(rng, lo, hi)
                }
            })
            .collect()
    }

    fn canonical(&self, rng: &mut Rng) -> Vec<u8> {
        let c: Vec<u16> = (0..self.p.n).map(|_| rng.below(Q as u64) as u16).collect();
        pack12(&c)
    }
    fn noncanonical_one(&self, rng: &mut Rng, enc: &[u8]) -> Vec<u8> {
        let pos = rng.below(self.p.n as u64) as usize;
        let v = Q as u16 + rng.below((4096 - Q) as u64) as u16;
        set_coeff(enc, pos, v)
    }

    /// Broken expanded secret key, variant k (0..6). Labels in [`SK_BREAKS`].
    pub fn break_sk(&self, sk: &[u8], k: usize, rng: &mut Rng) -> Vec<u8> {
        let pb = self.p.polybytes;
        let mut s = sk.to_vec();
        match k {
            // F(pk) byte flipped
            0 => {
                let i = 2 * pb + rng.below(32) as usize;
                s[i] ^= 1 << rng.below(8);
            }
            // one coefficient of hinv >= q
            1 => {
                let h = self.noncanonical_one(rng, &s[pb..2 * pb]);
                s[pb..2 * pb].copy_from_slice(&h);
            }
            // one coefficient of f >= q
            2 => {
                let f = self.noncanonical_one(rng, &s[..pb]);
                s[..pb].copy_from_slice(&f);
            }
            // one NTT block of hinv zero (canonical, not invertible)
            3 => {
                let mut c = unpack12(&s[pb..2 * pb]);
                let b = rng.below((self.p.n / self.p.d) as u64) as usize;
                for x in &mut c[b * self.p.d..(b + 1) * self.p.d] {
                    *x = 0;
                }
                s[pb..2 * pb].copy_from_slice(&pack12(&c));
            }
            // f zero (canonical; from_expanded_bytes does not check f)
            4 => s[..pb].fill(0),
            // hinv replaced by a random canonical polynomial (invertible, wrong F(pk))
            _ => {
                let h = self.canonical(rng);
                s[pb..2 * pb].copy_from_slice(&h);
            }
        }
        s
    }

    /// Random value of one argument (T2 case i)
    pub fn random_arg(&self, a: Arg, i: usize, rng: &mut Rng, w: &mut W) {
        let p = &self.p;
        let even = i % 2 == 0;
        match a {
            Arg::Bytes(l) => {
                w.bytes(&rng.bytes(len_of(l, p)));
            }
            Arg::VarBytes(max) => {
                let l = if i < HASH_LENS.len() { HASH_LENS[i].min(max) } else { rng.below(max as u64 + 1) as usize };
                w.u16(l as u16).bytes(&rng.bytes(l));
            }
            Arg::OutLen(max) => {
                let l = if i < HASH_LENS.len() {
                    HASH_LENS[(i + 3) % HASH_LENS.len()].min(max)
                } else {
                    rng.below(max as u64 + 1) as usize
                };
                w.u16(l as u16);
            }
            Arg::Poly(dist, dom) => {
                w.i16s(&self.poly(rng, p.n, even, dist, dom));
            }
            Arg::Block(dist, dom) => {
                w.i16s(&self.poly(rng, p.d, even, dist, dom));
            }
            Arg::Zeta => {
                let z = if even { uniform(rng, -(Q - 1) / 2, (Q - 1) / 2) } else { rng.u16() as i16 };
                w.i16(z);
            }
            Arg::I16Block => {
                for j in 0..256 {
                    w.i16((i * 256 + j) as u16 as i16);
                }
            }
            Arg::I32s(n) => {
                for _ in 0..n {
                    let v = if even {
                        uniform(rng, -(Q - 1), Q - 1) as i32 * rng.u16() as i16 as i32
                    } else {
                        (-(MONT_MAX as i64) + rng.below(2 * MONT_MAX as u64 + 1) as i64) as i32
                    };
                    w.i32(v);
                }
            }
            Arg::I16Pairs(n) => {
                for _ in 0..2 * n {
                    w.i16(rng.u16() as i16);
                }
            }
            Arg::EncPoly => {
                let enc = match i % 4 {
                    1 => rng.bytes(p.polybytes),
                    3 => {
                        let c = self.canonical(rng);
                        self.noncanonical_one(rng, &c)
                    }
                    _ => self.canonical(rng),
                };
                w.bytes(&enc);
            }
            Arg::Sotp => {
                let buf = rng.bytes(p.buf_bytes);
                let a = if even {
                    let m = rng.bytes(p.msg_bytes);
                    let out = self.build("poly_sotp_encode", &[m, buf.clone()].concat());
                    let mut a = R::new(&out).i16s(p.n).unwrap();
                    if i % 4 == 2 {
                        let j = rng.below(p.n as u64) as usize;
                        a[j] += if rng.below(2) == 0 { 1 } else { -1 };
                    }
                    a
                } else {
                    self.poly(rng, p.n, false, Dist::Reduced, Dom::Full)
                };
                w.i16s(&a).bytes(&buf);
            }
            Arg::Pk => {
                let pk = match i % 4 {
                    1 => rng.bytes(p.pk_bytes),
                    3 => {
                        let pk = self.keypair(&rng.bytes(64)).0;
                        self.noncanonical_one(rng, &pk)
                    }
                    _ => self.keypair(&rng.bytes(64)).0,
                };
                w.bytes(&pk);
            }
            Arg::Sk => {
                let sk = match i % 4 {
                    1 => rng.bytes(p.sk_bytes),
                    3 => {
                        let sk = self.keypair(&rng.bytes(64)).1;
                        let k = (i / 4) % SK_BREAKS.len();
                        self.break_sk(&sk, k, rng)
                    }
                    _ => self.keypair(&rng.bytes(64)).1,
                };
                w.bytes(&sk);
            }
            Arg::SkCt => {
                let (pk, sk) = self.keypair(&rng.bytes(64));
                let mut ct = match i % 4 {
                    1 => rng.bytes(p.ct_bytes),
                    _ => self.enc(&pk, &rng.bytes(p.msg_bytes)).0,
                };
                if i % 4 == 3 {
                    let b = rng.below((p.ct_bytes * 8) as u64) as usize;
                    ct[b / 8] ^= 1 << (b % 8);
                }
                w.bytes(&sk).bytes(&ct);
            }
            Arg::Stream => {
                w.bytes(&rng.bytes(STREAM_BYTES));
            }
        }
    }

    pub fn t2(&self, spec: &FuncSpec) -> Vec<Case> {
        self.t2_label(spec, &format!("T2/{}/{}", self.param.name(), spec.name))
    }

    /// The T2 generator with another label (seed); used by T7
    pub fn t2_label(&self, spec: &FuncSpec, label: &str) -> Vec<Case> {
        let mut rng = Rng::from_label(label);
        (0..spec.t2)
            .map(|i| {
                let mut w = W::new();
                for &a in spec.args {
                    self.random_arg(a, i, &mut rng, &mut w);
                }
                (format!("r{i:04}"), w.done())
            })
            .collect()
    }

    /// Coefficient constants of the boundary patterns, filtered by the domain
    pub fn coeff_values(dom: Dom) -> Vec<(String, i32)> {
        let q = Q;
        let v: [(&str, i32); 27] = [
            ("0", 0),
            ("1", 1),
            ("-1", -1),
            ("2", 2),
            ("-2", -2),
            ("3", 3),
            ("q-1", q - 1),
            ("-(q-1)", -(q - 1)),
            ("q", q),
            ("-q", -q),
            ("q+1", q + 1),
            ("(q-1)/2", (q - 1) / 2),
            ("(q+1)/2", (q + 1) / 2),
            ("-(q-1)/2", -(q - 1) / 2),
            ("-(q+1)/2", -(q + 1) / 2),
            ("2q", 2 * q),
            ("-2q", -2 * q),
            ("4095", 4095),
            ("2^14-1", 16383),
            ("2^14", 16384),
            ("-2^14", -16384),
            ("-2^14-1", -16385),
            ("2^15-1", 32767),
            ("-2^15", -32768),
            ("-2^15+1", -32767),
            ("3q", 3 * q),
            ("-3q", -3 * q),
        ];
        v.iter().filter(|(_, x)| dom.contains(*x)).map(|(n, x)| (n.to_string(), *x)).collect()
    }

    /// Polynomial (or block, len = d) boundary patterns
    pub fn poly_patterns(&self, len: usize, dom: Dom) -> Vec<(String, Vec<i16>)> {
        let mut out = Vec::new();
        let vals = Self::coeff_values(dom);
        for (name, x) in &vals {
            out.push((format!("c={name}"), vec![*x as i16; len]));
        }
        // alternating with zero, and alternating extremes of the domain
        for (name, x) in &vals {
            if ["q-1", "-(q-1)", "2^15-1", "-2^15", "2^14", "-2^14", "-q"].contains(&name.as_str()) {
                out.push((format!("alt0-{name}"), (0..len).map(|j| if j % 2 == 0 { *x as i16 } else { 0 }).collect()));
            }
        }
        let (lo, hi) = dom.bounds();
        out.push(("alt-lo-hi".into(), (0..len).map(|j| if j % 2 == 0 { lo as i16 } else { hi as i16 }).collect()));
        // one coefficient only (positions: ends, block edges, middle)
        let mut pos = vec![0usize, 1, len - 1];
        if len > 8 {
            let (d, n2) = (self.p.d, len / 2);
            pos.extend([d - 1, d, 2 * d - 1, 2 * d, n2 - 1, n2, n2 + 1]);
        }
        pos.sort_unstable();
        pos.dedup();
        for &j in &pos {
            for (vn, v) in [("q-1", Q - 1), ("-1", -1), ("hi", hi)] {
                let mut a = vec![0i16; len];
                a[j] = v as i16;
                out.push((format!("one@{j}={vn}"), a));
            }
        }
        // Ternary-like: all +1, ends only, block of -1
        out.push(("t-ends".into(), (0..len).map(|j| if j == 0 { 1 } else if j == len - 1 { -1 } else { 0 }).collect()));
        out.push(("t-alt".into(), (0..len).map(|j| [1i16, -1, 0][j % 3]).collect()));
        out
    }

    /// Sweep of every value of the domain over a polynomial (T3, elementwise functions)
    pub fn sweep(&self, dom: Dom) -> Vec<(String, Vec<i16>)> {
        let (lo, hi) = dom.bounds();
        let n = self.p.n;
        let mut out = Vec::new();
        let mut v = lo;
        let mut k = 0;
        while v <= hi {
            let a: Vec<i16> = (0..n).map(|j| (v + j as i32).min(hi) as i16).collect();
            out.push((format!("sweep{k:03}"), a));
            v += n as i32;
            k += 1;
        }
        out
    }

    /// Boundary patterns of one argument kind: (name, encoded argument)
    pub fn boundary(&self, a: Arg) -> Vec<(String, Vec<u8>)> {
        let p = &self.p;
        let mut out: Vec<(String, Vec<u8>)> = Vec::new();
        let enc = |v: &[i16]| W::new().i16s(v).done();
        match a {
            Arg::Bytes(l) => out = byte_patterns(len_of(l, p)),
            Arg::VarBytes(max) => {
                for &l in HASH_LENS.iter().filter(|&&l| l <= max) {
                    out.push((format!("len{l}-00"), W::new().u16(l as u16).bytes(&vec![0; l]).done()));
                    out.push((format!("len{l}-ff"), W::new().u16(l as u16).bytes(&vec![0xff; l]).done()));
                }
            }
            Arg::OutLen(max) => {
                for &l in HASH_LENS.iter().filter(|&&l| l <= max) {
                    out.push((format!("out{l}"), W::new().u16(l as u16).done()));
                }
            }
            Arg::Poly(_, dom) => {
                for (nm, v) in self.poly_patterns(p.n, dom) {
                    out.push((nm, enc(&v)));
                }
            }
            Arg::Block(_, dom) => {
                for (nm, v) in self.poly_patterns(p.d, dom) {
                    out.push((nm, enc(&v)));
                }
            }
            Arg::Zeta => {
                for z in [0i16, 1, -1, 1728, -1728, 1729, -1729, 3456, 32767, -32768] {
                    out.push((format!("zeta={z}"), W::new().i16(z).done()));
                }
            }
            Arg::I16Block => {
                let mut v: Vec<i16> = vec![0, 1, -1, 2, -2, 3456, 3457, 3458, -3456, -3457, -3458, 1728, 1729, -1728, -1729];
                v.extend([16383, 16384, -16384, 32767, -32768, -32767, 6914, -6914, 10371, -10371]);
                v.resize(256, 0);
                out.push(("special".into(), enc(&v)));
            }
            Arg::I32s(n) => {
                let qr = Q * 32768;
                let specials = [0, 1, -1, MONT_MAX, -MONT_MAX, qr - 1, -qr, qr, -qr - 1, Q, -Q, 1 << 16, -(1 << 16)];
                let mut w = W::new();
                for j in 0..n {
                    w.i32(specials[j % specials.len()]);
                }
                out.push(("special".into(), w.done()));
                for (nm, x) in [("max", MONT_MAX), ("min", -MONT_MAX)] {
                    let mut w = W::new();
                    for _ in 0..n {
                        w.i32(x);
                    }
                    out.push((format!("all-{nm}"), w.done()));
                }
            }
            Arg::I16Pairs(n) => {
                let ex = [0i16, 1, -1, 32767, -32768, 3457, -3457];
                let mut w = W::new();
                for j in 0..n {
                    w.i16(ex[j % ex.len()]).i16(ex[(j / ex.len()) % ex.len()]);
                }
                out.push(("corners".into(), w.done()));
            }
            Arg::EncPoly => {
                let n = p.n;
                out.push(("all-0".into(), vec![0; p.polybytes]));
                out.push(("all-q-1".into(), pack12(&vec![(Q - 1) as u16; n])));
                out.push(("all-q".into(), pack12(&vec![Q as u16; n])));
                out.push(("all-ff".into(), vec![0xff; p.polybytes]));
                let base = pack12(&vec![(Q - 1) as u16; n]);
                for j in [0usize, 1, 2, 3, n / 2 - 1, n / 2, n - 2, n - 1] {
                    for v in [Q as u16, Q as u16 + 1, 4095] {
                        out.push((format!("q-1+one@{j}={v}"), set_coeff(&base, j, v)));
                    }
                }
            }
            Arg::Sotp => {
                let buf0 = vec![0u8; p.buf_bytes];
                let buff = vec![0xffu8; p.buf_bytes];
                // a + u2 bit must be 0 or 1 everywhere: edge combinations
                for (nm, av, buf) in [
                    ("a0-buf00", 0i16, &buf0),
                    ("a0-bufff", 0, &buff),
                    ("a1-buf00", 1, &buf0),
                    ("a-1-bufff", -1, &buff),
                    ("a1-bufff", 1, &buff),
                    ("a-1-buf00", -1, &buf0),
                    ("a2-buf00", 2, &buf0),
                    ("a-2-bufff", -2, &buff),
                    ("a32767-buf00", 32767, &buf0),
                    ("a-32768-bufff", -32768, &buff),
                ] {
                    out.push((nm.into(), W::new().i16s(&vec![av; p.n]).bytes(buf).done()));
                }
            }
            Arg::Pk => {
                let (pk, _) = self.keypair(&[0u8; 64]);
                out.push(("pk-valid0".into(), pk.clone()));
                out.push(("pk-validff".into(), self.keypair(&[0xffu8; 64]).0));
                out.push(("pk-zero".into(), vec![0; p.pk_bytes]));
                out.push(("pk-all-q-1".into(), pack12(&vec![(Q - 1) as u16; p.n])));
                out.push(("pk-ff".into(), vec![0xff; p.pk_bytes]));
                for j in [0usize, 1, p.n - 1] {
                    out.push((format!("pk-one@{j}=q"), set_coeff(&pk, j, Q as u16)));
                }
            }
            Arg::Sk => {
                let (_, sk) = self.keypair(&[0u8; 64]);
                out.push(("sk-valid0".into(), sk.clone()));
                out.push(("sk-zero".into(), vec![0; p.sk_bytes]));
                out.push(("sk-ff".into(), vec![0xff; p.sk_bytes]));
                let mut rng = Rng::from_label(&format!("T3/{}/sk-breaks", self.param.name()));
                for (k, nm) in SK_BREAKS.iter().enumerate() {
                    out.push((format!("sk-{nm}"), self.break_sk(&sk, k, &mut rng)));
                }
            }
            Arg::SkCt => {
                for (kname, seed) in [("k00", [0u8; 64]), ("kff", [0xff; 64])] {
                    let (pk, sk) = self.keypair(&seed);
                    let valid = self.enc(&pk, &vec![0; p.msg_bytes]).0;
                    let last = p.ct_bytes - 1;
                    let mut cts: Vec<(&str, Vec<u8>)> =
                        vec![("ct00", vec![0; p.ct_bytes]), ("ctff", vec![0xff; p.ct_bytes]), ("valid", valid.clone())];
                    for (nm, idx, x) in [("b0^ff", 0, 0xff), ("blast^ff", last, 0xff), ("bit0", 0, 1), ("bitlast", last, 0x80)] {
                        let mut c = valid.clone();
                        c[idx] ^= x;
                        cts.push((nm, c));
                    }
                    for (cname, ct) in cts {
                        out.push((format!("{kname}-{cname}"), [sk.clone(), ct].concat()));
                    }
                }
            }
            Arg::Stream => {
                out.push(("stream-00".into(), vec![0; STREAM_BYTES]));
                out.push(("stream-ff".into(), vec![0xff; STREAM_BYTES]));
            }
        }
        out
    }

    pub fn t3(&self, spec: &FuncSpec) -> Vec<Case> {
        let mut out = Vec::new();
        // fixed typical values (the same in every boundary case)
        let base: Vec<Vec<u8>> = {
            let mut rng = Rng::from_label(&format!("T3/{}/{}/base", self.param.name(), spec.name));
            spec.args
                .iter()
                .map(|&a| {
                    let mut w = W::new();
                    self.random_arg(a, 0, &mut rng, &mut w);
                    w.done()
                })
                .collect()
        };
        let put = |out: &mut Vec<Case>, j: usize, name: String, enc: &[u8]| {
            let mut input = Vec::new();
            for (jj, b) in base.iter().enumerate() {
                input.extend_from_slice(if jj == j { enc } else { b });
            }
            out.push((format!("a{j}:{name}"), input));
        };
        for (j, &a) in spec.args.iter().enumerate() {
            for (name, enc) in self.boundary(a) {
                put(&mut out, j, name, &enc);
            }
        }
        if spec.sweep {
            if let Some(Arg::Poly(_, dom)) = spec.args.first() {
                for (name, v) in self.sweep(*dom) {
                    put(&mut out, 0, name, &W::new().i16s(&v).done());
                }
            }
        }
        out
    }
}

/// Bytes drawn by kem_keypair_rng inputs (16 draws of 32 bytes)
pub const STREAM_BYTES: usize = 16 * 32;

/// Names of [`Gen::break_sk`] variants
pub const SK_BREAKS: [&str; 6] = ["fpk-flip", "hinv-noncanon", "f-noncanon", "hinv-zero-block", "f-zero", "hinv-other"];

/// Byte string boundary patterns (3-test-requirements.md section 5)
pub fn byte_patterns(n: usize) -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        ("00".to_string(), vec![0u8; n]),
        ("ff".to_string(), vec![0xffu8; n]),
        ("00ff".to_string(), (0..n).map(|i| if i % 2 == 0 { 0 } else { 0xff }).collect()),
        ("ff00".to_string(), (0..n).map(|i| if i % 2 == 0 { 0xff } else { 0 }).collect()),
    ];
    if n > 0 {
        let mut a = vec![0u8; n];
        a[n - 1] = 1;
        v.push(("last01".into(), a));
        let mut a = vec![0xffu8; n];
        a[n - 1] = 0xfe;
        v.push(("lastfe".into(), a));
    }
    for pos in onehot_positions(n) {
        let mut a = vec![0u8; n];
        a[pos] = 1;
        v.push((format!("one@{pos}"), a));
    }
    v
}

/// Positions of the single non-zero byte: every position up to 64 bytes, else first and last 8
/// and every 61st byte
pub fn onehot_positions(n: usize) -> Vec<usize> {
    if n <= 64 {
        return (0..n).collect();
    }
    let mut v: Vec<usize> = (0..8).chain(n - 8..n).chain((8..n - 8).step_by(61)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pack_roundtrip() {
        let c: Vec<u16> = (0..768).map(|i| (i * 37 % 4096) as u16).collect();
        assert_eq!(unpack12(&pack12(&c)), c);
    }
}
