//! 입력 생성: T2(무작위), T3(경계·극단값).
//!
//! - 시드: `"<시험>/<모드>/<함수>"` 라벨의 FNV-1a ([`crate::rng`]).
//! - T2: 사례 i가 짝수면 실제와 비슷한 분포([`Dist`]), 홀수면 u16 전체 균등. 키·암호문 인자는
//!   짝수면 올바른 값(빌더 구현으로 생성), 홀수면 임의 바이트.
//! - T3: 인자 하나를 경계 패턴으로 바꾸고 나머지 인자는 고정 시드의 전형값으로 둔다.
//!
//! 올바른 키·암호문은 빌더([`Target`])로 만든다. 기준 생성 때는 C가 빌더다. C 없이 시험할 때
//! Rust 구현이 빌더가 되면, 빌더가 C와 다를 경우 `inputs-sha256`이 달라져 그 자리에서 드러난다.

use crate::catalog::{len_of, Arg, Dist, FuncSpec, Len, RingKind};
use crate::codec::{Poly, R, W};
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::{Mode, Params, N};

pub type Case = (String, Vec<u8>);

pub struct Gen<'a> {
    pub mode: Mode,
    pub p: Params,
    pub builder: &'a dyn Target,
}

/// 해시 길이 경계 (SHA3-256/SHAKE256 rate 136, SHAKE128 rate 168, SHA3-512 rate 72)
pub const HASH_LENS: [usize; 16] = [0, 1, 31, 32, 33, 71, 72, 73, 135, 136, 137, 167, 168, 169, 272, 273];

impl<'a> Gen<'a> {
    pub fn new(mode: Mode, builder: &'a dyn Target) -> Gen<'a> {
        Gen { mode, p: mode.params(), builder }
    }

    fn build(&self, func: &str, input: &[u8]) -> Vec<u8> {
        call_guarded(self.builder, self.mode, func, input)
            .unwrap_or_else(|e| panic!("빌더({})가 {func}에 실패: {e:?}", self.builder.name()))
    }

    /// (pk, KEM sk)
    pub fn kem_keypair(&self, d: &[u8], seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self.build("kem_keypair_internal", &[d, seed].concat());
        let (pk, sk) = out.split_at(self.p.pk_bytes);
        (pk.to_vec(), sk.to_vec())
    }
    pub fn kem_enc(&self, pk: &[u8], mu: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self.build("kem_enc_internal", &[pk, mu].concat());
        let (ct, ss) = out.split_at(self.p.ct_bytes);
        (ct.to_vec(), ss.to_vec())
    }
    fn pke_keypair(&self, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self.build("indcpa_keypair", seed);
        let (pk, sk) = out.split_at(self.p.pk_bytes);
        (pk.to_vec(), sk.to_vec())
    }
    fn pke_enc(&self, pk: &[u8], mu: &[u8], seed: &[u8]) -> Vec<u8> {
        self.build("indcpa_enc", &[pk, mu, seed].concat())
    }

    fn npolys(&self, a: Arg) -> usize {
        match a {
            Arg::Poly(_) => 1,
            Arg::Vec(_) => self.p.k,
            Arg::Mat(_) => self.p.k * self.p.k,
            _ => unreachable!(),
        }
    }

    fn typical_poly(&self, d: Dist, rng: &mut Rng) -> Poly {
        let mut p = [0i16; N];
        let sh = 16 - self.p.log_q;
        for c in p.iter_mut() {
            *c = match d {
                Dist::Any => rng.u16() as i16,
                Dist::QScaled => ((rng.u16() >> sh) << sh) as i16,
                Dist::Ternary => [-1, 1, 0, 0][rng.below(4) as usize],
            };
        }
        p
    }

    /// 인자 하나의 무작위 값 (T2의 사례 i)
    fn random_arg(&self, spec: &FuncSpec, a: Arg, i: usize, rng: &mut Rng, w: &mut W) {
        let p = &self.p;
        let even = i % 2 == 0;
        match a {
            Arg::Bytes(l) => {
                w.bytes(&rng.bytes(len_of(l, p, spec.bits)));
            }
            Arg::VarBytes(max) => {
                let l = if i < HASH_LENS.len() { HASH_LENS[i].min(max) } else { rng.below(max as u64 + 1) as usize };
                w.u16(l as u16).bytes(&rng.bytes(l));
            }
            Arg::OutLen(max) => {
                let l = if i < HASH_LENS.len() { HASH_LENS[(i + 3) % HASH_LENS.len()].min(max) } else { rng.below(max as u64 + 1) as usize };
                w.u16(l as u16);
            }
            Arg::Poly(d) | Arg::Vec(d) | Arg::Mat(d) => {
                let d = if even { d } else { Dist::Any };
                for _ in 0..self.npolys(a) {
                    w.poly(&self.typical_poly(d, rng));
                }
            }
            Arg::U16s(n) => {
                for _ in 0..n {
                    w.u16(rng.u16());
                }
            }
            Arg::U16Block => {
                for j in 0..256 {
                    w.u16((i * 256 + j) as u16);
                }
            }
            Arg::Shift => {
                w.u8((i % 17) as u8);
            }
            Arg::ModShift => {
                let v = if even {
                    [16 - p.log_p, 16 - p.log_q][(i / 2) % 2] as u8
                } else {
                    rng.below(16) as u8
                };
                w.u8(v);
            }
            Arg::FailCall => {
                w.i8([-1i8, 0, 1, 2][i % 4]);
            }
            Arg::Fails => {
                for _ in 0..p.k {
                    w.u8(rng.below(4) as u8);
                }
            }
            Arg::Pk => {
                if even {
                    let (d, s) = (rng.bytes(32), rng.bytes(32));
                    w.bytes(&self.kem_keypair(&d, &s).0);
                } else {
                    w.bytes(&rng.bytes(p.pk_bytes));
                }
            }
            Arg::KemSkCt => {
                let (d, s) = (rng.bytes(32), rng.bytes(32));
                let (pk, sk) = self.kem_keypair(&d, &s);
                let mut ct = match i % 4 {
                    1 => rng.bytes(p.ct_bytes),
                    _ => self.kem_enc(&pk, &rng.bytes(p.msg_bytes)).0,
                };
                if i % 4 == 3 {
                    let b = rng.below((p.ct_bytes * 8) as u64) as usize;
                    ct[b / 8] ^= 1 << (b % 8);
                }
                w.bytes(&sk).bytes(&ct);
            }
            Arg::PkeSkCt => {
                let (pk, sk) = self.pke_keypair(&rng.bytes(32));
                let mut ct = match i % 4 {
                    1 => rng.bytes(p.ct_bytes),
                    _ => self.pke_enc(&pk, &rng.bytes(p.msg_bytes), &rng.bytes(32)),
                };
                if i % 4 == 3 {
                    let b = rng.below((p.ct_bytes * 8) as u64) as usize;
                    ct[b / 8] ^= 1 << (b % 8);
                }
                w.bytes(&sk).bytes(&ct);
            }
        }
    }

    pub fn t2(&self, spec: &FuncSpec) -> Vec<Case> {
        self.t2_label(spec, &format!("T2/{}/{}", self.mode.name(), spec.name))
    }

    /// T2 생성기를 다른 라벨(시드)로 쓴다 (T7 차등 시험)
    pub fn t2_label(&self, spec: &FuncSpec, label: &str) -> Vec<Case> {
        let mut rng = Rng::from_label(label);
        (0..spec.t2)
            .map(|i| {
                let mut w = W::new();
                for &a in spec.args {
                    self.random_arg(spec, a, i, &mut rng, &mut w);
                }
                (format!("r{i:04}"), w.done())
            })
            .collect()
    }

    /// 인자 종류별 경계 패턴: (이름, 인코딩된 인자)
    pub fn boundary(&self, spec: &FuncSpec, a: Arg) -> Vec<(String, Vec<u8>)> {
        let p = &self.p;
        let mut out: Vec<(String, Vec<u8>)> = Vec::new();
        match a {
            Arg::Bytes(l) => {
                let n = len_of(l, p, spec.bits);
                for (name, v) in byte_patterns(n) {
                    out.push((name, v));
                }
            }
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
            Arg::Poly(_) | Arg::Vec(_) | Arg::Mat(_) => {
                let np = self.npolys(a);
                for (name, poly) in self.poly_patterns() {
                    let mut w = W::new();
                    for _ in 0..np {
                        w.poly(&poly);
                    }
                    out.push((name, w.done()));
                }
            }
            Arg::U16s(n) => {
                for (name, v) in u16_patterns(n, p) {
                    out.push((name, W::new().u16s(&v).done()));
                }
            }
            Arg::U16Block => {
                let mut v: Vec<u16> = vec![0, 1, 2, 0x3ffe, 0x3fff, 0x4000, 0x4001, 0x7ffd, 0x7ffe, 0x7fff, 0x8000, 0x8001];
                v.extend([0xbffe, 0xbfff, 0xc000, 0xc001, 0xfffe, 0xffff]);
                v.resize(256, 0x7fff);
                out.push(("special".into(), W::new().u16s(&v).done()));
            }
            Arg::Shift => {
                for s in 0..=16u8 {
                    out.push((format!("s{s}"), vec![s]));
                }
            }
            Arg::ModShift => {
                for s in 0..=16u8 {
                    out.push((format!("mod{s}"), vec![s]));
                }
            }
            Arg::FailCall => {
                for f in [-1i8, 0, 1, 2, 3] {
                    out.push((format!("fail{f}"), vec![f as u8]));
                }
            }
            Arg::Fails => {
                for (name, f) in [("f0", 0u8), ("f1", 1), ("f3", 3), ("f255", 255)] {
                    out.push((name.into(), vec![f; p.k]));
                }
                let mut v = vec![0u8; p.k];
                v[p.k - 1] = 2;
                out.push(("last2".into(), v));
            }
            Arg::Pk => {
                out.push(("pk00".into(), vec![0; p.pk_bytes]));
                out.push(("pkff".into(), vec![0xff; p.pk_bytes]));
                out.push(("pk-valid0".into(), self.kem_keypair(&[0; 32], &[0; 32]).0));
                out.push(("pk-validff".into(), self.kem_keypair(&[0xff; 32], &[0xff; 32]).0));
            }
            Arg::KemSkCt | Arg::PkeSkCt => {
                let kem = a == Arg::KemSkCt;
                for (kname, seed) in [("k00", [0u8; 32]), ("kff", [0xff; 32])] {
                    let (pk, sk) = if kem { self.kem_keypair(&seed, &seed) } else { self.pke_keypair(&seed) };
                    let valid = if kem {
                        self.kem_enc(&pk, &vec![0; p.msg_bytes]).0
                    } else {
                        self.pke_enc(&pk, &vec![0; p.msg_bytes], &[0; 32])
                    };
                    let last = p.ct_bytes - 1;
                    let mut cts: Vec<(&str, Vec<u8>)> = vec![
                        ("ct00", vec![0; p.ct_bytes]),
                        ("ctff", vec![0xff; p.ct_bytes]),
                        ("valid", valid.clone()),
                    ];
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
        }
        out
    }

    /// Polynomial boundary patterns (3-test-requirements.md section 5)
    pub fn poly_patterns(&self) -> Vec<(String, Poly)> {
        let p = &self.p;
        let q = 1u32 << p.log_q;
        let pp = 1u32 << p.log_p;
        let ppr = 1u32 << p.log_p_prime;
        let (sq, sp, spp) = (16 - p.log_q, 16 - p.log_p, 16 - p.log_p_prime);
        let mut v: Vec<(String, Poly)> = Vec::new();
        let konst = |x: u32| [x as u16 as i16; N];
        // 계수 상수
        let specials: [(&str, u32); 17] = [
            ("0", 0),
            ("1", 1),
            ("2^15-1", 0x7fff),
            ("2^15", 0x8000),
            ("2^16-1", 0xffff),
            ("q-1", q - 1),
            ("q", q),
            ("q/2", q / 2),
            ("q/2-1", q / 2 - 1),
            ("q/2+1", q / 2 + 1),
            ("p-1", pp - 1),
            ("p'-1", ppr - 1),
            // C 내부 표현(상위 비트)으로 올린 값
            ("(q-1)<<", (q - 1) << sq),
            ("(q/2)<<", (q / 2) << sq),
            ("(p-1)<<", (pp - 1) << sp),
            ("(p'-1)<<", (ppr - 1) << spp),
            ("-1", 0xffff_ffff),
        ];
        for (name, x) in specials {
            v.push((format!("c={name}"), konst(x)));
        }
        // 번갈아, 한 계수만
        for (name, x) in [("ffff", 0xffffu16), ("7fff", 0x7fff), ("8000", 0x8000)] {
            let mut a = [0i16; N];
            for j in (0..N).step_by(2) {
                a[j] = x as i16;
            }
            v.push((format!("alt-{name}"), a));
        }
        for pos in [0usize, 1, 7, 8, 63, 64, 127, 128, 255] {
            let mut a = [0i16; N];
            a[pos] = -1;
            v.push((format!("one-{pos}"), a));
        }
        // 3진 비밀 계수
        v.push(("t-all+1".into(), [1; N]));
        let mut a = [0i16; N];
        for j in 0..p.hs {
            a[j] = if j % 2 == 0 { 1 } else { -1 };
        }
        v.push(("t-weight-hs".into(), a));
        let mut a = [0i16; N];
        for j in 100..100 + p.hs.min(N - 100) {
            a[j] = 1;
        }
        v.push(("t-block".into(), a));
        let mut a = [0i16; N];
        a[0] = 1;
        a[255] = -1;
        v.push(("t-ends".into(), a));
        // 반올림 경계 (명세 A.3: ⌊x + 1/2⌋). 2^(16-log p)의 배수 + 절반 ± 1
        for (rn, sh) in [("p", sp), ("p'", spp)] {
            for (dn, d) in [("-1", -1i32), ("0", 0), ("+1", 1)] {
                let mut a = [0i16; N];
                for (j, c) in a.iter_mut().enumerate() {
                    let base = ((j as u32) << sh) as i32 + (1i32 << (sh - 1)) + d;
                    *c = base as u16 as i16;
                }
                v.push((format!("round-{rn}{dn}"), a));
            }
        }
        // D2 판정 경계 (q/4, 3q/4 근처; C 내부 표현은 2^16 스케일)
        for (nm, center) in [("q4", 0x4000i32), ("q34", 0xc000)] {
            let mut a = [0i16; N];
            for (j, c) in a.iter_mut().enumerate() {
                *c = (center + (j as i32 % 16) - 8) as u16 as i16;
            }
            v.push((format!("d2-{nm}"), a));
        }
        v
    }

    pub fn t3(&self, spec: &FuncSpec) -> Vec<Case> {
        let mut out = Vec::new();
        // 고정 전형값 (모든 경계 사례에서 같음)
        let base: Vec<Vec<u8>> = {
            let mut rng = Rng::from_label(&format!("T3/{}/{}/base", self.mode.name(), spec.name));
            spec.args
                .iter()
                .map(|&a| {
                    let mut w = W::new();
                    self.random_arg(spec, a, 0, &mut rng, &mut w);
                    w.done()
                })
                .collect()
        };
        for (j, &a) in spec.args.iter().enumerate() {
            for (name, enc) in self.boundary(spec, a) {
                let mut input = Vec::new();
                for (jj, b) in base.iter().enumerate() {
                    input.extend_from_slice(if jj == j { &enc } else { b });
                }
                out.push((format!("a{j}:{name}"), input));
            }
        }
        out
    }
}

/// Byte-string boundary patterns (3-test-requirements.md section 5, first item)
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

/// 한 바이트만 0이 아닌 위치: 64바이트 이하면 모든 위치, 넘으면 앞뒤 8개와 61바이트 간격
pub fn onehot_positions(n: usize) -> Vec<usize> {
    if n <= 64 {
        return (0..n).collect();
    }
    let mut v: Vec<usize> = (0..8).chain(n - 8..n).chain((8..n - 8).step_by(61)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// rej_sample_mod 경계: 각 i에서 채택·거부가 정확히 갈리는 값을 쓴 난수열
fn u16_patterns(n: usize, _p: &Params) -> Vec<(String, Vec<u16>)> {
    let mut v = vec![
        ("0000".to_string(), vec![0u16; n]),
        ("ffff".to_string(), vec![0xffffu16; n]),
        ("8000".to_string(), vec![0x8000u16; n]),
        ("7fff".to_string(), vec![0x7fffu16; n]),
    ];
    if n == 308 {
        // s = 256 - i, t = 65536 mod s. l = (rand·s) mod 2^16 < t 이면 거부.
        // accept-edge: 각 i에서 l == t (채택되는 가장 작은 l), reject-edge: l == t-1 (t>0일 때)
        let mut acc = vec![0u16; n];
        let mut rej_then_acc = vec![0u16; n];
        for i in 0..256usize {
            let s = (256 - i) as u32;
            let t = 65536 % s;
            acc[i] = find_l(s, t).unwrap_or(0xffff);
            rej_then_acc[i] = if t > 0 { find_l(s, t - 1).unwrap_or(0) } else { acc[i] };
        }
        for j in 256..n {
            acc[j] = 0xffff;
            rej_then_acc[j] = 0xffff;
        }
        v.push(("rej-accept-edge".into(), acc.clone()));
        // 거부를 여러 번: 남은 52개로 다시 뽑다가 소진하는지는 t>0인 i의 수에 달림
        v.push(("rej-reject-edge".into(), rej_then_acc));
        // 거부 52번까지는 채워지고 53번째에서 소진
        let mut exhaust = acc.clone();
        for j in 256..n {
            exhaust[j] = 0;
        }
        for x in exhaust.iter_mut().take(60) {
            *x = 0;
        }
        v.push(("rej-exhaust".into(), exhaust));
    }
    v
}

/// (x·s) mod 2^16 == l 인 x (없으면 None)
fn find_l(s: u32, l: u32) -> Option<u16> {
    (0..=0xffffu32).find(|&x| (x * s) & 0xffff == l).map(|x| x as u16)
}

/// 출력에서 ret 바이트 다음 다항식을 읽는 도우미 (시험 속성 확인용)
pub fn read_ret_poly(b: &[u8]) -> (i8, Option<Poly>) {
    let mut r = R::new(b);
    let ret = r.i8().unwrap_or(0);
    (ret, r.poly())
}

pub fn ring_len(p: &Params, r: RingKind) -> usize {
    len_of(Len::Ring(r), p, 0)
}
