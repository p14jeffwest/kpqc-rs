//! T1: official KAT.
//!
//! - `baseline/haetae/kat/PQCsignKAT_haetae_mode<m>.{req,rsp}`: the official files, unchanged.
//! - `baseline/haetae/kat/kat-inputs-<m>.txt`: for each count the bytes that the KAT generator draws
//!   from its DRBG (`PQCgenKAT_sign.c`): key seed (32), rnd (32), context (its length byte is drawn
//!   first). The generator derives them again; targets need no DRBG.
//!
//! Checks per count: the deterministic internal functions, the RNG paths of the public API with the
//! recorded bytes, signing from mu, verification, and import of both keys.

use crate::codec::W;
use crate::target::{call_guarded, CallError, Target};
use crate::{hex, unhex, Param};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct KatEntry {
    pub count: usize,
    pub seed: Vec<u8>,
    pub msg: Vec<u8>,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_rsp(text: &str) -> Vec<KatEntry> {
    let mut v: Vec<KatEntry> = Vec::new();
    let siglen = text.lines().find_map(|l| l.strip_prefix("siglen = ")).unwrap_or("").trim();
    for line in text.lines() {
        let Some((k, val)) = line.split_once(" = ") else { continue };
        let b = || unhex(val.trim()).expect("hex in the .rsp file");
        if k == "count" {
            v.push(KatEntry { count: val.trim().parse().unwrap(), ..Default::default() });
            continue;
        }
        let e = v.last_mut().unwrap();
        match k {
            "seed" => e.seed = b(),
            "msg" => e.msg = b(),
            "pk" => e.pk = b(),
            "sk" => e.sk = b(),
            "sig" => e.sig = b(),
            "mlen" => assert_eq!(val.trim().parse(), Ok(33 * (e.count + 1))),
            "siglen" => assert_eq!(val.trim(), siglen),
            _ => panic!("unknown field {k}"),
        }
    }
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatInputs {
    pub count: usize,
    pub seed: Vec<u8>,
    pub rnd: Vec<u8>,
    pub ctx: Vec<u8>,
}

impl KatInputs {
    pub fn render(&self) -> String {
        format!("{} {} {} {}\n", self.count, hex(&self.seed), hex(&self.rnd), if self.ctx.is_empty() { "-".into() } else { hex(&self.ctx) })
    }
}

pub fn parse_inputs(text: &str) -> Vec<KatInputs> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split(' ').collect();
            KatInputs {
                count: p[0].parse().unwrap(),
                seed: unhex(p[1]).unwrap(),
                rnd: unhex(p[2]).unwrap(),
                ctx: if p[3] == "-" { vec![] } else { unhex(p[3]).unwrap() },
            }
        })
        .collect()
}

pub fn rsp_path(dir: &Path, p: Param) -> PathBuf {
    dir.join(format!("PQCsignKAT_haetae_mode{}.rsp", p.name()))
}
pub fn inputs_path(dir: &Path, p: Param) -> PathBuf {
    dir.join(format!("kat-inputs-{}.txt", p.name()))
}

pub fn load(p: Param, dir: &Path) -> Result<(Vec<KatEntry>, Vec<KatInputs>), String> {
    let read = |f: PathBuf| std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()));
    let (a, b) = (parse_rsp(&read(rsp_path(dir, p))?), parse_inputs(&read(inputs_path(dir, p))?));
    if a.len() != 100 || a.len() != b.len() || a.iter().zip(&b).any(|(x, y)| x.count != y.count) {
        return Err("the .rsp and kat-inputs files do not have the same 100 counts".into());
    }
    Ok((a, b))
}

#[derive(Default, Debug)]
pub struct KatReport {
    pub entries: usize,
    pub pass: usize,
    pub unsupported: usize,
    pub failures: Vec<String>,
}

pub fn check(t: &dyn Target, p: Param, dir: &Path) -> Result<KatReport, String> {
    let (rsp, inputs) = load(p, dir)?;
    let pairs: Vec<_> = rsp.iter().zip(&inputs).collect();
    let mut r = KatReport { entries: rsp.len(), ..Default::default() };
    let ok = || W::new().u8(0);
    let results = crate::par_map(&pairs, |(e, i)| {
        let mu = call_guarded(t, p, "mu", &W::new().bytes(&e.pk).var(&i.ctx).var(&e.msg).done()).unwrap_or_default();
        let both = [&e.pk[..], &e.sk].concat();
        let checks: Vec<(&str, W, W)> = vec![
            ("keypair_internal", W::new().bytes(&i.seed), W::new().bytes(&both)),
            ("api_generate", W::new().var(&i.seed), ok().bytes(&both).bytes(&i.seed).u32(32)),
            ("sign_internal", W::new().bytes(&e.sk).bytes(&i.rnd).var(&i.ctx).var(&e.msg), ok().bytes(&e.sig)),
            ("sign_mu", W::new().bytes(&e.sk).bytes(&i.rnd).bytes(&mu), ok().bytes(&e.sig)),
            ("api_sign_rng", W::new().var(&e.sk).var(&i.rnd).var(&i.ctx).var(&e.msg), ok().bytes(&e.sig).u32(32)),
            ("verify_internal", W::new().bytes(&e.pk).var(&i.ctx).var(&e.msg).var(&e.sig), ok()),
            ("api_verify", W::new().var(&e.pk).var(&i.ctx).var(&e.msg).var(&e.sig), ok()),
            ("sk_from_expanded", W::new().var(&e.sk), ok().bytes(&e.pk)),
            ("vk_from_bytes", W::new().var(&e.pk), ok().bytes(&e.pk)),
        ];
        let (mut fails, mut unsupported) = (Vec::new(), 0);
        for (f, input, want) in checks {
            match call_guarded(t, p, f, &input.done()) {
                Ok(got) if got == want.0 => {}
                Err(CallError::Unsupported) => unsupported += 1,
                Ok(_) => fails.push(format!("count {}: {f} differs", e.count)),
                Err(x) => fails.push(format!("count {}: {f} {x:?}", e.count)),
            }
        }
        (fails, unsupported)
    });
    for (f, u) in results {
        // a function that every KAT needs but the target lacks is not a pass
        r.pass += (f.is_empty() && u == 0) as usize;
        r.unsupported += u;
        r.failures.extend(f);
    }
    Ok(r)
}

/// NIST CTR DRBG (AES-256, no derivation function) of `kat/rng.c`: the bytes drawn for one count.
#[cfg(feature = "c-ref")]
pub fn derive_inputs(count: usize, seed: &[u8]) -> KatInputs {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    struct Drbg {
        key: [u8; 32],
        v: u128,
    }
    impl Drbg {
        fn block(&mut self) -> [u8; 16] {
            self.v = self.v.wrapping_add(1);
            let mut b = GenericArray::from(self.v.to_be_bytes());
            aes::Aes256::new(&GenericArray::from(self.key)).encrypt_block(&mut b);
            b.into()
        }
        fn update(&mut self, data: &[u8; 48]) {
            let t: Vec<u8> = (0..3).flat_map(|_| self.block()).zip(data).map(|(a, b)| a ^ b).collect();
            self.key.copy_from_slice(&t[..32]);
            self.v = u128::from_be_bytes(t[32..].try_into().unwrap());
        }
        fn draw(&mut self, n: usize) -> Vec<u8> {
            let out = (0..n.div_ceil(16)).flat_map(|_| self.block()).take(n).collect();
            self.update(&[0; 48]);
            out
        }
    }
    let mut d = Drbg { key: [0; 32], v: 0 };
    d.update(seed.try_into().unwrap());
    let (seed, rnd) = (d.draw(32), d.draw(32));
    let n = d.draw(1)[0] as usize;
    let ctx = if n > 0 { d.draw(n) } else { vec![] };
    KatInputs { count, seed, rnd, ctx }
}
