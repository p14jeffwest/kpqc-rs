//! T1: official KAT.
//!
//! - `baseline/ntru-plus/kat/NTRU+<n>/PQCkemKAT_<sk>.{req,rsp}`: the official files (copied as is
//!   from `KAT/` of main 0c64867; identical to the hash-bound zip, 1-analysis-report section 3).
//! - `baseline/ntru-plus/kat/kat-inputs-<n>.txt`: for each count, every `randombytes` output of
//!   the KAT generator, re-derived with its DRBG (kat/rng.c) in the call order of crypto_kem_keypair
//!   and crypto_kem_enc: the 32-byte f draws (the last one is invertible), the 32-byte g draws,
//!   then m (n/8 bytes). Targets need no DRBG (ADR-0016 D-3: replay, no Rust CTR_DRBG).
//!
//! Checks per count: derandomized key generation and encapsulation (hazmat), the KeyInit seed path,
//! the trait path with a replayed RNG (Generate draws f then g, 32 bytes at a time; Encapsulate
//! draws n/8 bytes once), decapsulation, and the expanded-key import.

use crate::codec::W;
use crate::target::{call_guarded, Target};
use crate::{unhex, Param};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct KatEntry {
    pub count: usize,
    pub seed: Vec<u8>,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    pub ct: Vec<u8>,
    pub ss: Vec<u8>,
}

pub fn parse_rsp(text: &str) -> Vec<KatEntry> {
    let mut v = Vec::new();
    let mut cur: Option<KatEntry> = None;
    for line in text.lines() {
        let Some((k, val)) = line.split_once(" = ") else { continue };
        let b = || unhex(&val.trim().to_ascii_lowercase()).unwrap_or_default();
        match k {
            "count" => {
                if let Some(e) = cur.take() {
                    v.push(e);
                }
                cur = Some(KatEntry { count: val.trim().parse().unwrap(), seed: vec![], pk: vec![], sk: vec![], ct: vec![], ss: vec![] });
            }
            "seed" => cur.as_mut().unwrap().seed = b(),
            "pk" => cur.as_mut().unwrap().pk = b(),
            "sk" => cur.as_mut().unwrap().sk = b(),
            "ct" => cur.as_mut().unwrap().ct = b(),
            "ss" => cur.as_mut().unwrap().ss = b(),
            _ => {}
        }
    }
    v.extend(cur);
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KatInputs {
    pub count: usize,
    pub f_draws: Vec<Vec<u8>>,
    pub g_draws: Vec<Vec<u8>>,
    pub m: Vec<u8>,
}

impl KatInputs {
    pub fn render(&self) -> String {
        let j = |v: &[Vec<u8>]| v.iter().map(|x| crate::hex(x)).collect::<Vec<_>>().join(",");
        format!("{} {} {} {}\n", self.count, j(&self.f_draws), j(&self.g_draws), crate::hex(&self.m))
    }
    pub fn stream(&self) -> Vec<u8> {
        self.f_draws.iter().chain(&self.g_draws).flatten().copied().collect()
    }
}

/// kat-inputs file: one line per count, `count fdraws gdraws m` (draws hex, comma separated)
pub fn parse_inputs(text: &str) -> Vec<KatInputs> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split(' ').collect();
            let d = |s: &str| s.split(',').map(|x| unhex(x).unwrap()).collect::<Vec<_>>();
            KatInputs { count: p[0].parse().unwrap(), f_draws: d(p[1]), g_draws: d(p[2]), m: unhex(p[3]).unwrap() }
        })
        .collect()
}

pub fn kat_dir(dir: &Path, p: Param) -> std::path::PathBuf {
    dir.join(format!("NTRU+{}", p.name()))
}

pub fn rsp_path(dir: &Path, p: Param) -> std::path::PathBuf {
    kat_dir(dir, p).join(format!("PQCkemKAT_{}.rsp", p.params().kat_sk_name))
}

#[derive(Default, Debug)]
pub struct KatReport {
    pub entries: usize,
    pub pass: usize,
    /// counts whose key generation drew more than one f or g
    pub retries: usize,
    pub unsupported: usize,
    pub failures: Vec<String>,
}

pub fn check(t: &dyn Target, p: Param, dir: &Path) -> Result<KatReport, String> {
    let rsp = parse_rsp(&std::fs::read_to_string(rsp_path(dir, p)).map_err(|e| e.to_string())?);
    let inputs_path = dir.join(format!("kat-inputs-{}.txt", p.name()));
    let inputs = parse_inputs(&std::fs::read_to_string(&inputs_path).map_err(|e| format!("{}: {e}", inputs_path.display()))?);
    if rsp.len() != inputs.len() {
        return Err("rsp and kat-inputs have different entry counts".into());
    }
    let pp = p.params();
    let mut r = KatReport { entries: rsp.len(), ..Default::default() };
    for (e, ki) in rsp.iter().zip(&inputs) {
        assert_eq!(e.count, ki.count);
        r.retries += (ki.f_draws.len() + ki.g_draws.len() > 2) as usize;
        let cf = ki.f_draws.last().unwrap();
        let cg = ki.g_draws.last().unwrap();
        let stream = ki.stream();
        let pk_sk = [e.pk.as_slice(), &e.sk].concat();
        let ok0 = |v: &[u8]| [&[0u8][..], v].concat();
        let checks: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
            ("kem_keypair_derand", [cf.as_slice(), cg].concat(), ok0(&pk_sk)),
            ("kem_keypair_seed", [cf.as_slice(), cg].concat(), pk_sk.clone()),
            (
                "kem_keypair_rng",
                stream.clone(),
                W::new().bytes(&pk_sk).bytes(cf).bytes(cg).u32(stream.len() as u32).done(),
            ),
            ("kem_enc_derand", [e.pk.as_slice(), &ki.m].concat(), ok0(&[e.ct.as_slice(), &e.ss].concat())),
            (
                "kem_enc_rng",
                [e.pk.as_slice(), &ki.m].concat(),
                ok0(&W::new().bytes(&e.ct).bytes(&e.ss).u32(pp.msg_bytes as u32).done()),
            ),
            ("kem_dec", [e.sk.as_slice(), &e.ct].concat(), ok0(&e.ss)),
            ("kem_dec_api", [e.sk.as_slice(), &e.ct].concat(), ok0(&e.ss)),
            ("dk_from_expanded", e.sk.clone(), ok0(&e.pk)),
            ("ek_from_bytes", e.pk.clone(), ok0(&e.pk)),
        ];
        let mut all = true;
        for (f, input, want) in checks {
            match call_guarded(t, p, f, &input) {
                Ok(got) if got == want => {}
                Ok(_) => {
                    all = false;
                    if r.failures.len() < 10 {
                        r.failures.push(format!("count {}: {f} differs", e.count));
                    }
                }
                Err(crate::target::CallError::Unsupported) => r.unsupported += 1,
                Err(err) => {
                    all = false;
                    if r.failures.len() < 10 {
                        r.failures.push(format!("count {}: {f} {err:?}", e.count));
                    }
                }
            }
        }
        r.pass += all as usize;
    }
    Ok(r)
}
