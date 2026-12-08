//! T1: 공식 KAT.
//!
//! - `baseline/smaug-t/kat/PQCkemKAT_smaugt_<mode>.rsp`: v1.2.1 zip의 공식 파일 (그대로 복사, 업스트림 `SHA256SUMS`로 확인)
//! - `baseline/smaug-t/kat/kat-inputs-<mode>.txt`: 각 count의 seed(48 B)에서 KAT DRBG로 뽑은
//!   d, seed, μ (C의 `PQCgenKAT_kem.c`와 같은 호출 순서). 대상 구현은 DRBG 없이 이 값으로 시험한다.
//!
//! 판정: keypair_internal(d, seed) = (pk, sk), enc_internal(pk, μ) = (ct, ss), dec(sk, ct) = ss.

use crate::target::{call_guarded, Target};
use crate::{unhex, Mode};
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
        let b = || unhex(&val.to_ascii_lowercase()).unwrap_or_default();
        match k {
            "count" => {
                if let Some(e) = cur.take() {
                    v.push(e);
                }
                cur = Some(KatEntry {
                    count: val.parse().unwrap(),
                    seed: vec![],
                    pk: vec![],
                    sk: vec![],
                    ct: vec![],
                    ss: vec![],
                });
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

/// kat-inputs 파일: 줄마다 `count d seed mu` (hex)
pub fn parse_inputs(text: &str) -> Vec<(usize, Vec<u8>, Vec<u8>, Vec<u8>)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split(' ').collect();
            (p[0].parse().unwrap(), unhex(p[1]).unwrap(), unhex(p[2]).unwrap(), unhex(p[3]).unwrap())
        })
        .collect()
}

#[derive(Default, Debug)]
pub struct KatReport {
    pub entries: usize,
    pub pass: usize,
    pub failures: Vec<String>,
}

pub fn check(t: &dyn Target, mode: Mode, dir: &Path) -> Result<KatReport, String> {
    let rd = |n: String| std::fs::read_to_string(dir.join(&n)).map_err(|e| format!("{n}: {e}"));
    let rsp = parse_rsp(&rd(format!("PQCkemKAT_smaugt_{}.rsp", mode.name()))?);
    let inputs = parse_inputs(&rd(format!("kat-inputs-{}.txt", mode.name()))?);
    if rsp.len() != inputs.len() {
        return Err("rsp와 kat-inputs의 항목 수가 다름".into());
    }
    let mut r = KatReport { entries: rsp.len(), ..Default::default() };
    for (e, (count, d, seed, mu)) in rsp.iter().zip(&inputs) {
        assert_eq!(e.count, *count);
        let mut fail = |m: String| {
            if r.failures.len() < 10 {
                r.failures.push(format!("count {count}: {m}"));
            }
        };
        let kp = match call_guarded(t, mode, "kem_keypair_internal", &[d.as_slice(), seed].concat()) {
            Ok(x) => x,
            Err(err) => {
                fail(format!("keypair {err:?}"));
                continue;
            }
        };
        if kp != [e.pk.as_slice(), &e.sk].concat() {
            fail("pk/sk 다름".into());
            continue;
        }
        let enc = match call_guarded(t, mode, "kem_enc_internal", &[e.pk.as_slice(), mu].concat()) {
            Ok(x) => x,
            Err(err) => {
                fail(format!("enc {err:?}"));
                continue;
            }
        };
        if enc != [e.ct.as_slice(), &e.ss].concat() {
            fail("ct/ss 다름".into());
            continue;
        }
        match call_guarded(t, mode, "kem_dec", &[e.sk.as_slice(), &e.ct].concat()) {
            Ok(ss) if ss == e.ss => r.pass += 1,
            Ok(_) => fail("dec ss 다름".into()),
            Err(err) => fail(format!("dec {err:?}")),
        }
    }
    Ok(r)
}
