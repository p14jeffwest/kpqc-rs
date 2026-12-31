#![allow(clippy::unwrap_used, clippy::manual_assert, clippy::bool_assert_comparison)]
//! Official KAT reproduction (T1) through the public API only.
//!
//! Reads `baseline/smaug-t/kat/` (read-only): the `.rsp` files of SMAUG-T v1.2.1 and
//! `kat-inputs-<mode>.txt`, which lists the `d`, `seed` and `mu` that the KAT DRBG
//! produced for each count. The test is skipped when the files are not present
//! (e.g. in the published crate).

use smaug_t::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, ExpandedDecapsulationKey, KeyExport,
    KeyInit, ParameterSet, SmaugT1, SmaugT3, SmaugT5, SmaugTiMER, TryKeyInit,
};
use std::path::PathBuf;

fn kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/smaug-t/kat")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// RNG that returns fixed bytes (the KAT `mu`).
struct Fixed(Vec<u8>, usize);
impl rand_core::TryRng for Fixed {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.copy_from_slice(&self.0[self.1..self.1 + dst.len()]);
        self.1 += dst.len();
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Fixed {}

struct Entry {
    count: usize,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn parse_rsp(text: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" = ") else { continue };
        match k {
            "count" => {
                if let Some(e) = cur.take() {
                    out.push(e);
                }
                cur = Some(Entry { count: v.parse().unwrap(), pk: vec![], sk: vec![], ct: vec![], ss: vec![] });
            }
            "pk" => cur.as_mut().unwrap().pk = unhex(v),
            "sk" => cur.as_mut().unwrap().sk = unhex(v),
            "ct" => cur.as_mut().unwrap().ct = unhex(v),
            "ss" => cur.as_mut().unwrap().ss = unhex(v),
            _ => {}
        }
    }
    out.extend(cur);
    out
}

fn run<P>(mode: &str)
where
    P: ParameterSet + smaug_t::Kem<EncapsulationKey = EncapsulationKey<P>, DecapsulationKey = DecapsulationKey<P>>,
    EncapsulationKey<P>: Encapsulate<Kem = P>,
    DecapsulationKey<P>: Decapsulate<Kem = P>,
    ExpandedDecapsulationKey<P>: Decapsulate<Kem = P>,
{
    let dir = kat_dir();
    let Ok(rsp) = std::fs::read_to_string(dir.join(format!("PQCkemKAT_smaugt_{mode}.rsp"))) else {
        eprintln!("SKIP: KAT files not found in {}", dir.display());
        return;
    };
    let inputs = std::fs::read_to_string(dir.join(format!("kat-inputs-{mode}.txt"))).unwrap();
    let entries = parse_rsp(&rsp);
    let mut n = 0;
    for (line, e) in inputs.lines().filter(|l| !l.starts_with('#')).zip(entries.iter()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f[0].parse::<usize>().unwrap(), e.count);
        let (d, seed, mu) = (unhex(f[1]), unhex(f[2]), unhex(f[3]));
        assert_eq!(mu.len(), P::MSG_BYTES);

        // key generation from the 64-byte seed d || seed
        let mut seed64 = d.clone();
        seed64.extend_from_slice(&seed);
        let dk = DecapsulationKey::<P>::new(seed64.as_slice().try_into().unwrap());
        let ek = dk.encapsulation_key().clone();
        assert_eq!(ek.to_bytes().as_slice(), e.pk.as_slice(), "{mode} count {} pk", e.count);
        assert_eq!(dk.to_expanded_bytes().as_slice(), e.sk.as_slice(), "{mode} count {} sk", e.count);
        assert_eq!(KeyExport::to_bytes(&dk).as_slice(), seed64.as_slice());

        // encapsulation with mu as the RNG output
        let ek2 = <EncapsulationKey<P> as TryKeyInit>::new(e.pk.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(ek2, ek);
        let (ct, ss) = ek2.encapsulate_with_rng(&mut Fixed(mu, 0));
        assert_eq!(ct.as_slice(), e.ct.as_slice(), "{mode} count {} ct", e.count);
        assert_eq!(ss.as_slice(), e.ss.as_slice(), "{mode} count {} ss", e.count);

        // decapsulation, from the seed and from the expanded key
        assert_eq!(dk.decapsulate(&ct).as_slice(), e.ss.as_slice());
        let dk2 = ExpandedDecapsulationKey::<P>::from_expanded_bytes(e.sk.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(&dk2, dk.expanded());
        assert_eq!(dk2.decapsulate(&ct).as_slice(), e.ss.as_slice());
        let _ = ek2.to_bytes();
        n += 1;
    }
    assert_eq!(n, entries.len());
    assert_eq!(n, 100, "{mode}: expected 100 KAT entries");
}

#[test]
fn kat_mode1() {
    run::<SmaugT1>("mode1");
}

#[test]
fn kat_mode3() {
    run::<SmaugT3>("mode3");
}

#[test]
fn kat_mode5() {
    run::<SmaugT5>("mode5");
}

#[test]
fn kat_modet() {
    run::<SmaugTiMER>("modet");
}

// silence unused import warning for KeyExport (used via trait method resolution)
#[allow(dead_code)]
fn _uses_key_export<P: ParameterSet>(ek: &EncapsulationKey<P>) {
    let _ = KeyExport::to_bytes(ek);
}
