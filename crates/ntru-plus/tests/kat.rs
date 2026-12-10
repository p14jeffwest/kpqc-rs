#![allow(clippy::unwrap_used, clippy::manual_assert, clippy::panic)]
//! Official KAT reproduction (T1) through the public API only.
//!
//! Reads `baseline/ntru-plus/kat/` (read-only): the official `.rsp` files and
//! `kat-inputs-<n>.txt`, which lists the bytes the KAT DRBG produced for each count (every
//! 32-byte draw for `f` until it is invertible, the same for `g`, then `m`; ADR-0016 D-3).
//! The test is skipped when the files are not present (e.g. in the published crate).

use ntru_plus::{
    DecapsulationKey, Encapsulate, EncapsulationKey, ExpandedDecapsulationKey, Generate, Kem,
    KeyExport, KeyInit, NtruPlus768, NtruPlus864, NtruPlus1152, ParameterSet, SharedKeySize,
    TryDecapsulate, TryKeyInit,
};
use std::path::PathBuf;

fn kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/ntru-plus/kat")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// RNG that replays fixed bytes and counts them.
struct Replay(Vec<u8>, usize);
impl rand_core::TryRng for Replay {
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
impl rand_core::TryCryptoRng for Replay {}

#[derive(Default)]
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
                out.extend(cur.take());
                cur = Some(Entry { count: v.parse().unwrap(), ..Entry::default() });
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

fn run<P>(sk_name: usize) -> usize
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            DecapsulationKey = DecapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
    EncapsulationKey<P>: Encapsulate<Kem = P>,
{
    let n = &P::NAME[5..];
    let dir = kat_dir();
    let Ok(rsp) = std::fs::read_to_string(dir.join(format!("NTRU+{n}/PQCkemKAT_{sk_name}.rsp"))) else {
        eprintln!("SKIP: KAT files not found in {}", dir.display());
        return 0;
    };
    let inputs = std::fs::read_to_string(dir.join(format!("kat-inputs-{n}.txt"))).unwrap();
    let entries = parse_rsp(&rsp);
    assert_eq!(entries.len(), 100);
    let mut retries = 0;
    for (e, line) in entries.iter().zip(inputs.lines().filter(|l| !l.starts_with('#'))) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(cols[0].parse::<usize>().unwrap(), e.count);
        let f_draws: Vec<Vec<u8>> = cols[1].split(',').map(unhex).collect();
        let g_draws: Vec<Vec<u8>> = cols[2].split(',').map(unhex).collect();
        let m = unhex(cols[3]);
        if f_draws.len() + g_draws.len() > 2 {
            retries += 1;
        }

        // Generate with the replayed DRBG output: same draws as C crypto_kem_keypair
        let stream: Vec<u8> = f_draws.iter().chain(&g_draws).flatten().copied().collect();
        let mut rng = Replay(stream.clone(), 0);
        let dk = DecapsulationKey::<P>::try_generate_from_rng(&mut rng).unwrap();
        assert_eq!(rng.1, stream.len(), "{n} count {} bytes drawn", e.count);
        let ek = dk.encapsulation_key().clone();
        assert_eq!(ek.to_bytes().as_slice(), &e.pk[..], "{n} count {} pk", e.count);
        assert_eq!(dk.to_expanded_bytes().as_slice(), &e.sk[..], "{n} count {} sk", e.count);

        // the seed is the two accepted draws; KeyInit from it gives the same key
        let seed = KeyExport::to_bytes(&dk);
        assert_eq!(&seed[..32], &f_draws.last().unwrap()[..]);
        assert_eq!(&seed[32..], &g_draws.last().unwrap()[..]);
        let dk2 = DecapsulationKey::<P>::new(&seed);
        assert_eq!(dk2, dk);

        // encapsulation draws m (n/8 bytes) in one call
        let ek2 = EncapsulationKey::<P>::new(e.pk.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(ek2, ek);
        let mut rng = Replay(m.clone(), 0);
        let (ct, ss) = ek2.encapsulate_with_rng(&mut rng);
        assert_eq!(rng.1, m.len());
        assert_eq!(ct.as_slice(), &e.ct[..], "{n} count {} ct", e.count);
        assert_eq!(ss.as_slice(), &e.ss[..], "{n} count {} ss", e.count);

        // decapsulation with both key types
        assert_eq!(dk.try_decapsulate(&ct).unwrap().as_slice(), &e.ss[..]);
        let xdk = ExpandedDecapsulationKey::<P>::from_expanded_bytes(e.sk.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(&xdk, dk.expanded());
        assert_eq!(xdk.encapsulation_key().to_bytes().as_slice(), &e.pk[..]);
        assert_eq!(xdk.try_decapsulate(&ct).unwrap().as_slice(), &e.ss[..]);
    }
    retries
}

#[test]
fn kat_768() {
    assert_eq!(run::<NtruPlus768>(2336), 0);
}

#[test]
fn kat_864() {
    assert_eq!(run::<NtruPlus864>(2624), 0);
}

#[test]
fn kat_1152() {
    // 3-test-design T1: 61 of the 100 counts redraw f or g
    let r = run::<NtruPlus1152>(3488);
    assert!(r == 61 || r == 0, "{r}");
}
