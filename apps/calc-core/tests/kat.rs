//! Official KEM KATs (SMAUG-T, NTRU+) through the name-based API (`kem_by_name`), replayed
//! with the NIST CTR_DRBG. Files: `baseline/smaug-t/kat/`, `baseline/ntru-plus/kat/`.

use calc_core::kat::{parse_rsp, run_record};
use calc_core::{CalcRng, CtrDrbg, kem_by_name};
use std::path::PathBuf;

/// Records checked per parameter set (of 100). The full set is the `kpqc-calc kat` command.
const RECORDS: usize = 10;

fn kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline")
}

fn read(name: &str) -> Option<String> {
    let p = kat_dir().join(name);
    let r = std::fs::read_to_string(&p).ok();
    if r.is_none() {
        eprintln!("SKIP: {} not found", p.display());
    }
    r
}

fn run(alg: &str, file: &str) {
    let Some(rsp) = read(file) else { return };
    let records = parse_rsp(&rsp).unwrap();
    assert_eq!(records.len(), 100);
    let kem = kem_by_name(alg).unwrap();
    for r in records.iter().take(RECORDS) {
        let o = run_record(kem.as_ref(), r).unwrap();
        assert!(
            o.passed(),
            "{alg} count {}: mismatch in {:?}",
            o.count,
            o.mismatches
        );
    }
}

#[test]
fn kat_smaug_t_1() {
    run("smaug-t-1", "smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp");
}

#[test]
fn kat_smaug_t_3() {
    run("smaug-t-3", "smaug-t/kat/PQCkemKAT_smaugt_mode3.rsp");
}

#[test]
fn kat_smaug_t_5() {
    run("smaug-t-5", "smaug-t/kat/PQCkemKAT_smaugt_mode5.rsp");
}

#[test]
fn kat_smaug_t_timer() {
    run("smaug-t-timer", "smaug-t/kat/PQCkemKAT_smaugt_modet.rsp");
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// The DRBG gives the `d`, `seed`, `mu` that `baseline` recorded from the C DRBG
/// (`kat-inputs-<mode>.txt`).
#[test]
fn drbg_matches_c_inputs() {
    for (mode, mu_len) in [("mode1", 32), ("modet", 16)] {
        let (Some(rsp), Some(inputs)) = (
            read(&format!("smaug-t/kat/PQCkemKAT_smaugt_{mode}.rsp")),
            read(&format!("smaug-t/kat/kat-inputs-{mode}.txt")),
        ) else {
            return;
        };
        let records = parse_rsp(&rsp).unwrap();
        for (line, r) in inputs
            .lines()
            .filter(|l| !l.starts_with('#'))
            .zip(&records)
            .take(RECORDS)
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            let mut drbg = CtrDrbg::new(r.seed.as_slice().try_into().unwrap());
            let (mut d, mut seed, mut mu) = ([0u8; 32], [0u8; 32], vec![0u8; mu_len]);
            drbg.fill(&mut d);
            drbg.fill(&mut seed);
            drbg.fill(&mut mu);
            assert_eq!(d.as_slice(), unhex(f[1]), "{mode} count {} d", r.count);
            assert_eq!(
                seed.as_slice(),
                unhex(f[2]),
                "{mode} count {} seed",
                r.count
            );
            assert_eq!(mu, unhex(f[3]), "{mode} count {} mu", r.count);
        }
    }
}

#[test]
fn kat_ntru_plus_768() {
    run("ntru-plus-768", "ntru-plus/kat/NTRU+768/PQCkemKAT_2336.rsp");
}

#[test]
fn kat_ntru_plus_864() {
    run("ntru-plus-864", "ntru-plus/kat/NTRU+864/PQCkemKAT_2624.rsp");
}

#[test]
fn kat_ntru_plus_1152() {
    run(
        "ntru-plus-1152",
        "ntru-plus/kat/NTRU+1152/PQCkemKAT_3488.rsp",
    );
}

/// The DRBG bytes encapsulation drew, fed back as fixed input, reproduce `ct` and `ss`.
/// (The GUI's "Open in KEM" relies on this.) SMAUG-T TiMER and NTRU+ have messages that
/// are not 32 bytes.
#[test]
fn replay_encap_input_reproduces_ct() {
    for (alg, file, len) in [
        ("smaug-t-1", "smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp", 32),
        (
            "smaug-t-timer",
            "smaug-t/kat/PQCkemKAT_smaugt_modet.rsp",
            16,
        ),
        (
            "ntru-plus-768",
            "ntru-plus/kat/NTRU+768/PQCkemKAT_2336.rsp",
            96,
        ),
        (
            "ntru-plus-1152",
            "ntru-plus/kat/NTRU+1152/PQCkemKAT_3488.rsp",
            144,
        ),
    ] {
        let Some(rsp) = read(file) else { return };
        let records = parse_rsp(&rsp).unwrap();
        let kem = kem_by_name(alg).unwrap();
        let r = &records[3];
        let got = calc_core::kat::replay(kem.as_ref(), r).unwrap();
        assert_eq!(got.encap_input.len(), len, "{alg}");
        assert_eq!(kem.sizes().encap_random, len, "{alg}");
        assert!(calc_core::kat::mismatches(r, &got).is_empty(), "{alg}");
        let mut m = calc_core::rng::FixedRng::new(got.encap_input.clone());
        let (ct, ss) = kem.encap(&r.pk, &mut m).unwrap();
        assert_eq!(ct, r.ct, "{alg}");
        assert_eq!(ss.as_slice(), r.ss.as_slice(), "{alg}");
    }
}

/// A record whose ciphertext NTRU+ rejects is reported as a mismatch.
#[test]
fn rejected_ciphertext_is_a_mismatch() {
    let Some(rsp) = read("ntru-plus/kat/NTRU+768/PQCkemKAT_2336.rsp") else {
        return;
    };
    let mut r = parse_rsp(&rsp).unwrap().remove(0);
    r.ct[100] ^= 1;
    let kem = kem_by_name("ntru-plus-768").unwrap();
    assert_eq!(
        run_record(kem.as_ref(), &r).unwrap().mismatches,
        ["ct", "decap"]
    );
}
