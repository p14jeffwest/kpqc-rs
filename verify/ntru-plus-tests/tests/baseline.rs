//! `cargo test` checks the baseline (quick set: T1, T3, T4, T5; T2 and the full accumulated
//! vector run with `ntrup-verify check`). Design: docs/ntru-plus/3-test-design.md.
//!
//! Target: the Rust implementation when feature `rust-impl` is on, otherwise the C reference
//! (shows that the baseline itself reproduces).

use ntru_plus_tests::target::Target;
use ntru_plus_tests::{baseline, kat, suites, Param};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/ntru-plus")
}

fn target() -> Box<dyn Target> {
    #[cfg(feature = "rust-impl")]
    return Box::new(ntru_plus_tests::target_rust::RustImpl);
    #[cfg(not(feature = "rust-impl"))]
    return Box::new(ntru_plus_tests::target_c::CRef);
}

/// Builds inputs that need a working KEM (key pairs, ciphertexts); C when available
fn builder() -> Box<dyn Target> {
    #[cfg(feature = "c-ref")]
    return Box::new(ntru_plus_tests::target_c::CRef);
    #[cfg(not(feature = "c-ref"))]
    return target();
}

#[test]
fn t1_kat() {
    let t = target();
    for p in Param::ALL {
        let r = kat::check(t.as_ref(), p, &dir().join("kat")).unwrap();
        assert_eq!(r.pass, r.entries, "{}: {:?}", p.name(), r.failures);
    }
}

fn suite(name: &str) {
    let (t, b) = (target(), builder());
    let mut bad = Vec::new();
    for p in Param::ALL {
        for g in suites::groups(name, p, b.as_ref(), &dir()) {
            let path = dir().join(name).join(p.name()).join(format!("{}.txt", g.id));
            let f = baseline::read(&path).unwrap();
            let r = baseline::check(t.as_ref(), p, &f, &g.cases);
            if !r.ok() {
                bad.push(format!("{} {}: {:?}", p.name(), g.id, r.first_failures));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn t3_boundary() {
    suite("T3");
}
#[test]
fn t4_malformed() {
    suite("T4");
}
#[test]
fn t5_exceptional() {
    suite("T5");
}

/// T5: every ePrint 2023/1188 vector passes re-encryption in C and is rejected only by the
/// SOTP binary check (the vectors are asserted while built; here: the file is not empty and every
/// output is the C failure output 1 || 0^32, compared in the file's form)
#[test]
fn t5_malleable_rejected() {
    for p in Param::ALL {
        let f = baseline::read(&dir().join("T5").join(p.name()).join("kem_dec-sotp-malleable.txt")).unwrap();
        assert!(!f.cases.is_empty(), "{}", p.name());
        let fail = [vec![1u8], vec![0u8; 32]].concat();
        let want = if f.full { fail } else { ntru_plus_tests::sha256(&fail)[..8].to_vec() };
        for c in &f.cases {
            assert_eq!(c.2, want, "{} {}", p.name(), c.0);
        }
    }
}
