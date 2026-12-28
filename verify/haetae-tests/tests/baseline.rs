//! `cargo test` checks the baseline: T1, T3, T4, T5 and 100 iterations of the accumulated vector.
//! T2 and the full accumulated vector run with `haetae-verify check`.
//!
//! Targets: the C reference code in both forms (feature `c-ref`, which shows that the baseline
//! reproduces) and `crates/haetae-sig` (feature `rust-impl`, also without C).

#![cfg(any(feature = "c-ref", feature = "rust-impl"))]

use haetae_tests::baseline::{check_accumulated, check_suite, SEARCHED};
use haetae_tests::inputs::Gen;
use haetae_tests::target::Target;
use haetae_tests::{kat, Param};
use std::path::PathBuf;

const TARGETS: &[&dyn Target] = &[
    #[cfg(feature = "c-ref")]
    &haetae_tests::target_c::CRef(haetae_ref::Form::Native),
    // the code paths of 32-bit targets
    #[cfg(feature = "c-ref")]
    &haetae_tests::target_c::CRef(haetae_ref::Form::Word32),
    #[cfg(feature = "rust-impl")]
    &haetae_tests::target_rust::RustImpl,
];

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/haetae")
}

fn suite(name: &str) {
    let mut bad = Vec::new();
    for p in Param::ALL {
        let g = Gen::new(p, TARGETS[0]);
        for t in TARGETS {
            let r = check_suite(*t, &g, name, &dir(), None);
            assert!(!r.is_empty());
            bad.extend(r.into_iter().filter(|x| !x.1.ok() || x.1.unsupported > 0).map(|(id, r)| format!("{} {} {id}: {:?}", t.name(), p.name(), r.first_failures)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn t1_kat() {
    for p in Param::ALL {
        for t in TARGETS {
            let r = kat::check(*t, p, &dir().join("kat")).unwrap();
            assert_eq!(r.pass, 100, "{} {}: {:?}", t.name(), p.name(), r.failures);
        }
    }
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
fn t5_special() {
    suite("T5");
}
#[test]
fn t5_searched() {
    suite(SEARCHED);
}
#[test]
fn accumulated() {
    for p in Param::ALL {
        for t in TARGETS {
            assert_eq!(check_accumulated(*t, p, &dir(), 100), Ok(8), "{}", t.name());
        }
    }
}

/// The sizes of the runner are those of params.h
#[test]
fn sizes() {
    for p in Param::ALL {
        let (g, pp) = (Gen::new(p, TARGETS[0]), p.params());
        let c = |i: usize| g.consts[i] as usize;
        assert_eq!([c(0), c(1), c(2), c(4)], [pp.k, pp.l, pp.m, pp.alpha as usize]);
        assert_eq!([c(18), c(19), c(20), c(22)], [pp.base_hb, pp.base_h, pp.m_hb as usize, pp.m_h as usize]);
        assert_eq!([c(24), c(25), c(26)], [pp.vk_bytes, pp.sk_bytes, pp.sig_bytes]);
    }
}
