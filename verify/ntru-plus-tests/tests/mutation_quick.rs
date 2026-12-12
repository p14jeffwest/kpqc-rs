//! Fast comparison for mutation testing (cargo-mutants): feeds the same inputs to C and Rust and
//! compares directly (no baseline output files). T2: first 32 cases per function; T5: first 512
//! per group; T3 and T4: all. The full baseline check is `ntrup-verify check --target rust`
//! (3-test-design.md section 9).
#![cfg(all(feature = "c-ref", feature = "rust-impl"))]

use ntru_plus_tests::catalog::FUNCS;
use ntru_plus_tests::fuzzing::differential;
use ntru_plus_tests::inputs::Gen;
use ntru_plus_tests::target_c::CRef;
use ntru_plus_tests::{suites, Param};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/ntru-plus")
}

fn run(suite: &str, limit: usize) {
    for p in Param::ALL {
        for g in suites::groups(suite, p, &CRef, &dir()) {
            for c in g.cases.iter().take(limit) {
                differential(p, g.func, &c.1);
            }
        }
    }
}

#[test]
fn quick_t2() {
    // the generator draws cases in order, so these are the first 32 cases of baseline T2
    for p in Param::ALL {
        let g = Gen::new(p, &CRef);
        for f in FUNCS.iter().filter(|f| f.applies(p)) {
            let mut spec = *f;
            spec.t2 = spec.t2.min(32);
            for (_, input) in g.t2(&spec) {
                differential(p, f.name, &input);
            }
        }
    }
}
#[test]
fn quick_t3() {
    run("T3", usize::MAX);
}
#[test]
fn quick_t4() {
    run("T4", usize::MAX);
}
#[test]
fn quick_t5() {
    run("T5", 512);
}
