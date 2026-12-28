//! T2 for mutation testing (cargo-mutants, 5-conversion-certificate.md): the first 32 cases of
//! each T2 file against the baseline, Rust only. The other suites are in `baseline.rs`; all of
//! T2 runs with `haetae-verify check --target rust`.
#![cfg(feature = "rust-impl")]

use haetae_tests::baseline::{out_digest, read};
use haetae_tests::inputs::Gen;
use haetae_tests::target::Target;
use haetae_tests::target_rust::RustImpl;
use haetae_tests::{suites, Param};
use std::path::PathBuf;

fn quick_t2(p: Param, keys_from: &dyn Target, use_func: fn(&str) -> bool) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/haetae");
    let g = Gen::new(p, keys_from);
    let mut n = 0;
    for x in suites::groups("T2", &g, &dir) {
        if !use_func(x.func) {
            continue;
        }
        let f = read(&dir.join("T2").join(p.name()).join(format!("{}.txt", x.id))).unwrap();
        for ((label, input), (want_label, _, want)) in x.cases.iter().zip(&f.cases).take(32) {
            assert_eq!(label, want_label);
            let out = RustImpl.call(p, &f.func, input).unwrap();
            assert_eq!(&if f.full { out } else { out_digest(&out) }, want, "{} {label}", x.id);
            n += 1;
        }
    }
    assert!(n > 500, "{n}");
}

#[test]
fn quick_t2_mode2() {
    quick_t2(Param::M2, &RustImpl, |_| true);
}
#[test]
fn quick_t2_mode3() {
    quick_t2(Param::M3, &RustImpl, |_| true);
}
#[test]
fn quick_t2_mode5() {
    quick_t2(Param::M5, &RustImpl, |_| true);
}

/// Functions without a rejection loop, with keys from C. A mutant that makes key generation or
/// signing run forever stops the tests above by a time-out; here it gives a wrong output.
#[cfg(feature = "c-ref")]
#[test]
fn functions_without_loops() {
    fn no_loop(f: &str) -> bool {
        !["keypair", "sign", "api_", "sk_from", "sample_hyperball", "sample_gauss_n", "poly_uniform", "poly_challenge"]
            .iter()
            .any(|x| f.starts_with(x))
    }
    let c = haetae_tests::target_c::CRef(haetae_ref::Form::Native);
    for p in Param::ALL {
        quick_t2(p, &c, no_loop);
    }
}
