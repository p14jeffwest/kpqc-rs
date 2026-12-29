//! T2 for mutation testing (cargo-mutants, 5-verification-certificate.md): the first cases of each
//! T2 file against the baseline, Rust only. The other suites are in `baseline.rs`; all of T2 runs
//! with `aimer-verify check --target rust`.
#![cfg(feature = "rust-impl")]

use aimer_tests::baseline::{out_digest, read};
use aimer_tests::inputs::Gen;
use aimer_tests::target::Target;
use aimer_tests::target_rust::RustImpl;
use aimer_tests::{suites, Param};
use std::path::PathBuf;

/// The first `take` cases of every T2 file of `p` whose function passes `use_func`
fn quick_t2(p: Param, keys_from: &dyn Target, take: usize, use_func: fn(&str) -> bool) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/aimer");
    let g = Gen::new(p, keys_from);
    let mut n = 0;
    for x in suites::groups("T2", &g, &dir) {
        if x.func == "params" || !use_func(x.func) {
            continue;
        }
        let f = read(&dir.join("T2").join(p.name()).join(format!("{}.txt", x.id))).unwrap();
        for ((label, input), (want_label, _, want)) in x.cases.iter().zip(&f.cases).take(take) {
            assert_eq!(label, want_label);
            let out = RustImpl.call(p, &f.func, input).unwrap();
            assert_eq!(&if f.full { out } else { out_digest(&out) }, want, "{} {label}", x.id);
            n += 1;
        }
    }
    assert!(n >= 10, "{n}");
}

/// Signing and verification are slow: fewer cases of those
fn not_slow(f: &str) -> bool {
    !matches!(f, "sign_internal" | "sign_mu" | "verify_internal" | "phase1" | "phase2") && !f.starts_with("api_sign") && !f.starts_with("api_verify")
}
fn slow(f: &str) -> bool {
    !not_slow(f)
}

macro_rules! sets {
    ($($name:ident $p:ident;)*) => {$(
        #[test]
        fn $name() {
            quick_t2(Param::$p, &RustImpl, 32, not_slow);
            quick_t2(Param::$p, &RustImpl, if Param::$p.slow() { 2 } else { 4 }, slow);
        }
    )*};
}
sets! {
    quick_t2_128f P128f;
    quick_t2_128s P128s;
    quick_t2_192f P192f;
    quick_t2_192s P192s;
    quick_t2_256f P256f;
    quick_t2_256s P256s;
}
