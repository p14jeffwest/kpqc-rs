//! `cargo test`로 baseline을 확인한다 (빠른 묶음: T1, T3, T4, T5. T2와 누적 벡터 전체는 smaugt-verify check).
//!
//! 대상: 기능 `rust-impl`이 켜져 있으면 Rust 구현, 아니면 C 참조 코드(기준 자체가 재현되는지).

use smaug_t_tests::target::Target;
use smaug_t_tests::{baseline, kat, suites, Mode};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/smaug-t")
}

fn target() -> Box<dyn Target> {
    #[cfg(feature = "rust-impl")]
    return Box::new(smaug_t_tests::target_rust::RustImpl);
    #[cfg(not(feature = "rust-impl"))]
    return Box::new(smaug_t_tests::target_c::CRef);
}

fn builder() -> Box<dyn Target> {
    #[cfg(feature = "c-ref")]
    return Box::new(smaug_t_tests::target_c::CRef);
    #[cfg(not(feature = "c-ref"))]
    return target();
}

#[test]
fn t1_kat() {
    let t = target();
    for mode in Mode::ALL {
        let r = kat::check(t.as_ref(), mode, &dir().join("kat")).unwrap();
        assert_eq!(r.pass, r.entries, "{mode:?}: {:?}", r.failures);
    }
}

fn suite(name: &str) {
    let (t, b) = (target(), builder());
    let mut bad = Vec::new();
    for mode in Mode::ALL {
        for g in suites::groups(name, mode, b.as_ref()) {
            let path = dir().join(name).join(mode.name()).join(format!("{}.txt", g.id));
            let f = baseline::read(&path).unwrap();
            let r = baseline::check(t.as_ref(), mode, &f, &g.cases);
            if !r.ok() {
                bad.push(format!("{} {}: {:?}", mode.name(), g.id, r.first_failures));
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
