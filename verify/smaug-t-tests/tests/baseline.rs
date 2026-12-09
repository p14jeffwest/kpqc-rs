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

// ---- Exception table (ADR-0008 D-1) ----

/// 예외 표의 라벨과 입력 판단(`by_input`)이 모든 baseline `kem_dec` 사례에서 같은지.
/// 표에 빠진 사례(패턴 11이 있는데 C 출력을 기대)나 잘못 넣은 사례가 없음을 보인다.
#[cfg(feature = "c-ref")]
#[test]
fn d1_exceptions_match_inputs() {
    use smaug_t_tests::exceptions;
    let b = smaug_t_tests::target_c::CRef;
    let mut n_exc = 0;
    for name in ["T2", "T3", "T4", "T5"] {
        for mode in Mode::ALL {
            for g in suites::groups(name, mode, &b).into_iter().filter(|g| g.func == "kem_dec") {
                for (label, input) in &g.cases {
                    let by_label = exceptions::lookup(name, "kem_dec", label).is_some();
                    let by_input = exceptions::by_input(mode, "kem_dec", input).is_some();
                    assert_eq!(by_label, by_input, "{name} {} {} {label}", mode.name(), g.id);
                    n_exc += by_label as usize;
                }
            }
        }
    }
    assert_eq!(n_exc, 13 * 4, "T4 kem_dec-bad-sk의 13개 사례 x 4개 모드");
}

/// 결정을 따르는 대상: 패턴 11이면 거부, 아니면 C와 같다 (Rust가 할 동작의 모형)
#[cfg(feature = "c-ref")]
struct Decided {
    reject: bool,
}

#[cfg(feature = "c-ref")]
impl Target for Decided {
    fn name(&self) -> &str {
        "c-ref + D-1"
    }
    fn call(&self, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, smaug_t_tests::target::CallError> {
        if self.reject && smaug_t_tests::exceptions::by_input(mode, func, input).is_some() {
            return Err(smaug_t_tests::target::CallError::Rejected);
        }
        smaug_t_tests::target_c::CRef.call(mode, func, input)
    }
}

/// 예외 표가 실행기에 적용되는지: 거부하는 대상은 통과, C처럼 받아들이는 대상은 13건 실패
#[cfg(feature = "c-ref")]
#[test]
fn d1_table_applied() {
    let b = smaug_t_tests::target_c::CRef;
    for mode in Mode::ALL {
        let g = suites::groups("T4", mode, &b).into_iter().find(|g| g.id == "kem_dec-bad-sk").unwrap();
        let f = baseline::read(&dir().join("T4").join(mode.name()).join("kem_dec-bad-sk.txt")).unwrap();
        let ok = baseline::check(&Decided { reject: true }, mode, &f, &g.cases);
        assert!(ok.ok() && ok.excepted == 13 && ok.pass == f.cases.len(), "{mode:?}: {ok:?}");
        let naive = baseline::check(&Decided { reject: false }, mode, &f, &g.cases);
        assert_eq!(naive.fail, 13, "{mode:?}: {naive:?}");
        // C 참조 코드 자체는 예외 표를 쓰지 않는다
        assert!(baseline::check(&b, mode, &f, &g.cases).ok());
    }
}
