//! 변이 시험(cargo-mutants)용 빠른 비교: 같은 입력을 C와 Rust에 넣어 바로 비교한다 (baseline 파일 없이).
//! T2는 묶음마다 앞의 32건, T5는 앞의 512건, T3·T4는 전부. 예외 표(ADR-0008 D-1)를 따른다.
//! 전체 baseline 비교는 `smaugt-verify check --target rust` (3-테스트설계서.md 9절).
#![cfg(all(feature = "c-ref", feature = "rust-impl"))]

use smaug_t_tests::catalog::FUNCS;
use smaug_t_tests::fuzzing::differential;
use smaug_t_tests::inputs::Gen;
use smaug_t_tests::target_c::CRef;
use smaug_t_tests::{suites, Mode};

fn run(suite: &str, limit: usize) {
    for mode in Mode::ALL {
        for g in suites::groups(suite, mode, &CRef) {
            for (_, input) in g.cases.iter().take(limit) {
                differential(mode, g.func, input);
            }
        }
    }
}

#[test]
fn quick_t2() {
    // 앞 32건만 만든다 (생성기는 사례 순서대로 뽑으므로 baseline T2의 앞 32건과 같다)
    for mode in Mode::ALL {
        let g = Gen::new(mode, &CRef);
        for f in FUNCS.iter().filter(|f| f.applies(mode)) {
            let mut spec = *f;
            spec.t2 = spec.t2.min(32);
            for (_, input) in g.t2(&spec) {
                differential(mode, f.name, &input);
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
    // 비트 뒤집기 묶음은 수천 건이라 묶음마다 앞 512건
    run("T5", 512);
}
