//! Fast comparison for mutation testing (cargo-mutants): feeds the same inputs to C and Rust and compares
//! directly (no baseline files). T2: first 32 cases per batch; T5: first 512; T3 and T4: all. Follows the
//! exception table (ADR-0008 D-1). The full baseline check is `smaugt-verify check --target rust`
//! (3-test-design.md section 9).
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
