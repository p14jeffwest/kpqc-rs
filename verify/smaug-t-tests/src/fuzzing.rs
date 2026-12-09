//! Shared part of T7 coverage-guided fuzzing (cargo-fuzz). Targets live in `verify/fuzz/fuzz_targets/`.
//!
//! Every target feeds the same input to C and Rust and compares ([`differential`]). Inputs covered by
//! the exception table (ADR-0008 D-1) must be rejected by Rust. A panic on either side is caught by libFuzzer.

use crate::exceptions::{self, Expect};
use crate::target::{CallError, Target};
use crate::target_c::CRef;
use crate::target_rust::RustImpl;
use crate::{hex, Mode};

/// 첫 바이트로 모드를 고르고 나머지를 돌려준다
pub fn split_mode(data: &[u8]) -> Option<(Mode, &[u8])> {
    let (&m, rest) = data.split_first()?;
    Some((Mode::ALL[m as usize % 4], rest))
}

/// 길이를 `n`으로 맞춘다 (모자라면 0으로 채우고, 넘치면 자른다)
pub fn fit(data: &[u8], n: usize) -> Vec<u8> {
    let mut v = data[..data.len().min(n)].to_vec();
    v.resize(n, 0);
    v
}

/// C와 Rust의 결과를 비교한다. 다르면 panic (libFuzzer가 입력을 남긴다).
pub fn differential(mode: Mode, func: &str, input: &[u8]) -> Vec<u8> {
    let c = CRef.call(mode, func, input);
    let r = RustImpl.call(mode, func, input);
    if let Some(Expect::Reject) = exceptions::by_input(mode, func, input) {
        assert!(c.is_ok(), "C가 실패: {} {func}", mode.name());
        assert_eq!(r, Err(CallError::Rejected), "Rust가 거부하지 않음 (ADR-0008 D-1): {} {func}", mode.name());
        return Vec::new();
    }
    match (c, r) {
        (Ok(a), Ok(b)) => {
            assert!(a == b, "차이: {} {func} 입력 {}", mode.name(), hex(input));
            a
        }
        (a, b) => panic!("결과 종류가 다름: {} {func}: C {:?} / Rust {:?}", mode.name(), a.err(), b.err()),
    }
}
