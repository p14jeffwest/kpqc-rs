//! 공개 API: 키 생성(d, seed). 샘플러(hwt, dGaussian)를 거친다. 입력: 모드 1 B ‖ d ‖ seed
#![no_main]
use libfuzzer_sys::fuzz_target;
use smaug_t_tests::fuzzing::{differential, fit, split_mode};

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = split_mode(data) else { return };
    differential(mode, "kem_keypair_internal", &fit(rest, 64));
});
