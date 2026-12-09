//! 공개 API: 확장 비밀키 불러오기(`from_expanded_bytes`) + 디캡슐레이션. 입력: 모드 1 B ‖ sk ‖ ct
#![no_main]
use libfuzzer_sys::fuzz_target;
use smaug_t_tests::fuzzing::{differential, fit, split_mode};

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = split_mode(data) else { return };
    let p = mode.params();
    differential(mode, "kem_dec", &fit(rest, p.kem_sk_bytes + p.ct_bytes));
});
