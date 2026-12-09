//! 공개 API: 공개키 불러오기(`EncapsulationKey::from_bytes`) + 캡슐화. 입력: 모드 1 B ‖ pk ‖ mu
#![no_main]
use libfuzzer_sys::fuzz_target;
use smaug_t_tests::fuzzing::{differential, fit, split_mode};

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = split_mode(data) else { return };
    let p = mode.params();
    differential(mode, "kem_enc_internal", &fit(rest, p.pk_bytes + p.msg_bytes));
});
