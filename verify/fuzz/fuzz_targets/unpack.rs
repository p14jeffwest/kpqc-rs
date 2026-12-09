//! 직렬화: 임의 바이트를 풀어(C와 비교) 다시 묶었을 때 C와 같은지. 입력: 모드 1 B ‖ 함수 1 B ‖ 바이트
#![no_main]
use libfuzzer_sys::fuzz_target;
use smaug_t_tests::fuzzing::{differential, fit, split_mode};

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = split_mode(data) else { return };
    let Some((&f, rest)) = rest.split_first() else { return };
    let p = mode.params();
    let ring = |bits: u32, n: usize| n * bits as usize * 32;
    let r2 = p.r2_bits;
    let (unpack, pack, len) = match f % 9 {
        0 => ("unpack_enck", "pack_enck", p.pk_bytes),
        1 => ("unpack_ct", "pack_ct", p.ct_bytes),
        2 => ("unpack_deck", "pack_deck", p.pke_sk_bytes),
        3 => ("unpack_s_poly", "pack_s_poly", 64),
        4 => ("unpack_ring_vec", "pack_ring_vec", ring(p.log_q, p.k)),
        5 => ("unpack_ring_p_vec", "pack_ring_p_vec", ring(p.log_p, p.k)),
        6 => ("unpack_ring_p_prime", "pack_ring_p_prime", ring(p.log_p_prime, 1)),
        7 => ("unpack_ring_mat", "pack_ring_mat", ring(p.log_q, p.k * p.k)),
        _ => {
            let b = r2[rest.first().copied().unwrap_or(0) as usize % 3];
            let (u, k) = match b {
                3 => ("unpack_r2_3", "pack_r2_3"),
                4 => ("unpack_r2_4", "pack_r2_4"),
                5 => ("unpack_r2_5", "pack_r2_5"),
                7 => ("unpack_r2_7", "pack_r2_7"),
                8 => ("unpack_r2_8", "pack_r2_8"),
                9 => ("unpack_r2_9", "pack_r2_9"),
                10 => ("unpack_r2_10", "pack_r2_10"),
                _ => ("unpack_r2_11", "pack_r2_11"),
            };
            (u, k, ring(b, 1))
        }
    };
    let bytes = fit(rest, len);
    let decoded = differential(mode, unpack, &bytes);
    // 풀린 값(다항식들)을 다시 묶기. unpack_enck 출력은 seed ‖ A ‖ b 이므로 seed ‖ b로 바꾼다
    let packed_in = if unpack == "unpack_enck" {
        let a_len = p.k * p.k * 512;
        [&decoded[..32], &decoded[32 + a_len..]].concat()
    } else {
        decoded
    };
    let packed = differential(mode, pack, &packed_in);
    assert_eq!(packed, bytes, "왕복이 다름: {} {unpack}", mode.name());
});
