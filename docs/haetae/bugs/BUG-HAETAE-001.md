# BUG-HAETAE-001 Deterministic signing differs between specification and reference

- 발견일: 2026-12-12
- 발견 단계: 1
- 종류: 명세 불일치
- 대상: 명세 261204 (v1.2.1) 그림 8(21쪽) 2행, 그림 14(30쪽) 4행. 참조 코드 1.2.1 `src/sign.c` `crypto_sign_signature_internal` 240–242행. KS 표준 초안(2026-08-31) 알고리즘 52
- 상태: 원본에 알림 (2026-12-13, https://github.com/CryptoLabInc/HAETAE/issues/1)

## 정의

명세가 "결정적 버전"이라고 부르는 서명은 `seed_ybb := H_gen(K, μ)`이다. 하지만 참조 코드는 언제나 `seed_ybb = SHAKE256(K ‖ rnd ‖ μ)`로 32바이트 `rnd`를 함께 흡수한다. 그래서 명세의 결정적 서명은 참조 코드의 어떤 입력으로도 재현되지 않는다. 결정적 서명을 쓰려면 `rnd`에 무엇을 넣어야 하는지를 명세 1.2.1은 말하지 않는다.

## 재현

- 명세 261204 4.2절(5쪽 끝): "signing … is strictly deterministic with respect to sk and msg", 확장으로 `seed_ybb = H_gen(K, seed_sign, μ)`. 그림 8 2행과 그림 14 4행은 `H_gen(K, μ)`다.
- 같은 명세 5절(33쪽): "the internal signing algorithm always takes the 256-bit seed seed_sign".
- 참조 코드 1.2.1 `sign.c:240`: `xof256_absorb_thrice(&state, key, 32, rnd, 32, mu, 64)`. `rnd`를 빼는 경로가 없다.
- KS 표준 초안(1.2.0 Preview, 2026-08-31) 9.1.2 알고리즘 52: "결정적 서명 모드일 경우 seed_sig ← 0^32". 코드와 맞는 쪽은 이 초안이다.
- 공식 KAT는 `rnd`를 DRBG에서 뽑는다. 결정적 모드의 KAT는 없다.

## 올바른 동작

판단 근거가 둘로 갈린다. KS 초안과 코드는 "결정적 = `rnd = 0^32`"이고, 명세 1.2.1 그림은 "결정적 = `rnd` 없음"이다. 두 정의의 출력은 다르다. FIPS 204(ML-DSA)도 결정적 변형을 `rnd = 0^32`로 정의하므로, 코드와 KS 초안 쪽이 의도라고 본다.

## 처리 결정

- Rust 구현은 코드와 KS 초안을 따른다. 결정적 서명은 `rnd = 0^32`로 한다. 명세 그림의 `H_gen(K, μ)`는 구현하지 않는다.
- KAT 영향 없음 (KAT는 무작위 `rnd`를 씀).
- 3단계에서 C 1.2.1을 `rnd = 0^32`로 실행해 결정적 서명 벡터를 따로 만든다.
- 구현 문서(rustdoc)에 "deterministic = all-zero rnd, as in the KS draft and the reference code"를 적는다.

## 외부 알림

Jeff 결정 (2026-12-12): 원저자에게 알린다. BUG-HAETAE-002와 함께 `CryptoLabInc/HAETAE` GitHub 이슈 하나로 낸다. 초안은 `../upstream-notice-draft.md` 1절이다. Jeff가 2026-12-13에 게시했다: https://github.com/CryptoLabInc/HAETAE/issues/1. 회신은 그 문서의 "기록"에 적는다.
