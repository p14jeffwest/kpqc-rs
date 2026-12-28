# BUG-HAETAE-003 Reference code up to 1.2.0 has defects fixed in 1.2.1

- 발견일: 2026-12-12 (원저자가 명세 261204 부록 D.3에 적은 내용을 코드로 확인)
- 발견 단계: 1
- 종류: 명세 불일치, 상수 시간 위반, 기타
- 대상: 참조 코드 1.1.2(2026-02-04)와 1.2.0(2026-08-25). 같은 코드를 따르는 KpqClean_ver2 `c20b422` `crypto_sign/HAETAE{2,3,5}/clean`(= 1.1.2), 한성대 `kpqc-haetae-native` `3748ed7`(= 1.1.2), crates.io `kpqc` 0.2.1 `vendor/HAETAE`(= 1.2.0)
- 상태: 원본에서 수정됨 (참조 코드 1.2.1, 2026-12-04). 1.1.2와 1.2.0 패키지는 그대로 배포 중

## 정의

명세 261204 부록 D.3은 1.2.0 참조 코드의 결함을 1.2.1에서 고쳤다고 쓴다. 1.1.2도 같은 코드라 같은 결함이 있다 (1.1.2와 1.2.0의 차이는 가우시안 샘플러뿐, 1-analysis-report 1.3절). 이 프로젝트의 기준(1.2.1)에는 없다. 하지만 비교 대상인 다른 구현들이 이 판을 따른다.

| 번호 | 결함 | 1.1.2 / 1.2.0 위치 | 영향 |
|---|---|---|---|
| a | 챌린지 해시가 64바이트 μ 중 앞 32바이트만 씀 | `poly_challenge(…, mu[HAETAE_SEEDBYTES])`, `verify_internal`의 `mu[32]` | 앞 256비트가 같은 두 메시지는 서명을 공유한다. 그런 쌍을 찾는 데 약 2^128. HAETAE-3, -5의 보안 목표보다 낮다 (D.3) |
| b | `b`, `b'` 스트림의 카운터를 올리지 않음 | `polyfixveclk_sample_hyperball` 끝, `shake256(b, …, ni)` 뒤 `ni++` 없음 | 서명이 다시 시도되면 같은 스트림이 다음 y의 첫 다항식에 쓰인다. y가 직전 시도의 b, b'와 연관된다 (D.3) |
| c | 검증 키 계수 범위를 검사하지 않음 | `unpack_vk`가 `void` | HAETAE-5 검증 키에 여러 인코딩이 생긴다 (v와 v+q). 명세 1.2.1 그림 15는 거부를 요구한다 |
| d | 키 거부 함수 N의 고정소수 평가 | `polyvecmk_sk_singular_value` | 최솟값이 여러 개면 모두 가중치 r을 받아 N을 낮게 잡는다. HAETAE-5에 여유(ν=160)가 없다 (D.3, 5.1절) |
| e | 키 거부 비교가 비밀값의 부동소수 비교 | `sign.c` `squared_singular_value > HAETAE_GAMMA * HAETAE_GAMMA * HAETAE_N` (double) | FPU가 없는 대상에서는 소프트 부동소수 루틴이 가변 시간이다 (1.2.1 `sign.c:19` 주석). 상수 시간 위반 후보 |
| f | 서명 둘째 거부 검사가 열린 공 | `sign.c` `reject2` (`- 1` 없음) | 경계에서 명세(닫힌 공)와 다름. 확률 약 2^−43 (5.3절) |
| g | 하이퍼볼 샘플러 정밀도 | `sampler.c`, `fixpoint.c` | 1.2.0: CDT "작다" 개수, 2^−60 반올림, 역제곱근 상대 오차 약 2^−65. 1.1.2는 16비트 CDT 64항 (D.2) |
| h | 비밀값 소거 없음, 값 장벽 없음, 챌린지 샘플링이 가변 시간 | 전체 | 1.2.1에서 `secure_clear.h`, `ct.h`를 넣었다 |
| i | 잘못된 서명 키로 서명하면 무한 루프 | `crypto_sign_signature_internal` | 1.2.1은 2^16 논스 뒤 `-1`을 돌려준다 |

## 재현

- 코드 대조: `diff -r --strip-trailing-cr reference/haetae/v1.2.0/HAETAE-1.2.0/reference_implementation reference/haetae/v1.2.1/HAETAE-1.2.1/reference_implementation`.
- KpqClean_ver2(`HAETAE5/clean`)에서 직접 확인: `polyfix.c:292-297`(카운터), `sign.c:411`과 `poly.c:272`(μ 32바이트), `packing.c:47`(`void unpack_vk`), `sign.c:94`, `107`(double 비교).
- 한성대 `kpqc-haetae-native`: `sign.rs:428-432`가 주석으로 "poly_challenge reads only the first SEEDBYTES of mu"라고 쓰고 `&mu[..SEEDBYTES]`를 넘긴다. `polyfix.rs:298`, `405`에서 `b` 뒤 카운터를 올리지 않는다. 1.1.2 KAT를 재현하려면 이렇게 해야 한다.
- KAT: a, b, f, g는 서명 바이트를 바꾼다. 그래서 1.1.2, 1.2.0, 1.2.1의 서명 KAT는 모두 다르다. 키는 같다 (1-analysis-report 3절).

## 올바른 동작

명세 261204: 그림 14(μ 전체), 그림 16 17–18행(κ := κ + 1), 그림 15 앞 문단(검증 키 거부), 5.1절(ν, 가중치 규칙), 5.3절(닫힌 공).

## 처리 결정

- 이 구현은 1.2.1을 기준으로 하므로 해당 없음 (ADR-0019).
- a는 보안 수준 문제다. NTRU+의 경우(판이 늦을 뿐, 결함 아님)와 성격이 다르다.

## 외부 알림

원저자 알림은 필요 없다 (원저자가 직접 고치고 명세에 적음).

Jeff 결정 (2026-12-13, 12-12 결정을 바꿈): 따로 알리지 않는다. 원저자가 1.2.1에서 고쳤고 명세 부록 D.3에 이미 공개했다. 옛 판에 머문 구현에 알릴 의무는 없다 (NTRU+ 때의 "판이 늦은 것은 결함이 아니다"와 같은 방침).

- crates.io `kpqc`, KpqClean_ver2: 알리지 않는다.
- 한성대 kpqc-rust: 판 정보를 나중에 따로 알린다.
- 12-12에 쓴 세 곳용 초안은 게시하지 않았다 (`../upstream-notice-draft.md` 2절).
