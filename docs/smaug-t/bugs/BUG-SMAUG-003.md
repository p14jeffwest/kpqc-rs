# BUG-SMAUG-003 v1.1.1: two memset size errors

- 발견일: 2026-12-07 (v1.1.1과 v1.2.0을 비교하다 발견)
- 발견 단계: 1
- 종류: 메모리 안전 / 기능
- 대상: SMAUG-T v1.1.1 `src/key.c` `genPubkey`, `src/packring.c` `pack_R2_9`
- 상태: 원본에서 수정됨 (v1.2.0)

## 정의

1. `genPubkey`: `memset(&(pk->b), 0, sizeof(uint16_t) * SMAUGT_N)`가 다항식 벡터 b(K개)의 첫 다항식만 0으로 초기화한다. v1.2.0은 `* SMAUGT_K`를 붙였다. 바로 뒤의 `expand_b`가 b 전체를 쓰므로 출력에는 영향이 없을 것으로 보인다.
2. `pack_R2_9`: 출력 버퍼 크기가 `SMAUGT_CTPOLY1_BYTES`인데 `SMAUGT_CTPOLY2_BYTES`만큼 `memset`한다. CTPOLY2가 CTPOLY1보다 크면 버퍼 밖에 쓰고, 작으면 일부만 초기화한다. v1.2.0은 CTPOLY1로 고쳤다.

## 재현

`diff -u` v1.1.1 / v1.2.0의 `src/key.c`, `src/packring.c` (1-analysis-report 1절 참고).

## 처리 결정

이 구현은 v1.2.0을 기준으로 한다. Rust에서는 버퍼 크기가 타입으로 정해지므로 같은 종류의 오류가 생기지 않는다.

## 외부 알림

필요 없음 (원본에서 수정됨).
