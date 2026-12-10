# BUG-NTRU-002 NTRU+864 SOTP decode leaves message on failure

- 발견일: 2026-12-10
- 발견 단계: 1
- 종류: 기타 (파라미터 간 불일치, 비밀값 처리)
- 대상: `NTRU+.zip` (2026-01-30) = GitHub `KpqC-Final` `f450762`, `NTRU+864/poly.c` `poly_sotp_decode`. KpqClean_ver2 `crypto_kem/NTRU+864/clean/poly.c`도 같다
- 상태: 원본에서 수정됨 (GitHub `main` `7691c1b`, 2026-07-16). 해시로 묶인 패키지는 그대로

## 정의

`poly_sotp_decode`는 복호 결과가 유효하지 않으면(계수 + 비트가 {0,1} 밖) `msg`를 마스크로 0으로 지워야 한다. NTRU+768과 1152는 이렇게 지우지만, NTRU+864에는 이 마스크 단계가 없다.

## 재현

`diff <(sed 's/\r$//' reference/ntru-plus/final/NTRU+768/poly.c) <(sed 's/\r$//' reference/ntru-plus/final/NTRU+864/poly.c)` 결과에서 `mask = (uint8_t)(r - 1); ... msg[i] &= mask;`가 864에만 없다. `main`은 세 파라미터 모두 `volatile uint8_t mask`로 지운다.

## 올바른 동작

명세 Algorithm 13의 8행과 12행에서 Decode가 ⊥이면 역캡슐화는 ⊥를 반환한다. 이 경우 출력 공유키는 어느 구현에서나 0이다. 차이는 중간값에만 있다. 864에서는 실패 시 지워지지 않은 `msg`가 `hash_h`에 들어가 r'을 만든다.

## 처리 결정

- 출력(KAT, 공유키)에는 영향이 없다. 실패하면 `fail=1`이라 공유키는 어차피 0이다.
- Rust는 세 파라미터에 같은 코드를 쓴다. 그래서 C `main`처럼 실패 시 마스크로 지운다.
- 상수 시간 관점: 실패 여부(`r`)는 비밀에 의존한다. 하지만 최종 결과로 공개되는 값이다 (명시적 거부, 1-analysis-report 6절). 지우지 않은 `msg`가 해시에 들어가도 분기는 생기지 않는다.

## 외부 알림

필요 없음 (원본 `main`에서 수정됨). BUG-NTRU-001을 알릴 때 해시로 묶인 패키지의 차이로 함께 적는다.
