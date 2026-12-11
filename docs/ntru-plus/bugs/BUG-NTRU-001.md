# BUG-NTRU-001 Hash-bound package accepts non-canonical encodings

- 발견일: 2026-12-10
- 발견 단계: 1
- 종류: 명세 불일치
- 대상: `NTRU+.zip` (2026-01-30, 명세 표지 Integrity Hash `44fa5b5b…512615`) = GitHub `KpqC-Final` `f450762`. `poly.c` `poly_frombytes`, `kem.c` `crypto_kem_enc_derand`, `crypto_kem_dec`. 세 파라미터 모두
- 상태: 원본에서 수정됨 (GitHub `main` `e12445a`, 2026-07-16). 해시로 묶인 패키지는 그대로. 알림 완료 (2026-12-10, https://github.com/ntruplus/reference/issues/1)

## 정의

`poly_frombytes`가 12비트 값을 `& 0xFFF`로 읽기만 하고 q(3457) 이상인 계수를 거부하지 않는다. 그래서 pk, ct, sk에 비정규 인코딩(예: 1 대신 3458)이 들어와도 캡슐화와 역캡슐화가 그대로 진행된다. 2026-07-10 명세 42쪽은 이 경우 모든 알고리즘이 중단해야 한다고 쓴다. 이유는 "비정규 인코딩을 받아들이면 CCA 안전성이 깨질 수 있다"이다.

## 재현

- 코드: `reference/ntru-plus/final/NTRU+768/poly.c`의 `poly_frombytes`는 반환값이 `void`이고 범위 검사가 없다.
- 비교: `git -C reference/ntru-plus/ntruplus-git show e12445a -- Reference_Implementation/NTRU+768/poly.c`. `main`은 계수마다 `(q-1) - t`의 부호 비트를 모아 실패를 반환한다. 실패하면 캡슐화는 ct와 ss를 0으로 지우고 실패를 반환한다. 역캡슐화는 ss를 0으로 지우고 1을 반환한다.
- 명세: `NTRU+_20260710.pdf` 42쪽 6.3.1절 둘째 문장. 2026-01-30 명세에는 이 문장이 없다.
- 공식 KAT 입력은 모두 정규 인코딩이다. 그래서 KAT 결과는 두 코드가 같다 (1-analysis-report 3절).

## 올바른 동작

2026-07-10 명세 6.3.1절: Decode_q가 0..q−1 밖의 계수를 내면 중단(⊥)한다.

## 처리 결정

- 기준 C 코드는 검사가 있는 `main` `0c64867`로 한다 (ADR-0014). Rust는 pk, ct, sk 모두 비정규 인코딩을 거부한다.
- KAT 영향: 없음 (KAT는 정규 입력만 씀).
- 3단계에서 비정규 입력 벡터를 만들어 C `main`과 거부 동작을 비교한다.

## 영향받는 다른 구현 (1단계 정적 확인)

| 구현 | 상태 |
|---|---|
| KpqClean_ver2 (`621c667` 기반) | 검사 없음 (`crypto_kem/NTRU+768/clean/poly.c`) |
| 한성대 kpqc-rust `kpqc-ntru-plus` | v2.2.1을 따른다 (1-analysis-report 7절). `poly_frombytes`가 값을 반환하지 않음 |
| crates.io `kpqc` 0.2.1 | 조사 보조 결과: `main` `3991b2a`(2026-08-14)를 포함한다고 적혀 있음. 직접 확인하지 않음 |

## 외부 알림

- NTRU+ 팀: GitHub issue로 알린다 (Jeff 결정, 2026-12-10). 올린 곳은 github.com/ntruplus/reference이다. 처음 계획은 개발 저장소 github.com/ntruplus/ntruplus였다. 그러나 결함은 표지 해시가 가리키는 zip 패키지에만 있고, 그 패키지를 두는 곳이 `reference`이다. `ntruplus` `main` `0c64867`(2026-11-05)은 Reference, Optimized, AVX2, AArch64 구현 모두 `poly_frombytes`가 실패를 반환하고 `kem.c`가 pk, ct, sk를 거부한다 (2026-12-11 확인). 초안은 `../upstream-notice-draft.md`, 올리는 것은 Jeff. 알릴 내용: 명세 표지 해시가 가리키는 패키지가 2026-07-10 명세 6.3.1절을 따르지 않는다. 그리고 패키지와 표지 해시를 갱신해 달라고 제안한다. 원본 `main`에서는 이미 고쳐졌으므로 급하지 않다.
- 한성대 구현팀: 알리지 않는다 (Jeff 결정, 2026-12-10). 한성대 구현은 v2.2.1을 따르고, 이 검사는 그 뒤 개정(2026-07-10 명세)에서 생겼다. 개정 전 판을 따르는 구현에 검사가 없는 것은 그 구현의 결함이 아니다.
- 보냄: 2026-12-10, https://github.com/ntruplus/reference/issues/1 (Jeff). 회신은 `../upstream-notice-draft.md`의 "기록"에 적는다.
