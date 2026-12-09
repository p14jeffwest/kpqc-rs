# BUG-SMAUG-004 v1.2.1: clearing multiplication temporaries, comment and code disagree

- 발견일: 2026-12-08 (3단계 검증 창, 메인 창 확인)
- 발견 단계: 3
- 종류: 문서
- 대상: SMAUG-T v1.2.1 `include/secure_clear.h` 주석, `src/toomcook.c`
- 상태: 원본에 남아 있음

## 정의

`secure_clear.h` 주석은 다항식 곱셈(Toom-Cook, Karatsuba) 임시값을 지우지 않는다고 적었다. 그러나 `toomcook.c`의 `karatsuba_simple`(122~125행), `toom_cook_4way`(251~271행), `poly_mul_acc`(288행)는 중간 버퍼를 `smaugt_secure_clear`로 지운다.

## 재현

`grep -n smaugt_secure_clear src/toomcook.c`. 그리고 `include/secure_clear.h` 16~18행을 본다.

## 처리 결정

기준은 코드로 한다. Rust에서도 중간값을 지운다 (ADR-0008 D-2). 출력에는 영향이 없다.

## 외부 알림

2026-12-09 원저자에게 알림: https://github.com/CryptoLabInc/SMAUG-T/issues/1 (ADR-0012 F-1). 회신 대기
