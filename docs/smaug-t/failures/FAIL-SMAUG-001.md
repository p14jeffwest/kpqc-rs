# FAIL-SMAUG-001 Toom-Cook multiplication differs from the schoolbook oracle in the top 3 bits

- 날짜: 2026-12-08
- 함수: `mul::poly_mul_acc` (C: `toomcook.c` `poly_mul_acc`)
- 발견한 테스트: 단위 시험 (학교식 곱셈 오라클)

## 입력

무작위 다항식 50쌍, 극단값(`i16::MIN`, −1 등) 4쌍.

## 결과 비교

| | 원본 (C) | Rust |
|---|---|---|
| 출력 | (이때는 비교 안 함. 뒤에 KAT·T2에서 C와 같음을 확인) | Toom-Cook 결과가 학교식 결과와 비트 13~15에서 다름 |

C와 Rust가 다른 사례가 아니다. **오라클을 잘못 정한 사례다.**

## 원인

Toom-Cook 4의 보간은 2, 4, 8로 나누는 단계(`>> 1`, `>> 2`, `>> 3`)가 있어 2¹⁶ 법에서 상위 3비트를 잃는다. 곱은 2¹³을 법으로만 정확하다 (SABER와 같은 성질). SMAUG-T는 곱의 하위 `log q`(≤ 11)비트만 쓰므로 C도 이 상태로 맞다.

## 조치

테스트 보강: 오라클 비교를 2¹³ 법으로 바꿨다. `poly_mul_acc` 문서 주석에 정밀도를 적었다. 코드는 바꾸지 않았다. 이후 KAT 400건과 T2 `poly_mul_acc`·`toom_cook_4way`·`karatsuba_simple` 각 1,000건이 C와 같다.
