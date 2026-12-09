# BUG-SMAUG-001 Left shift of a negative value (undefined behavior)

- 발견일: 2026-12-07
- 발견 단계: 1
- 종류: 기타 (C 표준상 정의되지 않은 동작)
- 대상: SMAUG-T v1.2.0 `src/dg.c:84`, `src/poly.c:137`, `src/poly.c:166`, `src/poly.c:196`
- 상태: 원본에서 수정됨 (v1.2.1, 2026-12-04)

## 정의

`uint16_t` 값이 `int`로 승격된 뒤 음수가 되고, 그 값을 왼쪽으로 시프트한다. C11 6.5.7에 따르면 음수의 왼쪽 시프트는 정의되지 않은 동작이다.

## 재현

```
tools/ref-build/smaug-t-kat.sh gcc '-O1 -g -fsanitize=address,undefined' 1.2.0
```

UBSan 출력 (4개 모드에서 모두 같음):

```
src/dg.c:84:33: runtime error: left shift of negative value -2
src/poly.c:137:23: runtime error: left shift of negative value …
src/poly.c:166:33: runtime error: left shift of negative value …
src/poly.c:196:27: runtime error: left shift of negative value …
```

예: `dg.c` 84행 `(((-sign) ^ op->coeffs[i + k]) + sign) << SMAUGT_MODULUS_16_LOG_Q`

## 올바른 동작

결과는 `uint16_t`에 저장되므로, 의도한 동작은 "2의 보수로 시프트한 뒤 하위 16비트"다. 지금의 gcc 15와 clang 21에서는 이렇게 동작해 KAT가 맞는다. 하지만 컴파일러가 이 동작을 보장하지는 않는다.

## 처리 결정

- v1.2.1에서 원저자가 고쳤다. `poly.c`는 부호 없는 값으로 시프트하는 `shl16`을, `dg.c`는 `* (1 << SMAUGT_MODULUS_16_LOG_Q)` 곱셈을 쓴다. v1.2.1을 UBSan으로 돌려도 보고가 없다 (1-analysis-report 3절).
- Rust 구현: `u16`의 `wrapping_shl` 또는 `wrapping_mul`로 같은 비트 결과를 낸다. 출력 바이트(KAT)에는 영향이 없다.

## 외부 알림

필요 없음 (원본에서 수정됨).
