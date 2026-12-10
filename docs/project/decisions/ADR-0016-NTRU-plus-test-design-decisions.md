# ADR-0016 NTRU+ Test Design Decisions

- 날짜: 2026-12-10
- 결정한 사람: Jeff
- 상태: 승인 (2026-12-10)

## 배경

NTRU+ 3단계. 검증 창이 `docs/ntru-plus/3-test-design.md`를 쓰면서 판단이 필요한 네 가지를 물었다. 기준 코드는 `main` `0c64867`(ADR-0014), 설계는 ADR-0015와 `2-conversion-design.md`다.

## 결정

1. **D-1: 무작위·경계 입력은 C에 UB가 없는 전체 범위로 만든다.** 1단계 분석에서 C의 UB 조건을 함수마다 정했다. 그 밖은 모두 정의된 동작(구현 정의 변환 포함)이다.
   - `basemul`, `baseinv`, `poly_basemul`, `poly_baseinv`: 계수 |x| ≤ 2¹⁴ (int32 곱의 합이 넘치지 않는 범위)
   - `poly_tobytes`: 계수 [−q, 32767] (`t << 4`가 음수가 되지 않는 범위)
   - `montgomery_reduce`: |a| ≤ 2³¹ − 1 − q·2¹⁵
   - 나머지 다항식·스칼라 함수: i16 전체

   Rust는 이 범위에서 C와 비트까지 같아야 한다 (`wrapping_*`, 설계서 7절). 범위 확인은 `ntru-plus-c-check.sh sanitize`(ASan+UBSan)로 한다.
2. **D-2: `KeyInit`의 재유도 규칙(`SHAKE256(0xFF ‖ coins)[..32]`) 기준값은 C 부품으로 조합해 만든다.** C에는 이 규칙이 없다. 검증용 shim이 C의 `shake256`과 `genf_derand`/`geng_derand`를 조합해 기대 결과를 만든다. 가역이 아닌 시드는 C로 찾아 `baseline/ntru-plus/T5/<p>/noninvertible-coins.txt`에 기록한다.
3. **D-3: Rust NIST CTR_DRBG는 넣지 않고, KAT 난수를 기록해 재생한다 (계산기 F-6).** `kat-inputs-<n>.txt`에 count마다 KAT 생성기가 뽑은 바이트(재시도 포함 f 32 B들, g 32 B들, m)를 모두 적는다. `Generate`·`encapsulate_with_rng` 경로는 이 바이트를 돌려주는 재생 RNG로 확인한다.
4. **D-4: `hazmat` 필수 노출은 다항식 단위 함수와 KEM 함수까지다.** `poly_*`, 해시(`hash_f/g/h`), KEM 결정적 함수는 필수다. 스칼라·블록 함수(`barrett_reduce`, `montgomery_reduce`, `fqmul`, `fqinv`, `basemul`, `baseinv`), `genf_derand`/`geng_derand`, `shake256`은 선택이다. 노출하지 않으면 실행기가 SKIP으로 센다.

설계로 정한 것 (묻지 않음):

- **기대 결과 예외 표는 두지 않는다.** SMAUG-T(ADR-0008 D-1)와 달리, Rust API가 C보다 엄격한 경우(비정규 공개키, 확장 비밀키 검사)는 C 부품으로 조합한 별도 규칙(`ek_from_bytes`, `dk_from_expanded`, `kem_dec_api`)으로 기준값을 만든다. 실행기는 API 거부를 같은 함수의 C 실패 출력으로 옮겨 비교한다.

## 다른 선택지와 버린 이유

- D-1 (b) 명세 범위(계수 mod q)만: Rust의 `wrapping_*` 구현이 범위 밖에서 C와 같은지 확인하지 못한다. (c) i16 전체: C에 UB가 생겨 기준이 되지 않는다.
- D-2 (b) Rust 구현의 출력을 기준으로: 구현 전에 잠그는 원칙(방법론 1.4)에 어긋난다. (c) 시험하지 않음: 우리 크레이트만의 규칙인데 기준이 없게 된다.
- D-3 (b) 실행기에 Rust CTR_DRBG를 넣음: 시험용 코드가 늘고, 그 코드 자체를 검증해야 한다. 재생으로 같은 경로를 확인할 수 있다.
- D-4 (b) 스칼라 함수까지 필수: 구현의 내부 구조를 묶는다. 다항식 단위로도 차이는 잡힌다.

## 영향

- 검증 창: 위 결정대로 `baseline/ntru-plus/`를 만들고 잠갔다. 실행기 `verify/ntru-plus-tests/`.
- 구현 창(4단계): `hazmat` 노출 요청 목록(`3-test-design.md` 10.3절)을 입력으로 받는다. `KeyInit` 재유도 규칙과 `Generate`의 난수 순서는 baseline과 같아야 한다.
