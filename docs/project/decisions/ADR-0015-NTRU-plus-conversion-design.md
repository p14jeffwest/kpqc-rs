# ADR-0015 NTRU+ Conversion Design

- 날짜: 2026-12-10
- 결정한 사람: Jeff
- 상태: 승인 (2026-12-10)

## 배경

NTRU+ 2단계. 세부 내용은 `docs/ntru-plus/2-conversion-design.md`에 있다. 여기에는 판단이 필요한 결정만 모은다. 공통 기준(ADR-0007, `docs/project/common-design.md`)은 그대로 따른다. 계산기 창의 API 의견(F-1~F-6)을 반영한다. 2027-02-28 릴리스 목표(ADR-0013) 때문에 범위를 늘리는 선택은 피했다.

## 선택지와 결정

### 1. 비밀키 시드

1. 64 B = coins_f ‖ coins_g. `Generate`는 C의 난수 순서를 따르고, 가역이 아닌 시드는 SHAKE256으로 결정적으로 다시 만든다
2. 32 B 마스터 시드에서 자체 KDF로 두 난수를 만든다
3. 시드 실패를 오류로 돌려준다 (`TryKeyInit`만 구현)

**결정: 1.**
- `KeyInit`이 실패하지 않으므로 `FromSeed`가 그대로 붙는다.
- 트레이트 경로로 KAT를 재현한다 (계산기 F-4).
- C와 출력이 다른 것은 C가 거부하는 시드뿐이다.
- 2는 `Generate`가 C의 난수 순서를 따를 수 없다.
- 3은 NTRU+1152에서 임의 시드의 약 절반이 거부된다. f 실패 28.5%, g 실패 28.8%이고, C로 실측했다.

### 2. C 형식 비밀키

1. 별도 타입 `ExpandedDecapsulationKey`로 분리
2. `ml-kem`처럼 한 타입에서 `KeyExport`가 panic
3. SMAUG-T 0.1처럼 `KeyExport` 없이 `to_seed() -> Option`

**결정: 1.**
- `DecapsulationKey`는 항상 시드를 가지므로 `KeyExport`를 panic 없이 구현한다. 계산기 F-1을 따르면서 공통 설계의 "panic 없음"도 지킨다.
- C 형식에는 공개키가 없다. 그래서 불러올 때 ĥ = (ĥ⁻¹)⁻¹을 계산하고 F(pk)와 대조한다.

### 3. 역캡슐화 실패

1. `TryDecapsulate` → `Err(DecapsulationError)`
2. `Decapsulate` → 0 공유키 (C와 같은 출력)

**결정: 1.**
- 명세 Algorithm 13의 ⊥를 따른다.
- 내부는 상수 시간으로 계산하고, 함수 마지막에서만 실패 비트로 `Result`를 고른다.
- 2는 호출자가 실패를 알 수 없고, 0 키를 그대로 쓰는 실수를 막지 못한다.
- C와 같은 출력은 `hazmat::decapsulate_c`로 비교한다.

### 4. 공통 크레이트 분리 (공통 설계 8절의 열린 문제)

1. 지금은 `ct` 모듈을 `ntru-plus` 안에 복사하고, 나중에 분리를 판단한다
2. 지금 `kpqc-ct`로 분리한다

**결정: 1.**
- 복사할 것은 `ct.rs`(20줄)뿐이고, 해시 래퍼는 알고리즘마다 다르다.
- 분리하면 `smaug-t` 0.2 릴리스와 새 크레이트 공개가 함께 필요해 2027-02-28 일정이 늘어난다.
- 세 번째 사용처(HAETAE)가 생길 때 다시 판단한다.

### 그 밖의 설계 (Jeff에게 따로 묻지 않음. 설계서에 근거)

5. **NTT는 `ParameterSet`의 층 수와 영 표를 받는 제네릭 하나로 쓴다.** `basemul`과 `baseinv`는 `D`(3, 4)에 대한 제네릭으로 쓴다. 세 파라미터의 C 함수와 각각 비교한다. 성능이 목표에 못 미치면 4단계에서 특수화를 다시 판단한다.
6. **정규 인코딩 검사의 위치** (BUG-NTRU-001):

   | 대상 | 검사 시점 | 실패 결과 |
   |---|---|---|
   | pk | `EncapsulationKey`의 `TryKeyInit` | `InvalidKey` |
   | sk | `from_expanded_bytes` | `InvalidKey` |
   | ct | 역캡슐화 중, 분기 없이 실패 비트에 합침 | `DecapsulationError` |

7. **`baseinv`는 조기 반환 없이 모든 블록을 계산하고 실패 마스크를 모은다.** 출력은 C와 같다.
8. **`getrandom` 기능을 처음부터 둔다** (계산기 F-2). 기본은 끈다.
9. **등급** (ADR-0009 기준):
   - C 등급은 `fqinv`, `baseinv`, `poly_crepmod3`, `poly_sotp_decode`, `crypto_kem_dec`, `ct` 모듈이다. Jeff가 검토한다.
   - 나머지는 B 또는 D다.
   - `poly_sotp_decode`의 이진 검사는 ePrint 2023/1188 공격의 방어이므로 C 등급 검토 항목에 넣는다.
10. **의존성은 SMAUG-T에서 `sha3`를 뺀 것이다.** NTRU+는 SHAKE256만 쓴다.

## 영향

- 3단계(검증 창)는 설계서 4절의 함수 목록과 `hazmat` 기능으로 함수 단위 비교 대상을 정한다. 비정규 pk, ct, sk 벡터와 SOTP 이진 검사(2023/1188) 벡터를 넣는다. 계산기 F-6(Rust CTR_DRBG)의 사용 여부를 판단한다.
- 4단계(구현 창)는 설계서 5절의 순서로 진행한다. 키 생성의 시드 재생성 규칙(0xFF 도메인)을 README에 적는다.
- 공통 설계 8절: "공통 크레이트 분리 시점"은 이 결정 4로 닫는다 (HAETAE 착수 때 다시 판단).
- `smaug-t` 0.2에 F-1 방식(별도 타입 분리)을 적용할지는 이 ADR의 범위 밖이다. 메인 창이 따로 판단한다.
