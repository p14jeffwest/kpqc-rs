# NTRU+ Stage 2: Conversion Design

- 작성: 2026-12-10
- 상태: 승인 (ADR-0015, 2026-12-10)
- 기준: NTRU+ `main` `0c64867`과 2026-07-10 명세 (ADR-0014)
- 공통 기준: `docs/project/common-design.md`. 이 문서는 공통 기준과 다른 점, NTRU+에만 있는 점만 적는다
- 일정: 2027-02-28까지 crates.io에 릴리스하면 논문 실험에 넣는다 (ADR-0013). v0.1 범위는 참조 구현(Reference_Implementation)의 Rust 변환이다. AVX2 등 최적화 구현은 범위 밖이다

## 설명

C 참조 코드의 함수를 Rust 모듈로 나누고, 함수마다 등급과 구현 순서를 정한다. 공개 API와 파라미터 표현을 정한다. 명세와 C 코드의 대응을 적고, 상수 시간과 소거 요구를 함수 단위로 정한다. 계산기 창의 API 의견(`dev/calc` 브랜치 `docs/calc/API-feedback.md`, F-1~F-6)을 반영한다.

## 1. 파라미터 세트

| 타입 | C 폴더 | n | d | NTT 층 (첫 radix-2 / radix-3 / radix-2) | ζ | 공개키 = 암호문 | 비밀키 (C 형식) | 캡슐화 난수 m | 공유키 |
|---|---|---|---|---|---|---|---|---|---|
| `NtruPlus768` | `NTRU+768` | 768 | 4 | 1 / 1 / 5 | 22 | 1,152 B | 2,336 B | 96 B | 32 B |
| `NtruPlus864` | `NTRU+864` | 864 | 3 | 1 / 2 / 4 | 9 | 1,296 B | 2,624 B | 108 B | 32 B |
| `NtruPlus1152` | `NTRU+1152` | 1152 | 4 | 1 / 2 / 4 | 9 | 1,728 B | 3,488 B | 144 B | 32 B |

- 공통: q = 3457, 환 Z_q[x]/(x^n − x^{n/2} + 1), 계수는 12비트로 직렬화한다 (`POLYBYTES` = 3n/2).
- 비밀키 C 형식: Encode_q(f̂) ‖ Encode_q(ĥ⁻¹) ‖ F(pk) (32 B). **공개키를 담지 않는다** (SMAUG-T와 다름).
- 크기와 NTT 층은 2026-07-10 명세 Table 5, 7과 `params.h`에서 가져왔다. KAT 파일의 첫 항목 길이와 같다 (1-analysis-report 3절).
- 세 파라미터의 C 코드는 `kem.c`, `symmetric.c`, `util.h`가 같고, `poly.c`는 NTT, 역NTT, `basemul`, `baseinv`, 영(zeta) 표만 다르다 (`diff`로 확인).

### 표현 방법

- `trait ParameterSet`(봉인)에 연관 상수(`N`, `D`, `RADIX3_LAYERS`, `RADIX2_LAYERS`, `NAME`)와 영 표(`ZETAS: &'static [i16]`), `hybrid-array` 타입 크기(`N`, `PolyBytes`, `MsgSize`, `ExpandedKeySize`)를 둔다. 필요한 크기(96 ~ 3,488)는 모두 `hybrid-array` 0.4에 있다.
- 다항식은 `Poly<P> = Array<i16, P::N>`이다.
- **NTT는 제네릭 하나로 쓴다.** 층 수와 영 표를 `ParameterSet`에서 받는 반복문 하나로 세 파라미터를 처리하고, `basemul`과 `baseinv`는 `D`(3 또는 4)에 대한 제네릭으로 쓴다. C처럼 파라미터마다 따로 쓰지 않는 이유: C 세 벌의 차이가 층 수와 상수뿐이고, 함수 단위 비교(3단계)는 세 파라미터의 C 함수와 각각 비교하므로 제네릭이 틀리면 드러난다. 성능이 목표(+10%)에 못 미치면 4단계에서 파라미터별 특수화를 다시 판단한다.
- `NAME`은 C의 이름(`NTRU+768` 등)으로 둔다 (계산기 F-5).

## 2. 공개 API

```rust
// 타입 묶음 (kem 0.3)
pub struct NtruPlus768; pub struct NtruPlus864; pub struct NtruPlus1152;
impl kem::Kem for NtruPlus768 { type DecapsulationKey = DecapsulationKey<NtruPlus768>; … }

pub struct EncapsulationKey<P>;          // 공개키. TryKeyInit/KeyExport = 공개키 바이트
                                         //   TryKeyInit에서 정규 인코딩 검사 (BUG-NTRU-001)
pub struct DecapsulationKey<P>;          // 시드가 있는 비밀키. ZeroizeOnDrop
                                         //   KeyInit/KeyExport = 64 B 시드 (coins_f ‖ coins_g)
                                         //   → FromSeed 자동. Generate. TryDecapsulate
pub struct ExpandedDecapsulationKey<P>;  // C/KAT 형식 비밀키. ZeroizeOnDrop. TryDecapsulate
pub struct DecapsulationError;           // 명세의 ⊥ (core::error::Error)

impl<P> DecapsulationKey<P> {
    pub fn to_expanded_bytes(&self) -> Array<u8, P::ExpandedKeySize>;   // C 형식으로 내보내기
}
impl<P> ExpandedDecapsulationKey<P> {
    pub fn from_expanded_bytes(&Array<u8, P::ExpandedKeySize>) -> Result<Self, InvalidKey>;
    pub fn to_expanded_bytes(&self) -> Array<u8, P::ExpandedKeySize>;
}

#[cfg(feature = "getrandom")]           // 계산기 F-2. 기본은 끔, no_std 유지
// kem 트레이트의 generate_keypair(), encapsulate()가 생긴다

#[cfg(feature = "hazmat")]               // semver 보장 없음
pub mod hazmat {
    pub fn keypair_derand(coins_f: &[u8; 32], coins_g: &[u8; 32]) -> Result<(DecapsulationKey<P>, EncapsulationKey<P>), NotInvertible>;
    pub fn encapsulate_derand(ek, m: &Array<u8, P::MsgSize>) -> (Ciphertext, SharedKey);
    pub fn decapsulate_c(sk: &[u8; …], ct) -> (SharedKey, u8 /* fail */);  // C crypto_kem_dec와 같은 출력
    // 함수 단위 비교용 내부 함수: NTT, basemul, baseinv, cbd1, sotp, 직렬화 등 (3단계에서 목록 확정)
}
```

### 2.1 시드와 키 생성 (ADR-0015 결정 1)

- **시드 = coins_f(32 B) ‖ coins_g(32 B), 64 B.** 명세 Algorithm 11의 두 `d`다. `ml-kem`의 64 B 시드(d ‖ z)와 모양이 같다.
- **`Generate`는 C와 같은 순서로 난수를 뽑는다.** f용 32 B를 뽑아 f가 가역일 때까지 되풀이하고, 이어서 g용 32 B를 같은 방식으로 되풀이한다. 성공한 두 32 B를 시드로 저장한다. 이 순서와 크기는 semver로 지키는 동작이고 문서에 적는다 (계산기 F-4). 그래서 NIST CTR_DRBG를 RNG로 넘기면 KAT가 트레이트 경로로 재현된다.
- **`KeyInit::new(seed)`는 실패하지 않는다.** 시드의 한쪽이 가역이 아닌 다항식을 만들면, 그 32 B를 `coins ← SHAKE256(0xFF ‖ coins)`의 앞 32 B로 바꿔 가역일 때까지 되풀이한다. 0xFF는 F, G, H의 도메인 바이트(0x00, 0x01, 0x02)와 겹치지 않는다. `Generate`가 만든 시드는 처음부터 가역이므로 이 경로를 타지 않고, C와 출력이 같다. C와 달라지는 것은 C가 거부하는 시드뿐이다. 이 규칙은 우리 크레이트만의 정의이므로 문서와 README에 적는다.
- 가역이 아닐 확률 (C `main`으로 실측, 시드 2만 개, 2026-12-10):

  | 파라미터 | f 실패 | g 실패 |
  |---|---|---|
  | 768 | 3 (0.015%) | 1 (0.005%) |
  | 864 | 0 | 0 |
  | 1152 | 5,704 (28.5%) | 5,760 (28.8%) |

  1152에서는 되풀이가 흔하다. 그래서 "시드 실패를 오류로 돌려준다"는 방식은 버렸다 (ADR-0015).
- **상수 시간:** 가역 판정 결과는 공개해도 된다. 버려진 후보에 대한 정보만 드러나기 때문이다 (C도 `ntruplus_declassify`로 표시한다). 반복 횟수는 공통 설계 6.1 규칙 6의 예외로 적는다. `baseinv`의 조기 반환(`poly.c:453` `if (t3 == 0)`)은 Rust에서 쓰지 않는다. 모든 블록의 역원을 계산하고 실패 마스크를 모은 뒤 마지막에 한 번 판정한다. 출력은 같고, 상수 시간 검증이 단순해진다.

### 2.2 C 형식 비밀키 (ADR-0015 결정 2)

- `DecapsulationKey`는 항상 시드를 가진다. 그래서 `KeyExport`를 panic 없이 구현한다 (계산기 F-1을 따르고, 공통 설계의 "panic 없음"도 지킨다).
- C/KAT 형식 비밀키는 **`ExpandedDecapsulationKey`** 가 다룬다. 이름은 계산기 F-3에 맞춰 `from_expanded_bytes`, `to_expanded_bytes`, 오류는 `InvalidKey`다.
- `from_expanded_bytes`의 검사:
  1. f̂와 ĥ⁻¹의 정규 인코딩 (계수 < q). 실패하면 `InvalidKey`.
  2. C 형식에는 공개키가 없다. `Decapsulator::encapsulation_key()`를 주려면 공개키가 필요하므로, ĥ = (ĥ⁻¹)⁻¹을 NTT 영역에서 계산한다. 가역이 아니면 `InvalidKey`.
  3. F(Encode_q(ĥ))가 비밀키의 F(pk)와 같은지 확인한다. 다르면 `InvalidKey`.
  - 이 검사는 비밀키 형식 검사이므로 상수 시간일 필요가 없다 (SMAUG-T 2단계와 같은 판단). 다만 ĥ⁻¹의 역원 계산 자체는 2.1의 분기 없는 `baseinv`를 쓴다.
- C `crypto_kem_dec`는 sk의 비정규 인코딩을 역캡슐화마다 검사한다. Rust는 불러올 때 한 번 검사하므로, 역캡슐화 중에는 sk 검사가 없다. 관찰되는 결과(비정규 sk는 쓸 수 없다)는 같다.

### 2.3 역캡슐화 실패 (ADR-0015 결정 3)

- `DecapsulationKey`와 `ExpandedDecapsulationKey`는 `TryDecapsulate<Error = DecapsulationError>`를 구현한다. `Decapsulate`(실패 없음)는 구현하지 않는다.
- 실패 조건은 명세 Algorithm 13 그대로다: ct의 비정규 인코딩, SOTP 복호 실패(m′ = ⊥), 재암호화 불일치(r̂ ≠ r̂′).
- 내부는 C와 같이 상수 시간으로 계산한다. 실패 비트 `fail`을 모으고, 공유키를 `fail` 마스크로 지운 뒤(C `kem.c:311`), **함수 마지막에서만** `fail`로 `Ok`/`Err`를 고른다. 실패 여부는 명세상 공개 출력이다. 그래도 그 전의 계산은 비밀 분기 없이 끝까지 한다.
- ct의 비정규 인코딩 검사(C `poly_frombytes`)도 계수마다 분기하지 않고 실패 비트를 모은다. 공개값이지만 C와 같은 구조로 두어 ct-study 비교를 쉽게 한다.
- `hazmat::decapsulate_c`는 C와 같은 출력(실패하면 0 공유키와 1)을 돌려준다. 3단계 함수 단위 비교용이다.

### 2.4 공개키 검사 (BUG-NTRU-001)

- `EncapsulationKey`의 `TryKeyInit`에서 정규 인코딩을 검사하고, 실패하면 `InvalidKey`를 돌려준다. 그래서 `encapsulate_with_rng`(실패 없음, kem 트레이트)는 실패할 일이 없다. C `crypto_kem_enc`는 캡슐화할 때마다 검사하고 실패를 반환한다. 관찰되는 결과는 같다.
- 3단계에서 비정규 pk, ct, sk 벡터를 만들어 C `main`의 거부 동작과 비교한다.

### 2.5 RNG

- 키 생성: 32 B 단위로 여러 번 (2.1). 캡슐화: m으로 n/8 B를 한 번 (96, 108, 144 B). SMAUG-T와 달리 m의 크기가 32 B가 아니다.
- `rand_core` 0.10의 `CryptoRng`를 kem 트레이트 방식대로 받는다.

## 3. 모듈 구성

```
crates/ntru-plus/src/
  lib.rs          # 공개 API, kem 트레이트 구현
  params.rs       # ParameterSet, 3개 파라미터, 영 표                        ← params.h, poly.c zetas
  ct.rs           # 값 장벽. smaug-t의 ct.rs를 복사 (ADR-0015 결정 4)
  hash.rs         # F, G, H = SHAKE256 + 도메인 바이트 0x00/0x01/0x02         ← symmetric.c
  reduce.rs       # barrett_reduce, montgomery_reduce, fqmul, fqinv          ← poly.c
  ntt.rs          # ntt, invntt, basemul, baseinv (제네릭)                    ← poly.c
  poly.rs         # add, sub, triple, crepmod3, cbd1                         ← poly.c
  sotp.rs         # sotp_encode, sotp_decode                                 ← poly.c
  pack.rs         # tobytes, frombytes (정규 인코딩 검사)                      ← poly.c
  kem.rs          # keygen, encaps, decaps (Algorithm 11~13)                 ← kem.c, util.h
  hazmat.rs       # 결정적 함수와 내부 함수 노출
```

## 4. 함수별 대응과 등급

등급은 ADR-0009 기준이다: **C** = 상수 시간 핵심, Jeff가 검토한다. **B** = AI가 쓰고 도구(KAT, 함수 단위 비교, 퍼징)로 검증한다. **D** = 옮기지 않고 대체한다. C 행의 줄 번호는 `main` `0c64867` NTRU+768 기준이다.

| C 파일 | C 함수 | 명세 | Rust 위치 | 등급 | 상수 시간·소거 요구 |
|---|---|---|---|---|---|
| fips202/ | (전체) | | `shake` 크레이트 | D | 대체 |
| randombytes.c | `randombytes` | | `rand_core` | D | 대체. 호출자가 RNG를 준다 |
| symmetric.c | `hash_f`, `hash_g`, `hash_h` | F, G, H | `hash` | B | `hash_g`, `hash_h`는 입력 버퍼 소거 (C와 같음). `hash_f`는 입력이 pk라 소거 없음 |
| util.h | `u8_clear`, `i16_clear` | | `zeroize` | D | 대체 |
| util.h | `u8_verify` (`:32`) | Alg. 13 줄 12 | `ctutils` `CtEq` | D | 대체. **ct-study 1순위 측정 지점** |
| poly.c | `barrett_reduce`, `montgomery_reduce`, `fqmul` | | `reduce` | B | `wrapping_*`, 산술 시프트. intprobe 지점 `:83` |
| poly.c | `fqinv` | | `reduce` | C | 고정 지수 사슬. 비밀 입력 |
| poly.c | `poly_ntt`, `poly_invntt` | NTT | `ntt` | B | 고정 루프. 파라미터별 C 함수와 비교 |
| poly.c | `basemul`, `poly_basemul` | | `ntt` | B | 비밀과의 곱 |
| poly.c | `baseinv`, `poly_baseinv` | Alg. 11 줄 7, 14 | `ntt` | C | **조기 반환 없이** 실패 마스크를 모은다 (2.1). 결과는 C와 같음 |
| poly.c | `poly_add`, `poly_sub`, `poly_triple` | | `poly` | B | |
| poly.c | `poly_crepmod3` (`:621`) | Alg. 13 줄 4 (mod ±3) | `poly` | C | 마스크 산술 `(t >> 15) & …`. **값 장벽** |
| poly.c | `poly_cbd1` | CBD1 | `poly` | B | 비트 산술 |
| poly.c | `poly_sotp_encode` | Encode | `sotp` | B | 메시지 소거 |
| poly.c | `poly_sotp_decode` (`:233`) | Decode | `sotp` | C | **이진 검사 `fail \|= t2`, `fail >>= 1`(`:248`, `:257`)이 ePrint 2023/1188 공격의 방어다. 빼거나 `& 1`로 바꾸지 않는다.** 실패 시 메시지 소거 마스크 (`main`은 `volatile`) → 값 장벽 |
| poly.c | `poly_tobytes` | Encode_q | `pack` | B | 마스크 산술 `:121-123` (C는 정규화). 값 장벽 검토 |
| poly.c | `poly_frombytes` (`:144`) | Decode_q | `pack` | B | 정규 인코딩 검사 (BUG-NTRU-001). 계수마다 분기하지 않고 실패 비트를 모은다 |
| poly.c | `poly_clear` | | `zeroize` | D | 대체 |
| kem.c | `genf_derand`, `geng_derand` | Alg. 11 | `kem` | B | 버퍼 소거 |
| kem.c | `crypto_kem_keypair`, `crypto_kem_keypair_derand` | Alg. 11 | `kem`, `Generate`, `KeyInit` | B | API 재설계 (2.1). f, ĝ, 역원, h 소거 |
| kem.c | `crypto_kem_enc`, `crypto_kem_enc_derand` | Alg. 12 | `kem`, `Encapsulate` | B | pk 검사는 키를 만들 때 (2.4). m, r, 버퍼 소거 |
| kem.c | `crypto_kem_dec` | Alg. 13 | `kem`, `TryDecapsulate` | C | **상수 시간 핵심**: 실패 비트 누적, 공유키 마스크(`:311` `ss[i] = buf2[i] & ~(-fail)`), 마지막에만 `Result`. 모든 중간값 소거 |
| (새로 씀) | — | | `ExpandedDecapsulationKey::from_expanded_bytes` | B | 형식 검사 (2.2) |

합계: C 6개 묶음(`fqinv`, `baseinv`, `poly_crepmod3`, `poly_sotp_decode`, `crypto_kem_dec`, `ct` 모듈), B 약 20개, D 7개 묶음. 정확한 수는 4단계 개입 기록에서 함수마다 확정한다.

## 5. 구현 순서

아래에서 위로 쌓는다. 단계마다 C의 같은 함수와 바이트 단위로 비교한 뒤 다음으로 넘어간다 (방법론 원칙 4).

1. `params`, `ct`, `hash`, `reduce`: 뼈대. 해시 래퍼를 C `symmetric.c`와 비교
2. `pack`: 직렬화와 정규 인코딩 검사. 이후 모든 비교의 입출력 도구
3. `ntt` (NTT, 역NTT, basemul): 세 파라미터의 C 함수와 각각 비교. 학교식 곱셈(환 x^n − x^{n/2} + 1)을 테스트 기준으로 둔다
4. `fqinv`, `baseinv`: 가역 판정. 2.1의 실측 표와 같은 실패율이 나오는지 확인
5. `poly` (cbd1, triple, crepmod3), `sotp`
6. `kem` + 공개 API + 소거 → 3개 파라미터 KAT 통과 → 5단계로

## 6. 명세와 C 코드의 대응

- 명세 Algorithm 11, 12, 13이 각각 `crypto_kem_keypair`, `crypto_kem_enc`, `crypto_kem_dec`다.
- 명세와 C가 다른 곳:
  - 명세 Algorithm 13은 실패하면 ⊥만 돌려준다. C는 ss를 0으로 지우고 1을 반환한다. Rust는 `Err`로 돌려준다 (2.3).
  - 명세 6.3.1절의 "Decode_q가 범위 밖 계수를 내면 모든 알고리즘이 중단"은 C `main`의 `poly_frombytes` 실패 반환에 대응한다. Rust는 pk와 sk는 불러올 때, ct는 역캡슐화할 때 검사한다 (2.2~2.4).
- 명세와 C가 새로 다른 곳이 나오면 C(`main`)를 따르고, 원본 버그 기록(명세 불일치)으로 남긴다 (공통 설계 1절 원칙 2).

## 7. 설계 제약 (1단계에서)

- 상수 시간 측정 지점 (1-analysis-report 6.2절): `kem.c:311` 공유키 마스크, `u8_verify`, `poly_sotp_decode` 마스크, `poly_crepmod3`, `poly_tobytes` 마스크. 이 지점은 `ct` 모듈 또는 `ctutils`를 거친다.
- C `main`에는 SMAUG-T v1.2.1의 `ct.h` 같은 값 장벽이 없다 (`volatile` 마스크 하나뿐). Rust는 공통 설계 6.2절대로 값 장벽을 둔다. 그래서 C와 Rust의 컴파일 결과가 다를 수 있고, 이것이 ct-study의 비교 대상이다.
- C의 정수 동작(intprobe 지점: `poly.c:83` 암묵적 변환, `:125-126` 바이트 저장, `:260` `-fail`의 부호 없는 넘침)은 `wrapping_*`와 명시적 `as` 변환으로 같은 비트 결과를 낸다.
- 의존성은 공통 설계 4절에서 `sha3`를 뺀 것이다 (`kem`, `hybrid-array`, `rand_core`, `shake`, `zeroize`, `ctutils`). NTRU+는 SHAKE256만 쓴다.
- 계산기 F-6(Rust NIST CTR_DRBG)은 3단계에서 검증 창이 판단한다. 라이브러리 크레이트에는 넣지 않는다.

## 산출물

- [x] 이 설계서
- [x] ADR-0015 승인

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 모든 함수가 등급을 받음 | 예 | 4절 |
| 구현 순서가 정해짐 | 예 | 5절 |
| Rust 인터페이스가 정해짐 | 예 | 2, 3절 |
| 상수 시간·소거 요구가 함수별로 정해짐 | 예 | 2.1, 2.3, 4, 7절 |
| 계산기 API 의견이 반영됨 | 예 | F-1(2.2), F-2(2절), F-3(2.2), F-4(2.1), F-5(1절), F-6(7절) |
| 설계가 승인됨 | 예 | ADR-0015 (2026-12-10) |
