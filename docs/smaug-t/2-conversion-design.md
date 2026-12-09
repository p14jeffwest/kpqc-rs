# SMAUG-T Stage 2: Conversion Design

- 작성: 2026-12-08
- 상태: 승인 (ADR-0007, 2026-12-08)
- 기준: SMAUG-T v1.2.1 참조 구현과 2026-12-04 명세 (ADR-0005)
- 공통 기준: `docs/project/common-design.md`

## 설명

C 참조 코드(v1.2.1)의 함수 80개를 Rust 모듈로 나누고, 함수마다 등급과 구현 순서를 정한다. 공개 API와 파라미터 표현을 정한다. 명세와 C 코드의 대응을 적고, 상수 시간과 소거 요구를 함수 단위로 정한다.

## 1. 파라미터 세트

| 타입 | C 모드 | k | log q | log p | log p' | h_s/k (h_s) | r 샘플러 | 메시지 | 공개키 | 비밀키 (확장) | 암호문 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `SmaugT1` | mode1 | 2 | 10 | 8 | 5 | 70 (140) | spCBD (1/8) | 32 B | 672 B | 832 B | 672 B |
| `SmaugT3` | mode3 | 3 | 11 | 9 | 4 | 88 (264) | CBD1 | 32 B | 1,088 B | 1,312 B | 992 B |
| `SmaugT5` | mode5 | 4 | 11 | 9 | 7 | 87 (348) | spCBD (3/16) | 32 B | 1,440 B | 1,728 B | 1,376 B |
| `SmaugTiMER` | modet | 2 | 10 | 8 | 3 | 70 (140) | spCBD (1/8) | 16 B (D2) | 672 B | 832 B | 608 B |

공통: n = 256, 공유키 32 B, 공개키 = seed_A(32) ‖ b, 확장 비밀키 = s(64·k) ‖ d(32) ‖ 공개키.
h_s/k는 `hwt.h`의 `SMAUGT_HS`로, 다항식 하나의 해밍 가중치다 (`expand_s`가 다항식마다 `hwt`를 부른다. 명세 A.3). 공개키, 비밀키, 암호문, 공유키 크기는 `params.h`에서 계산했고 v1.2.1 KAT 파일의 첫 항목 길이와 일치함을 확인했다 (2026-12-08). spCBD 1/8은 P(0)=3/4, P(±1)=1/8이고, 3/16은 P(0)=5/8, P(±1)=3/16이다 (`cbd.c` 주석).

### 표현 방법

- `trait ParameterSet`(봉인)에 연관 상수(`K`, `LOG_Q`, `LOG_P`, `LOG_P_PRIME`, `HS`, `MSG_BYTES`)와 `hybrid-array` 타입 크기(`PublicKeySize`, `SecretKeySize`, `CiphertextSize`)를 둔다.
- 다항식 벡터처럼 길이가 k인 내부 배열도 `hybrid-array`의 `Array<Poly, P::K>`로 표현한다. 안정 Rust에서는 `[Poly; P::K]`를 쓸 수 없기 때문이다. `ml-kem`과 같은 방식이다.
- 모드마다 다른 동작(r 샘플러, D2 인코딩, 직렬화 비트 수)은 `ParameterSet`의 연관 상수나 메서드로 고른다. C처럼 조건부 컴파일을 쓰지 않는다.

## 2. 공개 API

```rust
// 타입 묶음 (kem 0.3)
pub struct SmaugT1; pub struct SmaugT3; pub struct SmaugT5; pub struct SmaugTiMER;
impl kem::Kem for SmaugT1 { type DecapsulationKey = DecapsulationKey<SmaugT1>; … }

pub struct EncapsulationKey<P>;   // 공개키. KeyInit/KeyExport = 공개키 바이트
pub struct DecapsulationKey<P>;   // 비밀키. ZeroizeOnDrop. KeyInit/KeyExport = 64 B 시드 (d ‖ seed)
                                  //   → kem의 FromSeed가 자동으로 붙는다
impl<P> DecapsulationKey<P> {
    pub fn from_expanded_bytes(&Array<u8, P::SecretKeySize>) -> Result<Self, …>; // C/KAT 비밀키 형식
    pub fn to_expanded_bytes(&self) -> Array<u8, P::SecretKeySize>;
    pub fn encapsulation_key(&self) -> &EncapsulationKey<P>;
}

#[cfg(feature = "hazmat")]  // semver 보장 없음
pub mod hazmat {
    pub fn keypair_internal(d: &[u8; 32], seed: &[u8; 32]) -> (DecapsulationKey<P>, EncapsulationKey<P>);
    pub fn encapsulate_internal(ek, mu: &[u8; P::MSG_BYTES]) -> (Ciphertext, SharedKey);
    // 함수 단위 비교용 내부 함수: 샘플러, 다항식 곱셈, 직렬화 등 (3단계에서 목록 확정)
}
```

- **비밀키를 시드(64 B)로 내보내는 이유:** `kem` 0.3이 권하는 방식이고 `ml-kem`도 같다. 시드는 32 B ‖ 32 B = d ‖ seed이며, 순서는 KAT 생성기의 `randombytes` 호출 순서와 같다 (명세 A.3: KEM 키 생성은 d를 PKE 시드보다 먼저 뽑는다). C와 KAT의 비밀키 형식(확장 형식)은 `from_expanded_bytes`/`to_expanded_bytes`로 다룬다.
- **확장 형식을 불러올 때의 검사:** 비밀키 안의 공개키와 s의 형식(계수가 {-1, 0, 1}인지)을 검사한다. 검사는 상수 시간일 필요가 없다 (형식 검사 실패는 공개되어도 된다). 정확한 검사 범위는 4단계에서 정하고 개입 기록에 남긴다.
- **RNG:** 키 생성과 캡슐화는 `rand_core` 0.10의 `CryptoRng`(실패하지 않음)와 `TryCryptoRng`(실패를 돌려줌)를 `kem` 트레이트 방식대로 받는다. C v1.2.1의 "RNG 실패 시 -1"은 `TryCryptoRng` 경로에 대응한다.

## 3. 모듈 구성

```
crates/smaug-t/src/
  lib.rs          # 공개 API, kem 트레이트 구현
  params.rs       # ParameterSet, 4개 모드
  ct.rs           # 값 장벽 (공통설계서 6.2), ctutils 래퍼
  hash.rs         # H = SHA3-256, G = SHAKE256(두 입력), XOF 래퍼          ← hash.c, fips202.c
  poly.rs         # Poly, PolyVec, 덧셈·뺄셈·시프트, 곱셈 구동                ← poly.c (일부)
  mul.rs          # Toom-Cook 4-way + Karatsuba, poly_mul_acc               ← toomcook.c
  sample/
    hwt.rs        # 고정 해밍 가중치 (Figure 2, 3)                            ← hwt.c
    cbd.rs        # spCBD, CBD (Figure 4)                                   ← cbd.c
    dg.rs         # 이산 가우시안 (Figure 5)                                 ← dg.c
  d2.rs           # D2 인코딩/디코딩 (Figure 6), 일반 인코딩                  ← poly.c d2_*, flipabs
  pack.rs         # 키·암호문·링 원소 직렬화                                  ← pack.c, packring.c
  pke.rs          # expand_A/s/b/r, keypair, enc, dec (Figure 1, 7)          ← key.c, indcpa.c, ciphertext.c
  kem.rs          # FO 변환, 암묵적 거부 (Figure 8)                           ← kem.c, verify.c
```

## 4. 함수별 대응과 등급

등급(방법론 1.8): **B** = AI가 쓰고 도구로 검증 + 독립 검토, **C** = 사람이 쓰거나 AI 초안을 사람이 다시 설계(API 재설계, 상수 시간 핵심), **D** = 옮기지 않음(대체). 손으로 하는 프로젝트라 A는 없다.

| C 파일 | C 함수 | 명세 | Rust 위치 | 등급 | 상수 시간·소거 요구 |
|---|---|---|---|---|---|
| fips202.c | (전체 18개) | | `sha3`, `shake` 크레이트 | D | 대체. 해시 상태 소거는 `hash.rs`에서 |
| randombytes.c | (전체 3개) | | `rand_core` | D | 대체. 호출자가 RNG를 준다 |
| hash.c | `shake256_absorb_twice_squeeze` | G | `hash::g` | B | 상태 소거 |
| hwt.c | `load16_littleendian` | | `sample::hwt` 내부 | B | |
| hwt.c | `rej_sample_mod` | Fig. 2 | `sample::hwt::rej_sample_mod` | C | **예외 허용**: 거부 루프 반복 횟수가 난수에 따라 달라짐 (공통설계서 6.1 규칙 6). 출력과 독립. 루프 밖 연산은 상수 시간 |
| hwt.c | `hwt` | Fig. 3 | `sample::hwt::hwt` | C | 부호 결정과 셔플은 분기 없이. 버퍼 5종 소거 |
| dg.c | `load64_littleendian` | | `sample::dg` 내부 | B | v1.1.1 버그(BUG-SMAUG-002) 재발 방지 테스트 |
| dg.c | `d_gaussian_poly` | Fig. 5 | `sample::dg::poly` | B | 비트 슬라이스 식, `wrapping_mul`로 스케일 (BUG-SMAUG-001). 버퍼 소거 |
| dg.c | `d_gaussian` | Fig. 5 | `sample::dg::vec` | B | 확장 시드 소거 |
| cbd.c | `sp_cbd1`, `sp_cbd2`, `cbd` | Fig. 4 | `sample::cbd` | C | **값 장벽**(v1.2.1에서 추가된 곳). 마스크로 0/±1 선택 |
| cbd.c | `sp_cbd` | Fig. 4 | `ParameterSet`으로 분기 | B | 모드 선택은 공개 |
| key.c | `expand_A` | Fig. 1 | `pke::expand_a` | B | 공개값 |
| key.c | `expand_s` | Fig. 3, 7 | `pke::expand_s` | B | `hwt` 실패 시 재시도 루프(확률 무시 가능, 공개) |
| key.c | `expand_b`, `gen_pub_key` | Fig. 7 | `pke::expand_b` | B | 오차 e 소거 |
| indcpa.c | `expand_r` | Fig. 7 | `pke::expand_r` | B | r, 버퍼 소거 |
| indcpa.c | `indcpa_keypair` | Fig. 7 | `pke::keypair` | C | SHA3-512로 seed_sk ‖ seed_A 확장 (명세 A.3). 소거 |
| indcpa.c | `indcpa_enc` | Fig. 7 | `pke::encrypt` | C | `seed == NULL` 분기는 공개 API에서 없앰 (RNG는 kem 층에서) |
| indcpa.c | `indcpa_dec` | Fig. 7 | `pke::decrypt` | C | 비밀 s와의 곱. 소거 |
| ciphertext.c | `round1`, `round2` | | `pke` 내부 | B | 반올림 ⌊x⌉ = ⌊x + 1/2⌋ (명세 A.3) |
| ciphertext.c | `computeC1`, `computeC2` | Fig. 7 | `pke` 내부 | B | r과의 곱 |
| kem.c | `crypto_kem_keypair(_internal)` | Fig. 8 | `kem::keypair`, `hazmat` | C | API 재설계 |
| kem.c | `crypto_kem_enc(_internal)` | Fig. 8 | `kem::encapsulate`, `hazmat` | C | API 재설계. TiMER는 128비트 μ를 해시하지 않음 (명세 A.3) |
| kem.c | `crypto_kem_dec(_internal)` | Fig. 8 | `kem::decapsulate` | C | **상수 시간 핵심**: 재암호화 비교와 암묵적 거부 선택. 모든 중간값 소거 |
| verify.c | `verify`, `cmov` | | `ctutils` | D | 대체 (`CtEq`, `CtSelect`). ct-study 대상 |
| poly.c | `flipabs` | Fig. 6 | `d2` 내부 | C | **값 장벽** |
| poly.c | `d2_ecd`, `d2_dcd` | Fig. 6 | `d2` | C | **값 장벽**(`d2_ecd`). TiMER: 1인 비트 → q/2 − 1, 디코딩은 반올림 전 값에 (명세 A.3) |
| poly.c | `poly_add`, `poly_sub`, `shl16` | | `poly` | B | `wrapping_*` |
| poly.c | `vec_vec_mult`, `vec_vec_mult_add`, `matrix_vec_mult_add`, `matrix_vec_mult_sub` | Fig. 7 | `poly` | B | 비밀과의 곱 결과 `res` 소거 (C와 같은 지점) |
| toomcook.c | `karatsuba_simple`, `toom_cook_4way`, `poly_mul_acc` | | `mul` | B | 고정 루프. 중간값은 지움 (ADR-0008 D-2) |
| pack.c | `pack_enck` ~ `unpack_ct` (8개) | | `pack` | C | 파라미터에 대해 제네릭으로 다시 설계. 비밀키 직렬화(`pack_s_poly` 등)는 분기 없이 |
| pack.c | `pack_ring*`, `unpack_ring*` (12개) | | `pack` | B | 공개값 |
| packring.c | `pack_R2_{3,4,5,7,8,9,10,11}`, `unpack_…` (16개) | | `pack::bits::<N>` | C | 매크로로 만든 16개를 비트 수 N에 대한 제네릭 하나로 다시 설계. 출력은 16개 각각과 비교 |

합계: B 40개 남짓, C 30개 남짓 (ADR-0009로 C는 상수 시간 핵심만 남기고 B로 낮춤), D 24개(해시·난수·비교 대체). 정확한 수는 4단계의 개입 기록에서 함수마다 확정한다.

## 5. 구현 순서

아래에서 위로 쌓는다. 단계마다 C의 같은 함수와 바이트 단위로 비교한 뒤 다음으로 넘어간다 (방법론 원칙 4).

1. `params`, `ct`, `hash`: 뼈대. 해시 래퍼를 C `fips202`와 비교
2. `pack` (비트 직렬화 → 링 원소 → 키·암호문): 이후 모든 비교의 입출력 도구가 된다
3. `mul`, `poly`: 다항식 곱셈. 학교식 곱셈을 테스트 기준(오라클)으로 함께 둔다
4. `sample` (hwt, cbd, dg): 시드 → 다항식
5. `d2`, 반올림
6. `pke` (expand_A/s/b/r, keypair, encrypt, decrypt)
7. `kem` + 공개 API + 소거 → 4개 모드 KAT 통과 → 5단계로

## 6. 명세와 C 코드의 대응

- C 주석의 "KS X 123456, Algorithm N"은 우리에게 없는 문서의 번호다 (KS 표준 초안으로 보인다). 이 프로젝트에서는 2026-12-04 명세의 Figure 번호로 대응시킨다: Figure 1 expandA, 2 RejSampleMod, 3 HWT, 4 spCBD, 5 dGaussian, 6 D2, 7 PKE, 8 KEM.
- 명세 A.3이 "이전 본문과 다르다"고 적은 항목은 4단계에서 해당 함수를 옮길 때 명세와 C를 모두 확인하고 개입 기록에 남긴다: expandA의 항목별 도출, SHA3-512 시드 확장, 다항식별 HWT(가중치 h_s/k), HWT 부호와 거부 루프, spCBD 부호와 식, Mode 3의 CBD1, 반올림, TiMER D2, KEM 시드 순서, G 출력의 분할, TiMER μ.
- 명세와 C가 다른 곳이 새로 나오면 C를 따르고, 원본 버그 기록(명세 불일치)으로 남긴다.

## 7. 설계 제약 (1단계와 기법 카드에서)

- 희소 곱셈, 차수 목록 형식의 비밀키를 쓰지 않는다 (기법 카드 `Yu2025-SMAUG-T-multiplication-SPA.md`).
- v1.2.1에서 값 장벽이 들어간 5곳(`verify`, `cmov`, `flipabs`, `d2_ecd`, `sp_cbd`)은 Rust에서도 `ct` 모듈 또는 `ctutils`를 거친다. 이 5곳은 ct-study의 첫 번째 측정 지점이다.
- C의 정의되지 않은 동작과 구현 정의 동작(음수 시프트)은 `wrapping_*`와 Rust의 정의된 산술 시프트로 같은 비트 결과를 낸다.

## 산출물

- [x] 이 설계서
- [x] `docs/project/common-design.md`
- [x] ADR-0007 승인

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 모든 함수가 등급을 받음 | 예 | 4절 (파일 단위로 묶은 곳은 4단계에서 함수별로 확정) |
| 구현 순서가 정해짐 | 예 | 5절 |
| Rust 인터페이스가 정해짐 | 예 | 2, 3절 |
| 상수 시간·소거 요구가 함수별로 정해짐 | 예 | 4, 7절 |
| 설계가 승인됨 | 예 | ADR-0007 (2026-12-08) |
