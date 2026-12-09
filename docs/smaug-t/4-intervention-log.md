# SMAUG-T Stage 4: Intervention Log

- 작성: 2026-12-08 (구현 창). 2차: 2026-12-09 (8절)
- 대상: `crates/smaug-t` v0.1.0
- 기준: 2-conversion-design, 공통설계서, ADR-0005~0008. 2차는 ADR-0010과 5-conversion-certificate 7·8·9.2절

## 1. 결론

- **4개 모드 공식 KAT 400건이 모두 일치한다** (`cargo test -p smaug-t`, 공개 API만 사용, 키 생성·캡슐화·디캡슐레이션·확장 비밀키 읽기 모두). debug 빌드(넘침 검사)와 release 빌드 둘 다 통과.
- **baseline 전체(T1~T5, 301,847건)와 ACC 30,000회도 차이 0, 미지원 0, panic 0이다.** 다만 검증 창의 어댑터 초안은 함수 3개만 연결되어 있어서, 구현 창이 임시 폴더에 어댑터 전체판을 따로 써서 돌린 결과다 (6절). `verify/`는 고치지 않았다.
- **사람은 개입하지 않았다.** 모든 함수를 AI(구현 창)가 한 번에 썼다 (후보 1개). C 등급 함수는 설계상 사람이 쓰거나 다시 설계해야 하므로, Jeff의 검토가 남아 있다 (4절 R-1).
- 설계와 다르게 한 곳: `DecapsulationKey`에 `KeyExport`를 구현하지 않았다 (4절 R-2). 나머지는 설계대로다.

## 2. 함수별 기록

수행은 모두 "AI 초안, 사람 수정 없음"이고 AI 후보 수는 모두 1이다. 그래서 두 열은 표에서 뺐다. "처음 통과한 테스트"의 KAT는 `tests/kat.rs`(400건), T2~T5는 6절의 어댑터 전체판 실행이다.

| 함수 (C) | Rust 위치 | 등급 | 처음 통과한 테스트 | 메모 |
|---|---|---|---|---|
| `fips202.c` 전체 | `sha3`, `shake` 크레이트 | D | 단위 시험(FIPS 202 빈 문자열), T2 | `zeroize` 기능으로 상태 소거 |
| `randombytes.c` 전체 | 호출자의 `rand_core` RNG | D | `tests/api.rs` | |
| `shake256_absorb_twice_squeeze` | `hash::hash_g` | B | 단위 시험, KAT | |
| `load16_littleendian` | `sample::hwt::load16_le` | B | KAT | |
| `rej_sample_mod` | `sample::hwt::rej_sample_mod` | C | KAT, T5(소진) | 거부 루프는 예외(6.1 규칙 6). 소진은 `None` |
| `hwt` | `sample::hwt::hwt`, `hwt_from_stream` | C | 단위 시험(가중치), KAT | 680 B를 한 번에 짠 뒤 처리 (C는 616 B + 64 B. 같은 스트림) |
| `load64_littleendian` | `sample::dg::load64_le` | B | KAT | v1.2.0 이후 식 (BUG-SMAUG-002 아님) |
| `d_gaussian_poly` | `sample::dg::d_gaussian_poly` | B | KAT | 스케일은 `wrapping_mul` (BUG-SMAUG-001) |
| `d_gaussian` | `sample::dg::d_gaussian` | B | KAT | |
| `sp_cbd1`, `cbd`, `sp_cbd2` | `sample::cbd::{sp_cbd1, cbd1, sp_cbd2}` (비공개, 2차 I-4) | C | KAT | 마스크는 `ct::value_barrier_u32` |
| `sp_cbd` | `sample::cbd::sp_cbd` | B | KAT | `P::R_SAMPLER`(공개 상수)로 고름 |
| `expand_A` | `pke::expand_a` | B | KAT | |
| `expand_s` | `pke::expand_s`, `expand_s_with` | B | KAT, T5 `expand_s_forced` | 재시도 j는 `u8` 순환 (ADR-0008 C-3) |
| `expand_b`, `gen_pub_key` | `pke::expand_b`, `gen_pub_key` | B | KAT | |
| `expand_r` | `pke::expand_r` | B | KAT | |
| `indcpa_keypair` | `pke::keypair_into`, `indcpa_keypair` | C | KAT | 2차: b를 한 행씩 계산해 바로 묶음 (8절) |
| `indcpa_enc` | `pke::encrypt_into`, `indcpa_enc` | C | KAT | `seed == NULL` 경로 없음 (설계). 2차: c1 한 행씩 |
| `indcpa_dec` | `pke::decrypt`, `indcpa_dec` | C | KAT | 2차: c1, s를 다항식 하나씩 풂 |
| `round1`, `round2` | `pke::round1`, `round2` | B | KAT | 상수는 `LOG_P`에서 계산 (C 표와 같음) |
| `computeC1`, `computeC2` | `pke::compute_c1`, `compute_c2` | B | KAT | |
| `crypto_kem_keypair(_internal)` | `DecapsulationKey::from_d_seed`, `Generate`, `KeyInit`, `hazmat::keypair_internal` | C | KAT | RNG는 d, seed 순서로 두 번 부름 |
| `crypto_kem_enc(_internal)` | `kem::encapsulate_internal`, `Encapsulate` | C | KAT | RNG 한 번 (μ) |
| `crypto_kem_dec(_internal)` | `kem::decapsulate`, `Decapsulate` | C | KAT, T5 | 비교 `ctutils::CtEq`, 선택 `CtAssign` |
| `verify`, `cmov` | `ctutils` | D | KAT, T5 | |
| `flipabs` | `d2::flipabs` | C | 단위 시험, KAT(TiMER) | `value_barrier_i32` |
| `d2_ecd`, `d2_dcd` | `d2::d2_ecd`, `d2_dcd` | C | 단위 시험, KAT(TiMER) | `d2_ecd`는 `value_barrier_u32` |
| `poly_add`, `poly_sub`, `shl16` | `poly` | B | T2 | |
| `vec_vec_mult(_add)`, `matrix_vec_mult_add/sub` | `poly` | B | KAT | 결과 `res` 소거 (C와 같은 지점) |
| `karatsuba_simple`, `toom_cook_4way`, `poly_mul_acc` | `mul` | B | KAT (단위 시험은 FAIL-SMAUG-001 뒤) | 중간값 소거 (ADR-0008 D-2). 2차: 작업 공간 `MulScratch`를 drop에서 소거 (8절) |
| `pack_enck` ~ `unpack_ct` (8개) | `pack`, `pke::unpack_enck` | C | KAT | |
| `pack_ring*`, `unpack_ring*` (12개) | `pack` | B | KAT, T2(`_mat`) | |
| `pack_R2_*`, `unpack_R2_*` (16개) | `pack::pack_bits`, `unpack_bits`, `pack_r2::<N>` | C | 단위 시험(C 식 그대로 옮긴 9, 11비트와 비교), KAT | 제네릭 하나. 10, 11비트만 `16 - 비트` 시프트 |
| `pack_s_poly`, `unpack_s_poly` | `pack` | C | 단위 시험, KAT | 분기 없음. `unpack_s_poly`는 C처럼 `11` → −2, 검사는 따로 (D-1) |

## 3. 구현 중 정한 것 (설계 범위 안)

1. **값 장벽:** `ct.rs`에 `value_barrier_{u32,i32}`를 `core::hint::black_box`로 두었다 (1차의 u16, i16, u64는 쓰이지 않아 2차에서 뺐다, I-2). C가 장벽을 쓰는 5곳(`verify`, `cmov`, `flipabs`, `d2_ecd`, `sp_cbd`) 중 `verify`, `cmov`는 `ctutils`, 나머지 3곳은 이 함수를 거친다.
2. **D-1 검사:** `from_expanded_bytes`가 s의 2비트 필드를 모두 읽으며 `11`을 분기 없이 누적하고, 끝에 한 번만 분기해 `InvalidKey`를 돌려준다. 안의 공개키와 d는 검사하지 않는다 (C-4).
3. **곱셈 정밀도:** Toom-Cook 4의 보간이 8로 나누므로 곱은 2¹³을 법으로만 정확하다. 호출자는 하위 `log q`(≤ 11)비트만 쓴다 (C와 같음). 학교식 오라클과의 비교도 2¹³ 법으로 한다 (FAIL-SMAUG-001).
4. **`int`로 계산되는 C 식:** 다음은 `u16` 순환 연산과 결과가 달라서 C의 승격을 그대로 옮겼다.
   - `toom_cook_4way`의 `(r3 - r2) >> 1`: `int` 산술 시프트 → `i32`로 계산.
   - 역원 곱 3곳: `uint32_t` 순환 곱과 논리 시프트 → `u32::wrapping_*`.
   - `vec_vec_mult_add`의 `a >> mod`: `int`로 승격 후 시프트라서 `mod = 16`이면 0 또는 −1 → `i32`로 계산 (`i16::wrapping_shr`는 16을 0으로 바꿔 틀림. T3 `mod16` 사례가 이 경계를 시험한다).
5. **패닉 없는 슬라이스 처리:** 크기가 다른 슬라이스를 받는 내부 함수는 `chunks_exact`/`zip`으로 돌아 범위를 넘지 않는다. 남은 `expect`는 단위 시험 안에만 있다.
6. **clippy:** `pedantic`을 켜고, C 식을 옮기며 생기는 `cast_*` 4종, `many_single_char_names`, 이름 경고(`doc_markdown`), 값 장벽의 `inline_always`는 허용했다. `Cargo.toml` `[lints]`에 있다.
7. **KAT 시험의 입력:** `.rsp`의 DRBG 시드 대신 `baseline/smaug-t/kat/kat-inputs-<mode>.txt`의 d, seed, μ를 쓴다. AES DRBG를 개발 의존성으로 넣지 않기 위해서다 (공통설계서 4절). 파일이 없으면 시험은 SKIP을 출력하고 넘어간다 (배포 크레이트용).

## 4. 메인 창 결정 요청

| 번호 | 내용 | 선택지 | 지금 상태 |
|---|---|---|---|
| R-1 | **C 등급 함수에 사람이 개입하지 않았다.** 2-conversion-design 4절의 C 등급(약 30개)은 "사람이 쓰거나 AI 초안을 사람이 다시 설계"인데, 모두 AI 초안 그대로 KAT와 baseline을 통과했다 | (a) Jeff가 C 등급 함수를 검토하고 이 표의 "수행"을 고친다, (b) "AI 작성 + 도구 검증"으로 등급을 B로 낮추고 방법론 적용 차이에 적는다 | 결정 대기. 코드는 그대로 둠 |
| R-2 | **`DecapsulationKey`의 `KeyExport`(64 B 시드 내보내기)를 구현하지 않았다.** 확장 형식으로 읽은 키에는 시드가 없어서, `KeyExport::to_bytes`(실패를 돌려줄 수 없음)를 구현하면 panic하거나 틀린 값을 내야 한다. 공통설계서 "panic 없음"과 설계 2절이 충돌한다 | (a) 지금처럼 `to_seed() -> Option`만 둔다, (b) ml-kem처럼 `KeyExport`에서 panic (확장 키일 때), (c) 확장 형식 키를 다른 타입으로 분리 | (a)로 둠. `KeyInit`(시드로 생성)과 `FromSeed`는 구현함 |
| R-3 | **검증 어댑터 연결.** 어댑터 초안(`verify/smaug-t-tests/src/target_rust.rs`)은 고치지 않고 그대로 컴파일된다. 다만 함수 3개만 연결되어 T3이 실패한다 (빌더가 `indcpa_keypair`를 찾음). 구현 창이 쓴 전체판을 공유 노트 폴더에 두었다 | (a) 검증 창이 전체판을 참고해 직접 쓴다, (b) 전체판을 그대로 쓴다 | 검증 창 판단. 6절 |
| R-4 | MSRV 1.87 확인 도구가 없다 (Windows 1.98.1, WSL 1.100.0만 있음) | 1.87 툴체인을 설치해 확인 | 미확인 |

## 5. hazmat 이름 대응

`smaug_t::hazmat`는 부록 A의 이름을 거의 그대로 쓴다. 다른 것만 적는다.

| 카탈로그 이름 | hazmat |
|---|---|
| `pack_r2_N`, `unpack_r2_N` | `pack_r2::<N>` / `unpack_r2::<N>`, 또는 `pack_bits(out, p, N, shift)` (shift = 10, 11비트만 `16 − N`) |
| `hwt_stream` | `hwt_from_stream::<P>(&[u8; 680])` (H-2) |
| `expand_s_forced` | `expand_s_with::<P>(seed, |ext| …)` (H-4. 어댑터가 실패 횟수와 호출 수를 센다) |
| `kem_keypair_internal` | `keypair_internal::<P>(&d, &seed)` |
| `kem_enc_internal` | `encapsulate_internal(&ek, &mu)` |
| `kem_dec` | `DecapsulationKey::from_expanded_bytes` + `decapsulate(&dk, &ct)` |
| `kem_keypair_rng`, `kem_enc_rng` | `try_keypair_with_rng::<P, _>`, `try_encapsulate_with_rng` (H-6. RNG 호출 순서는 C와 같음) |
| `karatsuba_simple`, `toom_cook_4way` | 같은 이름. `toom_cook_4way`는 출력 버퍼에 더한다 (C와 같음) |
| `sp_cbd` | `sp_cbd::<P>(&[u8])`. 모드별 `sp_cbd1`, `cbd1`, `sp_cbd2`는 2차에서 hazmat에서 뺐다 (I-4, 어댑터는 쓰지 않음) |

어댑터 초안에서 맞지 않는 것: **없음.** 초안이 가정한 `ParameterSet`의 `PK_BYTES`·`MSG_BYTES`·`SK_BYTES`·`CT_BYTES`, `EncapsulationKey::from_bytes`(실패 없음), 고유 메서드 `to_bytes`, `to_expanded_bytes`, `from_expanded_bytes`(`Result`), `hazmat::{keypair_internal, encapsulate_internal, decapsulate}`를 그 이름과 모양대로 만들었다.

## 6. 자체 확인 결과

| 확인 | 명령 | 결과 |
|---|---|---|
| 단위 시험 11개, API 시험 4개, KAT 4개 모드 | `cargo test -p smaug-t` (debug, release, `--features hazmat`) | 모두 통과 |
| no_std 빌드 | `cargo build -p smaug-t --target thumbv7em-none-eabihf` (기본, `hazmat`, release) | 통과 |
| wasm32 빌드 | `--target wasm32-unknown-unknown` | 통과 |
| clippy pedantic | `cargo clippy -p smaug-t --all-targets --features hazmat` | 경고 0 |
| 의존성 | `cargo tree -e normal --depth 1` | 공통설계서 4절의 7개와 같음 |
| 어댑터 초안 그대로 | 임시 복사본, `--no-default-features --features rust-impl` | T1·T4·T5 통과, T3 실패 (빌더 함수 미연결, R-3) |
| 어댑터 전체판 | 임시 복사본, `smaugt-verify check --target rust` | **통과 301,847, 실패 0, 미지원 0, panic 0** |
| ACC | `--suite ACC --acc-max 30000` | 4개 모드 100/1,000/30,000 통과 |

- 어댑터 전체판: 공유 노트 폴더 `impl-scratch-target_rust.rs`. `verify/`와 `baseline/`은 읽기만 했다 (임시 폴더에 복사해 실행).
- 이 결과는 구현 창의 자체 확인이다. 5단계 검증은 검증 창이 다시 한다.

## 7. 남은 것

- R-1~R-4 결정 (ADR-0009에서 정함). 2차의 R-5.
- 성능·스택은 8절.
- T7 차등 퍼징, 변이 시험, 상수 시간 검사(ct-study)는 5단계.
- README(공개용, 영어)와 소거 한계 문구는 6단계 전에 쓴다.

## 8. 2차 작업 (ADR-0010)

### 8.1 결론

- **성능: 12개 연산 모두 C 대비 +10% 이내다** (0.88~1.05, 2회 측정). 1차는 1.20~1.41.
- **스택: 12개 중 11개가 기준 안이다.** 남은 것은 mode3 키 생성(39 KiB, 기준 32)이다. 이 값의 22 KiB는 검증 어댑터 `call_p::<SmaugT3>`의 스택 프레임이고 이 크레이트의 몫은 약 10 KiB다. 어댑터 없이 공개 API를 직접 재면 12개 모두 C보다 적게 쓴다 (8.4). 메인 창 결정 요청 R-5.
- E-3, I-2, I-3, I-4를 처리했다. KAT 4개 모드, `cargo test`, thumbv7em, MSRV 1.87, clippy 모두 통과.
- 상수 시간·소거 규칙(ADR-0007~0009)은 그대로다. 값 장벽 위치는 바뀌지 않았고, 새 분기는 공개 색인(i < 256)에만 있다.

### 8.2 원인과 변경

callgrind(WSL)로 C와 같은 입력의 명령 수를 비교했다. keccak과 karatsuba의 명령 수는 1차에도 C와 비슷했고, 차이는 아래에서 났다.

| 원인 | 변경 | 효과 |
|---|---|---|
| 곱셈마다 중간값을 `zeroize`(volatile, 원소마다)로 소거. `toom_cook_4way`가 C의 1.33배 | 연산(pke 함수) 하나에 작업 공간 `mul::MulScratch` 하나를 두고 모든 곱이 다시 쓴다. drop에서 한 번 소거한다. 중간값이 연산이 끝나기 전에 지워진다는 D-2 성질은 같다. hazmat의 `karatsuba_simple`, `toom_cook_4way`, `poly_mul_acc`는 호출마다 자기 작업 공간을 만들어 지운다 (C와 같음) | 곱셈 경로 C 수준 |
| 512계수 곱을 버퍼에 쌓은 뒤 `x^256 + 1`로 줄임 | 보간이 낸 값을 바로 줄여 더한다 (`x^(256+t) = −x^t`). 덧셈이 2¹⁶ 법이라 합은 C와 같다. 분기는 공개 색인에만 | 1 KiB 버퍼 제거 |
| `EncapsulationKey`가 행렬 A(mode5 12.8 KiB)와 b를 들고, 키 값이 여러 번 복사됨 | 키는 바이트만 든다. A의 원소는 쓸 때 하나씩 SHAKE128로 만든다 (C도 연산마다 A를 만든다). b, c1은 한 행씩 계산해 바로 묶고, s는 묶인 형태(`pack_deck`)로 두고 쓸 때 한 다항식씩 푼다 | 스택 대부분 |
| 키 생성에서 H(pk)를 계산해 키에 저장 (C 키 생성은 하지 않음) | C처럼 캡슐화·디캡슐레이션에서 계산 | mode1 키 생성 약 −8% |
| 범용 비트 묶기가 C `unpack_R2_10`의 약 3배 명령 | 8계수(= `bits` 바이트) 단위로 묶고 푼다. 짧은 입력 처리는 같음 | 묶기 명령 약 1/6 |
| Toom 평가 7점을 한 번에 저장(1.8 KiB) | 점 하나씩 평가해 곧바로 곱한다. 점마다 루프를 따로 둬서 벡터화가 유지된다 (`match`를 루프 안에 두면 곱셈 명령이 1.6배가 됐다) | 1.5 KiB 감소 |
| 키 생성의 s 생성(HWT)과 곱셈 단계가 한 프레임에 겹침 | `gen_s_packed`, `gen_b_packed`로 나누고 `#[inline(never)]` | 최대 스택 감소 |

동작 차이: `EncapsulationKey::from_bytes`는 이제 복사만 한다. 같은 키로 여러 번 캡슐화하면 매번 A와 H(pk)를 다시 만든다 (C와 같음, 1차보다 연산당 A 생성 비용이 붙음).

### 8.3 성능

`smaugt-verify bench --iters 500 --rounds 5` (WSL x86_64, 1회 평균 µs, 5라운드 중 최소). "1차"는 1차 바이너리를 같은 기계에서 다시 잰 값이다. 2차는 2회 잰 값(µs는 2회째)이다.

| 모드 | 연산 | 1차 C | 1차 Rust | 1차 비율 | 2차 C | 2차 Rust | 2차 비율 (1회째, 2회째) |
|---|---|---|---|---|---|---|---|
| mode1 | 키 생성 | 22.1 | 29.2 | 1.32 | 22.0 | 21.5 | 0.96, 0.98 |
| mode1 | 캡슐화 | 21.7 | 29.6 | 1.36 | 21.4 | 19.1 | 0.95, 0.89 |
| mode1 | 디캡슐레이션 | 27.4 | 38.6 | 1.41 | 29.5 | 29.2 | 1.03, 0.99 |
| mode3 | 키 생성 | 44.4 | 57.6 | 1.30 | 47.5 | 45.7 | 0.91, 0.96 |
| mode3 | 캡슐화 | 46.5 | 55.7 | 1.20 | 43.9 | 42.6 | 0.91, 0.97 |
| mode3 | 디캡슐레이션 | 52.7 | 71.3 | 1.35 | 53.1 | 52.4 | 1.00, 0.99 |
| mode5 | 키 생성 | 71.0 | 92.6 | 1.30 | 74.5 | 70.0 | 0.90, 0.94 |
| mode5 | 캡슐화 | 68.7 | 91.8 | 1.34 | 69.1 | 65.3 | 0.96, 0.94 |
| mode5 | 디캡슐레이션 | 83.4 | 114.4 | 1.37 | 95.1 | 94.7 | 1.01, 1.00 |
| modet | 키 생성 | 21.9 | 29.5 | 1.35 | 23.4 | 22.8 | 0.99, 0.97 |
| modet | 캡슐화 | 22.6 | 29.6 | 1.31 | 20.8 | 20.7 | 0.88, 1.00 |
| modet | 디캡슐레이션 | 27.3 | 38.5 | 1.41 | 29.4 | 28.8 | 1.05, 0.98 |

- 이 기계의 측정 편차는 같은 바이너리에서 ±5% 정도다. 명령 수(callgrind, mode1 키 생성 300회)는 C 109.0M, Rust 99.3M이다.

### 8.4 스택

`smaugt-verify stack` (KiB, 4 KiB 정밀도, 어댑터와 실행기 포함). 기준은 2 × max(C, 16). C 열의 7은 glibc 최소 스레드 스택(16 KiB) 아래라는 뜻이다 (증명서의 "≤ 16").

| 모드 | 연산 | C | 1차 Rust | 2차 Rust | 기준 | 판정 |
|---|---|---|---|---|---|---|
| mode1 | 키 생성 | ≤ 16 | 71 | 31 | 32 | 통과 |
| mode1 | 캡슐화 | ≤ 16 | 51 | 31 | 32 | 통과 |
| mode1 | 디캡슐레이션 | ≤ 16 | 55 | 31 | 32 | 통과 |
| mode3 | 키 생성 | ≤ 16 | 115 | 39 | 32 | **미달 (R-5)** |
| mode3 | 캡슐화 | 27 | 75 | 39 | 54 | 통과 |
| mode3 | 디캡슐레이션 | 27 | 91 | 39 | 54 | 통과 |
| mode5 | 키 생성 | 31 | 171 | 51 | 62 | 통과 |
| mode5 | 캡슐화 | 31 | 111 | 51 | 62 | 통과 |
| mode5 | 디캡슐레이션 | 35 | 139 | 51 | 70 | 통과 |
| modet | 키 생성 | ≤ 16 | 71 | 31 | 32 | 통과 |
| modet | 캡슐화 | ≤ 16 | 51 | 27 | 32 | 통과 |
| modet | 디캡슐레이션 | ≤ 16 | 55 | 31 | 32 | 통과 |

mode3 키 생성의 구성 (objdump로 읽은 함수 프레임): 어댑터 `call_p::<SmaugT3>` 22.2 KiB, `keypair_internal` 2.7, `gen_b_packed` 5.5, `poly_mul_acc_with` 1.7, 나머지는 실행기와 스레드. `call_p`는 모든 함수 분기의 지역값(행렬 `mat_of`, `expand_a` 반환값 등)을 한 프레임에 두므로 K가 클수록 크다 (mode1 14.6 KiB). 이 크레이트 쪽을 3 KiB 아래로 줄여야 32에 들어오는데, 곱셈 작업 공간(2.3 KiB)과 다항식 3개(1.5 KiB)만으로 넘는다.

어댑터 없이 직접 잰 값 (구현 창 임시 도구, 공개 API `KeyInit::new`·`hazmat::encapsulate_internal`·`hazmat::decapsulate`와 C FFI를 같은 방식으로 호출, 16 KiB 깔개 + 스레드 스택 이분 탐색, 0.25 KiB 정밀도, 빈 연산 값을 뺌. KiB):

| 모드 | 연산 | C | Rust |
|---|---|---|---|
| mode1 | 키 생성 / 캡슐화 / 디캡슐레이션 | 16.0 / 17.75 / 18.5 | 14.75 / 14.0 / 13.75 |
| mode3 | 키 생성 / 캡슐화 / 디캡슐레이션 | 20.0 / 22.25 / 23.25 | 15.25 / 15.25 / 14.5 |
| mode5 | 키 생성 / 캡슐화 / 디캡슐레이션 | 25.0 / 27.75 / 29.0 | 16.0 / 16.5 / 15.25 |
| modet | 키 생성 / 캡슐화 / 디캡슐레이션 | 16.0 / 17.5 / 18.25 | 14.75 / 13.75 / 13.5 |

C 값에는 `smaug-t-ref` FFI 래퍼의 몫이 들어 있다. 호스트(x86_64) 값이라 thumbv7em과 다르다.

### 8.5 E-3, I-2~I-4

| 항목 | 변경 |
|---|---|
| E-3 | `DecapsulationKey::to_expanded_bytes`가 `Zeroizing<Array<u8, P::SecretKeySize>>`를 돌려준다. 공유키는 `Array` 그대로 |
| I-2 | `ct.rs`에서 쓰지 않는 `value_barrier_{u16,i16,u64}`와 `#![allow(dead_code)]`를 뺐다 |
| I-3 | `PartialEq for DecapsulationKey`는 묶인 s, d, 공개키 바이트를 필드별 `ct_eq`로 비교하고 `&`로 합친다. 사본을 만들지 않는다. `from_expanded_bytes`는 지역 `d`를 두지 않고 키 안으로 바로 복사하며, 검사용으로 푼 s는 바로 소거한다 |
| I-4 | hazmat에서 `sp_cbd1`, `cbd1`, `sp_cbd2`를 뺐다 (비공개 함수로 남음). 5절 고침 |

hazmat의 다른 이름과 모양은 그대로다. 검증 어댑터(`target_rust.rs`)는 고치지 않고 컴파일된다 (`to_expanded_bytes`의 `Zeroizing`은 역참조로 바이트가 된다).

### 8.6 확인

| 확인 | 명령 | 결과 |
|---|---|---|
| 단위 11, API 4, KAT 4개 모드 | `cargo test -p smaug-t` (debug), `--release --features hazmat` | 통과 |
| MSRV | WSL `cargo +1.87 test -p smaug-t --features hazmat --release` | 통과 (1.87 툴체인 파일이 잘려 있어 다시 설치함) |
| no_std | `cargo build -p smaug-t --release --target thumbv7em-none-eabihf` | 통과 |
| clippy pedantic | `cargo clippy -p smaug-t --all-targets --features hazmat`, 기능 없이 | 경고 0 |
| 바뀐 hazmat 함수의 C 대조 | 구현 창 임시 도구 (공유 노트 폴더 밖, `verify/` 아님): `karatsuba_simple`, `toom_cook_4way`, `poly_mul_acc`, `vec_vec_mult(_add)`(mod 0~16), `matrix_vec_mult_add/sub`, `compute_c1/c2`, 묶기·풀기 모든 비트 폭, `indcpa_*`, KEM 3개를 무작위 입력(전 범위 계수, 무작위 pk·sk·ct 포함)으로 | 4개 모드 1,200회 모두 일치 |
| 성능·스택 | `smaugt-verify bench`, `stack` (실행만) | 8.3, 8.4 |

검증 창의 baseline 전체(T1~T5)는 돌리지 않았다 (지시 범위 밖). 5단계에서 다시 돈다.

### 8.7 메인 창 결정 요청

| 번호 | 내용 | 선택지 | 지금 상태 |
|---|---|---|---|
| R-5 | **mode3 키 생성 스택 39 KiB > 기준 32 KiB.** 22 KiB가 검증 어댑터 `call_p`의 프레임이다. 어댑터 없이 재면 Rust 15.25, C 20.0 KiB | (a) 검증 창이 스택 측정 경로를 어댑터 분기와 떼어 다시 잰다 (예: 연산 3개만 부르는 작은 함수), (b) 기준을 "어댑터 없이 잰 값"으로 정한다, (c) 지금 값으로 예외로 적는다 | 결정 대기. 크레이트 쪽은 더 줄일 여지가 작다 (8.4) |

## 9. R-1 검토 결과 (2026-12-09, Jeff)

ADR-0009 R-1에 따라 Jeff가 상수 시간 핵심 C 등급 함수를 2차 구현 기준으로 검토했다.

| 대상 | 위치 |
|---|---|
| 값 장벽 | `ct.rs` |
| HWT 샘플러 | `sample/hwt.rs` `rej_sample_mod`, `hwt` |
| CBD | `sample/cbd.rs` `select_sign` |
| D2 (TiMER) | `d2.rs` `flipabs`, `d2_ecd`, `d2_dcd` |
| 곱셈 (2차에서 바뀜) | `mul.rs` `karatsuba_into`, `toom_cook_core`, `poly_mul_acc_with` (`MulScratch` 소거 포함) |
| PKE (2차에서 바뀜) | `pke.rs` `keypair_into`, `gen_s_packed`, `gen_b_packed`, `encrypt_into`, `decrypt` |
| 디캡슐레이션 | `kem.rs` `decapsulate` |
| 비밀키 직렬화 | `pack.rs` `unpack_s_poly_checked`, `kem.rs` `from_expanded_bytes` |

- **결과: 로직에 이견 없음.** 코드 변경 없음.
- 검토 중 나온 지적은 주석의 언어 하나였다. 한국어 문서 이름을 가리키는 주석 때문에 크레이트 코드에 한국어가 섞였다. 문서 제목을 영어로 바꾸고 문서를 가리키는 주석을 영어로 고쳤다 (ADR-0003 추가 결정, 커밋 2a5626e).
- 그래서 위 함수들의 "수행"은 "AI 작성 + 도구 검증 + Jeff 검토"다. 나머지 C 등급 함수는 ADR-0009대로 B로 낮춘 것으로 본다 (`docs/project/methodology-deviations.md`).
