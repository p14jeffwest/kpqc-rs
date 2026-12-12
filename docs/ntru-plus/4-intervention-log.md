# NTRU+ Stage 4: Intervention Log

- 작성: 2026-12-10 (구현 창). 2차 작업(키 생성 스택, ADR-0017 V-4) 2026-12-11, 9절
- 대상: `crates/ntru-plus` v0.1.0 (3개 파라미터 NtruPlus768, NtruPlus864, NtruPlus1152)
- 기준: `2-conversion-design.md`, 공통설계서, ADR-0014~0016, `3-test-design.md` 10.3절(hazmat 요청)

## 1. 결론

- **공식 KAT 300건이 모두 일치한다** (`cargo test -p ntru-plus`, 공개 API만 사용: `Generate` 재생 RNG, `KeyInit`, `TryKeyInit`, `Encapsulate`, `TryDecapsulate`, `from_expanded_bytes`). debug(넘침 검사)와 release 둘 다. 1152의 재시도 61건도 같다.
- **baseline 전체(T1~T5, 157,676건)와 ACC 30,000회가 차이 0, 미지원 0, panic 0이다.** 검증 창의 `rust-impl`은 아직 `compile_error!`라서, 구현 창이 임시 복사본에 어댑터 전체판을 넣어 돌린 결과다 (6절, Jeff 결정 I-1). 저장소의 `verify/`, `baseline/`은 읽기만 했다.
- **사람은 코드에 개입하지 않았다.** 모든 함수를 AI(구현 창)가 한 번에 썼다 (후보 1개). C 등급 함수 6묶음은 설계상 Jeff 검토 대상이다 (4절 R-1).
- 설계에서 열려 있던 결정 3개는 Jeff에게 물어 정했다 (3절 I-1~I-3). 설계와 다른 곳은 3절에 모두 적었다. 동작(출력)이 설계와 다른 곳은 없다.

## 2. 함수별 기록

수행은 모두 "AI 초안, 사람 수정 없음", AI 후보 수는 모두 1이라 두 열은 뺐다. "처음 통과한 테스트"의 KAT는 `tests/kat.rs`(300건), 단위는 크레이트 안 `#[cfg(test)]`, T2~T5는 6절의 어댑터 전체판 실행이다. 줄 번호는 `main` `0c64867` NTRU+768.

| 함수 (C) | Rust 위치 | 등급 | 처음 통과한 테스트 | 메모 |
|---|---|---|---|---|
| `fips202.c` 전체 | `shake` 크레이트 (`hash::shake256`) | D | 단위(FIPS 202 빈 문자열), T2 `shake256` | `zeroize` 기능으로 상태 소거 |
| `randombytes.c` | 호출자의 `rand_core` RNG | D | KAT, `tests/api.rs` | |
| `hash_f`, `hash_g`, `hash_h` | `hash::{hash_f, hash_g, hash_h}` | B | 단위(도메인 바이트), KAT | C는 입력을 버퍼에 복사한 뒤 지운다. Rust는 도메인 바이트와 입력을 차례로 흡수해 복사본이 없다 (3절 6) |
| `util.h` `u8_clear`, `i16_clear`, `poly_clear` | `zeroize` | D | | |
| `util.h` `u8_verify` | `ctutils::CtEq` (`kem::decapsulate_c`) | D | KAT, T5 bitflip | ct-study 1순위 지점 |
| `barrett_reduce` | `reduce::barrett_reduce` | B | 단위(i16 전수, 합동과 범위) | `wrapping_sub`/`wrapping_mul` |
| `montgomery_reduce`, `fqmul` | `reduce::{montgomery_reduce, fqmul}` | B | 단위 | `(int16_t)a * QINV`는 `i16::wrapping_mul` (U-1, `:83`) |
| `fqinv` | `reduce::fqinv` | C | 단위(모든 0이 아닌 값) | 고정 덧셈 사슬, C와 같은 순서 |
| `poly_ntt`, `poly_invntt` | `ntt::{poly_ntt, poly_invntt}` | B | 단위(학교식 곱셈 대조, 3개 파라미터) | 제네릭 하나 (ADR-0015 5). C의 `int` 합을 `i32`로 계산해 C가 `int16_t`로 넘기는 곳에서 `as i16` (U-1) |
| `basemul` (d=3, d=4) | `ntt::basemul3`, `basemul4`, `basemul::<P>` | B | 단위(학교식), KAT | `P::D`(공개 상수)로 고름. `i32` 합은 `wrapping_add` |
| `poly_basemul` | `ntt::poly_basemul` | B | 단위, KAT | |
| `baseinv` (d=3, d=4) | `ntt::baseinv3`, `baseinv4`, `baseinv::<P>` | C | 단위(a·a⁻¹ = 1), KAT 1152 재시도 | **조기 반환 없음** (`:453`). 끝까지 계산하고 `t == 0`을 마스크로 (`is_zero`, 값 장벽) |
| `poly_baseinv` | `ntt::poly_baseinv` | C | 단위, T5 noninv | 모든 블록의 실패 비트를 모으고, 실패면 `r`을 마스크로 지운다 (C는 분기로 지움) |
| `poly_add`, `poly_sub`, `poly_triple` | `poly` | B | KAT, T3 sweep | `wrapping_add`/`sub`/`mul` (U-1 `:577`, `:594`, `:609`) |
| `poly_crepmod3` | `poly::poly_crepmod3` | C | KAT, T3 sweep | `(t >> 15) & q` 두 곳에 `value_barrier_i32`. C의 `int16_t` 대입마다 `as i16` |
| `poly_cbd1` | `poly::poly_cbd1` | B | KAT | |
| `poly_sotp_encode` | `sotp::poly_sotp_encode` | B | 단위(왕복), KAT | 임시 버퍼 소거 (C `u8_clear(tmp)`) |
| `poly_sotp_decode` | `sotp::poly_sotp_decode` | C | 단위(t2 = 2, −1 거부), T5 nonbinary·malleable | **이진 검사 `fail \|= t2`, `fail >>= 1` 그대로** (ePrint 2023/1188 방어). `t2`는 `u16::wrapping_add` (U-3 `:247`). 마스크는 `value_barrier_u32`, `value_barrier_u8` (C는 `volatile`) |
| `poly_tobytes` | `pack::poly_tobytes` | B | 단위(왕복), KAT, T3 sweep | 음수 보정 마스크에 `value_barrier_i32`. 바이트 자름은 `as u8` (U-2) |
| `poly_frombytes` | `pack::frombytes_unchecked`, `poly_frombytes` | B | 단위(비정규 거부), T4 noncanonical | 실패 비트를 분기 없이 모음 (U-3 `:156`). `poly_frombytes`(hazmat)만 C처럼 실패 시 지움 |
| `genf_derand`, `geng_derand` | `kem::gen_secret`, `genf_derand`, `geng_derand` | B | KAT 1152 재시도, T5 noninv | 버퍼 소거. 실패 비트는 공개 (C `declassify`) |
| `crypto_kem_keypair_derand` | `DecapsulationKey::fill` (2차: `from_parts`에서 바꿈, 9절) | B | KAT | h, h⁻¹ 소거 (C와 같음). 2차부터 작업 다항식 3개를 제자리에서 씀 |
| `crypto_kem_keypair` | `Generate`, `KeyInit`(재유도), `hazmat::keypair_derand` | B | KAT(재생 RNG, 뽑은 바이트 수까지), `tests/api.rs` 재유도 | 2단계 2.1 그대로. 재유도 반복은 공통설계 6.1 규칙 6 예외 |
| `crypto_kem_enc(_derand)` | `kem::encapsulate_derand`, `Encapsulate`, `try_encapsulate_with_rng` | B | KAT | pk 검사는 `TryKeyInit` (2.4). m, 버퍼, r, m 다항식 소거 |
| `crypto_kem_dec` | `kem::decapsulate_c`, `TryDecapsulate` | C | KAT, T4 bad-ct·bad-sk, T5 전체 | 3절 7 참고. 실패 비트 누적, 공유키 마스크(`:311`)에 값 장벽, `Result`는 마지막에만. 중간값 모두 소거 |
| (새로 씀) | `ExpandedDecapsulationKey::from_expanded_bytes` | B | KAT, T4 bad-sk 33종 | 2단계 2.2의 검사 3가지 |
| (새로 씀) | `EncapsulationKey::from_bytes` / `TryKeyInit` | B | T4 bad-pk | 비정규 인코딩 거부 (BUG-NTRU-001) |

합계: C 등급 6묶음(`fqinv`, `baseinv`·`poly_baseinv`, `poly_crepmod3`, `poly_sotp_decode`, `crypto_kem_dec`, `ct` 모듈), B 18개, D 5묶음.

## 3. 구현 중 정한 것

### 3.1 Jeff에게 물어 정한 것 (2026-12-10)

| 번호 | 질문 | 결정 | 이유 |
|---|---|---|---|
| I-1 | 검증 크레이트의 `rust-impl`이 `compile_error!`인데 자체 확인을 어떻게 할지 | 임시 복사본 (SMAUG-T와 같음) | `verify/`는 검증 창 담당 (ADR-0006). 어댑터 전체판은 공유 노트 폴더에 둔다 |
| I-2 | hazmat 선택 항목(ADR-0016 D-4)을 노출할지 | 전부 노출 | T2·T3 SKIP 0. hazmat은 semver 보장 없음 |
| I-3 | `to_expanded_bytes` 반환 타입 | `Zeroizing<Array<…>>` | smaug-t 0.1과 같음. 설계서 2절 스케치(`Array`)와 타입만 다르다 |

### 3.2 설계 범위 안에서 정한 것 (묻지 않음)

1. **`ParameterSet`의 이름:** 타입 크기는 `N`, `PolyBytes`, `MsgSize`, `BufSize`(n/4), `HashHIn`, `HashHOut`, `ExpandedKeySize`. NTT 층은 설계서의 `RADIX3_LAYERS`/`RADIX2_LAYERS` 대신 C 매크로와 같은 `RADIX3_END`/`RADIX2_START`(반복 경계)를 둔다. C 반복문을 그대로 옮길 수 있고, 층 수는 단위 시험이 명세 표 5(1/1/5, 1/2/4, 1/2/4)와 대조한다. `NINV`, `TWO_NINV`, `ZETAS`도 둔다. zeta 표는 C 파일에서 스크립트로 뽑아 넣었다.
2. **키 타입:** `EncapsulationKey`는 바이트만 든다 (C처럼 캡슐화마다 h를 푼다). `ExpandedDecapsulationKey`는 C 형식 바이트와 ek를, `DecapsulationKey`는 시드와 `ExpandedDecapsulationKey`를 든다. 역캡슐화는 C처럼 매번 f, h⁻¹를 푼다.
3. **추가한 공개 항목:** `DecapsulationKey::expanded()`, `EncapsulationKey::from_bytes`/`to_bytes`/`try_encapsulate_with_rng`, `CtAndKey`, `NotInvertible`(hazmat `keypair_derand`, `genf/geng_derand`의 오류), `DecapsulationError: From<TryFromSliceError>`(`try_decapsulate_slice`용). `ExpandedDecapsulationKey`는 `Decapsulator`, `TryDecapsulate`도 구현한다.
4. **값 장벽:** `ct.rs`는 smaug-t에서 복사하고 `value_barrier_u8`을 더했다 (ADR-0015 결정 4). 거치는 곳: 공유키 마스크, SOTP 실패 마스크, `poly_crepmod3`·`poly_tobytes`의 부호 마스크, `baseinv`의 0 판정과 `poly_baseinv`의 지움 마스크. 비교는 `ctutils`.
5. **정수 동작 (3-test-design 10.1 U-1~U-3):** C가 `int`로 계산해 `int16_t`/`uint8_t`/`uint16_t`에 담는 곳은 모두 `i32` 계산 후 `as` 변환, 감김은 `wrapping_*`. `basemul`/`baseinv`의 `i32` 합도 `wrapping_add`로 써서 D-1 범위 밖 입력에서도 debug panic이 없다 (C에서는 UB인 범위).
6. **해시:** C는 도메인 바이트 뒤에 입력을 복사한 버퍼를 만들고 지운다. Rust는 복사 없이 흡수한다. 출력은 같고 지울 복사본이 없다. 재유도 도메인 0xFF도 `hash.rs`에 둔다.
7. **`decapsulate_c`의 비정규 입력:** C는 ct, f, h⁻¹ 중 하나가 비정규면 바로 끝낸다. Rust는 세 실패 비트를 다른 실패와 합치고 계산을 끝까지 한다 (비정규 값도 12비트라 D-1 범위 안). 출력(공유키 0, 반환 1)은 같다. 그래서 `TryDecapsulate`에는 분기가 함수 끝 `Ok`/`Err` 하나뿐이다.
8. **`PartialEq`:** `DecapsulationKey`는 시드와 확장 키를, `ExpandedDecapsulationKey`는 확장 키를 상수 시간으로 비교한다.
9. **README:** `KeyInit` 재유도 규칙(0xFF 도메인)과 `Generate`의 난수 순서를 적었다 (ADR-0015 영향). 크레이트 문서는 README를 그대로 쓴다.

### 3.3 실패와 수정

- baseline·KAT 대조에서 구현 실패는 없었다. 그래서 `failures/`에 기록할 것이 없다.
- 단위 시험 2개가 처음에 틀렸는데, 원인은 시험의 기대식이었다: `montgomery_reduce`의 출력 범위 단언을 |a| ≤ q·2¹⁵ 밖에서도 걸었고, `fqinv`의 Montgomery 지수를 잘못 적었다. 시험만 고쳤다 (구현은 그대로 baseline과 일치).

## 4. 메인 창 결정 요청

| 번호 | 내용 | 선택지 | 지금 상태 |
|---|---|---|---|
| R-1 | **C 등급 6묶음에 사람이 개입하지 않았다.** 설계는 Jeff 검토 대상이다. 검토 순서 제안: `kem::decapsulate_c` → `sotp::poly_sotp_decode`(이진 검사) → `ntt::baseinv3/4`, `poly_baseinv` → `poly::poly_crepmod3` → `reduce::fqinv` → `ct.rs` | (a) Jeff가 검토하고 이 표의 "수행"을 고친다, (b) SMAUG-T R-1의 결론을 따른다 | **완료 (a), 2026-12-11.** Jeff 검토, 이견 없음 (11절) |
| R-2 | **검증 어댑터 연결.** `verify/ntru-plus-tests`의 연결(3-test-design 9절)은 검증 창이 한다. 구현 창의 어댑터 전체판이 공유 노트 폴더에 있다. 실행기 `target()`에 `"rust"` 갈래도 필요하다 | (a) 검증 창이 5절 표를 보고 직접 쓴다, (b) 전체판을 참고한다 | 검증 창 판단 |
| R-3 | 성능(C 대비 +10%)과 스택은 재지 않았다 | 5단계에서 잼. 못 미치면 파라미터별 특수화 재검토 (ADR-0015 5) | 5단계 |

## 5. hazmat 이름 대응

`ntru_plus::hazmat`는 부록 A의 이름을 그대로 쓴다. 다항식은 `hazmat::Poly<P>`(= `Array<i16, P::N>`), 실패 반환은 C처럼 `u32`(0 성공, 1 실패)다. 다른 것만 적는다.

| 카탈로그 이름 | Rust |
|---|---|
| `shake256` | `hazmat::shake256(out: &mut [u8], input: &[u8])` |
| `hash_f/g/h` | `hazmat::hash_f::<P>(&Array<u8, P::PolyBytes>) -> [u8; 32]`, `hash_g::<P>(..) -> Array<u8, P::BufSize>`, `hash_h::<P>(&Array<u8, P::HashHIn>) -> Array<u8, P::HashHOut>` |
| `basemul`, `baseinv` | `hazmat::basemul::<P>(r, a, b, zeta)`, `baseinv::<P>(r, a, zeta) -> u32`. 슬라이스의 앞 d개를 쓴다. `baseinv`는 실패 시 `r`이 의미 없음 (C와 같음, 비교 안 함) |
| `poly_frombytes` | `poly_frombytes::<P>(&mut r, &bytes) -> u32` (실패 시 `r`을 지움) |
| `poly_sotp_decode` | `poly_sotp_decode::<P>(&mut msg, &a, &buf) -> u32` (실패 시 msg 0) |
| `poly_ntt`, `poly_invntt`, `poly_triple`, `poly_crepmod3` | 제자리 (`&mut Poly<P>`) |
| `poly_basemul`, `poly_add`, `poly_sub`, `poly_cbd1`, `poly_sotp_encode` | 값 반환 |
| `poly_baseinv` | `poly_baseinv::<P>(&mut r, &a) -> u32` (실패 시 `r`을 지움) |
| `genf_derand`, `geng_derand` | `-> Result<(Poly<P>, Poly<P>), NotInvertible>` |
| `kem_keypair_derand` | `hazmat::keypair_derand::<P>(&coins_f, &coins_g) -> Result<(dk, ek), NotInvertible>`. sk = `dk.to_expanded_bytes()` |
| `kem_keypair_seed` | `DecapsulationKey::<P>::new(&seed64)` (`KeyInit`) |
| `kem_keypair_rng` | `DecapsulationKey::<P>::try_generate_from_rng(&mut rng)`. 시드는 `KeyExport::to_bytes(&dk)`. RNG를 32 B씩 부른다 |
| `kem_enc_derand` | `EncapsulationKey::<P>::new(&pk)`(`Err` → 1) 다음 `hazmat::encapsulate_derand(&ek, &m)` |
| `kem_enc_rng` | 같은 `ek`로 `ek.try_encapsulate_with_rng(&mut rng)`. RNG를 n/8 B 한 번 부른다 |
| `kem_dec` | `hazmat::decapsulate_c::<P>(&sk, &ct) -> (ss, u8)` (C `crypto_kem_dec`와 같은 출력) |
| `kem_dec_api` | `ExpandedDecapsulationKey::from_expanded_bytes(&sk)` → `try_decapsulate(&ct)`. `Err`는 어느 쪽이든 1 ‖ 0³² |
| `ek_from_bytes` | `EncapsulationKey::<P>::new(&pk)` → `to_bytes()` |
| `dk_from_expanded` | `ExpandedDecapsulationKey::<P>::from_expanded_bytes(&sk)` → `encapsulation_key().to_bytes()` |
| 크기 | `P::N`, `P::D`, `P::POLY_BYTES`(= `PK_BYTES` = `CT_BYTES`), `P::SK_BYTES`, `P::MSG_BYTES`. zeta 표는 `hazmat::zetas::<P>()` |

## 6. 자체 확인 결과

| 확인 | 명령 | 결과 |
|---|---|---|
| 단위 시험 9개, API 시험 4개, KAT 3개 파라미터, 문서 예제 1개 | `cargo test -p ntru-plus` (debug, release, `--features hazmat`) | 모두 통과 |
| 워크스페이스 | `cargo test` (smaug-t 포함) | 모두 통과 |
| clippy pedantic | `cargo clippy --all-targets -- -D warnings`, `-p ntru-plus --all-targets --features hazmat,getrandom` | 경고 0 |
| no_std 빌드 | `--target thumbv7em-none-eabihf` (기본, `hazmat`, debug·release) | 통과 |
| wasm32 빌드 | `--target wasm32-unknown-unknown --features hazmat` | 통과 |
| `getrandom` 기능 | `cargo build -p ntru-plus --features getrandom` | 통과 |
| 문서 | `cargo doc -p ntru-plus --no-deps --features hazmat` | 경고 0 |
| MSRV | WSL `cargo +1.87 test --features hazmat`, Windows `cargo +1.87 build --target thumbv7em-none-eabihf` (기본, `hazmat`, debug·release) | 둘 다 통과 (시험: 단위 9, API 4, KAT 3, 문서 1. no_std 빌드 4개) |
| 어댑터 전체판, release | 임시 복사본, `ntrup-verify check --target rust --acc-max 30000` | **통과 157,676, 실패 0, 미지원 0, panic 0.** T1 3 × 100/100. ACC 3개 파라미터 100/1,000/30,000 일치 |
| 어댑터 전체판, debug (넘침 검사) | 같은 명령, debug 빌드, `--acc-max 1000` | 통과 157,676, 실패 0, 미지원 0, panic 0. ACC 100/1,000 일치 |
| 실행기 `cargo test` | `--release --features rust-impl` (C 빌더), `--no-default-features --features rust-impl` (C 없음) | 둘 다 통과 (`baseline.rs` 5개: T1, T3, T4, T5, malleable) |
| baseline 잠금 | 각 실행 전후 `sha256sum -c SHA256SUMS` | 모두 OK |

- 어댑터 전체판: 공유 노트 폴더 `ntru-impl-scratch-target_rust.rs`. 임시 복사본은 WSL `~/ntru-impl-check/`(verify 복사, 크레이트 복사, baseline은 저장소 것을 링크해 읽기만).
- 이 결과는 구현 창의 자체 확인이다. 5단계 검증은 검증 창이 다시 한다.

## 7. 실행 환경

- Windows: rustc 1.98.1 (단위·API·KAT 시험, clippy, no_std, wasm32, 문서), 1.87 (MSRV no_std 빌드).
- WSL2 Ubuntu: rustc 1.100.0, 1.87 (MSRV). C 참조 코드는 검증 크레이트(`ntru-plus-ref`)가 `NTRUP_REF_DIR`(메인 체크아웃의 `reference/ntru-plus/git-main/Reference_Implementation`)로 빌드한다. C 원본과 PDF는 저장소에 넣지 않았다.
- 첫 실행(이 기록 작성 전)과 최종 실행(clippy 정리 뒤) 모두 157,676건 통과다.

## 8. 남은 것

- R-1, R-2. R-3의 스택은 9절에서 줄였다. 2차 검증은 검증 창이 한다.
- T7 차등 퍼징, 변이 시험, 상수 시간 검사(ct-study), 성능·스택은 5단계.

## 9. 2차 작업: 키 생성 스택 (ADR-0017 V-4, 2026-12-11)

5단계 1차 검증(a7e8b1e)에서 키 생성 스택이 기준(2 × max(C, 16 KiB) = 32 KiB)을 넘었다. 출력, 상수 시간 처리, 소거 규칙은 그대로 두고 키 생성 경로만 고쳤다. `no_std`, alloc 없음, unsafe 없음도 그대로다.

### 9.1 원인

- 키 생성이 f, f⁻¹, g, g⁻¹, h, h⁻¹ 다항식 6개와 그 인코딩을 한 프레임에 들고 있었다 (1152에서 다항식 하나 2,304 B).
- `gen_secret`이 다항식 쌍을 값으로 돌려주고, `from_coins` → `keypair_derand` → `Ok((dk, ek))`에서 키(1152에서 5.3 KiB)가 값으로 여러 번 복사됐다.

### 9.2 바꾼 것

| 위치 | 내용 |
|---|---|
| `kem::DecapsulationKey::fill` | 키 생성 본체. **작업 다항식 3개**(`Work`)만 쓰고, 인코딩은 키 버퍼에 바로 쓴다. 순서: f, f⁻¹ → `Encode_q(f)`를 sk에 → g, g⁻¹ (f 자리에 g⁻¹) → h = g · f⁻¹ (g 자리) → pk → f를 sk에서 다시 풀어 h⁻¹ = f · g⁻¹ (f⁻¹ 자리) → sk. `#[inline(never)]`로 작업 다항식이 호출자의 반환값과 같은 프레임에 있지 않게 했다 |
| `kem::Coins` (`FixedCoins`, `RederiveCoins`, `DrawCoins`) | `keypair_derand`, `KeyInit`(재유도), `Generate`(RNG)의 계수 얻는 방법만 다르고 `fill` 하나를 같이 쓴다. `Generate`는 뽑은 바이트를 바로 시드에 넣는다 |
| `KeyInit`, `Generate`, `hazmat::keypair_derand` | 0으로 된 키(`empty`)를 만들고 `fill`로 채운다. `keypair_derand`는 `#[inline]` |
| `ntt::basemul_assign` | `a = a · b`를 제자리에서. 블록(최대 8계수)을 지역 배열에 복사하고 곱한 뒤 그 배열을 지운다. 피연산자 순서는 C와 같다 |
| `pack::tobytes_into`, `frombytes_into`, `poly::cbd1_into` | 결과를 주어진 버퍼에 쓰는 내부 함수. 기존 공개 함수(`poly_tobytes`, `frombytes_unchecked`, `poly_cbd1`)는 이것을 부르고 `#[inline(never)]`를 붙였다. 붙이지 않으면 `decapsulate_c`에 임시값이 하나 늘어 역캡슐화 스택이 커졌다 (864에서 ≤ 16 → 26 KiB) |

출력이 같은 이유: f를 sk에서 다시 풀면 값은 0..q로 바뀌지만 mod q로는 같다 (NTT 출력은 Barrett 축소라 인코딩이 정규형). `basemul`의 모든 출력 계수는 (−q, q)의 Montgomery 축소라 `Encode_q(h⁻¹)`는 mod q 값으로만 정해진다. 역캡슐화가 이미 sk에서 푼 f로 같은 곱을 한다. KAT 300건, baseline 157,676건이 확인한다.

상수 시간과 소거:

- 새 분기는 `plus_one`(f/g 구분)과 가역성 실패(공개, C `declassify`)뿐이다.
- `frombytes_into`의 실패 비트는 키 생성에서 쓰지 않는다 (f 인코딩은 정규형).
- `Work`, `RederiveCoins`, `basemul_assign`의 블록 배열, `Generate`의 시드 임시값은 모두 지운다.
- 오류로 끝나면 반쯤 채운 키는 `Drop`에서 지워진다.

### 9.3 스택 (WSL x86_64 release, KiB)

`ntrup-verify stack --path direct`의 이분 탐색은 실행마다 넘침 지점이 한 페이지쯤 흔들려 한 단계가 뒤집힐 수 있다 (같은 코드의 역캡슐화가 7과 27로 나온 적이 있다). 그래서 같은 실행기의 `stack-probe`를 1 KiB씩 늘리며 5번 모두 통과하는 최소값도 쟀다 (스크래치 스크립트, verify는 고치지 않음). glibc 최소 스레드 스택 아래는 구분되지 않으므로 그 값("4")은 "≤ 16"으로 적는다.

| 파라미터 | 연산 | 1차 (a7e8b1e) | 2차 | 기준 |
|---|---|---|---|---|
| 768 | 키 생성 (`keypair_derand`) | 39 | ≤ 16 | 32 |
| 768 | 키 생성 (`KeyInit`) | 30 | ≤ 16 | 32 |
| 768 | 캡슐화 / 역캡슐화 | ≤ 16 / ≤ 16 | ≤ 16 / ≤ 16 | 32 |
| 864 | 키 생성 (`keypair_derand`) | 43 | ≤ 16 | 32 |
| 864 | 키 생성 (`KeyInit`) | 32 | ≤ 16 | 32 |
| 864 | 캡슐화 / 역캡슐화 | ≤ 16 / ≤ 16 | ≤ 16 / ≤ 16 | 32 |
| 1152 | 키 생성 (`keypair_derand`) | 56 | 27 | 32 |
| 1152 | 키 생성 (`KeyInit`) | 41 | ≤ 16 | 32 |
| 1152 | 캡슐화 / 역캡슐화 | 25 / 30 | 25 / 30 | 32 / 62 |

- 도구 그대로(`stack --targets c,rust`, 2번): Rust 키 생성 7/7/27, `KeyInit` 7/7/7, 캡슐화 7/7/27, 역캡슐화 7/7/31. 1차 증명서 값은 39/43/59, 31/35/43이다.
- 1152 `keypair_derand`의 27 KiB 중 14 KiB는 측정 클로저(`stack_direct.rs`)의 몫이다. 결과(7 KiB)를 받고 `black_box`로 한 번 더 복사한다.
- 함수 프레임(objdump, 1152):
  - 2차: `fill` 7.1 KiB(작업 다항식 3 × 2,304 B), `KeyInit::new` 5.3 KiB(반환 키), `Generate` 10.4 KiB.
  - 1차: `from_coins` 14.4, `from_parts` 14.7, `KeyInit::new` 13.9, `Generate` 19.7 KiB.
- `keypair_derand`가 인라인되지 않으면 자체 프레임 12 KiB(결과 튜플)가 더해진다. 실행기 어댑터 경로(`call_p`)가 그렇다. 어댑터 경로는 1차 증명서와 같이 참고값이다.
- 호스트 값이라 thumbv7em과 다르다.

### 9.4 확인

| 확인 | 결과 |
|---|---|
| `ntrup-verify check --target rust --acc-max 30000` (release) | 통과 157,676, 실패 0, 미지원 0, panic 0. ACC 30,000 일치 |
| 같은 시험, debug (`--acc-max 1000`) | 통과 157,676, panic 0 |
| 실행기 `cargo test` (C 있음 / 없음) | 모두 통과 (`baseline.rs` 5, `static_api.rs` 7, 그 외) |
| `cargo test -p ntru-plus` (KAT 300, debug·release·hazmat), 워크스페이스 `cargo test` | 모두 통과 |
| `cargo clippy --all-targets -- -D warnings`, `-p ntru-plus --features hazmat,getrandom` | 경고 0 |
| no_std thumbv7em, rustc 1.87 (기본·hazmat × debug·release) | 4개 통과. 1.87 `cargo test --features hazmat`(WSL)도 통과 |
| wasm32, `cargo doc` (`-D warnings`) | 통과 |
| 성능 (`ntrup-verify bench --iters 500 --rounds 5`, C 대비, 768 / 864 / 1152) | 키 생성 0.93 / 0.80 / 0.97, 캡슐화 1.05 / 0.83 / 0.93, 역캡슐화 0.94 / 0.88 / 1.00. 같은 실행의 1차(a7e8b1e) 키 생성은 1.00 / 0.82 / 0.95. 직전 실행의 2차는 0.96 / 0.81 / 0.91로 실행 간 차이 안이다 |
| baseline 잠금 | 각 실행 전후 `sha256sum -c SHA256SUMS` OK |

- 실패 없음. `failures/`에 기록할 것이 없다. 처음 고친 판(작업 다항식 4개)은 `keypair_derand`가 31/35/43 KiB로 아직 넘었다. 결과를 값으로 옮기는 복사가 원인이라 위처럼 바꿨다.
- 사람은 코드에 개입하지 않았다. Jeff 결정이 필요한 새 항목은 없다.

## 10. R-1 사전 검토 반영 (2026-12-11)

메인 창이 969ef1d를 R-1로 미리 검토해 작은 수정 3가지를 냈고, Jeff가 승인했다 ("네, 권장대로"). 출력은 바뀌지 않는다.

1. **`kem::DrawCoins`의 `expect` 제거.** 공통설계의 "시험 밖 코드에 panic 없음" 규칙 때문이다. 시드 반쪽을 `[u8; 32]` 두 개로 받아 바뀔 수 없는 변환이 없다. `Generate`는 두 반쪽을 `seed_of`로 시드에 넣고 임시값을 지운다. `src/`에는 이제 시험 밖 `expect`/`unwrap`이 없다.
2. **`genf_derand`, `geng_derand` 문서.** 돌려주는 다항식은 비밀이니 호출자가 지워야 한다는 줄을 더했다.
3. **README "Stack use" 절.** 기본 release에서는 모든 공개 연산이 32 KiB 이하다. NTRU+1152 키 생성은 크기 최적화 빌드(opt-level s, z, 1)에서 40 KiB까지 쓴다 (5-conversion-certificate 7.2절, ADR-0017 V-5).

확인 (5b157d6 위로 rebase한 뒤):

| 확인 | 결과 |
|---|---|
| `cargo test -p ntru-plus` (KAT 300, release·hazmat), 워크스페이스 `cargo test` | 모두 통과 |
| `cargo clippy --all-targets -- -D warnings`, `-p ntru-plus --features hazmat,getrandom` | 경고 0 |
| rustc 1.87 thumbv7em no_std (기본·hazmat × debug·release), `cargo doc` (`-D warnings`) | 통과 |
| `ntrup-verify check --target rust` | release (ACC 30,000)·debug (ACC 1,000) 모두 통과 157,676, 실패 0, 미지원 0, panic 0. 실행기 `cargo test` (C 있음·없음) 통과. 스택 도구 값은 증명서 2차와 같다 (1152 키 생성 32, 인라인되지 않는 경로) |
| baseline 잠금 | 실행 전후 `sha256sum -c SHA256SUMS` OK |

## 11. R-1 검토 결과 (2026-12-11, Jeff)

4절 R-1에 따라 Jeff가 C 등급 6묶음을 2차 구현(커밋 969ef1d) 기준으로 검토했다.

| 대상 | 위치 |
|---|---|
| 역캡슐화 | `kem.rs` `decapsulate_c` |
| SOTP 복호 (이진 검사) | `sotp.rs` `poly_sotp_decode` |
| 블록 역원 | `ntt.rs` `baseinv3`, `baseinv4`, `poly_baseinv` |
| 중심 mod 3 | `poly.rs` `poly_crepmod3` |
| 역원 (Fermat) | `reduce.rs` `fqinv` |
| 값 장벽 | `ct.rs` |

- 메인 창이 먼저 사전 검토했다. 상수 시간 문제는 없었다. 작은 지적 3가지(`DrawCoins`의 `expect`, hazmat 소거 안내, README 스택 줄)는 10절에서 고쳤다.
- **결과: 로직에 이견 없음.** 위 함수들의 코드 변경은 없다.
- 그래서 위 함수들의 "수행"은 "AI 작성 + 도구 검증 + Jeff 검토"다.
