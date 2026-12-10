# NTRU+ Stage 4: Intervention Log

- 작성: 2026-12-10 (구현 창)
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
| `crypto_kem_keypair_derand` | `DecapsulationKey::from_parts` | B | KAT | h, h⁻¹ 소거 (C와 같음) |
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
| R-1 | **C 등급 6묶음에 사람이 개입하지 않았다.** 설계는 Jeff 검토 대상이다. 검토 순서 제안: `kem::decapsulate_c` → `sotp::poly_sotp_decode`(이진 검사) → `ntt::baseinv3/4`, `poly_baseinv` → `poly::poly_crepmod3` → `reduce::fqinv` → `ct.rs` | (a) Jeff가 검토하고 이 표의 "수행"을 고친다, (b) SMAUG-T R-1의 결론을 따른다 | 결정 대기. 코드는 그대로 |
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

- R-1~R-3.
- T7 차등 퍼징, 변이 시험, 상수 시간 검사(ct-study), 성능·스택은 5단계.
