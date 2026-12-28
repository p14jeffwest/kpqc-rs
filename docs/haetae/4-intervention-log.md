# HAETAE Stage 4: Intervention Log

- 작성: 2026-12-26 (구현 창)
- 대상: `crates/haetae-sig` v0.1.0 (`Haetae2`, `Haetae3`, `Haetae5`)
- 기준: `2-conversion-design.md`, `3-test-design.md` 10절, ADR-0019, 0021~0023, C 1.2.1

## 1. 결론

- **공식 KAT 300건이 모두 일치한다** (`tests/kat.rs`, 공개 API만 사용). debug(넘침 검사)와 release 둘 다.
- **baseline 전체(T2~T5, T5S) 149,833건과 누적 벡터(ACC 1,000회)가 차이 0, 미지원 0, panic 0이다.** 임시 복사본에 어댑터를 넣어 돌린 구현 창의 자체 확인이다 (6절). 5단계 검증은 검증 창이 다시 한다.
- **사람은 코드에 개입하지 않았다.** 모든 함수를 AI(구현 창)가 한 번에 썼다. C 등급 8개 묶음은 Jeff 검토 대상이다 (4절 R-1).
- 구현 중 출력이 C와 달랐던 경우가 없어 `failures/`에 적을 사례가 없다. 시험이 찾은 문제는 API의 타입 제약 하나다 (3절 9).

## 2. 함수별 기록

수행은 모두 "AI 초안, 사람 수정 없음", AI 후보 수는 모두 1이라 두 열은 뺐다. 처음 통과한 시험은 모든 함수가 첫 baseline 실행이다: 코드를 7절 순서로 모두 쓴 뒤 한꺼번에 대조했다 (3절 10).

| 함수 (C) | Rust 위치 | 등급 | 메모 |
|---|---|---|---|
| `ct.h` 값 장벽 | `ct` | **C** | `mask_neg_*`, `mask_bit_*`, 비밀 부호 타입 `Sign`을 더했다 |
| `fips202.c`, `randombytes.c`, `haetae_secure_clear` | `shake`, `rand_core`, `zeroize` | D | |
| `symmetric-shake.c`, μ, seed_ybb | `hash` | A | |
| `reduce.c` | `reduce` | B | Barrett 뒤의 마스크 모두 장벽을 거친다 |
| `ntt.c` | `ntt` | B | 표는 C 파일에서 스크립트로 뽑았다 |
| `decompose_z1`, `decompose_hint`, `decompose_vk` | `decompose` | B | `decompose_z1`은 하위 비트를 마스크 없이 `((r + 128) & 255) − 128`로 |
| `poly_uniform`, `poly_uniform_eta`, `rej_uniform`, `rej_eta`, `polymat*_expand_*` | `poly` | B | `mod3_leq26`, `mod3_leq8`은 `mod3` 하나로 (결과가 같음) |
| `poly_challenge` | `poly::{challenge_fixed_weight, challenge_hamming}` | **C** | 수락 플래그 하나에 장벽. 마스크와 `i` 증가를 장벽의 출력에서 만든다. 모드 5의 1의 개수는 단언하지 않는다 |
| `polyvecl_cneg`, `polyveck_cneg` | `poly::poly_cneg` | **C** | `Sign`만 받는다 |
| `poly_fromcrt(0)`, 벡터·행렬 연산 | `poly` | B | |
| `fixpoint_mul_rnd13` | `fixpoint::fixpoint_mul_rnd13` | **C** | `Sign`만 받는다. 마스크 대신 곱셈 |
| `fixpoint.c`, `fixpoint.h` 나머지 | `fixpoint` | B | 32비트 쪼갬 곱셈은 자리올림을 보존한다 (BUG-HAETAE-006을 옮기지 않음) |
| `sample_gauss83` | `sampler::sample_gauss83`, `sample_gauss83_limb32` | **C** | 64비트형을 모든 대상에 쓴다. limb형은 `hazmat`에서만 |
| `approx_exp`, `sample_gauss_sigma76` | `sampler` | **C** | 수락 비트는 장벽을 거쳐 나온다 |
| `sample_gauss`, `sample_gauss_N` | `sampler` | B | |
| `polyfix.c` | `hyperball` | B | `polyfixvecl_double` 등은 임시 벡터 없이 `sqnorm2_2z_minus_y`로 |
| `polyvecmk_sk_singular_value`, `minmax`, `sqabs64` | `keyrej` | **C** | |
| `fft.c` | `keyrej::fft` | B | |
| `rans_byte.h`, `encoding.c` | `rans`, `encoding` | B | 심볼 표는 빈도에서 컴파일할 때 만든다 |
| `packing.c` | `pack` | B | |
| `crypto_sign_keypair_internal` | `sign::keypair_internal` | B | |
| `crypto_sign_signature_internal` | `sign::{sign_mu, attempt, sign_accept}` | **C** | 시도 하나가 함수 하나다. 비밀에 의존하는 지역 버퍼를 끝에서 모두 지운다 (BUG-HAETAE-004) |
| `crypto_sign_verify_internal` | `sign::verify_mu` | B | |
| `crypto_sign_keypair`, `*_signature`, `*_verify`, 문맥 | `keys` | A | `crypto_sign`, `crypto_sign_open`은 옮기지 않았다 (서명 붙은 메시지 형식은 API에 없음) |
| (새로 씀) 서명 키 검사 | `sign::check_sk` | B | 3-test-design 10.2절의 식 |

합계: C 등급 8개 묶음은 설계서 6절 그대로다.

## 3. 구현 중 정한 것 (묻지 않음)

1. **설계와 다름, `SignatureEncoding::Repr`:** 설계서 2절은 `Array<u8, P::SigSize>`다. `hybrid-array` 0.4에 1474, 2349, 2948 크기가 없고 `ArraySize`는 unsafe 트레이트라 만들 수 없다. 그래서 `[u8; N]`(`P::SigBytes`)을 쓴다. `SignatureEncoding`과 `From<Signature> for [u8; N]`은 파라미터 집합마다 따로 구현했다. 제네릭 코드는 고유 메서드 `Signature::to_bytes`, `as_bytes`를 쓰거나 `where Signature<P>: SignatureEncoding`을 적는다.
2. **설계와 다름, `to_expanded_bytes`:** `Zeroizing<Array<…>>`를 돌려준다. smaug-t(ADR-0010 E-3)와 ntru-plus(I-3)의 결정을 따랐다.
3. **더한 의존성:** 선택 의존성 `getrandom` 0.4. `getrandom` 기능에서만 쓰고 `SysRng`를 다시 내보낸다. `signature`와 `rand_core`에는 이 기능이 없다.
4. **더한 공개 항목:** `SigningKey::try_generate`(실패할 수 있는 RNG), `VerifyingKey::{from_bytes, to_bytes, as_bytes}`, `pub use signature`.
5. **모듈 `keys.rs`:** 설계서 4절은 공개 API를 `lib.rs`에 둔다. 타입과 트레이트 구현이 길어 나눴다.
6. **공개 semver 면:** 거부 한계, 반지름, rANS 표 같은 내부 상수는 비공개 트레이트에 둔다. 공개 `ParameterSet`에는 크기와 K, L, τ만 있다.
7. **키 저장:** C처럼 바이트로 두고 연산마다 푼다.
8. **수락 판정:** `sign_accept`와 `hyperball_accept`는 노름 값을 받는다 (ADR-0023 D-3). 라이브러리도 같은 함수를 쓴다.
9. **시험이 찾은 문제:** `VerifyingKey`의 `PartialEq`를 derive로 만들면 `P::VkSize: PartialEq` 제약이 생겨 제네릭 코드에서 비교할 수 없었다. 직접 구현했다.
10. **순서:** 설계서 7절은 단계마다 대조하라고 한다. 실제로는 7절 순서로 모두 쓴 뒤 한 번에 대조했다. 첫 실행에서 모든 함수가 일치해 나눠 돌릴 일이 없었다.
11. **선택 `hazmat` 항목**(H-11, H-12)도 모두 노출했다 (NTRU+ I-2와 같음).

## 4. 메인 창 결정 요청

| 번호 | 내용 |
|---|---|
| R-1 | C 등급 8개 묶음의 Jeff 검토. 순서 제안: `sign::attempt`, `sign_accept` → `poly::poly_challenge` → `sampler::{sample_gauss83, approx_exp, sample_gauss_sigma76}` → `fixpoint::fixpoint_mul_rnd13`, `poly::poly_cneg` → `keyrej::sk_singular_value` → `ct`. **완료: 문제 없음 (Jeff 2026-12-27, 코드는 `ada78ef`)** |
| R-2 | 검증 어댑터 연결은 검증 창이 한다. 구현 창의 어댑터가 공유 노트 폴더에 있다 (`haetae-impl-scratch-target_rust.rs`) |
| R-3 | 설계서 5절과 ADR-0022 결정 2의 `ct` 동기 검사 스크립트(`tools/check-ct-sync.sh`)는 만들지 않았다. 구현 창의 쓰기 범위 밖이다 |
| R-4 | 상수 시간은 소스 수준의 규칙만 지켰다. 어셈블리 확인(thumbv7em, i686의 64비트 비교 포함, 설계서 3.3절)은 하지 않았다 |

## 5. hazmat 이름 대응

카탈로그(3-test-design 부록 A)의 이름을 그대로 쓴다. `hazmat::X`는 카탈로그의 `X`다. 모드에 따라 다른 함수는 `::<P>`를 받는다.

공통 타입: `Poly = [i32; 256]`, `PolyVec<S> = Array<Poly, S>`(S는 `P::K`, `P::L`, `P::M`), `Fp96_76 { limb48: [u64; 2] }`. C의 `ret`은 `Option`(`None`이 1) 또는 `Result`다.

| 카탈로그 이름 | Rust |
|---|---|
| `constants` | `constants::<P>() -> [i64; 27]` |
| `shake128`, `shake256` | `(out: &mut [u8], input: &[u8])` |
| `stream128`, `stream256` | `(&seed, nonce) -> [u8; 2 블록]` |
| `mu` | `mu::<P>(&vk, ctx, msg) -> Option<[u8; 64]>` (문맥 255 B 초과면 `None`) |
| `seed_ybb` | `(&key, &rnd, &mu) -> [u8; 64]` |
| `montgomery_reduce` | `(i64) -> i32` |
| `poly_ntt`, `poly_invntt_tomont` | 제자리 (`&mut Poly`) |
| `poly_caddq`, `poly_freeze`, `poly_freeze2q`, `poly_reduce2q`, `poly_highbits`, `poly_lowbits`, `poly_lsb`, `poly_fromcrt0`, `polyfix_round` | `(&Poly) -> Poly` |
| `poly_highbits_hint`, `poly_cadd_dq2alpha`, `poly_csub_dq2alpha` | `::<P>(&Poly) -> Poly` |
| `poly_pointwise_montgomery`, `poly_fromcrt`, `poly_compose`, `polyfix_add` | `(&Poly, &Poly) -> Poly` |
| `poly_decompose_vk` | `(&Poly) -> (high, low)` |
| `poly_cneg` | `(&mut Poly, b: u8)` |
| `poly_uniform`, `poly_uniform_eta` | `(&seed, nonce) -> Poly` |
| `rej_uniform`, `rej_eta` | `(a: &mut [i32], buf) -> usize`. 원하는 개수는 `a.len()` |
| `poly_challenge` | `::<P>(highbits_lsb: &[u8], &mu) -> Poly` |
| `pack_challenge_input` | `::<P>(out: &mut [u8], &w1, &lsb)`. `out`의 길이는 `challenge_input_len::<P>()` |
| `fixpoint_mul`, `fixpoint_square`, `fixpoint_square_rnd`, `fixpoint_mul_high` | 값 반환. `fixpoint_mul_high(&x, y: u64)` |
| `fixpoint_newton_invsqrt_scaled` | `::<P>(&x) -> Fp96_76` |
| `fixpoint_mul_rnd13` | `(&x, &y, sign: u8) -> i32` |
| `smulh48`, `smulh48_split32` | `(i64, u64) -> i64` |
| `mul64`, `mul64_split32`, `sq64`, `sq64_split32` | `-> [u64; 2]` (하위, 상위) |
| `sample_gauss83`, `sample_gauss83_limb32` | `(lo: u64, hi: u32) -> u64` |
| `approx_exp` | `(u64) -> u64` |
| `sample_gauss_sigma76` | `(&[u8; 26]) -> (수락 u8, 값, 제곱)` |
| `sample_gauss` | `(r, &mut sqsum, buf, len, dont_write_last) -> 수락 수` |
| `sample_gauss_n` | `(&mut r, &mut signs, &mut sqsum, &seed, nonce, extra)`. `extra`가 C의 `len` 257 |
| `sample_hyperball` | `::<P>(&seed, nonce) -> (y1, y2, b, 다음 논스)` |
| `polyfix_sqnorm2` | `::<P>(&a, &b) -> u64` |
| `hyperball_accept` | `::<P>(n: u64) -> bool` |
| `sign_accept` | `::<P>(n1, n2, b: u8) -> bool` |
| `fft` | `(&Poly) -> [(i32, i32); 256]` |
| `sk_singular_value` | `::<P>(&s0, &s1) -> i64` |
| `encode_h`, `encode_hb_z1` | `::<P>(buf, &v) -> Option<usize>`. `buf`는 256·K, 256·L 바이트 |
| `decode_h`, `decode_hb_z1` | `::<P>(buf) -> Option<PolyVec>` |
| `pack_vk` | `::<P>(&b, &seed) -> Array` (인수 순서가 C와 같음) |
| `unpack_vk` | `::<P>(&vk) -> Option<A1>` (행 K개, 행마다 다항식 L개) |
| `pack_sk`, `unpack_sk` | `::<P>(&vk, &s0, &s1, &key) -> Array`, `::<P>(&sk) -> (s0, s1, key)` |
| `pack_sig`, `unpack_sig` | `::<P>(&c, &lb, &hb, &h) -> Option<[u8; N]>`, `::<P>(&[u8]) -> Option<(c, lb, hb, h)>` |
| `keypair_internal` | `::<P>(&seed) -> sk`. vk는 앞 `P::VK_BYTES` 바이트 |
| `sign_internal` | `::<P>(&sk, &rnd, ctx, msg) -> Result<[u8; N], Error>`. sk를 검사하지 않는다 |
| `sign_mu` | `::<P>(&sk, &rnd, &mu) -> Result<[u8; N], Error>` |
| `verify_internal` | `::<P>(&vk, ctx, msg, sig: &[u8]) -> Result<(), Error>`. C처럼 vk 범위도 검사한다 |

공개 API 경로 (`hazmat` 없이):

| 카탈로그 이름 | Rust |
|---|---|
| `vk_from_bytes` | `VerifyingKey::<P>::try_from(&[u8])` → `to_bytes()` |
| `sk_from_expanded` | `ExpandedSigningKey::<P>::from_expanded_bytes(&sk)` → `verifying_key()`. 길이는 `Array::try_from`에서 걸린다 |
| `api_generate` | `SigningKey::<P>::try_generate(&mut rng)` → `verifying_key()`, `to_expanded().to_expanded_bytes()`, `to_seed()` |
| `api_sign_rng` | `ExpandedSigningKey::try_sign_with_context_rng(&mut rng, ctx, msg)` |
| `api_sign_det` | `ExpandedSigningKey::sign_with_context(ctx, msg)` |
| `api_verify` | `VerifyingKey::try_from`, `Signature::try_from`, `verify_with_context(ctx, msg, &sig)`. 어느 쪽이든 `Err`면 1 |

정의역(3-test-design 5.3절) 밖의 입력은 어댑터가 막아야 한다.

## 6. 자체 확인 결과

| 확인 | 명령 | 결과 |
|---|---|---|
| 단위 1개, API 5개, KAT 3개 모드, 문서 예제 1개 | `cargo test -p haetae-sig --all-features` (debug, release) | 모두 통과. KAT 3 × 100/100 |
| 어댑터, release | 임시 복사본, `haetae-verify check --target rust` | **통과 149,833 (모드 2: 89,287, 모드 3: 30,112, 모드 5: 30,434), 실패 0, 미지원 0, panic 0.** T1 3 × 100/100. ACC 1,000회까지 일치 |
| 어댑터, 넘침 검사와 debug assertion 켬 | 같은 명령 | 같은 결과 |
| 어댑터, 32비트 쪼갬 곱셈을 라이브러리 전체에 강제 | 크레이트 임시 복사본에서 `cfg`만 바꿈, 같은 명령 | 같은 결과 |
| C와 무작위 대조 | `haetae-verify diff --a c --b rust --seconds 60` | 305,930건, 차이 0 |
| clippy pedantic | `--all-targets -- -D warnings`, 기능 조합 4가지 (없음, `hazmat`, `getrandom`, 둘 다) | 경고 0 |
| fmt | `cargo fmt -p haetae-sig --check` | 통과 |
| `no_std` 32비트 빌드 | thumbv7em-none-eabihf, wasm32-unknown-unknown (기본, `hazmat`) | 통과. 32비트 기계에서 실행하지는 않았다 |
| MSRV | `cargo +1.87 test --release` (기본, 모든 기능) | 통과 |
| 문서 | `cargo doc --no-deps --all-features`, 경고를 오류로 | 통과 |
| baseline 잠금 | `sha256sum -c SHA256SUMS`, 시작과 끝 | 모두 OK. `SHA256SUMS`의 해시도 같다 |

스택 (x86_64 Linux, 2 KiB 단위로 스레드 스택을 줄여 가며 잼, 모드 2 / 3 / 5, KiB):

| 연산 | opt-level 3 | `s` | `z` | debug |
|---|---|---|---|---|
| 키 생성 | 31 / 49 / 67 | 35 / 45 / 59 | 39 / 69 / 95 | 103 / 187 / 255 |
| 서명 키 불러오기 | 31 / 51 / 69 | 33 / 43 / 59 | 35 / 63 / 89 | 103 / 187 / 257 |
| 서명 | 83 / 125 / 157 | 91 / 127 / 159 | 117 / 179 / 229 | 338 / 508 / 629 |
| 검증 | 31 / 47 / 61 | 39 / 47 / 61 | 43 / 73 / 99 | 125 / 209 / 280 |

최적화한 빌드는 모두 기준(2 × max(C, 16 KiB), C는 설계서 2.6절의 어림값) 안이다. 최적화하지 않은 debug 빌드는 기준을 넘는다.

하지 않은 것: C 대비 성능, 변이 시험, 퍼징, 어셈블리 상수 시간 확인 (5단계와 ct-study).

## 7. 실행 환경

- Windows: rustc 1.98.1 (시험, clippy, fmt, 문서, thumbv7em, wasm32), 1.87 (MSRV `check`).
- WSL2 Ubuntu: rustc 1.100.0 (어댑터, 스택). C 참조 코드는 `haetae-ref`가 메인 체크아웃의 `reference/`에서 빌드했다.

## 8. 5단계 뒤 수정

2026-12-28, 구현 창, 커밋 `b182cd9`. Jeff 승인.

- **I-2:** `pack::pack_sig`의 부호화 버퍼를 `Zeroizing`으로 감쌌다. 버려진 시도의 z 상위 비트가 스택에 남지 않게 하는 것으로, 설계서 3.4절과 맞춘다. 출력과 계산 순서는 같다.
- **I-1:** `tests/api.rs`의 빈 벡터 단언을 `assert_eq!`로 바꿨다 (clippy 1.100 `assert_is_empty`).
- 구현 창의 확인: 크레이트 시험(Rust 1.98, 1.87), KAT 300/300, baseline 149,833건, 차이 0. 검증 창의 재확인은 증명서 10절에 적는다.
