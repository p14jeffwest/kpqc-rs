# HAETAE Stage 2: Conversion Design

- 작성: 2026-12-26
- 상태: 승인 (2026-12-26, ADR-0022)
- 기준: HAETAE 1.2.1 참조 구현과 명세 261204 (ADR-0019)
- 공통 기준: `docs/project/common-design.md`. 이 문서는 공통 기준과 다른 점, HAETAE에만 있는 점만 적는다. HAETAE는 이 프로젝트의 첫 서명 크레이트라서, 서명 API 원칙(8절)을 새로 정한다
- 범위: v0.1은 참조 구현(`reference_implementation/`)의 Rust 변환이다. AVX2 등 최적화 구현과 저스택 재구성은 범위 밖이다 (2.6절)
- 크레이트 이름: `haetae-sig` (1단계 11절 결정 2). 라이브러리 이름 `haetae_sig`, 폴더 `crates/haetae-sig/`

## 설명

C 참조 코드의 함수를 Rust 모듈로 나누고, 함수마다 등급과 구현 순서를 정한다. 공개 API(RustCrypto `signature` 3.0 트레이트)와 파라미터 표현을 정한다. 명세와 C 코드의 대응을 적고, 상수 시간과 소거 요구를 함수 단위로 정한다. 1단계 보고서 12절의 일곱 가지와 공통 크레이트 분리(ADR-0015 결정 4)를 여기서 정한다. Jeff가 정할 것은 9절에 모았다.

## 1. 파라미터 세트

| 타입 | C 모드 (`HAETAE_CONFIG_MODE`) | `NAME` (C `CRYPTO_ALGNAME`) | (k, ℓ) | τ | d | α_h | 검증 키 | 서명 키 (C 형식) | 서명 |
|---|---|---|---|---|---|---|---|---|---|
| `Haetae2` | `HAETAE_MODE2` | `haetae_mode2` | (2, 4) | 58 | 1 | 512 | 992 B | 1,408 B | 1,474 B |
| `Haetae3` | `HAETAE_MODE3` | `haetae_mode3` | (3, 6) | 80 | 1 | 512 | 1,472 B | 2,112 B | 2,349 B |
| `Haetae5` | `HAETAE_MODE5` | `haetae_mode5` | (4, 7) | 128 | 0 | 256 | 2,080 B | 2,752 B | 2,948 B |

- 공통: n = 256, q = 64513, η = 1, 고정소수 N = 2^13, 시드 32 B, μ 64 B, 서명은 고정 길이(남는 자리 0).
- C 형식 서명 키 = vk ‖ s0 (m = ℓ−1개, η 묶음) ‖ s1 (k개; 모드 2·3은 2η 묶음, 모드 5는 η 묶음) ‖ key (32 B). **검증 키를 담는다.**
- 이름 `Haetae2/3/5`는 명세 3.3절과 표 1의 이름(HAETAE-2, -3, -5)을 따른다. `NAME`은 C의 KAT 이름이다 (계산기 F-5).

### 1.1 파라미터 표현 (1단계 12절 6)

- 봉인한 `trait ParameterSet`에 연관 상수(`K`, `L`, `M`, `TAU`, `D`, `ALPHA_HB`, 거부 상수, rANS 상수, `NAME`)와 `hybrid-array` 타입 크기(`VkSize`, `SkSize`, `SigSize`)를 둔다.
- 모드 5의 다른 동작 세 가지는 연관 상수와 `const` 조건으로 고른다. 함수는 따로 쓰고, 고르는 `if`는 상수라 컴파일 때 접힌다.

  | 차이 | 모드 2·3 | 모드 5 | 표현 |
  |---|---|---|---|
  | vk 절단 | d = 1, b = b0 + 2b1 | d = 0, vk에 NTT(−2b) | `const D: u32` |
  | 챌린지 | 마스크형 (`poly_challenge` 266–337행 구간) | 해밍 무게형 (τ = 128) | `const CHALLENGE: ChallengeKind` (enum) |
  | s1 묶음, HB 비트 수 | 2η, 16비트 | η, 15비트 | 연관 상수 |
- 다항식은 `Poly = [i32; 256]`, 벡터는 `[Poly; K]` 같은 고정 배열이다. 크기가 모드마다 다른 벡터는 `hybrid-array`의 `Array<Poly, P::K>`로 쓴다.
- **고정소수 상수는 정수 리터럴로 적는다** (1단계 12절 5). C의 `double` 상수식(`B0SQ`, `B1SQ`, `B2SQ`, `SV_BOUND`, 반지름 `⌊B0·N + √(nm)/2⌋`)을 Rust `const`의 `f64`로 다시 계산하지 않는다. 값은 3단계에서 검증 창이 C 컴파일 결과(`printf`)와 비교하는 테스트로 고정한다 (BUG-HAETAE-002).

## 2. 공개 API

```rust
pub struct Haetae2; pub struct Haetae3; pub struct Haetae5;   // ParameterSet

pub struct SigningKey<P>;          // 시드(32 B)로 만든 서명 키. ZeroizeOnDrop, Debug에 비밀 없음
pub struct ExpandedSigningKey<P>;  // C/KAT 형식 서명 키. ZeroizeOnDrop
pub struct VerifyingKey<P>;        // 검증 키. TryFrom<&[u8]>에서 범위 검사 (그림 15)
pub struct Signature<P>;           // 고정 길이 바이트열. 파싱은 검증에서 (2.3)
pub struct InvalidKey;             // 키 형식 오류 (core::error::Error)

impl<P> SigningKey<P> {
    pub fn from_seed(seed: &[u8; 32]) -> Self;                 // 실패하지 않음 (키 거부는 내부 카운터)
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;  // 32 B를 한 번 뽑는다 (C와 같은 순서)
    pub fn to_seed(&self) -> [u8; 32];
    pub fn to_expanded(&self) -> ExpandedSigningKey<P>;
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error>;   // 결정적
    pub fn try_sign_with_context_rng<R>(&self, rng, ctx, msg) -> Result<Signature<P>, Error>;   // 무작위
}
impl<P> ExpandedSigningKey<P> {
    pub fn from_expanded_bytes(&Array<u8, P::SkSize>) -> Result<Self, InvalidKey>;
    pub fn to_expanded_bytes(&self) -> Array<u8, P::SkSize>;
    // 서명 메서드는 SigningKey와 같다
}
impl<P> VerifyingKey<P> {
    pub fn verify_with_context(&self, ctx: &[u8], msg: &[u8], sig: &Signature<P>) -> Result<(), Error>;
}

// signature 3.0 트레이트 (빈 문맥)
// SigningKey, ExpandedSigningKey: Signer, MultipartSigner, RandomizedSigner, RandomizedMultipartSigner, Keypair
// VerifyingKey: Verifier, MultipartVerifier
// Signature: SignatureEncoding (Repr = Array<u8, P::SigSize>), TryFrom<&[u8]> (길이만 검사)

#[cfg(feature = "getrandom")]   // 계산기 F-2. 기본은 끔
#[cfg(feature = "hazmat")]      // semver 보장 없음 (2.5)
```

### 2.1 시드와 키 생성

- **`SigningKey`는 32 B 시드를 가진다.** 명세 4.2절의 키 생성 시드(256비트)다. C `crypto_sign_keypair_internal(pk, sk, seed)`가 이 시드 하나로 키 거부 루프까지 결정적으로 돈다. 그래서 `from_seed`는 실패하지 않는다 (NTRU+처럼 시드를 다시 만드는 규칙이 필요 없다).
- `generate`는 C `crypto_sign_keypair`처럼 RNG에서 32 B를 **한 번** 뽑는다. 이 순서와 크기는 semver로 지키는 동작이고 문서에 적는다 (계산기 F-4). NIST CTR_DRBG를 넘기면 KAT의 키가 트레이트 경로로 재현된다.
- 키 생성 결과(s0, s1, vk, key)는 `SigningKey` 안에 펼쳐 둔다. 서명할 때마다 키를 다시 만들지 않는다. `to_seed`는 시드를 돌려준다 (계산기 F-1의 방식, panic 없음).
- `signature` 3.0에는 키 생성 트레이트가 없다. 그래서 `crypto-common`의 `KeyInit`을 새 의존성으로 들이지 않고 고유 메서드로 준다 (ML-DSA 크레이트의 `from_seed`와 같은 모양).

### 2.2 C 형식 서명 키 (NTRU+ ADR-0015 결정 2와 같은 구조)

- `ExpandedSigningKey`는 C/KAT 형식을 다룬다. 이름은 계산기 F-3을 따른다.
- `from_expanded_bytes`의 검사. 형식 검사이므로 결과는 공개해도 된다:
  1. 안에 든 vk의 범위 검사 (2.4와 같음).
  2. s0, s1의 계수가 η 묶음의 유효 범위 안인지.
  3. **안에 든 vk와 s0, s1이 맞는지:** vk를 s0, s1과 vk의 seedA로 다시 계산해 대조한다. 이 계산이 C 키 생성에서 그대로 가능한지(절단 b1과 s1의 관계)는 4단계 첫 작업에서 구현 창이 확인한다. 가능하지 않으면 1, 2만 검사하고 그 사실을 문서에 적는다.
- C는 sk를 검사하지 않는다 ("trusted input", `unpack_sk`의 `(void)unpack_vk`). 1.2.1은 잘못된 sk로 서명하면 끝없는 루프 대신 오류를 낸다 (명세 부록 D.3). Rust는 불러올 때 거르므로 이 경로가 생기지 않는다. 그래도 서명 루프의 논스 한도는 C처럼 둔다.

### 2.3 서명과 검증 (1단계 12절 2)

| 질문 | 결정 | 이유 |
|---|---|---|
| 문맥 | 트레이트는 빈 문맥. 문맥은 고유 메서드 `*_with_context`. 255 B를 넘으면 `Error` | ML-DSA 크레이트와 같다. C도 `ctxlen > 255`면 −1 |
| 결정적 서명 | `Signer` = `rnd = 0^32` | KS 초안 알고리즘 52와 C (BUG-HAETAE-001). 명세 그림의 `H_gen(K, μ)`는 구현하지 않는다. rustdoc에 적는다 |
| 무작위 서명 | `RandomizedSigner` = RNG에서 `rnd` 32 B를 한 번 | C `crypto_sign_signature`와 같은 순서 (F-4). KAT 경로 |
| 메시지 조각 | `MultipartSigner`, `MultipartVerifier` 구현 | μ = SHAKE256(vk ‖ \|ctx\| ‖ ctx ‖ m)라 조각을 차례로 흡수하면 같다 |
| 서명 실패 | `try_sign`의 `signature::Error` | 논스 2^16개를 다 쓰면 C도 −1 (정상 키에서는 일어나지 않음) |
| 서명 타입 | 고정 길이 바이트열. `TryFrom<&[u8]>`은 길이만 본다. rANS 복호와 정규성 검사는 검증 안에서 | C와 같은 단계라 3단계 비교가 단순하다. 서명 타입을 파싱된 구조로 두면 정규성 검사 위치가 둘로 갈린다 |
| `Keypair` | 구현. sk가 vk를 품는다 | |

### 2.4 검증 키 검사

- `VerifyingKey::try_from(&[u8])`(그리고 `from_bytes`)에서 그림 15의 범위 검사를 하고, 실패하면 `InvalidKey`를 돌려준다. 그래서 `verify`는 키 때문에 실패하지 않는다. C는 `verify`마다 검사하고 −1을 낸다. 관찰되는 결과(그런 키로는 아무 서명도 통과하지 않는다)는 같다. NTRU+ ADR-0015 결정 6과 같은 위치다.
- 3단계 벡터: 범위 밖 vk (특히 모드 5의 v와 v+q 두 인코딩, BUG-HAETAE-003 c).

### 2.5 `hazmat` 기능 (검증 창이 쓸 것)

semver 보장이 없다고 문서에 적는다. 3단계에서 검증 창이 목록을 확정한다.

| 묶음 | 함수 | 용도 |
|---|---|---|
| 결정적 진입점 | `keypair_internal(seed) -> (vk, sk 바이트)`, `sign_internal(sk, msg, ctx, rnd)`, `sign_mu(sk, mu, rnd)`, `verify_internal(vk, msg, ctx, sig)` | C `*_internal`과 바이트 비교, KAT, 결정적 서명 벡터 (BUG-HAETAE-001) |
| 해시·스트림 | `mu(vk, ctx, msg)`, `seed_ybb(key, rnd, mu)`, SHAKE 스트림 초기화 | 도메인 분리 확인 |
| 산술 | `ntt`, `invntt_tomont`, `montgomery_reduce`, `freeze*`, `decompose_*` | 함수 단위 비교 |
| 고정소수 | `fixpoint_mul`, `fixpoint_square`, `fixpoint_square_rnd`, `fixpoint_newton_invsqrt_scaled`, `fixpoint_mul_rnd13`, `smulh48`, `mul64`, `sq64` | 절삭과 반올림을 비트까지 비교 (1단계 5.1절) |
| 표본 | `sample_gauss_n(seed, κ)`, `sample_hyperball(seed_ybb, κ)`, `poly_uniform`, `poly_uniform_eta`, `poly_challenge` | 스트림 소비 순서와 출력 비교 |
| 키 거부 | `fft`, `sk_singular_value` | N̂ 값 비교. 경계(동률, 여유 ν) 벡터 |
| 부호화 | `pack/unpack_vk/sk/sig`, `encode/decode_h`, `encode/decode_hb_z1` | 비정규 서명 벡터 (초기 상태 범위, 패딩, 길이) |
| 32비트 형 | `sample_gauss83_limb32`, 32비트 쪼갬 곱셈 | 64비트 대상에서도 두 형의 출력이 같은지 (3.3절) |

### 2.6 스택과 `no_std` (1단계 12절 1)

C 1.2.1의 스택 어림 (1단계 5.5절, gcc -O2): 서명 약 98 / 147 / 185 KB, 키 생성 26 / 44 / 55 KB, 검증 37 / 60 / 75 KB.

| 안 | 내용 | 장점 | 단점 |
|---|---|---|---|
| **A (권장)** | `no_std`, `alloc` 없음. 구조는 C와 같고 버퍼를 다시 써서 C 이하를 목표로 한다. 공통 기준 "2 × max(C, 16 KiB)"을 그대로 쓴다. 서명은 임베디드에서 쓸 수 없다고 README에 적는다 | 공통 설계와 같다. KAT·함수 단위 비교가 쉽다. 일정이 가장 짧다 | Cortex-M4에서 서명 불가 (검증과 키 생성은 RAM에 따라 가능) |
| B | A + `alloc` 기능을 켜면 큰 버퍼(하이퍼볼 표본, 서명 후보)를 힙에 둔다 | 스레드 스택이 작은 환경에서 도움 | 같은 코드에 두 경로. 소거 대상이 힙으로 늘어난다 |
| C | 저스택 재구성 (Low-Stack HAETAE, TCHES 2026처럼 표본을 다시 만들어 쓰기) | M4에서 서명 가능 (논문은 약 6~12 KB) | 1.2.1 출력과 같게 다시 설계해야 한다. v0.1 일정 밖 |

권장 A. B와 C는 v0.2 이후 후보로 남긴다.

### 2.7 RNG와 의존성

- `rand_core` 0.10의 `CryptoRng`/`TryCryptoRng`를 `signature` 3.0의 방식대로 받는다.
- 의존성: `signature` 3 (`rand_core` 기능), `hybrid-array` 0.4, `rand_core` 0.10, `shake` 0.1, `zeroize` 1.9, `ctutils` 0.4. **`sha3`와 `kem`은 쓰지 않는다** (HAETAE는 SHAKE128/256만 쓴다).
- MSRV: **1.87** (공통 설계와 같음). `signature` 3.0은 1.85다.

## 3. 상수 시간 설계 (공통 설계 6절에 더하는 것)

### 3.1 값 장벽 규칙 (1단계 12절 4)

값 장벽 규칙은 다음과 같다: **장벽은 비밀 플래그 자체에 두고, 장벽 뒤에 범위를 되살리는 연산(`& 1`, `>> 31`, 비교)을 두지 않는다.** 원소마다 만든 마스크만으로는 안전하지 않다. Rust 크레이트는 한 번역 단위라 C에서는 파일 경계 때문에 보이지 않던 범위(예: `sign.c`의 `b & 1`과 `polyvec.c`의 `cneg`)가 컴파일러에게 보일 수 있다. 그래서 C에 장벽이 없는 곳에도 넣는다.

| 곳 | C 1.2.1 | Rust |
|---|---|---|
| 부호 비트 b (`cneg`의 `1 − 2b`) | 장벽 없음 | `b`를 만든 직후 장벽. `cneg`는 장벽 거친 값만 받는다 |
| 거부 조건 `reject1 \| reject2`, b′ | 장벽 없음 | 각 플래그에 장벽, 합친 뒤 한 번 분기 (분기는 공개 결과, 3.2) |
| `fixpoint_mul_rnd13`의 부호 마스크 | 장벽 없음 | 장벽 |
| CDT 비교 `lt`, `eq` (`sample_gauss83`) | 장벽 없음 | 장벽 |
| `poly_challenge` 마스크, 키 거부 `minmax`/동률 처리 | `ct.h` 장벽 | 같은 위치에 장벽 |
| `poly_fromcrt`, `freeze2q`, `caddq` 마스크 | 장벽 없음 | 비밀 입력이면 장벽 (`ct` 모듈 함수로 모은다) |
| rANS, 서명 묶기 | 공개 | 장벽 없음 |

장벽 구현은 공통 설계 6.2절의 `ct` 모듈(`core::hint::black_box`)이다. 이번에 `value_barrier_u64`, `value_barrier_i64`를 더한다.

### 3.2 공개로 보는 반복과 분기 (공통 설계 6.1 규칙 6의 예외)

| 곳 | 드러나는 것 | 공개로 보는 근거 |
|---|---|---|
| 키 생성의 키 거부 루프 | 거부 횟수 | 버린 후보에만 의존. 출력 키와 독립 |
| 서명 반복 (`reject1 \| reject2`, b′) | 반복 횟수 | 명세 4.3.1절이 다룸. 버린 시도에만 의존 |
| 하이퍼볼 표본의 노름 거부 (그림 16 14행) | 다시 뽑은 횟수 | 거부 샘플링. 다시 뽑을 때 κ가 늘어 새 스트림을 쓴다 |
| 가우시안 후보의 수락 비트와 `r[coefcnt]` 쓰기 위치 | 수락·거부 순서, 다항식마다 쓴 후보 수 | 아래 가정 |
| `rej_uniform`, `rej_eta` | 거부 횟수 | 공개 시드(`rej_uniform`) 또는 버린 후보 (`rej_eta`) |
| `poly_challenge` 두 번째 블록 | 블록이 더 필요한지 | 원본 주석이 선언 |
| rANS, `pack_sig` 크기 초과 | 공개 서명 값 | 서명에 나오는 값. 크기 초과로 버린 시도는 이미 거부 검사를 통과한 z라 분포가 비밀과 무관 |

**가우시안 수락 순서의 가정.** 명세는 가우시안 후보의 수락·거부 순서가 공개인지 말하지 않는다 (5.2.1절은 CDT 계산에만 "constant time"을 쓴다). Rust 구현은 C처럼 이 순서를 공개로 둔다. 근거는 거부 샘플링의 표준 성질이다: 후보마다 쓰는 XOF 출력이 서로 독립인 균등 난수로 볼 수 있고(랜덤 오라클 가정), 각 판정이 그 후보의 난수에만 의존하면, 수락·거부 순서는 수락된 출력과 독립이다. 이 가정은 rustdoc의 "Security" 절과 README에 적는다. 수락 판정에 쓰는 값(`y`, `approx_exp` 결과, 노름) 자체는 분기나 주소로 드러나지 않게 한다.

**1단계 보강의 문헌 결과(1단계 14.2절)와의 관계:** 하이퍼볼 표본기가 이상적이지 않으면 공개 서명만으로 b가 샐 수 있다는 2026 논문이 있다. 이것은 부채널이 아니라 표본기의 정확성 문제다. 1.2.1의 표본기 정밀도 개선(부록 D.3)이 그 대책인지는 논문을 읽고 판단한다 (9절 결정 5).

### 3.3 32비트 대상 (1단계 12절 3)

- **CDT:** C처럼 대상에 따라 두 형을 고르지 않고, **64비트 상한·하한 형 하나**를 쓴다. 비교는 `<`가 아니라 `wrapping_sub`의 빌림 비트(`>> 63`)로 한다 (C 64비트형과 같은 산술). C가 32비트에서 limb형을 쓴 이유는 gcc가 32비트 x86에서 64비트 비교를 분기로 만들기 때문이다. Rust에서는 비교 연산자를 쓰지 않으므로 같은 문제가 생기는지는 thumbv7em과 i686 디스어셈블리로 확인한다 (ct-study 대상). 분기가 나오면 limb형으로 바꾼다. 두 형의 출력이 같다는 것은 C에서 이미 확인되어 있고, hazmat의 limb형으로 3단계에서 다시 본다.
- **128비트 곱셈:** 64비트 대상은 `u128`/`i128`을 쓰고, 32비트 대상(`cfg(target_pointer_width = "32")`)은 C의 `__int128` 없는 경로처럼 32비트 쪼갬 곱셈을 쓴다. 컴파일러 내장 함수(`__multi3`)의 시간 특성에 기대지 않기 위해서다. 두 형은 64비트 대상에서도 테스트로 비교한다.

### 3.4 소거

- C 1.2.1의 `haetae_secure_clear` 호출 지점을 기준으로 `zeroize`를 쓴다: 시드, key, s0, s1, seed_ybb, rnd, y, 하이퍼볼 표본 버퍼, b·b′, z 후보, 비밀을 흡수한 SHAKE 상태.
- 공개되는 z(서명에 들어간 값), μ, 챌린지 c는 지우지 않는다. 거부된 시도의 z와 c는 지운다. 오류로 빠지는 경로(논스 한도)도 같다. C는 이 경로에서 마지막 거부 시도의 NTT(⌊y1⌉)를 남긴다 (BUG-HAETAE-004).

## 4. 모듈 구성

```
crates/haetae-sig/src/
  lib.rs          # 공개 API, signature 트레이트 구현
  params.rs       # ParameterSet, Haetae2/3/5, 정수 상수                        ← params.h
  ct.rs           # 값 장벽 (5절의 결정에 따라 복사)                              ← ct.h
  hash.rs         # SHAKE128/256 스트림, μ, seed_ybb                            ← symmetric-shake.c, sign.c
  reduce.rs       # montgomery_reduce, freeze, caddq                           ← reduce.c
  ntt.rs          # ntt, invntt_tomont                                         ← ntt.c
  poly.rs         # 다항식·벡터 연산, uniform, eta, challenge, fromcrt, lsb       ← poly.c, polyvec.c, polymat.c
  decompose.rs    # decompose_z1, decompose_hint, decompose_vk                 ← decompose.c
  fixpoint.rs     # fp96_76 산술, 128비트 곱셈 두 형                              ← fixpoint.c, fixpoint.h
  sampler.rs      # CDT 표, sample_gauss83, approx_exp, sample_gauss_sigma76    ← sampler.c
  hyperball.rs    # 하이퍼볼 표본, 고정소수 다항식 연산                              ← polyfix.c
  keyrej.rs       # fft, sk_singular_value (N̂)                                 ← fft.c, polyvec.c
  rans.rs         # rANS 바이트형 부호기·복호기                                    ← rans_byte.h
  encoding.rs     # encode/decode_h, encode/decode_hb_z1, 빈도 표                 ← encoding.c
  pack.rs         # pack/unpack vk, sk, sig                                    ← packing.c
  sign.rs         # keygen, sign, verify 내부 함수 (그림 13~16)                   ← sign.c
  hazmat.rs       # 2.5절
```

## 5. 공통 크레이트 분리 (ADR-0015 결정 4 다시 판단)

`ct` 모듈의 세 번째 사용처다. `smaug-t` 20줄, `ntru-plus` 29줄이고, 함수 본문은 같다 (`black_box` 한 줄). HAETAE는 `u64`, `i64`를 더한다.

| 안 | 내용 | 장점 | 단점 |
|---|---|---|---|
| **1 (권장)** | 다시 복사한다. 대신 세 크레이트의 장벽 함수가 같은지 검사하는 스크립트(`tools/check-ct-sync.sh`)를 둔다 | 새 공개 크레이트가 없다. 발행된 `smaug-t` 0.1, `ntru-plus` 0.1을 다시 낼 필요가 없다 | 장벽 구현을 바꾸면 세 곳(AIMer까지 네 곳)을 고친다 |
| 2 | `kpqc-ct` 크레이트로 분리한다 | 한 곳에서 바꾼다. ct-study 결론을 한 번에 반영 | 30줄짜리 공개 크레이트의 semver와 MSRV 의무. 기존 두 크레이트의 새 판 발행 |

권장 1. 장벽 구현이 `black_box`에서 바뀌어야 한다는 결론(asm, `unsafe` 예외)이 나오면 그때 2를 다시 판단한다.

## 6. 함수별 대응과 등급

등급은 ADR-0009 기준이다: **C** = 상수 시간 핵심, Jeff가 손으로 검토한다. **B** = AI가 쓰고 도구(KAT, 함수 단위 비교, 퍼징)로 검증한다. **A** = 단순한 연결. **D** = 옮기지 않고 대체한다.

| C 파일 | C 함수 | 명세 | Rust 위치 | 등급 | 상수 시간·소거 요구 |
|---|---|---|---|---|---|
| fips202.c | (전체) | | `shake` | D | 대체 |
| randombytes.c | `randombytes` | | `rand_core` | D | 호출자가 RNG를 준다 |
| secure_clear.h | `haetae_secure_clear` | | `zeroize` | D | 3.4절 |
| ct.h | 값 장벽 | | `ct` | **C** | 3.1절. 공통 모듈 |
| symmetric-shake.c | 스트림 초기화 | 5절 | `hash` | A | nonce 2바이트 리틀엔디언 |
| sign.c | `crypto_sign_keypair(_internal)` | 그림 13 | `sign`, `SigningKey::from_seed` | B | 키 거부 루프는 공개 (3.2). 시드, s, key 소거 |
| sign.c | `crypto_sign_signature_internal` | 그림 14 | `sign` | **C** | b 장벽, 거부 플래그 장벽, b′ 처리, 논스 한도, 거부된 시도의 소거 |
| sign.c | `crypto_sign_verify_internal` | 그림 15 | `sign` | B | 공개값. 정수 경계 `≤ ⌊B''²⌋` (BUG-HAETAE-002) |
| sign.c | `crypto_sign`, `crypto_sign_open`, `*_signature`, 문맥 | 5절 | `lib` | A | 문맥 255 B |
| sampler.c | `sample_gauss83` (64비트형) | 5.2.1절 | `sampler` | **C** | CDT 전체 훑기, 빌림 비트 비교, `lt`/`eq` 장벽 |
| sampler.c | `approx_exp`, `sample_gauss_sigma76` | 5.2.1절 | `sampler` | **C** | 수락 판정 값은 분기·주소로 드러나지 않게. 수락 비트는 공개 (3.2) |
| sampler.c | `sample_gauss`, `sample_gauss_N` | 그림 16 | `sampler` | B | 스트림 소비 순서가 출력에 영향 |
| sampler.c | `rej_uniform`, `rej_eta` | | `poly` | B | |
| fixpoint.c/h | `fixpoint_mul_rnd13` | 5.2.2절 | `fixpoint` | **C** | 부호 마스크 장벽 |
| fixpoint.c/h | 나머지 (`mul`, `square`, `square_rnd`, `newton_invsqrt_scaled`, `smulh48`, `mul64`, `sq64`) | 5.2.2절 | `fixpoint` | B | 절삭과 반올림을 비트까지. 32비트 쪼갬형 (3.3) |
| polyfix.c | `polyfixveclk_sample_hyperball` | 그림 16 | `hyperball` | B | b, b′ 스트림 카운터 (BUG-HAETAE-003 b). 표본 버퍼 소거 |
| polyfix.c | 고정소수 다항식 연산, `sqnorm2` | | `hyperball` | B | |
| polyvec.c | `polyvecmk_sk_singular_value`, `minmax`, `sqabs64` | 5.1절 | `keyrej` | **C** | 동률 처리, 포화 누적, 여유 ν (모드 5), 장벽 |
| polyvec.c | `polyvecl_cneg`, `polyveck_cneg` | 그림 14 | `poly` | **C** | 장벽 거친 b만 받는다 (3.1) |
| polyvec.c, polymat.c | 나머지 벡터·행렬 연산 | | `poly` | B | intprobe 지점: 음수 제곱 (1단계 6.1절) |
| fft.c | `fft_init_and_bitrev`, `fft` | 5.1절 | `keyrej` | B | 16비트 고정소수, `_mulrnd16` 비트까지 |
| poly.c | `poly_challenge` | 그림 4, 14 | `poly` | **C** | 모드 2·3과 모드 5 두 알고리즘. 장벽. 두 번째 블록 분기는 공개 |
| poly.c | `poly_uniform(_eta)`, `poly_fromcrt(0)`, `poly_lsb` 등 | | `poly` | B | `fromcrt` 마스크는 `ct` 함수로 |
| ntt.c, reduce.c | `ntt`, `invntt_tomont`, `montgomery_reduce`, `freeze*`, `caddq` | | `ntt`, `reduce` | B | intprobe 지점 `reduce.c:24` |
| decompose.c | `decompose_z1`, `decompose_hint`, `decompose_vk` | | `decompose` | B | 산술 시프트 |
| packing.c | `pack/unpack_vk` | 그림 15 | `pack` | B | 범위 검사 (2.4) |
| packing.c | `pack/unpack_sk` | | `pack` | B | 2.2절 검사 |
| packing.c | `pack/unpack_sig` | 5.4절 | `pack` | B | 패딩 0, 정확한 길이 |
| encoding.c, rans_byte.h | `encode/decode_h`, `encode/decode_hb_z1`, rANS | 5.4절 | `encoding`, `rans` | B | 정규성 다섯 가지 (1단계 5.3절). VLA는 고정 배열 |

**C 등급 목록 (Jeff 검토, 8개 묶음):** `ct` 모듈, `crypto_sign_signature_internal`, `sample_gauss83`, `approx_exp`·`sample_gauss_sigma76`, `fixpoint_mul_rnd13`, `polyvecmk_sk_singular_value`·`minmax`·`sqabs64`, `polyvecl_cneg`·`polyveck_cneg`, `poly_challenge`. 나머지는 A, B, D다. 정확한 수는 4단계 개입 기록에서 함수마다 확정한다.

## 7. 구현 순서

아래에서 위로 쌓는다. 단계마다 C의 같은 함수와 바이트 단위로 비교한 뒤 다음으로 넘어간다 (방법론 원칙 4).

1. `params`(정수 상수), `ct`, `hash`, `reduce`, `ntt`: 뼈대. 상수를 C 값과 비교
2. `pack`, `rans`, `encoding`: 이후 모든 비교의 입출력 도구. KAT 서명을 풀었다 다시 묶어 같은지 확인
3. `poly` (uniform, eta, challenge, fromcrt), `decompose`
4. `fixpoint` → `sampler` → `hyperball`: 고정소수 함수 하나씩 C와 비교한 뒤 표본기
5. `keyrej` (fft, N̂) → `sign::keygen`: KAT의 vk, sk 일치
6. `sign::verify`: KAT 서명 검증
7. `sign::sign` + 공개 API + 소거 → 세 모드 KAT 통과 → 5단계로

## 8. 서명 API 원칙과 AIMer 재사용

`common-design.md` 5절은 KEM만 다룬다. HAETAE에서 정한 아래 원칙을 공통 설계 5절에 "서명" 항으로 더했다 (ADR-0022 승인, 2026-12-26). AIMer는 이 원칙을 그대로 따른다.

1. 공개 API는 RustCrypto `signature` 3.0 트레이트다. 공통 크레이트나 공통 트레이트를 따로 만들지 않는다. `signature` 크레이트가 공통 인터페이스다.
2. 타입 이름: `SigningKey<P>`, `VerifyingKey<P>`, `Signature<P>`, C 형식 키가 따로 있으면 `ExpandedSigningKey<P>` (`from_expanded_bytes`, `to_expanded_bytes`, `InvalidKey`).
3. 키 생성은 고유 메서드 `from_seed`, `generate`, `to_seed`. RNG 호출 순서와 크기는 C와 같고 semver로 지킨다.
4. 트레이트 묶음: `Signer`, `RandomizedSigner`, 다중 조각 두 가지, `Verifier`, `MultipartVerifier`, `Keypair`, `SignatureEncoding`. 알고리즘에 결정적 모드가 없으면 `Signer`는 구현하지 않는다.
5. 문맥 문자열이 있는 알고리즘만 `*_with_context` 고유 메서드를 둔다.
6. 검증 키 형식 검사는 `TryFrom`에서, 서명 형식 검사는 `verify` 안에서 한다.
7. `hazmat`의 결정적 진입점 이름: `keypair_internal`, `sign_internal`, `verify_internal`.
8. 계산기 어댑터는 `signature` 트레이트 위에 제네릭 하나로 만든다 (KEM의 `kem` 0.3과 같은 방식).

## 9. Jeff 결정 (2026-12-26, 모두 권장안)

| 번호 | 결정 | 선택지 | 결정 |
|---|---|---|---|
| 1 | 스택과 `no_std` (2.6) | A 구조는 C와 같게, `alloc` 없음 / B `alloc` 기능 / C 저스택 재구성 | A |
| 2 | 공통 크레이트 (5) | 1 다시 복사 + 동기 검사 / 2 `kpqc-ct` 분리 | 1 |
| 3 | C 형식 서명 키 검사 (2.2) | 범위 + vk 대조 / 범위만 / 검사 없음 (C와 같음) | 범위 + vk 대조 |
| 4 | C 등급 목록 (6) | 8개 묶음 그대로 / 줄이거나 늘림 | 그대로 |
| 5 | 가우시안 수락 순서를 공개로 보는 것 (3.2) | 가정을 문서에 적고 공개로 둠 / 수락 순서까지 숨기는 구현 (C와 구조가 달라지고 느림) | 공개로 둠. Jeff가 문헌 1번(2026/3100)을 읽은 뒤 판단이 바뀌면 다시 연다 |

결정적 서명의 정의(`rnd = 0^32`)는 1단계에서 정했다 (BUG-HAETAE-001). 그 밖(파라미터 표현, 상수, 32비트 형, 장벽 범위, 모듈, hazmat, MSRV 1.87, 의존성)은 이 문서의 근거로 정하고 따로 묻지 않는다.

## 10. 명세와 C 코드의 대응

- 명세 그림 13, 14, 15, 16이 각각 키 생성, 서명, 검증, 하이퍼볼 표본이다. 5절이 구현 명세다.
- 1단계 보강의 줄 단위 대조 결과는 1단계 14.1절에 있다. 새로 다른 곳이 나오면 C를 따르고 원본 버그 기록으로 남긴다 (공통 설계 1절 원칙 2).
- 이미 알려진 차이: 결정적 서명 (BUG-HAETAE-001, 2.3), 그림의 노름 부등호 (BUG-HAETAE-002, 정수 상수와 `≤`).
- 1단계 보강의 결론: 1.2.1 코드와 명세 261204 사이에 출력이 다른 곳은 위 두 가지뿐이다. KS 초안에는 D.3에 없는 오류가 여덟 곳 있다 (BUG-HAETAE-005, 2026-12-26 원저자에게 알림, https://github.com/CryptoLabInc/HAETAE/issues/2). KS 초안은 명세가 정하지 않은 세부를 찾을 때만 보고, 그때마다 C와 대조한다.
- 명세가 정하지 않아 **C를 비트까지 따라야 하는 곳** (1단계 14.1절): ⌊·⌉의 동률은 절반 올림(`fix_round`), Newton 1/√s의 반올림 단계(`fixpoint.c`), 키 거부 N̂의 고정소수 단계, 가우시안 스트림 배치(후보 26바이트, 49블록, 이월), 챌린지 입력의 바이트 부호화, 하위 비트의 `int8` 부호. 모두 2.5절 hazmat의 함수 단위 비교 대상이다.

## 산출물

- [x] 이 설계서
- [x] ADR-0022 승인 (2026-12-26)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 모든 함수가 등급을 받음 | 예 | 6절 |
| 구현 순서가 정해짐 | 예 | 7절 |
| Rust 인터페이스가 정해짐 | 예 | 2, 4, 8절 |
| 상수 시간·소거 요구가 함수별로 정해짐 | 예 | 3, 6절 |
| 계산기 API 의견이 반영됨 | 예 | F-1(2.1), F-2(2절), F-3(2.2), F-4(2.1, 2.3), F-5(1절), F-6(3단계 검증 창) |
| 설계가 승인됨 | 예 | ADR-0022 (2026-12-26) |
