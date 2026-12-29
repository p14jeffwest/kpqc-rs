# AIMer Stage 2: Conversion Design

- 작성: 2026-12-27
- 상태: 승인 (2026-12-27, ADR-0025)
- 기준: AIMer v3.0 참조 코드 `1453a7c`와 영문 명세 v3.0 (ADR-0024)
- 공통 기준: `docs/project/common-design.md`. 서명 API 원칙은 HAETAE 설계서 8절과 `haetae-sig` 0.1.0(태그 `haetae/stage-4`)을 따른다. 이 문서는 다른 점과 AIMer에만 있는 점을 적는다
- 크레이트: `aimer-sig`, 라이브러리 이름 `aimer_sig`, 폴더 `crates/aimer-sig/`

## 설명

1단계 보고서 12절의 결정 열 가지를 정한다. 메모리 구조와 연산 방식은 작은 실험으로 근거를 만들었다 (3절). 구현 창과 검증 창은 2절(공개 API), 7절(`hazmat`), 8절(등급), 9절(순서)만으로 시작할 수 있다. Jeff가 정한 것은 11절에 있다.

## 1. 결론

- **힙 없이 서명할 수 있다.** 참가자를 두 번 도는 구조로 바꾸면 스택이 128에서 21 KB, 192에서 38 KB, 256에서 77 KB다. C는 256s에서 힙을 7.1 MB 쓴다.
- **다시 계산해도 C보다 느리지 않다.** 실행 명령어 수가 C의 75~84%다 (128f, 192f, 256f, 128s). 같은 Rust 코드에서 모두 저장하는 방식과 비교하면 22~41% 많다.
- **비밀 벡터와 행렬의 곱은 패리티 방식 하나만 쓴다.** 값 장벽이 없는 마스크 방식은 이 실험에서 비밀 비트에 따른 분기로 컴파일됐다. 패리티 방식은 그런 분기가 없고 더 빠르다.
- **`from_seed`는 두지 않는다.** AIMer에는 시드가 없다. `SigningKey`는 C 형식 `pt‖iv‖ct`를 그대로 담는다.
- 서명 길이는 `hybrid-array`에 없는 크기다. HAETAE처럼 `[u8; N]`을 쓴다.

## 2. 공개 API

### 2.1 파라미터 세트

| 타입 | `NAME` | λ = n | ℓ | 지수 e | τ | N | H0 접두사 | vk | sk | 서명 |
|---|---|---|---|---|---|---|---|---|---|---|
| `Aimer128f` | `aimer-128f` | 128 | 2 | 3, 7, 11 | 33 | 16 | 0x00 | 32 | 48 | 6,944 |
| `Aimer128s` | `aimer-128s` | 128 | 2 | 3, 7, 11 | 17 | 256 | 0x10 | 32 | 48 | 4,704 |
| `Aimer192f` | `aimer-192f` | 192 | 2 | 11, 23, 47 | 49 | 16 | 0x20 | 48 | 72 | 15,408 |
| `Aimer192s` | `aimer-192s` | 192 | 2 | 11, 23, 47 | 25 | 256 | 0x30 | 48 | 72 | 10,320 |
| `Aimer256f` | `aimer-256f` | 256 | 3 | 3, 7, 11, 19 | 65 | 16 | 0x40 | 64 | 96 | 31,360 |
| `Aimer256s` | `aimer-256s` | 256 | 3 | 3, 7, 11, 19 | 33 | 256 | 0x50 | 64 | 96 | 20,224 |

`NAME`은 C의 KAT 폴더 이름이다. 해시는 λ = 128이면 SHAKE128, 아니면 SHAKE256이다. 솔트와 시드는 λ/8, 커밋과 h1, h2, μ는 λ/4바이트다.

### 2.2 타입과 메서드

```rust
pub struct InvalidKey;                         // core::error::Error

pub struct SigningKey<P: ParameterSet>;        // pt || iv || ct. ZeroizeOnDrop, Debug에 비밀 없음
impl<P> SigningKey<P> {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self;
    pub fn try_generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error>;
    pub fn from_bytes(bytes: &Array<u8, P::SkSize>) -> Result<Self, InvalidKey>;     // 2.4절의 검사
    pub fn to_bytes(&self) -> Zeroizing<Array<u8, P::SkSize>>;
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error>;   // 결정적
    pub fn try_sign_with_context_rng<R: TryCryptoRng + ?Sized>(
        &self, rng: &mut R, ctx: &[u8], msg: &[u8]) -> Result<Signature<P>, Error>;          // 무작위
}
// TryFrom<&[u8]> (Error = InvalidKey), Clone, Eq (상수 시간 비교)
// Signer, MultipartSigner, RandomizedSigner, RandomizedMultipartSigner, Keypair

pub struct VerifyingKey<P: ParameterSet>;      // iv || ct
impl<P> VerifyingKey<P> {
    pub fn from_bytes(bytes: &Array<u8, P::VkSize>) -> Self;     // 실패하지 않는다
    pub fn to_bytes(&self) -> Array<u8, P::VkSize>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn verify_with_context(&self, ctx: &[u8], msg: &[u8], sig: &Signature<P>) -> Result<(), Error>;
}
// TryFrom<&[u8]> (Error = InvalidKey, 길이만), Clone, PartialEq·Eq (직접 구현), Verifier, MultipartVerifier

pub struct Signature<P: ParameterSet>;         // P::SigBytes = [u8; N]
impl<P> Signature<P> { pub fn to_bytes(&self) -> P::SigBytes; pub fn as_bytes(&self) -> &[u8]; }
// TryFrom<&[u8]> (Error = signature::Error, 길이만), AsRef<[u8]>, Clone, Eq
// SignatureEncoding<Repr = [u8; N]>과 From<Signature<P>> for [u8; N]은 파라미터마다 구현

pub trait ParameterSet: sealed::Sealed + … {   // 봉인
    type VkSize: ArraySize;  type SkSize: ArraySize;  type SigBytes: AsRef<[u8]> + …;
    const NAME: &'static str;  const SECURITY_BITS: usize;  const T: usize;  const N: usize;
    const VK_BYTES: usize;  const SK_BYTES: usize;  const SIG_BYTES: usize;
}
```

기능은 `getrandom`(기본 끔, `SysRng`를 다시 내보냄)과 `hazmat`(semver 보장 없음)이다. `pub use signature`도 HAETAE와 같다.

HAETAE 4단계에서 설계대로 되지 않은 두 가지를 먼저 반영했다.

1. **서명 크기:** `hybrid-array` 0.4.16에 4704, 6944, 10320, 15408, 20224, 31360이 모두 없다. `Repr`은 `[u8; N]`이다. 키 크기 32, 48, 64, 72, 96은 있으므로 `Array`를 쓴다.
2. **`VerifyingKey`의 `PartialEq`**는 derive하지 않고 직접 구현한다.

### 2.3 HAETAE와 다른 점

| 항목 | HAETAE | AIMer | 이유 |
|---|---|---|---|
| `from_seed`, `to_seed` | 있음 | **없음** (`from_bytes`, `to_bytes`) | 2.4절 |
| `ExpandedSigningKey` | 있음 | **없음** | C 형식 비밀키가 작고(48~96 B), 펼친 값(행렬 8~49 KB)을 키에 넣을 이득이 작다 (3.4절) |
| 검증 키 형식 검사 | 계수 범위 | 길이만 | 모든 바이트열이 올바른 형식이다 |
| `Signature`의 `Copy` | 있음 | **없음** | 최대 31 KB다. 모르는 사이에 복사되지 않게 한다 |
| `Signature`의 `Debug` | 바이트 전체 | 이름과 길이 | 같은 이유 |

### 2.4 키 생성, 재시도, 시드

- C는 `pt`(λ/8바이트)와 `iv`(λ/8바이트)를 RNG에서 **따로 두 번** 뽑고, S-box 입력에 0이 있으면 둘 다 다시 뽑는다. Rust `generate`도 같은 순서와 크기로 뽑는다. 이 동작은 semver로 지키고 문서에 적는다. NIST CTR_DRBG를 넘기면 KAT의 키가 나온다.
- 재시도 확률은 후보마다 약 (ℓ+1)·2^−n이다. 반복 횟수의 상한은 두지 않는다. 드러나는 것은 버린 키가 있었다는 사실뿐이다 (5절).
- **`from_seed`를 두지 않는 이유:** 시드 하나에서 `pt`, `iv`를 만드는 규칙이 명세에 없다. 규칙을 만들면 다른 구현과 맞지 않는 독자 형식이 된다. `pt‖iv`를 시드로 부르면 실패할 수 있는 `from_seed`가 되고, 이것은 `from_bytes`와 다를 것이 없다.
- **`from_bytes`의 검사:** `pt`, `iv`로 `ct`를 다시 계산해 상수 시간으로 비교하고, 0 입력이 있으면 거부한다. C는 검사하지 않아서 맞지 않는 키로도 "성공"을 돌려주고 검증되지 않는 서명을 낸다 (1단계 3.2절). 비용은 서명 한 번의 0.4~3.4%다. 결과가 드러나는 것은 키 형식 오류뿐이다.

### 2.5 서명과 문맥

| 항목 | 결정 |
|---|---|
| 결정적 서명 (`Signer`) | ρ = 0^λ. 영문 명세와 C의 `RANDOMIZED_SIGNING`을 끈 경로와 같다 |
| 무작위 서명 (`RandomizedSigner`) | RNG에서 ρ λ/8바이트를 한 번 뽑는다. C의 기본값이고 KAT 경로다 |
| README의 권장 | 무작위 서명. 같은 계산을 되풀이하지 않아 오류 주입과 전력 분석에 유리하다 |
| 문맥 | 0~255바이트. 넘으면 RNG를 쓰기 전에 `Error`. 트레이트는 빈 문맥 |
| 다중 조각 | μ = H0(iv ‖ ct ‖ \|ctx\| ‖ ctx ‖ m)에 조각을 차례로 넣는다 |
| 실패 | 문맥 길이와 RNG 말고는 실패하지 않는다. C의 할당 실패 경로가 없다 |

### 2.6 큰 서명을 돌려주는 방식

**값으로 돌려준다.** `signature` 트레이트가 정한 모양이다. 256f에서 값으로 돌려줄 때 늘어나는 스택은 31,392바이트로, 서명 한 개 크기와 같다. 최적화한 빌드(`3`, `s`)에서는 숨은 복사가 더 생기지 않았다. 최적화하지 않은 debug 빌드는 복사가 여러 번 생겨 256f가 255 KB다.

호출자의 버퍼에 바로 쓰는 메서드는 v0.1 공개 API에 넣지 않는다. 필요하면 나중에 더해도 호환이 깨지지 않는다. 내부 함수는 처음부터 `&mut [u8; N]`에 쓴다.

## 3. 서명의 메모리 구조

### 3.1 왜 두 번 도는가

h1은 모든 반복의 커밋과 Δ를 넣은 뒤에야 나온다. 그 h1에서 나온 ε가 있어야 α와 v를 계산하고, 그 결과로 h2와 여는 위치가 정해진다. C는 그래서 모든 값을 저장한다. 하지만 참가자의 값은 모두 루트 시드에서 다시 만들 수 있다.

| 단계 | 하는 일 | 다음 단계까지 남기는 것 |
|---|---|---|
| 0 | 행렬 생성, S-box 입력 x_j와 출력 y_j, 솔트와 루트 시드 | 행렬, x, y, 루트 시드 τ개 |
| 1 | 반복마다 잎을 차례로 돌며 커밋을 h1에 넣고 테이프를 더한다. 합으로 Δ를 만들어 서명에 쓰고 h1에 넣는다. **MPC 계산은 하지 않는다** | 반복마다 a 몫의 합 (ℓ+1개) |
| 2 | ε를 만든다. α = Σa + ε·x를 **먼저** 구한다. 잎을 다시 돌며 MPC, α 몫(바로 h2에 넣음), v 몫을 계산한다. 반복이 끝나면 v 몫 N개를 h2에 넣는다 | 없음 |
| 3 | h2에서 여는 위치를 얻는다. 루트에서 그 잎까지만 내려가며 형제 노드, 숨긴 커밋, 숨긴 α 몫을 서명에 쓴다 | — |

- 단계 2에서 α를 미리 아는 것이 핵심이다. 참가자 x 몫의 합이 실제 S-box 입력이라서 성립한다. 덕분에 참가자의 b 몫을 저장하지 않는다.
- 시드 트리는 왼쪽 잎부터 깊이 우선으로 돌고, 깊이마다 시드 두 개만 둔다. C는 노드 2N−1개를 저장한다.
- 마지막 참가자는 테이프에 Δ를 더해 조정한다. Δ는 공개값이라 서명 버퍼에서 읽는다.
- 저장할 비밀값(루트 시드, a의 합)은 **서명 버퍼의 빈자리에 두지 않고** 따로 두고 끝에 지운다. 크기는 맞지만 비밀값을 출력 버퍼에 두면 중간에 멈출 때 남는다.

### 3.2 실험

실험 코드는 Rust로 따로 썼고 저장소에 넣지 않았다 (`reference/build/aimer-v3/design-exp/`). 두 방식 모두 여섯 파라미터에서 공식 KAT의 서명 10건씩, 모두 60건과 일치했다. 검증은 KAT 서명을 받아들이고 한 비트를 바꾼 서명은 거부했다.

**스택** (x86-64 Linux, rustc 1.100, `opt-level = 3`, 바이트). C는 1단계 4.1절의 스택 + 힙이다.

| 파라미터 | 키 생성 (C) | 서명 | 서명, 값으로 반환 | C 서명 | 검증 (C) |
|---|---|---|---|---|---|
| 128f | 4,656 (11,448) | 18,320 | 25,296 | 189,864 | 15,600 (15,400) |
| 128s | 4,656 (11,448) | 20,880 | 25,616 | 1,474,712 | 30,944 (49,992) |
| 192f | 7,200 (26,960) | 34,064 | 49,504 | 423,256 | 29,232 (32,288) |
| 192s | 7,200 (26,960) | 37,344 | 47,696 | 3,253,688 | 52,240 (84,128) |
| 256f | 10,992 (64,952) | 74,416 | 105,808 | 931,592 | 64,992 (72,872) |
| 256s | 10,992 (64,952) | 76,960 | 97,216 | 7,095,032 | 103,360 (157,320) |

`opt-level = "s"`의 서명과 검증은 이 값과 1% 안에서 같고, 키 생성은 5~12% 크다 (5,192 / 7,880 / 11,544). debug는 값으로 돌려줄 때 최대 255,352바이트(256f)다.

**실행 명령어 수** (valgrind callgrind, 백만, 연산 한 번). 다른 작업이 CPU를 쓰고 있어 시간 측정은 최대 세 배까지 흔들렸다. 그래서 시간 대신 명령어 수로 비교한다. 시간과 정확히 비례하지는 않는다.

| 파라미터 | 서명, 두 번 돌기 | 서명, 모두 저장 | 비율 | C 서명 (gcc -O3) | 검증 (C) | 키 생성 (C) |
|---|---|---|---|---|---|---|
| 128f | 23.3 | 16.5 | 1.41 | 27.9 | 14.9 (23.8) | 0.68 (2.10) |
| 192f | 66.5 | 51.3 | 1.30 | 79.4 | 47.4 (69.9) | 1.73 (5.76) |
| 256f | 132 | 105 | 1.26 | 177 | 97.6 (154) | 4.46 (16.1) |
| 128s | 173 | 127 | 1.37 | 215 | 125 (199) | 0.68 (2.10) |
| 192s | 488 | 388 | 1.26 | 재지 않음 | 384 | 1.73 |
| 256s | 949 | 778 | 1.22 | 재지 않음 | 771 | 4.46 |

늘어나는 비용은 트리와 커밋의 SHAKE를 한 번 더 계산하는 것이다. MPC와 체 곱셈은 두 방식이 같은 횟수다.

### 3.3 선택지

| 안 | 장점 | 단점 |
|---|---|---|
| **A 두 번 돌기, `alloc` 없음 (권장)** | 공통 설계의 `no_std`, `alloc` 없음을 지킨다. 지울 비밀이 7 MB에서 수십 KB로 준다. 경로가 하나다 | 저장 방식보다 명령어가 22~41% 많다. C와 구조가 달라 단계별 중간값을 바로 비교할 수 없다 (7절의 함수로 보완) |
| B C처럼 모두 저장, `alloc` 필요 | 가장 빠르다 | 256s에서 힙 수 MB. 할당 실패를 다뤄야 한다. 지울 곳이 넓다 |
| C 둘 다 두고 기능으로 고름 | 고를 수 있다 | 비밀을 다루는 핵심 코드가 두 벌이 되고 검증도 두 배다 |

A에서 **아직 분석하지 않은 것:** 같은 비밀 테이프를 두 번 만들기 때문에, 두 계산 사이에 오류를 주입하는 공격은 C와 조건이 다르다. 전력 분석에서는 같은 값의 파형이 두 번 나온다. 둘 다 이 크레이트의 보호 범위 밖이고 README에 적는다.

### 3.4 행렬

- 서명과 검증은 행렬 2ℓ개를 스택에 둔다 (8, 18, 49 KB). 참가자마다 모든 행렬을 쓰므로 행 단위로 다시 만들면 너무 느리다.
- **키에 넣어 두지 않는다.** 행렬 생성은 f 서명의 5~7%이고 s 서명의 1% 안팎이다. 이 이득 때문에 키 타입을 최대 49 KB로 만들지 않는다.
- **키 생성은 행렬 하나 크기만 쓴다.** 행렬 곱 `low·up`을 만들지 않고 `(v·low)·up`을 차례로 계산한다. 벡터 b가 SHAKE 스트림의 끝에 있어 스트림을 두 번 읽지만 C보다 명령어가 적다. `from_bytes`의 검사도 이 함수를 쓴다.
- `Lin` 구조체는 연관 상수로 0을 만들어 초기화한다. 필드마다 `[[0; W]; n]`을 적으면 임시 복사가 생겨 스택이 행렬 크기만큼 늘었다 (256f에서 약 41 KB).

### 3.5 스택 기준

공통 기준 "2 × max(C, 16 KiB)"는 C가 힙을 쓰지 않는다고 본 것이라 AIMer에 그대로 쓸 수 없다. 절대 상한으로 정한다. 최적화 빌드(`3`, `s`, `z`)에서 서명을 값으로 돌려주는 공개 API를 직접 부를 때의 기준이다 (ADR-0025 추가 결정, 2026-12-28).

| 연산 | 128 | 192 | 256 |
|---|---|---|---|
| 키 생성, 비밀키 읽기 | 16 KiB | 16 KiB | 24 KiB |
| 서명, 검증 | 48 KiB | 80 KiB | 144 KiB |

실측 최댓값에 약 1.4배 이상의 여유를 둔 값이다. Cortex-M4에서의 스택과 속도는 재지 않았다 (thumbv7em 빌드만 확인).

## 4. 연산

### 4.1 행렬의 정의 (AIMER-COMMENT-002)

명세의 첨자 표기에 기대지 않고 이렇게 정한다.

- SHAKE(iv) 출력을 n비트씩 잘라 행렬마다 원시 행 `t[0..n]`을 읽는다. 원소의 비트 c는 바이트 ⌊c/8⌋의 비트 c mod 8이다 (`from_le_bytes`, AIMER-COMMENT-004).
- `low[r]` = `t[r]`의 비트 0..r에 비트 r을 1로 둔 것. `up[r]` = `t[r]`의 비트 r+1..n에 비트 r을 1로 둔 것.
- 행렬 `M = low·up`: `M[i] = ⊕_k low[i][k]·up[k]`. 벡터 곱은 행 벡터를 왼쪽에 곱하는 `v·M = ⊕_i v[i]·M[i]`다.
- 행렬 2ℓ개가 앞에서부터 입력 계층 ℓ개, 출력 계층 ℓ개이고 그 뒤에 벡터 b가 ℓ+1개 온다.

### 4.2 비밀 벡터 × 행렬

`M`을 전치해 두고, 출력 비트마다 AND한 뒤 패리티를 64개씩 한꺼번에 구한다. C 기준 판의 `gf_mat_vec_mul_rowpar`와 같은 방식이다. **비밀 연산(키 생성, `pt`, 참가자 몫), 검증, 행렬 생성에 모두 이 함수 하나를 쓴다.**

| 방식 | n = 128 / 192 / 256 (ns, 대략) | 비밀 비트에 따른 분기 (rustc 1.100, x86-64, `-O3`) |
|---|---|---|
| **패리티** | 150 / 350 / 330 | 없음 |
| 마스크, `black_box` 장벽 | 290 / 470 / 600 | 없음 |
| 마스크, 장벽 없음 | 580 / 1,030 / 1,270 | **있음** (비트를 보고 행을 건너뛰는 조건 분기) |

- 발표된 단일 파형 공격 두 편은 비트마다 0 또는 전부 1인 마스크를 만드는 방식을 노린다 (1단계 8.2절). 패리티 방식에는 그 마스크가 없다. 그렇다고 전력 분석에 안전하다는 뜻은 아니다.
- C는 검증에 마스크 방식을 따로 두지만 Rust는 두지 않는다. 패리티가 더 빠르고 함수가 하나 준다.

### 4.3 GF(2^n) 곱셈

| 방식 | n = 128 / 192 / 256 (ns, 대략) | 비고 |
|---|---|---|
| **정수 곱셈, 비트 사이를 비움 (권장)** | 100 / 220 / 250 | 64비트 값을 비트 넷마다 하나씩 네 조각으로 나눠 `wrapping_mul`한다. 상위 절반은 비트를 뒤집어 한 번 더 구한다. 표와 분기가 없다 |
| C 참조 코드 (비트 연산만) | 180 / 290 / 420 | 같은 환경에서 gcc -O3 |
| 32비트 시프트와 마스크 | 250 / 550 / 730 | 장벽이 필요하다 |

- 워드 두 개는 Karatsuba 3번, 세 개는 6번, 네 개는 9번이다. C와 같은 횟수다.
- **조건:** 정수 곱셈의 시간이 값과 무관해야 한다. x86-64, AArch64, Cortex-M4가 대상이다. Cortex-M3처럼 긴 곱셈의 시간이 값에 따라 달라지는 기기는 지원 범위 밖이라고 README에 적는다. 대상별 명령어 확인은 5단계에서 한다.
- 32비트 전용 경로와 캐리 없는 곱셈 명령(PCLMULQDQ 등)은 v0.1에 넣지 않는다. 뒤의 것은 `unsafe`가 필요하다.
- **역원:** C는 제곱과 곱을 n−1번씩 한다. Rust는 같은 값 x^(2^n−2)를 덧셈 사슬(곱셈 10번 안팎)로 구한다. 횟수가 고정이고 KAT와 같은 결과를 확인했다.
- 축소 다항식의 아래쪽은 128과 192가 X^7+X^2+X+1, 256이 X^10+X^5+X^2+1이다.

## 5. 상수 시간

비밀과 공개의 구분은 1단계 7.1절을 따른다. 공통 설계 6.1절 규칙 6의 예외는 다음과 같다.

| 곳 | 드러나는 것 | 근거 |
|---|---|---|
| 키 생성의 0 입력 거부 | 후보를 버렸는지 | 버린 키만 드러난다. S-box마다 바로 빠져나가지 않고 **모두 계산한 뒤 한 번** 판단한다 |
| `from_bytes`의 결과 | 키가 올바른지 | 형식 오류. 비교는 `ctutils` |
| 여는 위치 `indices`에 따른 선택 | 여는 위치 | h2에서 나온 공개값 |
| 검증 전체 | — | 입력이 모두 공개다 |

- **값 장벽과 `ct` 모듈은 쓰지 않는다.** 비밀 비트로 마스크를 만드는 곳이 없기 때문이다. 다른 세 크레이트의 `ct` 동기 검사 대상에서도 빠진다. 구현 중 마스크가 필요해지면 `haetae-sig`의 `ct`를 복사한다.
- 컴파일 결과의 확인 범위는 5.1절이다.
- 전력 분석과 오류 주입은 보호 범위 밖이다. README에 단일 파형 공격이 있다는 사실과 문헌을 적는다.

### 5.1 검증 범위 (Jeff 2026-12-27)

소스의 규칙만으로는 부족하므로 컴파일 결과를 확인한다. 아래는 **5단계에서 공개 전에** 확인할 조건이다.

| 항목 | 조건 |
|---|---|
| Rust 버전 | 1.87 (MSRV), 검증 시점의 stable, nightly |
| 최적화 | `opt-level` 0, 1, 2, 3, `s`, `z`, 그리고 3 + fat LTO |

| 대상 | 방법 |
|---|---|
| x86_64 | 위 조합 전부(버전 3 × 최적화 7 = 21가지)를 memcheck로 확인한다. 조건마다 양성 대조군도 돌려 도구가 잡아내는지 본다 |
| i686 | 대표 조건에서 memcheck. 32비트 경로를 확인한다 |
| aarch64 | 기계어 확인. qemu 가상 머신에서 주요 조건의 memcheck |
| thumbv7em | 기계어 확인. 비밀값을 쓰는 곱셈 명령을 포함한다 (4.3절의 조건) |

- **함수 단위와 전체 연산을 모두 본다.** 함수 단위는 7절의 `hazmat` 함수를, 전체 연산은 키 생성, 비밀키 읽기, 서명을 쓴다.
- **비밀 표시:** `pt`, ρ, 루트 시드. 행렬 곱은 `pt`뿐 아니라 참가자의 몫(`pt` 몫, y 몫)도 비밀로 표시한다. 어느 참가자가 열릴지는 h2 뒤에 정해지므로 모든 참가자의 몫이 대상이다.
- **공개로 바꾸는 곳**은 1단계 보고서 7.1절의 공개값과 위 표의 예외뿐이다. 하나씩 근거를 적는다.
- **양성 대조군**은 비밀 비트로 일부러 분기하는 함수다. 대조군이 잡히지 않은 조건은 통과로 세지 않는다.
- **4단계 구현 창이 먼저 할 것:** x86_64에서 stable과 1.87의 `2`, `3`, 3 + fat LTO. 문제를 일찍 찾기 위해서다. 5단계의 확인을 대신하지 않는다.
- **하지 않는 것:** 실제 실행 시간 측정은 0.1.0 공개 뒤로 둔다. 전력 분석은 범위 밖이다. memcheck는 명령어 실행 시간의 차이를 보지 못하므로 곱셈 명령은 기계어로 따로 확인한다.

## 6. 소거

C에는 소거가 없다 (AIMER-COMMENT-006). Rust는 다음을 `zeroize`로 지운다. **시드나 몫 하나만 남아도 공개된 서명과 합쳐 `pt`를 구할 수 있으므로** 여는 위치가 공개된 뒤에도 구분하지 않고 모두 지운다.

| 대상 | 때 |
|---|---|
| `pt`, S-box 입력과 출력, ρ, 루트 시드, a의 합 | 서명 끝 |
| 트리의 시드 버퍼 | 반복마다 |
| 테이프, 해시 입력 버퍼(시드가 들어 있음), SHAKE 출력 버퍼, x·z·b 몫 | 참가자마다 |
| v 몫 N개 | 서명 끝. 열리지 않은 참가자의 v 몫은 공개된 값으로 계산되지만 구분하지 않는다 |
| 키 생성의 중간값과 버린 후보 | 시도마다 |
| SHAKE 상태 | `shake`의 `zeroize` 기능 (drop할 때) |
| 지우지 않음 | 행렬, 벡터 b, μ, 솔트, ε, α, 서명 |

실험 코드도 주요 소거를 넣고 쟀다 (루트 시드, 테이프, 트리, a의 합, S-box 값, v 몫). x·z·b 몫의 소거는 빠져 있다. 스택과 레지스터에 남는 복사본은 공통 설계 6.3절의 한계와 같다.

## 7. 모듈과 `hazmat`

```
crates/aimer-sig/src/
  lib.rs       # 크레이트 문서, 다시 내보내기
  params.rs    # ParameterSet, 여섯 타입, 봉인 트레이트            ← params/*.h
  hash.rs      # SHAKE128/256, H0~H5, ExpandH1, ExpandH2        ← hash.c
  gf.rs        # GF(2^128), GF(2^192), GF(2^256)                ← field*.c
  matrix.rs    # 전치, 패리티 곱, low·up                          ← field_common.c, aim3.c
  aim3.rs      # 선형 계층, S-box, 키 생성, S-box 값, MPC          ← aim3.c
  tree.rs      # 잎 돌기, 여는 경로, 숨긴 잎이 있는 잎 돌기            ← tree.c
  sign.rs      # 테이프와 커밋, 서명 3.1절, 검증                    ← sign.c
  keys.rs      # 공개 타입과 트레이트
  hazmat.rs
```

**파라미터의 표현:** 내부 함수는 상수 제네릭으로 쓴다: `W`(워드 수), `BITS`, `L`, `L1 = ℓ+1`, `L2 = 2ℓ`, `T`, `N`. 봉인 트레이트가 파라미터마다 구체적인 값으로 이 함수들을 부르고, 매크로로 여섯 번 구현한다. 배열이 모두 보통 배열이라 `Copy` 제약이나 없는 크기 문제가 없다. 실험 코드에서 상수 제네릭 함수가 Rust 1.87, `forbid(unsafe_code)`, thumbv7em 빌드까지 되는 것을 확인했다. 트레이트를 거쳐 부르는 부분은 아직 쓰지 않았다.

`hazmat` 함수는 `::<P>`를 받는다. `P::Gf = [u64; W]`, `P::Matrix = [[u64; W]; BITS]`(전치하지 않은 `M`), `P::Block = [u8; λ/8]`, `P::Hash = [u8; λ/4]`다. `Tape<P> { pt, y: [Gf; ℓ], a: [Gf; ℓ+1], c }`는 해시에서 나온 순서와 같다.

| 묶음 | 함수 | C에서 비교할 곳 |
|---|---|---|
| 진입점 | `keypair_internal(pt: &Block, iv: &Block) -> Option<Block>` (`None`이 0 입력) | `crypto_sign_keypair_internal` |
| | `sign_internal(sk, rnd: &Block, ctx, msg) -> Result<SigBytes, Error>` (sk를 검사하지 않음) | `crypto_sign_signature_internal` |
| | `sign_mu(sk, rnd, mu: &Hash) -> SigBytes` | 같은 함수, μ를 바꿔 넣음 |
| | `verify_internal(vk, ctx, msg, sig: &[u8]) -> Result<(), Error>` | `crypto_sign_verify_internal` |
| 해시 | `mu(vk, ctx, msg) -> Option<Hash>`, `h3(pt, mu, rnd) -> (Block, SigSeeds)` | `sign.c` `run_phase_1` (AIMER-COMMENT-001의 순서) |
| | `expand_h1(h1, rep) -> [Gf; ℓ+1]`, `expand_h2(h2) -> [u8; τ]` | `run_phase_2_and_3`, 4단계 |
| | `commit_and_expand_tape(salt, rep, party, seed) -> (Hash, Tape)` | 같은 이름 |
| 체 | `gf_mul`, `gf_sqr`, `gf_inv`, `gf_from_bytes`, `gf_to_bytes`, `mul64(u64, u64) -> (hi, lo)` | `field*.c`, `poly64_mul` |
| 행렬 | `generate_linear(iv) -> ([Matrix; 2ℓ], [Gf; ℓ+1])` | `aim3_generate_linear_public` |
| | `mat_vec_mul(v, &Matrix) -> Gf`, `transpose(&Matrix) -> Matrix`, `parity64(&[u64; 64]) -> u64` | `gf_mat_vec_mul`과 `_rowpar`, `gf_mat_rowpar_layout`, `parity_64x64` |
| AIM3 | `sbox(x, j) -> Gf` (지수 e_j) | `aim3_sbox_outputs` 안의 계산 |
| | `sbox_values(sk) -> ([Gf; ℓ+1], [Gf; ℓ+1])` (입력, 출력) | 출력은 `aim3_sbox_outputs`. 입력은 1절 식으로 계산 |
| | `mpc(iv, ct, &Tape, party) -> (x, z, b)` | `aim3_mpc` |
| 트리 | `expand_leaves(salt, rep, root) -> [Block; N]` | `expand_tree`의 잎 |
| | `open_path(salt, rep, root, index) -> ([Block; log N], Block)` (경로, 숨긴 시드) | `expand_tree` + `reveal_all_but` |
| | `reconstruct_leaves(salt, rep, path, index) -> [Block; N]` (숨긴 자리는 0) | `reconstruct_tree`의 잎 |
| 서명 단계 | `phase1(sk, salt, roots, mu) -> (h1, deltas)`, `phase2(sk, salt, roots, deltas, h1) -> h2` | `run_phase_1`, `run_phase_2_and_3`의 해시 결과 |

`SigSeeds`는 루트 시드 `[Block; τ]`다. `phase1`과 `phase2`가 있으면 구조가 C와 달라도 서명이 어긋난 단계를 찾을 수 있다.

**검증 창이 3단계에 넣을 것** (KAT가 덮지 않는 것):

- 결정적 서명, 문맥 0·1·254·255·256바이트, 다중 조각과 한 번에 넣기의 일치.
- S-box 입력이 0이 되는 키: `iv`를 고르고 `pt·M_j = b_j`를 풀어 만든다 (`M_j`는 역행렬이 있다). 입력 S-box ℓ개를 각각 만든다. 마지막 S-box는 이 방법으로 만들 수 없다. 만들 수 있는지는 3단계에서 정한다.
- `from_bytes`: `pt`, `iv`, `ct`를 각각 한 비트씩 바꾼 키, 0 입력 키, 틀린 길이.
- 여는 위치가 0, N/2−1, N/2, N−1인 반복. N−1은 Δ를 더하는 참가자다.
- RNG가 `pt`만 주고 실패하는 경우, `iv` 중간에 실패하는 경우, 서명의 ρ가 모자라는 경우.
- 체 원소와 행렬의 경계: 0, 1, 최상위 비트, 모두 1, 워드 경계 비트.

## 8. 함수별 등급

등급은 ADR-0009 기준이다.

| C | Rust 위치 | 등급 | 요구 |
|---|---|---|---|
| `poly64_mul`, `gf_mul`, `gf_mod` | `gf::mul` | **C** | 표와 분기 없음. 정수 곱셈의 조건 (4.3) |
| `gf_mat_vec_mul_rowpar(_add)`, `parity_64x64`, `gf_mat_vec_mul(_add)` | `matrix::vec_mul` | **C** | 어셈블리에 반복문 분기만 있는지 확인 |
| `aim3_nozeroinpsb`, `crypto_sign_keypair_internal` | `aim3::keypair` | **C** | 0 입력 판단은 한 번. 소거 |
| `expand_tree`, `reveal_all_but`, `reconstruct_tree` | `tree` | **C** | **구조를 새로 짰다.** 여는 경로가 한 칸 어긋나면 비밀이 새므로 사람이 본다. 숨긴 노드는 해시하지 않는다 (AIMER-COMMENT-005) |
| `run_phase_1`, `run_phase_2_and_3`, `crypto_sign_signature_internal` | `sign::sign` | **C** | 3.1절의 구조, 6절의 소거 |
| `gf_sqr`, `poly64_sqr`, `gf_inv` | `gf` | B | 고정 횟수 |
| `gf_add`, `gf_copy`, `gf_set0`, `gf_is0`, `gf_to/from_bytes` | `gf` | A | |
| `squeeze_invertible_matrix`, `generate_linear` | `aim3::Lin` | B | 4.1절의 정의 |
| `transpose_64x64`, `gf_mat_rowpar_layout` | `matrix` | B | 공개값. 키 생성도 원시 행렬에만 쓴다 |
| `aim3_sbox_outputs`, `aim3_mpc` | `aim3` | B | 몫의 곱도 `matrix::vec_mul`을 쓴다 |
| `commit_and_expand_tape`, `adjust_last_share` | `sign` | B | 소거 |
| `crypto_sign_verify_internal`, `recompute_*` | `sign::verify` | B | 반복 하나 분량(b 몫, v 몫)만 둔다 |
| `crypto_sign_keypair`, `*_signature`, `*_verify`, 문맥 | `keys` | A | `crypto_sign`, `crypto_sign_open`은 옮기지 않는다 (HAETAE와 같음) |
| `hash.c` | `hash` | A | 접두사 |
| `fips202.c`, `rng.c`, `aes.c` | `shake`, `rand_core` | D | 대체 |

**C 등급은 5개 묶음이다:** 체 곱셈, 행렬 곱, 키 생성, 시드 트리, 서명.

## 9. 구현 순서

단계마다 C의 같은 함수와 비교한 뒤 넘어간다.

1. `params`, `hash`, `gf` → 체 연산 비교
2. `matrix`, `aim3::Lin` → `generate_linear` 비교 (AIMER-COMMENT-002가 여기서 걸러진다)
3. `aim3` 키 생성 → KAT의 `pk`, `sk`
4. `tree`, 테이프 → 잎, 경로, 커밋 비교
5. `sign::verify` → KAT 서명 검증
6. `sign::sign` → h1, h2, 서명 비교, KAT 통과
7. `keys`, 소거, `hazmat`, README, 문서 예제

의존성과 MSRV는 HAETAE와 같다: `signature` 3, `hybrid-array` 0.4, `rand_core` 0.10, `shake` 0.1, `zeroize` 1.9, `ctutils` 0.4, 선택 `getrandom` 0.4. MSRV 1.87. 새 의존성은 없다. 속도 기준은 공통 설계의 "C(gcc -O3) 대비 +10% 이내"를 쓰고 조용한 환경에서 잰다.

## 10. 1단계 12절 결정 목록과의 대응

| 번호 | 내용 | 결정 | 곳 |
|---|---|---|---|
| 1 | 서명의 메모리 구조 | 두 번 돌기, `alloc` 없음 | 3절, Jeff 1 |
| 2 | 스택 기준 | 절대 상한 | 3.5절, Jeff 3 |
| 3 | 행렬을 키에 둘지 | 부를 때마다 만든다. 키 생성은 하나씩 | 3.4절 |
| 4 | 파라미터 표현 | 봉인 트레이트 + 상수 제네릭 | 7절 |
| 5 | 비밀 벡터 × 행렬 | 패리티 하나 | 4.2절 |
| 6 | GF 곱셈 | 정수 곱셈, 한 가지 | 4.3절 |
| 7 | 소거 | 6절의 표 | 6절 |
| — | API 표 | 시드와 확장 키가 없고 나머지는 원칙대로 | 2절, Jeff 2 |
| 8 | 비밀키 검사 | `ct` 다시 계산, 0 입력 거부 | 2.4절 |
| 9 | 공통 원칙과 다른 점 | `from_seed` 없음, 스택 기준 | ADR-0025 |
| 10 | KAT가 덮지 않는 것 | 목록 | 7절 |

## 11. Jeff 결정 (2026-12-27, 모두 권장안)

| 번호 | 결정 | 선택지 | 결정 |
|---|---|---|---|
| 1 | 서명의 메모리 구조 (3.3) | A 두 번 돌기, 힙 없음 / B 모두 저장, 힙 필요 / C 둘 다 | **A** |
| 2 | 비밀키의 모양 (2.4) | A `pt‖iv‖ct`만, 시드 없음 / B `from_seed(pt‖iv)`를 실패할 수 있게 둠 / C 독자 규칙으로 32바이트 시드 | **A** |
| 3 | 스택 기준 (3.5) | A 절대 상한 48 / 80 / 144 KiB / B 2 × (C 스택 + 힙) | **A** |
| 4 | C 등급 목록 (8) | A 5개 묶음 그대로 / B 줄이거나 늘림 | **A** |

그 밖은 이 문서의 근거로 정하고 따로 묻지 않는다.

## 산출물

- [x] 이 설계서
- [x] ADR-0025 승인 (2026-12-27)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 모든 함수가 등급을 받음 | 예 | 8절 |
| 구현 순서가 정해짐 | 예 | 9절 |
| Rust 인터페이스가 정해짐 | 예 | 2, 7절 |
| 상수 시간과 소거 요구가 정해짐 | 예 | 5, 6절 |
| 설계가 승인됨 | 예 | ADR-0025 승인 (2026-12-27) |
