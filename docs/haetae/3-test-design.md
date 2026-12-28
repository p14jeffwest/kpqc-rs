# HAETAE Stage 3: Test Design

- 작성: 2026-12-26 (검증 창)
- 상태: 완료 (승인: ADR-0023, 태그: haetae/stage-3). 2026-12-26
- 입력: `3-test-requirements.md`, `2-conversion-design.md`, `1-analysis-report.md`, ADR-0019, ADR-0022
- 기준: HAETAE 1.2.1 `reference_implementation` (ADR-0019)

## 설명

Rust 구현과 C 참조 코드가 "같다"는 것을 확인할 시험을 정하고, 기대 결과를 C를 실행해 만들어 `baseline/haetae/`에 잠근다. 구조는 NTRU+(`docs/ntru-plus/3-test-design.md`)와 같다. 서명 방식이라 다른 점과 HAETAE에만 있는 점을 자세히 적는다.

## 1. 결론

- **기대 결과를 모두 만들고 잠갔다.** 세 모드, 함수 78개(모드 3, 5는 33개), 사례 149,833건(T2~T5)과 공식 KAT 300건. 기대값은 전부 C 실행 결과다. 다시 생성해도 바이트까지 같다.
- **공식 KAT 300건 재현.** 결정적 내부 경로와 RNG 경로를 포함해 count마다 9가지를 확인한다.
- **C 자체 검사 통과.** gcc −O0, gcc −O2, clang −O3, ASan+UBSan에서 차이 0, 새니타이저 보고 0건. 64비트 형과 32비트 형의 결과도 전부 같다.
- **커버리지:** 줄 98.8% (1,915/1,939), 분기 97.0% (516/532) (목표 90% / 80%).
- **드문 경로를 실제로 밟는다.** 서명을 다시 시작하는 이유 네 가지, 키 거부 경계 ±1, 논스 한도, 노름이 정확히 경계인 서명이 모두 벡터로 있다.
- **원본 버그 후보는 하나다** (BUG-HAETAE-006, 영향 없음).
- **설계서의 열린 질문 하나를 풀었다.** 서명 키에 든 vk는 s0, s1로 다시 계산해 대조할 수 있다 (10.2절).
- Rust 연결은 아직 안 된다. `crates/haetae-sig`가 없어서 `rust-impl` 기능은 알아볼 수 있는 메시지로 빌드가 멈춘다.

## 2. "같다"의 정의

1. **함수 단위:** 같은 입력 바이트에 출력 바이트가 모두 같다. 반환값(0 성공, 1 실패)도 출력이다.
2. **실패:** C가 실패를 돌려주면 반환값 1만 비교한다. 남은 버퍼 내용은 비교하지 않는다.
3. **입력 범위:** C에 UB가 없는 범위만 기준이다 (ADR-0023 D-1, 5.3절). 범위 밖 입력을 받은 실행기는 `BadInput`을 돌려준다.
4. **API 규칙:** Rust API가 C보다 엄격한 곳(검증 키와 C 형식 서명 키의 검사)은 C 부품을 조합한 규칙 함수(`vk_from_bytes`, `sk_from_expanded`, `api_*`)로 기준값을 만든다. 기대 결과 예외 표는 없다.
5. 상수 시간과 소거는 "같다"에 넣지 않는다.

## 3. 구성과 실행

| 경로 | 내용 |
|---|---|
| `verify/haetae-ref/` | C 참조 코드를 `cc`로 빌드해 FFI로 부른다. `publish = false`, `unsafe`는 여기만 |
| `verify/haetae-ref/csrc/shim_mode.c` | 원본 `.c`를 고치지 않고 `#include`해서 static 함수까지 이름으로 부르게 한다 |
| `verify/haetae-ref/csrc/ub_probe.c` | 입력 범위 바로 밖의 UB 확인 (5.3절) |
| `verify/haetae-tests/` | 실행기 `haetae-verify`(gen, check, diff, selfcheck, catalog)와 `cargo test` |
| `verify/scripts/haetae-c-check.sh` | C 자체 검사 (8절) |
| `baseline/haetae/` | 기대 결과, `SHA256SUMS`, 생성 스크립트 `gen.sh` |

### 3.1 C 빌드

- 모드 2, 3, 5를 각각 **두 형**으로 빌드한다. `c`는 이 컴퓨터의 기본 형(`__int128`, 64비트 CDT)이다. `c32`는 32비트 대상이 쓰는 경로(`-U__SIZEOF_INT128__ -DHAETAE_CDT_WORD32`)다. baseline은 `c`로 만들고, `c32`가 같은 결과를 내는지 전부 비교한다.
- 난수는 주입 버퍼에서 읽는다. 버퍼가 모자라면 실패를 돌려준다 (C `randombytes`의 실패와 같음).
- **거부 판정은 원본 코드가 한다.** `sign_accept`와 `hyperball_accept`는 원본 함수를 그대로 돌리면서 노름 값만 바꿔 넣는다. 비교식을 shim에 다시 쓰지 않았다.
- `sign_mu`는 원본 서명 함수의 첫 해시 출력을 주어진 μ로 바꾼 것이다.

### 3.2 실행

```bash
# WSL. target 폴더는 WSL 홈에 둔다
export CARGO_TARGET_DIR=$HOME/kpqc-target/verify-haetae
baseline/haetae/gen.sh --verify                        # 잠금 확인 (시험 전후)
cd verify && cargo test --release -p haetae-tests      # T1, T3~T5 (c와 c32)
haetae-verify check --baseline ../baseline/haetae --target c|c32 [--suite T2] [--param 5] [--func fft]
haetae-verify diff --a c --b c32 --seconds 60          # 새 무작위 입력으로 비교
scripts/haetae-c-check.sh matrix | sanitize | coverage | probe
```

환경 변수: `HAETAE_REF_DIR`, `HAETAE_REF_CC`, `HAETAE_REF_CFLAGS`(C 빌드), `HAETAE_THREADS`(스레드 수), `HAETAE_PROGRESS`, `HAETAE_TRACE`(중단된 입력 찾기).

## 4. 시험별 설계

### T1 공식 KAT

| 항목 | 내용 |
|---|---|
| 입력 | 공식 `.rsp` 모드마다 100건. 해시는 1단계 보고서와 같다. MIT라서 라이선스 파일과 함께 넣었다 |
| 난수 | 각 count의 seed로 KAT DRBG가 뽑는 바이트를 `kat-inputs-<m>.txt`에 적었다: 키 생성 시드 32 B, `rnd` 32 B, 문맥. 대상 구현은 DRBG가 필요 없다 |
| 비교 (count마다 9가지) | `keypair_internal`, `api_generate`, `sign_internal`, `sign_mu`, `api_sign_rng`, `verify_internal`, `api_verify`, `sk_from_expanded`, `vk_from_bytes` |
| 판정 | 300건 모두 같음 |

`api_generate`와 `api_sign_rng`가 Rust `generate`와 `RandomizedSigner`의 RNG 경로다. 뽑은 바이트 수(32)까지 비교한다.

### T2 함수 단위 무작위 벡터

- 대상은 부록 A의 함수다. 함수당 1,000건이고, 느린 함수는 100~500건이다.
- 짝수 사례는 실제 서명에 나오는 것과 비슷한 분포, 홀수 사례는 UB 없는 범위 전체다 (ADR-0023 D-1).
- 고정소수와 표본 함수는 사례 하나에 16개 또는 64개 값을 묶는다. 그래서 실제 비교 수는 사례 수보다 많다.
- 모드와 무관한 함수는 모드 2에만 있다.

### T3 경계·극단값

인자 하나를 경계 값으로 바꾸고 나머지는 전형값으로 둔다.

| 인자 | 값 |
|---|---|
| 계수 | 범위 양끝, 0, 128, 256, 4096, 8192, α/2, α, q/2, q, 2q, 4q, w1 최댓값, 2¹⁵, 2¹⁶, 2²³, 2³⁰의 앞뒤 2까지, 양·음 |
| 작은 범위 | 차례로 전부. 예: `poly_highbits` ±66,000, `poly_freeze*` ±4q, `poly_highbits_hint` −1,024~2q+1,024, `polyfix_round` ±20,480 (반올림 동률 포함) |
| 고정소수 limb | 0, 1, 2²⁴, 2²⁸−1, 2²⁸, 2³², 2⁴⁷−1, 2⁴⁷, 2⁴⁸−1의 모든 짝 |
| 노름 (`hyperball_accept`, `sign_accept`) | 경계 −1, 경계, +1, 0, 큰 값. 두 노름과 b′의 조합 |
| 가우시안 후보 26바이트 | 여섯 구간을 각각 모두 0 또는 모두 1로 (64가지) |
| 해시·메시지 길이 | SHAKE128·256 블록 경계의 앞뒤 |
| 논스 | 0, 1, 255, 256, 65,535 등 |

### T4 형식이 틀린 입력

| 묶음 | 입력 |
|---|---|
| `unpack_sig-bad`, `verify_internal-bad-sig`, `api_verify-bad-sig` | 올바른 서명을 17가지로 깬 것: 크기 바이트 ±1과 최댓값, 두 부호의 초기 상태를 2²³ 아래와 2³¹ 위로, 마지막 바이트, 패딩 첫·끝 바이트, 챌린지, 하위 비트, 임의. 두 부호의 경계를 한 바이트 옮긴 것. 틀린 길이 |
| `decode_h-bad`, `decode_hb_z1-bad` | 부호를 모든 길이로 자른 것, 늘린 것, 초기 상태 4바이트를 각각 256가지로 |
| `vk_from_bytes-bad`, `api_verify-bad-vk`, `verify_internal-bad-vk` | 계수를 최댓값 +1, 모두 1, 임의 초과로. 틀린 길이. 서명 키를 준 것 |
| `sk_from_expanded-bad`, `unpack_sk-bad`, `api_sign_*-bad-sk` | 15가지: s0·s1 범위 밖, 범위 안의 다른 값, vk의 시드·계수·범위, 다른 키의 vk, K 변경, 길이, 임의 |
| `*-ctx` | 문맥 0, 1, 254, 255, 256, 257, 511, 512, 1,000바이트. 길이를 256으로 나눈 나머지로 처리하면 통과하는 서명도 넣었다 |
| `*-rng` | RNG가 0, 1, 31, 32, 33바이트만 주는 경우 |

깨진 서명은 세 모드 모두 하나도 검증을 통과하지 않는다. 문맥은 255바이트까지만 된다.

### T5 드문 경로

`T5/`는 바로 만들 수 있는 것, `T5S/`는 C로 찾아낸 것이다. 찾아낸 입력은 그대로 저장하므로 시험할 때 다시 찾지 않는다.

| 묶음 | 내용 |
|---|---|
| `api_sign_det-kat` | KAT 메시지 100개의 결정적 서명, `rnd = 0^32` (BUG-HAETAE-001) |
| `verify_internal-bitflip` | 서명의 임의 비트 600개, 메시지와 문맥의 비트 |
| `sign_internal-lengths` | 문맥과 메시지 길이 조합 (SHAKE256 블록 경계) |
| `sk_singular_value-ties` | 모든 계수가 같은 s처럼 동률이 많은 입력. 1.2.0의 동률 규칙으로는 값이 다른 사례가 55건 중 50건(모드 2), 55건 중 55건(모드 3, 5)이다 (BUG-HAETAE-003 d) |
| `sample_gauss83-cdt` (두 형) | CDT 166개 항목마다 바로 아래, 같은 값, 바로 위. 166곳 모두에서 출력이 바뀌는 것을 확인했다 |
| `sample_gauss_sigma76-threshold` | 48비트 거부값이 수락 문턱의 −2 ~ +1인 후보 |
| `keypair_internal-paths` | N̂이 경계 −1, 경계, +1인 후보가 나오는 시드. 첫 후보로 끝나는 시드, 논스가 256을 넘는 시드. 모드 5는 여유 ν만으로 거부되는 시드, 모드 3은 동률이 있어서 1.2.0 규칙이면 N̂이 달라지는 시드 |
| `sign_internal-paths` | 다시 시작한 이유별 서명: z 노름만, 2z−y 노름만, 크기 초과만, 크기 초과 뒤 다른 이유, 하이퍼볼 재표본, 논스 256 이상, 한 번에 성공 |
| `sign_internal-nonces` | s 바이트가 모두 FF인 서명 키. 논스를 다 쓰고 실패한다. s0만 FF인 키도 넣었다 (모드 2는 서명이 되고 3, 5는 실패) |
| `pack_sig-sizes` | 두 부호의 크기 바이트 255와 256, 전체 크기가 한 바이트 남음, 꽉 참, 한 바이트 넘침. 모드 3, 5는 hb(z1) 크기 하한 −1과 하한 |
| `decode_*-final-state`, `verify_internal-final-state` | 끝까지 복호되지만 끝 상태가 2²³이 아닌 부호, 기호 하나가 모자란 부호 |
| `verify_internal-norm` | 검증의 노름이 정확히 ⌊B₂²⌋−1, ⌊B₂²⌋, ⌊B₂²⌋+1인 서명. 서명 키로 만들었다. 결과는 통과, 통과, 거부 |
| `ACC` | 키 생성 → 서명 → 검증을 해시로 이어서 1,000회, 8줄기 |

**나올 수 없는 것 (빠뜨린 것이 아님):**

- 모드 5에서 N̂이 정확히 경계인 경우. N mod τ = 0이라 N̂은 항상 짝수이고 경계는 홀수다. 경계 −1과 +1이 가장 가까운 값이고 둘 다 넣었다.
- 부호 크기의 하한 검사 중 일부(`pack_sig`). 가장 짧은 부호가 하한보다 긴 경우다: 모드 2의 두 부호와 모드 3, 5의 h. 모드 3, 5의 hb(z1)은 하한 아래(−1)와 하한을 넣었다.
- 노름이 경계인 서명을 찾을 때, τ가 짝수면 `‖c·s‖²`가 짝수라 노름의 홀짝이 y로 정해진다. 그래서 y를 골라서 찾는다.

**드문 것:** 키 생성에서 N̂ 최솟값의 동률은 시드 6,400개 중 모드 3에서 14개, 모드 2와 5에서 0개였다. 그래서 모드 2와 5의 동률 규칙은 만든 입력(`sk_singular_value-ties`)으로만 시험한다.

## 5. 입력 생성과 형식

### 5.1 정규 형식 (`codec.rs`)

- 다항식: 계수 256개, i32 리틀 엔디언. 벡터는 이어 붙인다.
- 고정소수(fp96_76): u64 limb 둘, 리틀 엔디언.
- 가변 길이 바이트: u32 길이 + 바이트. 반환값: 1바이트.

### 5.2 고정 시드와 파일

- xoshiro256**, 시드는 라벨(예: `T2/5/fft`)의 FNV-1a 64비트. 암호용이 아니고 재현만 목적이다.
- `<시험>/<모드>/<묶음>.txt`. 32 KiB 이하면 입력과 출력을 모두 적고, 넘으면 출력 해시(8바이트)와 전체 입출력의 SHA-256을 적는다. `T5S`는 항상 모두 적는다.

### 5.3 입력 범위 (UB가 없는 범위)

아래에 없는 계수 인자는 `i32` 전체다.

| 함수 | 범위 | 바로 밖에서 UBSan |
|---|---|---|
| `poly_ntt` | \|x\| ≤ 2³¹−1−8q | 상수 입력으로는 보고 없음 (안전하게 잡은 값) |
| `poly_invntt_tomont` | \|x\| < 2²³ | `ntt.c:90` 덧셈 넘침 |
| `poly_highbits`, `poly_lowbits` | x ≤ 2³¹−1−128 | `decompose.c:34` |
| `poly_highbits_hint` | x ≤ 2³¹−1−α/2 | `decompose.c:52` |
| `poly_fromcrt`, `poly_fromcrt0` | x ≤ 2³¹−1−q | `poly.c:443` |
| `poly_decompose_vk` | x ≤ 2³¹−2 | `decompose.c:81` |
| `poly_csub_dq2alpha` | x ≥ −2³¹ + 2(q−1)/α | `polyvec.c:253-254` |
| `polyfix_round` | x ≤ 2³¹−1−4096 | `polyfix.c:47` |
| `encode_hb_z1`, `pack_sig`의 hb(z1) | x ≤ 2³¹−1−(기호 수−1)/2 | `encoding.c:642` |
| `pack_challenge_input` | [0, 2²³) | 모드 5에서 음수 왼쪽 시프트 `packing.c:580-598` |
| `fft`, `sk_singular_value` | \|x\| ≤ 64 | 상수 입력으로는 256부터 `fft.c` 넘침. 실제 값은 \|x\| ≤ 2 |
| `montgomery_reduce` | \|a\| ≤ 2⁶³−1−q·2³¹ | |
| `poly_cneg` | x > −2³¹ | |
| `poly_compose`, `polyfix_add` | \|x\| ≤ 2²², \|x\| ≤ 2³⁰ | |
| `mul64`, `sq64` | < 2⁶³ | UB는 아니다. 32비트 형이 자리올림을 잃는다 (BUG-HAETAE-006) |
| `smulh48` | \|a\| ≤ 2⁶² | |

`ub_probe.c`가 표의 앞 11줄을 세 모드, 두 형으로 확인한다. 범위 양끝에서는 보고가 0건이다.

## 6. 강도 측정

| 지표 | 목표 | 현재 |
|---|---|---|
| C 원본 커버리지 줄/분기 | 90% / 80% | 줄 98.8% (1,915/1,939), 분기 97.0% (516/532) (8절) |
| 변이 점수 (Rust) | 80% | 5단계 |
| 퍼징 시간 | 대상별 CPU 24시간 (v0.1 전 최소 1시간) | 5단계 |
| 차이 | 0건 | C 자체 0건 |

## 7. T6~T8

- **T6:** C는 8절의 ASan·UBSan. Rust는 5단계에 debug 빌드(넘침 검사)와 Miri로 같은 baseline을 돌린다.
- **T7:** `haetae-verify diff`가 T2와 같은 생성기로 새 입력을 만들어 두 대상을 비교한다. 5단계에 Rust와 C를 비교하고, cargo-fuzz 대상을 더한다.
- **T8 (5단계 검토 항목):** 벡터로 만들 수 없는 "블록을 하나 더 뽑는" 경로 세 곳(8절. `poly_uniform`은 홀수 바이트를 이월한다), 거부된 시도의 값 소거와 오류 경로(BUG-HAETAE-004), 공개로 보는 분기가 설계서 3.2절의 표와 같은지, 슬라이스 길이 검사, `Debug` 출력에 비밀이 없는지.

## 8. C 자체 검사 결과

WSL2, gcc 15.2, clang 21.1. 기록은 메인 체크아웃 `reference/build/verify-haetae/` (gitignore).

| 검사 | 설정 | 결과 |
|---|---|---|
| 컴파일러 | gcc −O0, gcc −O2, clang −O3. 각각 `c`와 `c32`, ACC 1,000회 | 여섯 번 모두 149,833건 통과, 차이 0 (`verify_internal-bad-vk` 90건은 뒤에 더해 T4만 다시 돌렸다) |
| 메모리·UB | clang −O1, ASan + UBSan, 첫 보고에서 중단. `c`와 `c32` | 두 번 모두 통과. **보고 0건** |
| 입력 범위 | `probe`: 범위 양끝과 바로 밖 | 양끝 0건. 바로 밖은 5.3절 표대로 |
| C에만 있는 API | `selfcheck`: `crypto_sign`, `crypto_sign_open`, 입출력 버퍼 겹침, RNG 실패, 문맥 256바이트 | 통과 |
| C 대 C 차등 | `diff --a c --b c32`, 새 입력 | 60초, 89,414건, 차이 0 |
| `cargo test` | T1, T3~T5, ACC 100회 | 7개 통과 |
| 재생성 | `gen.sh`를 두 번 | 바이트까지 같음 |
| 실행기 자체 | baseline 사본의 출력 하나, 파일 하나, KAT 한 글자를 바꿈 | 모두 실패로 잡음 |
| 기능 조합 | `--no-default-features` / `--features rust-impl` | 빌드됨 / 메시지와 함께 멈춤 (의도대로) |

커버리지 (gcc −O0, 세 모드와 두 형을 합침): **줄 98.8% (1,915/1,939), 분기 97.0% (516/532)**

| 파일 | 줄 | 분기 |
|---|---|---|
| `sampler.c`, `fixpoint.c/h`, `polyfix.c`, `polyvec.c`, `polymat.c`, `fft.c`, `ntt.c`, `reduce.c`, `decompose.c`, `rans_byte.h`, `symmetric-shake.c`, `ct.h` | 100% | 100% |
| `packing.c` | 257/257 | 79/80 |
| `sign.c` | 243/243 | 55/56 |
| `encoding.c` | 78/80 | 44/46 |
| `poly.c` | 141/149 | 43/48 |
| `fips202.c` | 344/358 | 32/38 |
| `secure_clear.h` | 4/4 | 1/2 |

실행되지 않은 곳:

| 위치 | 이유 |
|---|---|
| `poly.c` 204-211, 244-246, 341 | 균등 표본, η 표본, 챌린지가 블록을 하나 더 뽑는 경로. 챌린지는 모드 3에서 약 2^−35, 모드 2에서 약 2^−112(원본 주석)이고 나머지는 더 드물어서 입력을 찾을 수 없다. **5단계에 코드로 검토한다** (7절 T8). 안쪽 `rej_uniform`, `rej_eta`는 직접 시험한다 |
| `encoding.c` 600, 693 | "invalid symbol". 빈도 표가 1,024칸을 모두 채워서 나올 수 없다 |
| `packing.c` 221의 분기 하나 | h 부호의 크기 하한 (4절 T5) |
| `fips202.c` 733-762와 분기 둘 | SHA3-256, SHA3-512. HAETAE가 쓰지 않는다 |
| `sign.c` 469, `secure_clear.h` 35의 분기 하나씩 | `crypto_sign`이 버퍼가 겹치지 않은 채 실패하는 경우, 길이 0 소거. Rust에 해당하는 코드가 없다 |

### 8.1 정수 변환 (정의된 동작)

값이 바뀌는 변환과 부호 없는 넘침을 따로 기록했다. 버그가 아니다. 다만 Rust debug 빌드는 같은 자리에서 panic할 수 있으므로 `wrapping_*`이나 명시적 `as`로 옮긴다.

| 위치 | 내용 |
|---|---|
| `reduce.c:24` | Montgomery 축약의 i64 → i32 자름 |
| `polyvec.c:320, 383` | 음수 계수를 u64로 바꿔 제곱 |
| `sign.c:312, 326, 327` | 노름 비교를 빌림 비트로 |
| `sampler.c:118` | η 표본의 mod 3 계산 |
| `sampler.c:328-339, 362-364, 463, 511-512` | CDT 비교, 문턱 비교, 부호 마스크 |
| `polyvec.c:560, 565`, `poly.c:267-366` | 키 거부와 챌린지의 마스크 |
| `polyfix.c:215, 220` | 노름의 합이 2⁶⁴를 넘음 (전체 범위 입력에서만) |
| `polyfix.c:255, 256, 261` | 논스를 u16으로 자름 (65,535 다음은 0) |
| `fixpoint.c`, `fixpoint.h` | 부호 처리와 limb 시프트 |
| `decompose.c:30`, `encoding.c:540, 696` | 부호 있는 값과 없는 값의 변환 |
| `packing.c`, `poly.c:363, 385`, `polyfix.c:294`, `symmetric-shake.c:13, 25` | 바이트로 자름 |

## 9. Rust 구현 연결 방법

1. 구현 창이 `crates/haetae-sig`에 `hazmat` 기능을 만들고 함수 이름 대응을 `docs/haetae/`에 적는다.
2. 검증 창이 `verify/haetae-tests/src/target_rust.rs`를 쓰고, `Cargo.toml`에 의존성을 더하고, `lib.rs`의 `compile_error!`를 지운다. 지금 `--features rust-impl`은 "crates/haetae-sig와 hazmat이 필요하다"는 메시지로 빌드가 멈춘다.
3. 대응 규칙:
   - Rust의 `Err`는 반환값 1로 옮긴다.
   - `api_generate` = `SigningKey::generate`(입력 바이트를 돌려주는 RNG) → `to_expanded_bytes`, `to_seed`
   - `api_sign_rng` = `from_expanded_bytes` → `try_sign_with_context_rng`. `api_sign_det` = `from_expanded_bytes` → `sign_with_context`
   - `api_verify` = `VerifyingKey::try_from` → `Signature::try_from` → `verify_with_context`
   - `hazmat`에 없는 선택 함수는 `Unsupported`로 답하고, 실행기가 SKIP으로 센다.
4. C 없이도 돈다: `--no-default-features --features rust-impl`. 올바른 키와 서명을 Rust가 만들고, 입력 전체의 SHA-256이 baseline과 다르면 실패한다.
5. 이 파일들은 검증 창이 관리한다. 구현 창은 읽기만 한다 (ADR-0006).

## 10. 구현 창과 메인 창에 전할 것

### 10.1 `hazmat` 노출 목록 (확정, ADR-0023 D-4)

이름은 Rust식으로 바꿔도 된다. 입력과 출력의 뜻은 부록 A와 같아야 한다.

| 번호 | 함수 | 필수 |
|---|---|---|
| H-1 진입점 | `keypair_internal`, `sign_internal`(서명 키 바이트를 검사 없이 받음, D-2), `sign_mu`, `verify_internal` | 예 |
| H-2 해시 | `mu`, `seed_ybb` | 예 |
| H-3 거부 판정 (D-3) | `hyperball_accept`, `sign_accept` | 예 |
| H-4 다항식 | `poly_freeze`, `poly_freeze2q`, `poly_reduce2q`, `poly_ntt`, `poly_invntt_tomont`, `poly_highbits`, `poly_lowbits`, `poly_highbits_hint`, `poly_decompose_vk`, `poly_fromcrt0`, `poly_fromcrt`, `poly_uniform`, `poly_uniform_eta`, `poly_challenge`, `pack_challenge_input`, `polyfix_round` | 예 |
| H-5 고정소수 | `fixpoint_mul`, `fixpoint_square`, `fixpoint_square_rnd`, `fixpoint_newton_invsqrt_scaled`, `fixpoint_mul_rnd13`, `smulh48`, `mul64`, `sq64` | 예 |
| H-6 표본 | `sample_gauss83`, `approx_exp`, `sample_gauss_sigma76`, `sample_gauss_n`, `sample_hyperball` | 예 |
| H-7 키 거부 | `fft`, `sk_singular_value` | 예 |
| H-8 부호화 | `encode_h`, `encode_hb_z1`, `decode_h`, `decode_hb_z1`, `pack/unpack_vk`, `pack/unpack_sk`, `pack/unpack_sig` | 예 |
| H-9 32비트 형 | `sample_gauss83_limb32`, `smulh48_split32`, `mul64_split32`, `sq64_split32`. 64비트 대상에서도 부를 수 있어야 한다 | 예 |
| H-10 상수 | `constants`: 정수 상수 27개 (경계, 크기, 반지름, Newton 시작값) | 예 |
| H-11 안쪽 함수 | `montgomery_reduce`, `poly_caddq`, `poly_pointwise_montgomery`, `poly_lsb`, `poly_compose`, `poly_cadd_dq2alpha`, `poly_csub_dq2alpha`, `poly_cneg`, `rej_uniform`, `rej_eta`, `fixpoint_mul_high`, `sample_gauss`, `polyfix_add`, `polyfix_sqnorm2` | 아니오 |
| H-12 해시 원형 | `shake128`, `shake256`, `stream128`, `stream256` | 아니오 |

공개 API(`generate`, `from_expanded_bytes`, `try_from`, 서명, 검증)는 `hazmat` 없이 시험한다.

### 10.2 4단계에 전할 것

- **vk 대조는 가능하다 (설계서 2.2절 3번의 열린 질문).** C 키 생성이 남기는 s1과 vk의 seedA만으로 vk를 다시 계산할 수 있다. KAT 키 300개가 모두 통과한다. 모드 2와 3은 `a + A₀s₀ + s₁ ≡ 2b₁ (mod q)`이고 값은 [0, q−1]의 짝수다. 모드 5는 키 생성과 같은 식이다.
- **대조로 잡지 못하는 것:** 서명 키의 K(32바이트)가 바뀐 경우. K는 vk와 관계가 없어서 검사할 방법이 없다. rustdoc에 적기를 권한다.
- 모드 5의 챌린지는 1의 개수가 τ보다 적을 수 있다. 개수를 단언하는 코드를 넣으면 안 된다.
- C의 32비트 쪼갬 곱셈을 그대로 옮기면 2⁶³ 이상에서 자리올림을 잃는다 (BUG-HAETAE-006).

### 10.3 원본 버그 후보

| 후보 | 분류 | 처리 |
|---|---|---|
| `mul64`, `sq64`의 32비트 형 자리올림 | 원본 결함, 영향 없음 | BUG-HAETAE-006 |
| 5.3절의 넘침 | UB이지만 실제 서명에서는 나오지 않는 입력 | 기록만. 기대 결과로 쓰지 않음 |
| `pack_sig`의 크기 하한 검사 일부에 닿지 않음 | 버그 아님 (여분의 검사) | 기록만 |

### 10.4 결정

ADR-0023 (D-1~D-4, Jeff 2026-12-26).

## 부록 A. 함수 목록

`haetae-verify catalog`의 출력이다. "2 (common)"은 모드와 무관해서 모드 2에만 있는 함수다.

| Function | C file | Hazmat | Modes | Output | T2 |
|---|---|---|---|---|---|
| `constants` | params.h, sign.c, fixpoint.c | required | all | 27 x i64 (bounds, sizes) | 1 |
| `shake128` | fips202.c | optional | 2 (common) | bytes | 1000 |
| `shake256` | fips202.c | optional | 2 (common) | bytes | 1000 |
| `stream128` | symmetric-shake.c | optional | 2 (common) | 2 blocks | 1000 |
| `stream256` | symmetric-shake.c | optional | 2 (common) | 2 blocks | 1000 |
| `mu` | sign.c | required | all | 64 B | 1000 |
| `seed_ybb` | sign.c | required | 2 (common) | 64 B | 1000 |
| `montgomery_reduce` | reduce.c | optional | 2 (common) | i32 x 64 | 1000 |
| `poly_caddq` | reduce.c | optional | 2 (common) | poly | 1000 |
| `poly_freeze` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_freeze2q` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_reduce2q` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_ntt` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_invntt_tomont` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_pointwise_montgomery` | poly.c | optional | 2 (common) | poly | 1000 |
| `poly_highbits` | decompose.c | required | 2 (common) | poly | 1000 |
| `poly_lowbits` | decompose.c | required | 2 (common) | poly | 1000 |
| `poly_highbits_hint` | decompose.c | required | all | poly | 1000 |
| `poly_lsb` | poly.c | optional | 2 (common) | poly | 1000 |
| `poly_fromcrt0` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_fromcrt` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_decompose_vk` | decompose.c | required | 2 (common) | 2 polys (high, low) | 1000 |
| `poly_compose` | poly.c | optional | 2 (common) | poly | 1000 |
| `poly_cadd_dq2alpha` | polyvec.c | optional | all | poly | 1000 |
| `poly_csub_dq2alpha` | polyvec.c | optional | all | poly | 1000 |
| `poly_cneg` | polyvec.c | optional | 2 (common) | poly | 1000 |
| `poly_uniform` | poly.c | required | 2 (common) | poly | 1000 |
| `poly_uniform_eta` | poly.c | required | 2 (common) | poly | 1000 |
| `rej_uniform` | sampler.c | optional | 2 (common) | u32 count, i32 x count | 1000 |
| `rej_eta` | sampler.c | optional | 2 (common) | u32 count, i32 x count | 1000 |
| `poly_challenge` | poly.c | required | all | poly | 1000 |
| `pack_challenge_input` | packing.c | required | all | packed w1, LSB | 1000 |
| `fixpoint_mul` | fixpoint.c | required | 2 (common) | fp x 16 | 1000 |
| `fixpoint_square` | fixpoint.c | required | 2 (common) | fp x 16 | 1000 |
| `fixpoint_square_rnd` | fixpoint.c | required | 2 (common) | fp x 16 | 1000 |
| `fixpoint_newton_invsqrt_scaled` | fixpoint.c | required | all | fp x 16 | 1000 |
| `fixpoint_mul_high` | fixpoint.c | optional | 2 (common) | fp x 16 | 1000 |
| `fixpoint_mul_rnd13` | fixpoint.c | required | 2 (common) | i32 x 16 | 1000 |
| `smulh48` | fixpoint.h | required | 2 (common) | i64 x 64 | 1000 |
| `mul64` | fixpoint.h | required | 2 (common) | 2 x u64 (low, high) x 64 | 1000 |
| `sq64` | fixpoint.h | required | 2 (common) | 2 x u64 (low, high) x 64 | 1000 |
| `smulh48_split32` | fixpoint.h | required | 2 (common) | i64 x 64 | 1000 |
| `mul64_split32` | fixpoint.h | required | 2 (common) | 2 x u64 (low, high) x 64 | 1000 |
| `sq64_split32` | fixpoint.h | required | 2 (common) | 2 x u64 (low, high) x 64 | 1000 |
| `sample_gauss83_limb32` | sampler.c | required | 2 (common) | u8 x 64 | 1000 |
| `sample_gauss83` | sampler.c | required | 2 (common) | u8 x 64 | 1000 |
| `approx_exp` | sampler.c | required | 2 (common) | u64 x 64 | 1000 |
| `sample_gauss_sigma76` | sampler.c | required | 2 (common) | (u8 accepted, fp value, fp square) x 16 | 1000 |
| `sample_gauss` | sampler.c | optional | 2 (common) | u32 count, samples, fp sum | 1000 |
| `sample_gauss_n` | sampler.c | required | 2 (common) | fp x 256, signs 32 B, fp sum | 1000 |
| `sample_hyperball` | polyfix.c | required | all | y1, y2 (i32), u8 b, u16 next nonce | 500 |
| `polyfix_round` | polyfix.c | required | 2 (common) | poly | 1000 |
| `polyfix_add` | polyfix.c | optional | 2 (common) | poly | 1000 |
| `polyfix_sqnorm2` | polyfix.c | optional | all | u64 | 1000 |
| `hyperball_accept` | polyfix.c | required | all | u8 (1 = kept) | 1000 |
| `sign_accept` | sign.c | required | all | u8 (1 = passes both norm tests) | 100 |
| `fft` | fft.c | required | 2 (common) | (re, im) i32 x 256 | 1000 |
| `sk_singular_value` | polyvec.c | required | all | i64 | 1000 |
| `encode_h` | encoding.c | required | all | ret, bytes | 1000 |
| `encode_hb_z1` | encoding.c | required | all | ret, bytes | 1000 |
| `decode_h` | encoding.c | required | all | ret, h | 1000 |
| `decode_hb_z1` | encoding.c | required | all | ret, hb(z1) | 1000 |
| `pack_vk` | packing.c | required | all | vk | 1000 |
| `unpack_vk` | packing.c | required | all | ret, A1 (K x L polys, NTT form) | 200 |
| `pack_sk` | packing.c | required | all | sk | 1000 |
| `unpack_sk` | packing.c | required | all | s0, s1, key | 200 |
| `pack_sig` | packing.c | required | all | ret, sig | 1000 |
| `unpack_sig` | packing.c | required | all | ret, c, low z1, high z1, h | 1000 |
| `keypair_internal` | sign.c | required | all | vk, sk | 500 |
| `sign_internal` | sign.c | required | all | ret, sig | 500 |
| `sign_mu` | sign.c | required | all | ret, sig | 200 |
| `verify_internal` | sign.c | required | all | ret | 500 |
| `vk_from_bytes` | composite | required | all | ret, vk | 200 |
| `sk_from_expanded` | composite | required | all | ret, vk | 200 |
| `api_generate` | sign.c | required | all | ret, vk, sk, seed, u32 bytes drawn | 100 |
| `api_sign_rng` | sign.c + composite | required | all | ret, sig, u32 bytes drawn | 100 |
| `api_sign_det` | sign.c + composite | required | all | ret, sig | 100 |
| `api_verify` | sign.c + composite | required | all | ret | 200 |

## 산출물

- [x] 이 설계서, `3-test-requirements.md`, ADR-0023, BUG-HAETAE-006
- [x] `verify/haetae-ref/`, `verify/haetae-tests/`, `verify/scripts/haetae-c-check.sh`
- [x] `baseline/haetae/` (KAT, T2~T5, T5S, ACC, `SHA256SUMS`, `gen.sh`)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 시험의 입력, 생성, 기대 결과 출처, 판정이 정해짐 | 예 | 4절 |
| 기대 결과를 C로 만들고 잠금 | 예 | `baseline/haetae/SHA256SUMS` |
| 여러 컴파일러와 새니타이저에서 같은 결과 | 예 | 8절 |
| `hazmat` 목록 확정 | 예 | 10.1절 |
| 결정 기록 | 예 | ADR-0023 |
| Rust 연결 | 아니오 | 구현 전. 9절 |
