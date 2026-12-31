# kpqc-calc CLI: Hands-on Guide

- 작성: 2026-12-10 (계산기 창, CLI 1차). 셸 중립으로 고침 (같은 날, Jeff 승인)
- 대상: `kpqc-calc` (`apps/kpqc-cli`). **시험·학습용이며, 독립 감사나 KCMVP 검증을 받지 않았다.**
- 예제는 cmd, PowerShell, bash에서 그대로 돈다. 저장소 루트(worktree 루트)에서 실행한다.

> **Windows 참고:** PowerShell은 따옴표 없는 `@`를 특별하게 다룬다. 그래서 `"@파일"` 인자는 항상 큰따옴표로 감싼다. cmd와 bash는 상관없다. 경로는 `/`로 적었다. Windows도 이 형태를 받는다.

## 0. 빌드 (설치하지 않음)

`apps/`가 있는 체크아웃의 루트에서 실행한다. `main`에 합치기 전에는 `calc` 브랜치 체크아웃이다. `main` 체크아웃에서는 `package ID specification kpqc-cli did not match any packages` 오류가 난다.

```sh
cargo build --release -p kpqc-cli
```

실행 파일은 `target/release/kpqc-calc`(Windows는 `kpqc-calc.exe`)다. 아무 데도 설치하지 않는다. 지금 연 창에서만 `PATH` 앞에 이 폴더를 넣는다. 창을 닫으면 원래대로 돌아간다.

| 셸 | 명령 |
|---|---|
| cmd | `set PATH=%CD%\target\release;%PATH%` |
| PowerShell | `$env:PATH = "$PWD\target\release;$env:PATH"` |
| bash | `export PATH="$PWD/target/release:$PATH"` |

이후 예제는 모두 `kpqc-calc ...`로 적었다. 코드를 바꾼 뒤에는 `cargo build`만 다시 하면 된다.

- 전역으로 쓰고 싶으면 `cargo install --path apps/kpqc-cli`로 설치한다. 실행 파일 하나가 현재 사용자의 `%USERPROFILE%\.cargo\bin`에 복사되고, 다른 프로젝트에는 영향이 없다. 지울 때는 `cargo uninstall kpqc-cli`.

## 1. 목록 보기

```sh
kpqc-calc list
```

KEM 이름 30개와 크기(바이트)가 나오고, 그 아래에 서명 이름 9개가 따로 된 표로 나온다. `sk`는 계산기의 seed 형식(KEM 64 B, HAETAE 32 B)이고, `sk(exp)`는 C·KAT의 확장 형식이다. AIMer는 seed 형식이 없고 `sk` 하나가 C·KAT 형식이다. `kpqc-calc list --json`은 같은 내용을 JSON으로 낸다.

## 2. 단일 KEM 왕복 (SMAUG-T)

```sh
kpqc-calc kem keygen --alg smaug-t-3 --sk-out key.bin --pk-out key.pub
kpqc-calc kem encap  --alg smaug-t-3 --pk "@key.pub" --ct-out ct.bin
kpqc-calc kem decap  --alg smaug-t-3 --sk "@key.bin" --ct "@ct.bin"
```

- encap이 출력한 `ss`와 decap이 출력한 `ss`가 같으면 성공이다.
- `"@파일"`은 바이너리 파일 또는 PEM 비슷한 텍스트 파일을 읽는다.
- 비밀키를 출력하거나 파일로 쓰면 평문이라는 안내(`note:`)가 stderr로 나온다.
- 키를 화면에 바로 보려면 `--sk-out`, `--pk-out`을 빼면 된다. `--format base64`나 `--format pem`으로 바꿀 수 있다.
- 다른 KEM은 `--alg`의 이름만 바꾸면 된다 (예: `ntru-plus-768`).
- **NTRU+는 명시적 거부다.** 바뀐 암호문을 decap하면 `decapsulation failed` 오류와 종료 코드 2가 나온다. SMAUG-T와 ML-KEM은 오류 대신 다른 `ss`를 낸다 (묵시적 거부).
- `--expanded`는 C·KAT 형식 비밀키도 함께 보여 준다 (SMAUG-T, NTRU+, HAETAE만 지원).

## 3. 하이브리드 KEM 왕복 (P-256 + PQC + KDF)

```sh
kpqc-calc hybrid keygen --kem smaug-t-3 --kdf hkdf-sha256 --sk-out hkey.bin --pk-out hkey.pub
kpqc-calc hybrid encap  --kem smaug-t-3 --kdf hkdf-sha256 --pk "@hkey.pub" --ct-out hct.bin
kpqc-calc hybrid decap  --kem smaug-t-3 --kdf hkdf-sha256 --sk "@hkey.bin" --ct "@hct.bin"
```

- `--kdf`는 `hkdf-sha256`(기본)과 `sp800-56c-onestep-sha256` 중에서 고른다. `--kem`은 단일 KEM 10개 중 하나다.
- `hybrid`는 이름을 조립하는 편의 명령이다. 같은 일을 `kpqc-calc kem ... --alg p256+smaug-t-3/hkdf-sha256`로도 한다.
- 결합 공식과 형식은 `docs/calc/1-plan.md` 4.1절과 `apps/README.md`에 있다.
- 다른 KDF나 다른 KEM 이름으로 decap하면 오류가 나거나 다른 키가 나온다. 직접 확인해 볼 만하다.

## 4. 시험 벡터

`apps/kpqc-cli/testdata/`에 벡터 10개가 있다. 폴더마다 `alg.txt`, `seed.txt`, `pk.pem`, `sk.pem`, `ct.pem`, `ss.txt`, `SOURCE.txt`가 있다.

| 폴더 | 알고리즘 | 출처 | 기대 `ss` (앞 16자리) |
|---|---|---|---|
| `smaug-t-1-kat0` | `smaug-t-1` | 공식 KAT mode1, count 0. sk는 확장 형식 | `af20409a38e455b9…` |
| `smaug-t-3-kat0` | `smaug-t-3` | 공식 KAT mode3, count 0. sk는 확장 형식 | `a7522d3a29ea252b…` |
| `ntru-plus-768-kat0` | `ntru-plus-768` | 공식 KAT NTRU+768, count 0. sk는 확장 형식 | `d7dcaf23d56c5375…` |
| `hybrid-p256-smaug-t-3-hkdf` | `p256+smaug-t-3/hkdf-sha256` | 계산기 잠금 벡터. sk는 seed 형식 | `4a68aa02f4f0d1ae…` |
| `hybrid-p256-ml-kem-768-onestep` | `p256+ml-kem-768/sp800-56c-onestep-sha256` | 계산기 잠금 벡터. sk는 seed 형식 | `3279dd11777f80db…` |
| `hybrid-p256-ntru-plus-768-hkdf` | `p256+ntru-plus-768/hkdf-sha256` | 계산기 잠금 벡터. sk는 seed 형식 | `06ea070f0a74a914…` |
| `haetae-3-kat0` | `haetae-3` | 공식 KAT `count = 0`. sk는 확장 형식 | (서명) |
| `haetae-2-cli` | `haetae-2` | 이 CLI로 만든 결정적 서명. sk는 seed 형식 | (서명) |
| `aimer-128f-kat0` | `aimer-128f` | 공식 KAT `count = 0`. sk는 `pt\|iv\|ct` | (서명) |
| `aimer-192s-cli` | `aimer-192s` | 이 CLI로 만든 결정적 서명, 문맥 있음. sk는 `pt\|iv\|ct` | (서명) |

- 서명 폴더에는 `ct.pem`, `ss.txt` 대신 `msg.txt`, `ctx.txt`(둘 다 hex), `sig.pem`이 있다. HAETAE의 공식 KAT는 문맥(context)을 쓰지만 `.rsp`에 적지 않는다. `ctx.txt`는 KAT의 DRBG에서 계산한 값이다. AIMer의 공식 KAT는 문맥이 없어서 `ctx.txt`가 비어 있다.

- 하이브리드 벡터는 다른 구현으로 교차 확인하지 않았다. 계산기 안에서 결합 공식을 따로 계산해 맞춰 본 것이다 (`apps/calc-core/tests/hybrid_vectors.rs`). 20개 이름 전체는 `apps/calc-core/tests/vectors/hybrid-kem.txt`에 있다.

### 4.1 하나씩 확인

디캡슐화한다. 출력 `ss`가 폴더의 `ss.txt`와 같아야 한다.

```sh
kpqc-calc kem decap --alg smaug-t-1 --sk "@apps/kpqc-cli/testdata/smaug-t-1-kat0/sk.pem" --ct "@apps/kpqc-cli/testdata/smaug-t-1-kat0/ct.pem"
kpqc-calc kem decap --alg smaug-t-3 --sk "@apps/kpqc-cli/testdata/smaug-t-3-kat0/sk.pem" --ct "@apps/kpqc-cli/testdata/smaug-t-3-kat0/ct.pem"
kpqc-calc kem decap --alg p256+smaug-t-3/hkdf-sha256 --sk "@apps/kpqc-cli/testdata/hybrid-p256-smaug-t-3-hkdf/sk.pem" --ct "@apps/kpqc-cli/testdata/hybrid-p256-smaug-t-3-hkdf/ct.pem"
kpqc-calc kem decap --alg p256+ml-kem-768/sp800-56c-onestep-sha256 --sk "@apps/kpqc-cli/testdata/hybrid-p256-ml-kem-768-onestep/sk.pem" --ct "@apps/kpqc-cli/testdata/hybrid-p256-ml-kem-768-onestep/ct.pem"
```

시드로 KAT 키를 재현한다. 출력의 `PUBLIC KEY` 블록이 `pk.pem`과 같아야 한다 (앞의 `SECRET KEY` 블록은 seed 형식이라 `sk.pem`의 확장 형식과 다르다).

```sh
kpqc-calc --format pem kem keygen --alg smaug-t-1 --seed 061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1
```

- `--seed`는 48바이트 NIST CTR_DRBG seed다 (`.rsp`의 `seed`와 같다). 명령마다 DRBG를 새로 시작한다.
- 그래서 `keygen --seed` 다음에 `encap --seed`를 따로 실행해도 KAT의 `ct`는 나오지 않는다. KAT은 keygen과 encap이 DRBG 하나를 이어 쓰기 때문이다. KAT 전체 재현은 5절의 `kat` 명령으로 한다.

### 4.2 한꺼번에 확인

```sh
powershell -ExecutionPolicy Bypass -File apps/kpqc-cli/testdata/check.ps1 -Kpqc kpqc-calc
```

- 이 스크립트는 PowerShell용이지만, 위 명령은 cmd와 PowerShell 어디서든 실행된다.
- 벡터마다 세 가지를 확인하고, 끝에 `all vectors passed`가 나오면 된다.
  - `decap(sk, ct) == ss` (서명은 `sig`가 검증되는지)
  - `keygen --seed`가 같은 `pk`를 만드는지
  - 벡터의 `pk`로 encap이 되는지 (서명은 벡터의 `sk`로 새로 서명한 것이 검증되는지)

## 5. 공식 KAT 전체 재현

```sh
kpqc-calc kat --alg smaug-t-1     --rsp baseline/smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp
kpqc-calc kat --alg smaug-t-3     --rsp baseline/smaug-t/kat/PQCkemKAT_smaugt_mode3.rsp
kpqc-calc kat --alg smaug-t-5     --rsp baseline/smaug-t/kat/PQCkemKAT_smaugt_mode5.rsp
kpqc-calc kat --alg smaug-t-timer --rsp baseline/smaug-t/kat/PQCkemKAT_smaugt_modet.rsp
kpqc-calc kat --alg ntru-plus-768  --rsp baseline/ntru-plus/kat/NTRU+768/PQCkemKAT_2336.rsp
kpqc-calc kat --alg ntru-plus-864  --rsp baseline/ntru-plus/kat/NTRU+864/PQCkemKAT_2624.rsp
kpqc-calc kat --alg ntru-plus-1152 --rsp baseline/ntru-plus/kat/NTRU+1152/PQCkemKAT_3488.rsp
kpqc-calc kat --alg haetae-2 --rsp baseline/haetae/kat/PQCsignKAT_haetae_mode2.rsp
kpqc-calc kat --alg haetae-3 --rsp baseline/haetae/kat/PQCsignKAT_haetae_mode3.rsp
kpqc-calc kat --alg haetae-5 --rsp baseline/haetae/kat/PQCsignKAT_haetae_mode5.rsp
kpqc-calc kat --alg aimer-128f --rsp baseline/aimer/kat/aimer-128f.txt
kpqc-calc kat --alg aimer-128s --rsp baseline/aimer/kat/aimer-128s.txt
kpqc-calc kat --alg aimer-192f --rsp baseline/aimer/kat/aimer-192f.txt
kpqc-calc kat --alg aimer-192s --rsp baseline/aimer/kat/aimer-192s.txt
kpqc-calc kat --alg aimer-256f --rsp baseline/aimer/kat/aimer-256f.txt
kpqc-calc kat --alg aimer-256s --rsp baseline/aimer/kat/aimer-256s.txt
```

- **AIMer 파일 형식:** 저장소의 `aimer-<세트>.txt`는 공식 `.rsp`를 줄인 것이다. 한 줄이 `count drawn sig-sha256 pk sk`이고, seed와 메시지는 같은 폴더의 `PQCsignKAT.req`에서 읽는다. 서명은 SHA-256으로 비교하고, 계산한 서명이 파일의 `pk`로 검증되는지도 본다. `drawn`(생성기가 뽑은 난수)은 쓰지 않는다. 계산기가 직접 뽑고, 그 값이 다르면 `sk`나 서명이 달라진다. AIMer 제출물의 공식 `.rsp`(예: `PQCsignKAT_48.rsp`)도 `--rsp`로 그대로 읽는다. 이때는 서명을 바이트로 비교한다.

- 기대 결과는 모드마다 `100/100 records passed`다.
- `--count 5`로 앞 몇 건만 볼 수 있고, `--json`으로 결과를 JSON으로 낸다.
- 레코드마다 확인하는 것: `pk`, 확장 형식 `sk`, `ct`, `ss`, 그리고 파일의 `sk`·`ct`로 디캡슐화한 결과. 서명은 `pk`, 확장 형식 `sk`, `sig`, 그리고 파일의 `sig`가 검증되는지.

## 6. 스크립트용 출력

```sh
kpqc-calc --json kem encap --alg smaug-t-3 --pk "@key.pub"
```

- 결과를 한 줄짜리 JSON 객체로 낸다. 바이트열은 `--format`(hex, base64, pem)을 따른다.
- 읽는 쪽은 셸마다 다르다. PowerShell은 `ConvertFrom-Json`, bash는 `jq`를 쓴다. cmd에는 JSON 도구가 없다.

## 7. 오류 확인

```sh
kpqc-calc kem encap --alg smaug-t-3 --pk abcd
kpqc-calc kem keygen --alg smaug-t-2
kpqc-calc hybrid encap --kem smaug-t-3 --kdf md5 --pk "@hkey.pub"
```

- 첫 줄은 길이 오류(`expected 1088 bytes, got 2`), 나머지 둘은 알 수 없는 이름이다.
- 오류는 stderr로 나오고 종료 코드는 2다. `kat`이 불일치하거나 `sig verify`의 결과가 `not valid`이면 종료 코드는 1이다.

## 8. 라이브러리로 써 보기 (새 프로젝트)

CLI가 아니라 라이브러리 사용자 입장에서 시험하는 방법이다. 새 프로젝트는 **저장소 밖**의 빈 폴더에 만든다. 저장소 안에 만들면 워크스페이스에 섞인다.

### 8.1 smaug-t (crates.io 0.1.0)

공개된 크레이트를 외부 사용자처럼 쓴다.

```sh
cargo init smaug-try
cd smaug-try
cargo add smaug-t
cargo add getrandom --features sys_rng
```

`src/main.rs`:

```rust
use getrandom::{SysRng, rand_core::UnwrapErr};
use smaug_t::{Decapsulate, Encapsulate, Kem, SmaugT3};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    // smaug-t 0.1 has no `getrandom` feature, so we pass the OS RNG ourselves.
    let mut rng = UnwrapErr(SysRng);

    // Receiver: key pair
    let (dk, ek) = SmaugT3::generate_keypair_from_rng(&mut rng);
    println!("pk  {} bytes", ek.to_bytes().len());

    // Sender: encapsulate
    let (ct, k_send) = ek.encapsulate_with_rng(&mut rng);
    println!("ct  {} bytes", ct.len());

    // Receiver: decapsulate
    let k_recv = dk.decapsulate(&ct);
    println!("ss  {}", hex(&k_send));
    println!("match: {}", k_send == k_recv);
}
```

```sh
cargo run
```

기대 출력은 `pk  1088 bytes`, `ct  992 bytes`, `match: true`다. `ss`는 실행할 때마다 다르다.

- `getrandom`을 따로 추가해야 하는 것이 API-feedback F-2의 불편이었다. `smaug-t` 0.2부터는 `cargo add smaug-t --features getrandom`으로 받으면 `SmaugT3::generate_keypair()`, `ek.encapsulate()`로 줄어든다. 위 예제는 0.2에서도 그대로 돈다.

### 8.2 calc-core (이름 기반 API, 하이브리드)

`calc-core`는 crates.io에 없다 (`publish = false`). 저장소 경로로 추가한다. 경로는 `apps/`가 있는 체크아웃이어야 한다. `main`에 합치기 전에는 `calc` 브랜치 체크아웃이다.

```sh
cargo init calc-try
cd calc-try
cargo add calc-core --path <kpqc-rs 체크아웃>/apps/calc-core
```

`src/main.rs`:

```rust
use calc_core::{OsRng, kem_by_name, kem_names};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), calc_core::Error> {
    println!("{} names, e.g. {}", kem_names().len(), kem_names()[10]);

    // Single and hybrid KEMs share one interface; only the name differs.
    for name in ["smaug-t-3", "ml-kem-768", "p256+smaug-t-3/hkdf-sha256"] {
        let kem = kem_by_name(name)?;
        let (sk, pk) = kem.keygen(&mut OsRng)?;
        let (ct, k1) = kem.encap(&pk, &mut OsRng)?;
        let k2 = kem.decap(&sk, &ct)?;
        println!("{name}: pk {} B, ct {} B, ss {}, match {}", pk.len(), ct.len(), &hex(&k1)[..16], k1 == k2);
    }
    Ok(())
}
```

```sh
cargo run
```

기대 출력: `30 names`, 그리고 세 이름 모두 `match true`. 크기는 smaug-t-3 `pk 1088 B, ct 992 B`, ml-kem-768 `pk 1184 B, ct 1088 B`, 하이브리드 `pk 1153 B, ct 1057 B`다.

- 단일 KEM과 하이브리드 KEM을 이름만 바꿔 같은 코드로 쓰는 것이 통일 API 계층(기획서 5.1절)의 목적이다.
- 이 API는 아직 바뀔 수 있다. 별도 크레이트(가칭 `kpqc-hybrid`)로 떼어 낼 때 정한다.

## 9. 서명 (HAETAE, AIMer)

```sh
kpqc-calc sig keygen --alg haetae-3 --sk-out sigkey.bin --pk-out sigkey.pub
kpqc-calc sig sign   --alg haetae-3 --sk "@sigkey.bin" --msg "hello" --sig-out sig.bin
kpqc-calc sig verify --alg haetae-3 --pk "@sigkey.pub" --msg "hello" --sig "@sig.bin"
```

마지막 명령이 `result = valid`를 내면 성공이다. 메시지를 바꿔 다시 검증하면 `result = not valid`가 나온다.

```sh
kpqc-calc sig verify --alg haetae-3 --pk "@sigkey.pub" --msg "hullo" --sig "@sig.bin"
```

| 결과 | 뜻 | 종료 코드 |
|---|---|---|
| `result = valid` | 서명이 맞다 | 0 |
| `result = not valid` | 형식은 맞지만 이 메시지, 문맥, 공개키의 서명이 아니다 | 1 |
| `error: cannot check: …` 등 | 길이나 형식이 틀려 검증하지 못했다 | 2 |

| 옵션 | 뜻 |
|---|---|
| `--msg TEXT`, `--msg "@파일"` | 메시지. 글자는 UTF-8 그대로, 파일은 바이트 그대로다. **키, 서명 파일과 달리 PEM을 풀지 않는다** |
| `--msg-hex HEX` | 메시지를 hex로 준다. `@`로 시작하는 글자도 이렇게 넣는다 |
| `--ctx TEXT`, `--ctx-hex HEX` | 문맥(최대 255바이트). 서명할 때 썼으면 검증할 때도 같은 값을 준다 |
| `--deterministic` | 난수 없이 서명한다. 같은 입력이면 늘 같은 서명이 나온다. `--seed`와 함께 쓸 수 없다 |
| `--seed`, `--expanded`, `--sk-out`, `--pk-out` | `kem` 명령과 같다 |

- 한글 메시지를 명령줄에 직접 써도 된다. 셸이 글자를 바꿀 걱정이 있으면 UTF-8 파일로 저장해 `"@파일"`로 준다.
- HAETAE의 서명 시간은 매번 다르다. 안에서 조건에 맞을 때까지 다시 시도하기 때문이다.
- AIMer는 `--alg`만 `aimer-128f`, `128s`, `192f`, `192s`, `256f`, `256s` 중 하나로 바꾸면 된다. `f`는 빠르고 `s`는 서명이 짧다.
- **AIMer 서명은 길다** (4,704~31,360 B). hex로 최대 62,720자라 Windows 명령줄(최대 32,767자, cmd는 8,191자)에 직접 넣을 수 없는 것이 많다. `--sig-out`으로 저장하고 `--sig "@파일"`로 준다.
- AIMer의 비밀키에는 seed 형식도 확장 형식도 없다. `pt|iv|ct` 하나이고 `--expanded`를 주면 오류(종료 코드 2)다. 세 부분이 서로 맞지 않는 키는 `secret key rejected`로 거부된다. `--seed`는 난수 발생기의 seed라서 쓸 수 있다.

## 10. 아직 없는 것

- `trace`(중간값 단계별 보기), `bench`.
- 하이브리드 서명.
- X25519.
