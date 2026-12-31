# PQC Calculator (kpqc-gui): Hands-on Guide

- 작성: 2026-12-11 (계산기 창, GUI 1차). 같은 날 화면 개편: 설정→동작 계층, 역할, 입력 검사, 로그창, 아이콘(Phosphor)과 색, 기본 seed, 고정 m. 이어서 Hybrid 탭 개편(송신·수신 나란히, 단계별 시간, KDF 비교, 변조 실험)과 표시 이름 "PQC Calculator". 이어서 Vectors and KAT 탭 개편(레코드 표, Diff, Open in KEM, Run all)과 hover 도움말. 2026-12-28 Signature 탭(HAETAE) 추가. 2026-12-30 AIMer 추가
- 대상: PQC Calculator. 실행 파일 이름은 `kpqc-gui` (`apps/kpqc-gui`, egui/eframe). **시험·학습용이며, 독립 감사나 KCMVP 검증을 받지 않았다.**
- GUI는 `calc-core`를 직접 부르고 CLI를 실행하지 않는다 (ADR-0011 결정 1). 파일 형식은 CLI와 같다.

## 0. 빌드와 실행 (설치하지 않음)

`apps/`가 있는 체크아웃의 루트(예: `C:\work\kpqc-rs-calc`)에서 실행한다.

```sh
cargo build --release -p kpqc-gui
```

실행은 셸마다 경로 표기가 다르다.

| 셸 | 명령 |
|---|---|
| cmd | `target\release\kpqc-gui` |
| PowerShell | `.\target\release\kpqc-gui` |
| bash | `./target/release/kpqc-gui` |

- 탐색기에서 `target\release\kpqc-gui.exe`를 더블클릭해도 된다. 다만 그러면 작업 폴더가 달라서 4절의 기본 경로(`apps/kpqc-cli/testdata`)를 못 찾는다. 이때는 폴더 버튼으로 폴더를 고른다.
- 릴리스 빌드는 콘솔 창 없이 뜬다. 처음 빌드는 몇 분 걸린다.

## 1. 화면 구성

| 위치 | 내용 |
|---|---|
| 맨 위 | 시험·학습용 안내(회색 띠), 빌드 종류(release/debug) |
| 탭 | **KEM**, **Hybrid**, **Signature**, **Vectors and KAT**, 그리고 오른쪽 끝의 **Docs** (알고리즘 크기표와 사용 메모) |
| 맨 아래 | **Log** 창. 모든 탭이 같이 쓴다. 위쪽 경계를 끌어 높이를 바꾼다 |

왼쪽 메뉴는 1920×1080, 150% 노트북에서 창을 최대로 키우면 스크롤 없이 다 보인다. 그런 낮은 창에서는 로그창이 조금 낮게 시작한다. 버튼은 짧은 이름으로 적혀 있고, 전체 이름과 설명은 마우스를 올리면 나온다.

### 1.1 Guide 창

모든 탭(Docs 제외)의 왼쪽 동작 카드 아래에 **Guide** 버튼이 있다. 누르면 시험 경로를 단계별로 안내하는 창이 뜨고, 다시 누르거나 X를 누르면 닫힌다. 노트북처럼 낮은 창에서 Seed나 Fix m 입력 칸을 열면 이 버튼만 아래로 밀려 스크롤해야 보인다.

- 창은 결과 칸 위에 떠 있고 제목줄을 끌어 옮긴다. 제목줄 왼쪽 화살표로 접으면 아래가 보인다. 창이 떠 있어도 왼쪽 버튼은 그대로 눌린다. 창이 버튼을 대신 누르지는 않는다.
- 왼쪽은 경로 목록, 오른쪽은 고른 경로의 단계다. 끝난 단계는 초록 ✓, 지금 단계는 노란 바탕이고, 지금 눌러야 할 버튼에는 왼쪽 패널에서도 노란 테두리가 생긴다. 다른 탭(예: Vectors and KAT)으로 가야 하는 단계면 그 탭 버튼에 테두리가 생긴다.
- 단계는 로그에 남는 동작(keygen, encap, sign, verify …)과 화면의 결과(`sender = receiver`, `= expected`, Valid signature 등)를 보고 저절로 넘어간다. 창이 닫혀 있는 동안 한 동작은 세지 않는다.
- 마지막 단계가 끝나면 무엇을 보면 되는지 한 줄 설명이 초록색으로 나온다. **Start over**는 같은 경로를 처음부터, **Next path**는 다음 경로로 간다.
- 파일 교환 경로에는 상대 쪽에서 쓸 `kpqc-calc` CLI 명령이 지금 고른 알고리즘으로 나오고, 복사 버튼이 있다.
- 탭마다 진행이 따로 남는다. KEM, Hybrid, Signature의 KAT·시험 벡터 경로가 Vectors and KAT 탭으로 보내면, 그 탭에서도 창은 원래 탭의 경로를 이어서 보여 주고 Run KAT 또는 Check 버튼에 테두리를 붙인다.

| 탭 | 경로 |
|---|---|
| KEM | Basic path, Tamper with ct, Measure speed, Compare algorithms, Check against the KAT, Exchange files |
| Hybrid | Basic path, Compare KDFs, Tamper with ct, Change the PQC part, Reproduce with fixed inputs, Exchange files |
| Signature | Basic path, Tamper, Context, Random and deterministic, Compare algorithms, Check against the KAT, Exchange files |
| Vectors and KAT | Official KAT, Test vectors, Check another program's files, Regression run |

## 2. KEM 탭

왼쪽은 위에서 아래로 **① 설정 → ② 동작**이고, 오른쪽은 결과를 보는 곳이다.

### 2.1 ① 설정

1. **Algorithm**: 단일 KEM 10개(SMAUG-T 4, NTRU+ 3, ML-KEM 3) 중에서 고른다. 하이브리드는 Hybrid 탭에서 고른다. 바로 아래에 크기가 나온다. 이름을 바꾸면 칸들이 비워진다.
2. **Role**: 역할을 고른다. 역할에 따라 동작 버튼과 칸이 달라진다.

| Role | 동작 | 보이는 칸 |
|---|---|---|
| Both | KeyGen, Encap, Decap, Flip ct byte | 전부 |
| Sender | Encap | pk, ct, 송신 공유키, 기대값 |
| Receiver | KeyGen, Decap, Flip ct byte | pk, sk, ct, 수신 공유키, 기대값 |

- Receiver에 키 생성이 있는 것은 키 쌍의 주인이 수신자이기 때문이다. 만든 pk를 송신자에게 건넨다.

### 2.2 ② 동작

- **KeyGen** (키 생성): 옆의 **Rand / Seed**로 난수 방식을 고른다. Seed를 고르면 아래에 입력칸이 한 줄 열리고, NIST KAT `count = 0`의 seed(48바이트 CTR_DRBG seed, hex)가 기본으로 들어 있다. 오른쪽 되돌리기 아이콘을 누르면 이 값으로 돌아간다. 값의 형식이 맞는지는 입력칸 옆 표시에 나온다. CLI의 `--seed`와 같은 결과가 나온다. 예를 들어 기본 seed로 `smaug-t-1` 키를 만들면 pk가 `apps/kpqc-cli/testdata/smaug-t-1-kat0/pk.pem`과 같다.
- **Encap** (캡슐화): pk로 ct와 송신 공유키를 만든다. 옆의 **Rand m / Fix m**으로 캡슐화 입력을 고른다.
  - **공유키는 누가 고르는 값이 아니다.** KEM은 송신자가 정한 키를 암호화해 보내는 방식(PKE)이 아니다. 캡슐화가 무작위 입력 `m`과 pk로부터 공유키와 ct를 함께 만들고, 수신자는 sk로 ct에서 같은 공유키를 되찾는다. 그래서 공유키를 직접 입력하는 칸은 없다.
  - **Fix m**을 고르면 `m`을 직접 넣을 수 있다. 같은 pk와 같은 `m`이면 ct와 공유키가 늘 같다. 기본값은 `00 01 02 …`이고 되돌리기 아이콘으로 되돌린다. 길이는 KEM마다 다르다: ML-KEM과 SMAUG-T 1·3·5는 32바이트, SMAUG-T TiMER는 16바이트, NTRU+ 768·864·1152는 96·108·144바이트.
- **Decap** (디캡슐화): sk와 ct로 수신 공유키를 만든다.
- **Flip ct byte** (회색 실험용 버튼): ct의 마지막 바이트를 바꾼다. 그다음 Decap을 누르면 ML-KEM과 SMAUG-T는 오류 대신 **다른 공유키**를 낸다 (묵시적 거부). 공유키 칸의 배지가 `sender ≠ receiver`로 바뀐다. **NTRU+는 명시적 거부**라서 공유키 없이 `decapsulation failed` 오류가 로그에 나온다.
- 각 동작 오른쪽 끝의 **타이머** 아이콘은 시간 측정이다. 그 동작을 N번 돌려 중앙값·최소·최대를 로그에 적는다. 칸의 값은 바꾸지 않는다. N은 "2 ACTIONS" 줄 오른쪽의 **runs**에서 정한다 (기본 100).

### 2.3 결과 보기

- **View**: 모든 칸의 표시 형식을 hex, base64, PEM 중에서 고른다. 바꾸면 모든 칸이 새 형식으로 다시 써진다.
- **Secrets hidden / shown** (눈 아이콘): 비밀키와 공유키는 기본으로 가려진다. 눌러서 켜야 보이고, 가려진 동안에는 복사 버튼이 꺼진다. 비밀값은 `Zeroizing` 버퍼에 두고, 지울 때 0으로 덮는다.
- 각 칸 제목 옆의 **배지**는 입력하거나 읽는 즉시 검사한다. 길이가 이 알고리즘에 맞는지(`1088 B ok`, `10 B, expected 1088`)와 PEM 라벨의 알고리즘·종류가 맞는지 본다. sk는 seed 형태와 확장 형태(C/KAT)를 모두 받는다.
- 칸 오른쪽 아이콘은 차례로 **읽기**(폴더), **저장**(디스크), **복사**다. 마우스를 올리면 설명이 뜬다. 읽기는 CLI의 `"@파일"`과 같은 파일(바이너리 또는 PEM 비슷한 텍스트)을 읽고, 저장은 이름이 `.pem`으로 끝나면 PEM 비슷한 텍스트로, 아니면 바이너리로 저장한다. 그래서 GUI와 CLI가 파일을 주고받을 수 있다.
- **Shared key** 칸에는 송신, 수신, 기대값이 있다. 송신·수신 값은 계산 결과라서 편집할 수 없다. 저장과 복사만 된다. 기대값만 입력하거나 읽을 수 있다. 값이 가려져 있어도 `sender = receiver`, `= expected` 배지는 보인다. 기대값은 상대가 알려 준 값이나 KAT 값을 붙여 넣어 비교할 때 쓴다.

### 2.4 로그

맨 아래 **Log** 창은 한 줄에 동작 하나를 적는다.

```
14:02:31.482  keygen      smaug-t-3   random: pk 1088 B 3fa1c07e9b22d4a8…, sk 64 B    0.412 ms  OK
14:05:02.003  encap ×100  smaug-t-3                       median 0.281  min 0.270  max 0.402 ms  OK
```

- 앞의 시각은 ms까지 적은 지역 시각이다. 뒤의 시간은 연산 함수 호출만 잰 것이고 ms 단위다(소수점 셋째 자리, µs 해상도).
- **시간은 release 빌드에서만 의미가 있다.** debug 빌드는 10~50배 느리다. 로그 첫 줄과 맨 위 오른쪽에 빌드 종류가 나온다. 한 번 잰 값은 흔들리므로 비교할 때는 ×N을 쓴다. GUI 안에서 대강 비교하는 용도이고, 정식 성능 수치는 criterion 벤치마크로 낸다.
- **로그에는 비밀값이 남지 않는다.** 비밀키·공유키·중간 비밀값은 길이와 일치 여부만 적는다. 공개값(pk, ct)은 앞 8바이트만 hex로 적는다.
- 왼쪽 위의 "Log"는 이름표다. 옆의 **All / Errors only**로 거르고, 오른쪽 아이콘으로 복사, 저장, 지우기, 접기를 한다. 창 높이는 경계선을 끌어 바꾼다.

## 3. Hybrid 탭

Hybrid 탭은 하이브리드 KEM을 고르고 그 연산을 **안에서** 보는 곳이다 (KEM 탭은 단일 KEM만 다룬다). 두 탭은 PQC 알고리즘, seed, Fix m, 역할, 보기 설정을 **공유한다**. KEM 탭에서 단일 KEM을 고른 채로 Hybrid 탭에 오면 그 PQC에 P-256과 HKDF를 붙인 조합이 되고, KEM 탭으로 돌아가면 그 PQC로 돌아간다 (예: `ntru-plus-768` ↔ `p256+ntru-plus-768/hkdf-sha256`). 알고리즘이 바뀌므로 키와 ct는 그때 비워진다.

### 3.1 왼쪽: ① 설정, ② 동작

- **Classical**(지금은 P-256 하나), **PQC KEM**(7개), **KDF**(HKDF / One-step)를 따로 고른다. 조합을 바꾸면 칸들이 비워진다.
- **Role**, **KeyGen**(Rand / Seed), **Encap**(Rand m / Fix m), **Decap**, 시간 측정 버튼은 KEM 탭과 같다. 하이브리드의 Fix m은 `m`(길이는 KEM마다 다름) ‖ 임시 P-256 비밀값 32 B다.
- 변조 실험 버튼이 둘 있다. 누른 뒤 Decap을 누른다.

| 버튼 | 바꾸는 곳 | 결과 |
|---|---|---|
| Flip ct_PQ | ct의 마지막 바이트 (PQC 부분) | NTRU+는 오류로 끝나고 수신 쪽이 비어 있다. ML-KEM과 SMAUG-T는 묵시적 거부로 다른 `K_PQ`를 낸다. `K_T`는 같고, `K_PQ`, `K_Z`, FixedInfo, `K_Hybrid`가 달라진다 |
| Flip eph_pk | ct의 64번째 바이트 (`eph_pk`의 y 좌표) | 곡선 위의 점이 아니어서 디캡슐화가 **오류**로 끝난다. 표 위에 빨간 줄로 이유가 나온다 |

### 3.2 오른쪽: 단계 표

맨 위 막대는 **View**(hex/base64/PEM), **Compare KDFs**, 눈 아이콘(비밀값 보기)이다. 그 아래 **Inputs** 를 펼치면 pk, sk, ct 칸이 나오고 KEM 탭처럼 읽기·저장을 할 수 있다.

표는 한 줄이 한 단계다. 왼쪽은 송신자가, 가운데는 수신자가 그 값을 어떻게 계산하는지 보여 주고, 오른쪽 배지는 두 쪽이 **같은 바이트에 도착했는지** 보여 준다.

| 단계 | 송신자 | 수신자 | 결과 배지 |
|---|---|---|---|
| 1 Keys | `pk = pk_T ‖ pk_PQ` | `sk = sk_T ‖ sk_PQ` | input |
| 2 PQC | `(ct_PQ, K_PQ) = Encap(pk_PQ)` | `K_PQ = Decap(sk_PQ, ct_PQ)` | K_PQ same |
| 3 ECDH | `K_T = x(eph_sk · pk_T)` | `K_T = x(sk_T · eph_pk)` | K_T same |
| 4 Join | `K_Z = K_T ‖ K_PQ` | 같음 | K_Z same |
| 5 FixedInfo | `L(name) ‖ L(eph_pk) ‖ L(ct_PQ) ‖ L(pk_PQ)` | 받은 ct와 sk에서 같은 필드 | same |
| 6 KDF | HKDF 또는 One-step | 같음 | K_Hybrid same |
| 7 Ciphertext | `ct = eph_pk ‖ ct_PQ` | `split(ct)` | sent |

- 3단계가 이 표의 핵심이다. 송신자와 수신자가 **서로 다른 계산**으로 같은 `K_T`에 도착한다.
- 2단계(PQC)와 3단계(ECDH), 6단계(KDF)에는 송신·수신 각각의 시간(ms)이 나온다. 로그의 encap/decap 줄에도 `PQC …, ECDH …, KDF … ms`로 남는다.
- **Compare KDFs**를 켜면 6단계에 다른 KDF로 만든 `K_Hybrid`가 한 줄 더 나온다. 같은 `K_Z`와 FixedInfo에서 KDF만 바꾼 값이다.
- 33바이트보다 긴 값(pk_PQ, ct_PQ 등)은 한 줄로 줄여 보이고, 아래 화살표를 누르면 전체가 펼쳐진다. 복사 아이콘은 hex로 복사한다.
- 비밀값(`sk_T`, `sk_PQ`, `K_PQ`, `K_T`, `K_Z`, `K_Hybrid`)은 가려진다. 눈 아이콘을 켜야 보인다.
- 송신만 했으면 수신 쪽 칸은 `—`이고 배지도 없다. 역할을 Sender로 두면 이 상태로 송신 단계만 본다.

## 4. Vectors and KAT 탭

KEM, Hybrid 탭이 값을 만들어 보는 곳이라면 이 탭은 **정해진 정답과 비교해 구현이 맞는지 확인하는 곳**이다. 왼쪽에서 ① 무엇과 비교할지 고르고 ② 실행한다. 오른쪽에 결과가 나온다.

### 4.1 공식 KAT (Official KAT)

1. ① SOURCE에서 **Official KAT** 를 고르고 알고리즘을 고른다. `.rsp` 파일은 알고리즘에 맞춰 자동으로 잡힌다 (`baseline/smaug-t/kat/`, `baseline/ntru-plus/kat/`, `baseline/haetae/kat/`, `baseline/aimer/kat/`). 폴더 버튼으로 다른 파일을 고를 수도 있다.
2. **First 10**(빠른 확인) 또는 **All 100** 을 고르고 **Run KAT** 를 누른다.
3. 레코드마다 seed로 CTR_DRBG를 돌려 키를 만들고 캡슐화한 뒤, `pk`, `sk`, `ct`, `ss`가 파일과 바이트 단위로 같은지 본다. 파일의 `sk`, `ct`를 디캡슐화한 값이 `ss`인지(`decap`)도 본다. 서명은 `pk`, `sk`, `sig`를 비교하고, 파일의 `sig`가 검증되는지(`verify`)를 본다. 서명 **All 100** 은 알고리즘에 따라 몇 초에서 15초쯤 걸린다. 도는 동안 버튼이 **Stop · 37 / 100** 으로 바뀌고 다른 탭을 써도 된다. 멈추면 그때까지의 결과가 남는다.
4. **AIMer의 KAT 파일은 두 가지 형식을 읽는다.** 저장소에는 줄인 형식 `aimer-<세트>.txt`가 있다. 공식 `.rsp`(22 MB)에서 서명을 SHA-256으로 바꾼 것이다. seed와 메시지는 **같은 폴더의 `PQCsignKAT.req`** 에서 읽으므로 두 파일을 함께 두어야 한다. 이 형식에서는 `sig`를 SHA-256으로 비교하고, `verify`는 계산한 서명을 파일의 `pk`로 검증한다. Diff에는 `SHA-256 of sig`로 나온다. AIMer 제출물의 공식 `.rsp`를 골라도 되고, 이때는 서명을 바이트로 비교한다.

결과:
- 위쪽 카드: 통과 수, 레코드당 시간(중앙값), 첫 실패.
- 표: 한 줄이 레코드 하나다. 값마다 `ok`(파일과 같음) 또는 `differs` 배지가 붙는다.
- 실패한 줄의 **Diff** 를 누르면 값마다 처음 달라지는 바이트 위치, 다른 바이트 수, 그 앞뒤 바이트(기대값과 계산값)를 보여 준다. 맨 아래 한 줄은 어느 단계가 의심스러운지 짚는다 (pk가 다르면 키 생성, pk·sk는 같고 ct가 다르면 캡슐화).
- **Open in KEM** 은 그 레코드를 KEM 탭에 채운다: seed, Fix m(캡슐화가 DRBG에서 꺼낸 `m`), pk, sk(KAT의 확장 형식), ct, Expected(파일의 ss). 그 상태에서 **KeyGen**(Seed) → **Encap**(Fix m) → **Decap** 을 누르면 같은 pk, ct가 나오고 Expected가 일치한다. "KAT 통과"를 한 건씩 손으로 따라가 보는 방법이다.

- 서명 레코드에는 **Open in Signature** 가 있다 (5.4절).

공식 KAT 파일은 지금 SMAUG-T 네 가지, NTRU+ 세 가지, HAETAE 세 가지, AIMer 여섯 가지가 있다. 하이브리드는 공식 KAT가 없으므로 시험 벡터로 확인한다.

### 4.2 시험 벡터 (Test vectors)

**시험 벡터는 "풀어 놓은 예제 하나"를 파일로 남긴 것이다.** 알고리즘 이름, 입력(seed, 메시지), 그 입력에서 나와야 하는 정답(pk, sk, ct, 공유키, 서명)이 한 폴더에 들어 있다. 공식 KAT는 알고리즘 제출팀이 낸 100건짜리 정답 파일이고, 시험 벡터는 그중 한 건을 옮겨 온 것(`…-kat0`)이나 공식 KAT가 없는 하이브리드처럼 이 계산기로 만든 것(`…-cli`, `hybrid-…`)이다. 각 폴더의 `SOURCE.txt`에 출처가 적혀 있다. 파일 형식이 CLI와 같으므로, 다른 구현이나 스마트카드가 만든 값을 같은 모양의 폴더에 넣으면 같은 방식으로 검사할 수 있다.

1. ① SOURCE에서 **Test vectors** 를 고르고 폴더를 둔다 (기본 `apps/kpqc-cli/testdata`). 폴더 안의 각 하위 폴더에는 `alg.txt`, seed, pk, sk와, KEM이면 ct, ss, 서명이면 msg, ctx, sig 파일이 있다 (CLI 형식).
2. **Check** 를 누른다. 폴더마다 세 가지를 본다. CLI의 `check.ps1`과 같은 검사다.
   - `answer`: `decap(sk, ct)`가 `ss`와 같다. 서명은 `sig`가 검증된다.
   - `seed → pk`: seed로 만든 키의 pk가 파일의 pk와 같다.
   - `round trip`: pk로 새로 캡슐화한 결과가 sk로 왕복한다. 서명은 sk로 새로 서명한 것이 pk로 검증된다.
3. 기대 결과는 10개 폴더 모두 `ok`다. 다른 구현이나 카드가 만든 파일을 검증할 때 그 폴더를 고르면 된다.

### 4.3 Run all (회귀 검사)

**Run all (regression)** 은 시험 벡터 폴더 전체와, KAT 파일이 있는 모든 알고리즘의 앞 10건을 한 번에 돌린다. 커밋이나 배포 전에 쓴다. 결과는 묶음마다 한 줄(`10/10 passed`, `10/10 passed`)로 나오고, 로그에도 남는다. 로그를 저장하면 기록이 된다.

### 4.4 도움말 (hover)

버튼과 선택지 위에 마우스를 올리면 짧은 설명(무엇을 하는지, 기대 결과나 주의)이 나온다. KEM, Hybrid 탭의 버튼에도 같은 방식으로 붙어 있다. 설명 문구는 `apps/kpqc-gui/src/help.rs` 한 곳에 모여 있다.

## 5. Signature 탭 (HAETAE, AIMer)

메시지에 서명하고, 서명이 맞는지 검증하는 곳이다. 틀은 KEM 탭과 같다: 왼쪽 ① 설정, ② 동작, 오른쪽 값, 아래 로그. 설계 이유는 `signature-ux.md`에 있다.

### 5.1 처음 해 보기

1. **KeyGen** → **Sign** → **Verify** 를 차례로 누른다. 오른쪽 맨 위 띠가 초록색 **Valid signature** 로 바뀐다.
2. 마지막 줄에서 `Message`를 고르고 **Flip byte** → **Verify** 를 누른다. 띠가 빨간 **Not valid** 로 바뀐다.
3. 그 옆 되돌리기 아이콘 → **Verify** 를 누르면 다시 Valid가 된다.

| Role | 동작 | 보이는 칸 |
|---|---|---|
| Both | 전부 | 전부 |
| Signer | KeyGen, Sign | 메시지, sk, pk, 서명 |
| Verifier | Verify, Flip byte | 판정, 메시지, pk, 서명 |

### 5.2 입력과 동작

- **Message**: **Text**(UTF-8 그대로), **Hex**, **File**(파일의 바이트 그대로. PEM도 풀지 않는다) 중에서 고른다. 옆에 바이트 수가 나온다. Text와 Hex를 바꿔도 바이트는 그대로다. 글자가 아닌 바이트는 Hex로만 보인다.
- **Context**: 메시지 아래의 접힌 줄을 눌러 연다. 최대 255바이트이고 보통 비워 둔다. 서명할 때 썼으면 검증할 때도 같은 값이어야 한다.
- **Sign**: **Rand**(기본, 매번 다른 서명) 또는 **Det**(Deterministic. 같은 입력이면 같은 서명). 공개키 칸이 비어 있으면 비밀키에서 계산해 채운다. 서명한 뒤 저절로 검증하지는 않는다.
- **Flip byte**: 왼쪽 목록에서 고른 값(서명, 메시지, 문맥, 공개키)의 한 바이트를 바꾼다. 바뀐 위치와 값은 로그에 남는다. 되돌리기 아이콘은 바꾼 값을 모두 되돌린다.
- **×N 시간 측정**은 따로 돌아서 창이 멈추지 않는다. 도는 동안 타이머 자리에 진행률이 나오고, 누르면 멈춘다. HAETAE는 서명 시간이 매번 달라서 최대값이 커도 이상이 아니다.
- 한 번 실행도 따로 돈다. 오래 걸리면(예: `aimer-256s`, 특히 debug 빌드) 그 동작의 타이머 자리에 도는 표시가 나오고, 끝날 때까지 입력을 받지 않는다.
- **긴 서명:** 4 KB보다 긴 서명(AIMer, 최대 31,360 B)은 앞 256 B만 보인다. **Show all** 로 펼치고 **Show less** 로 접는다. 복사와 저장은 접혀 있어도 전체다.
- **AIMer의 비밀키에는 seed 형식이 없다.** `pt|iv|ct`(48~96 B) 한 가지이고 이것이 C, KAT 형식이다. 배지에 `96 B pt|iv|ct ok`로 나온다. 배지는 길이만 본다. 세 부분이 서로 맞지 않는 키는 Sign을 누를 때 `secret key rejected`로 거부된다. KeyGen의 **Seed** 는 키 형식이 아니라 난수 발생기(CTR_DRBG)의 seed라서 AIMer에서도 쓸 수 있다.
- 같은 수준의 `f`와 `s`(예: `aimer-128f`, `aimer-128s`)는 키 형식이 같아 키를 같이 쓸 수 있다. 서명은 서로 다르다. `.pem`으로 저장한 키는 라벨에 세트 이름이 있어 다른 세트에서 열면 배지가 알려 준다.
- 한글 메시지는 Windows의 맑은 고딕으로 보인다. 이 글꼴이 없으면 네모로 보이지만 서명은 똑같다.

### 5.3 판정

| 판정 | 뜻 | 로그 |
|---|---|---|
| **Valid signature** (초록) | 서명이 맞다 | `VALID` |
| **Not valid** (빨강) | 형식은 맞지만 이 메시지, 문맥, 공개키의 서명이 아니다. 어느 값이 틀렸는지는 알 수 없다 | `NOT VALID` |
| **Cannot check** (노랑) | 길이나 형식이 틀려 검증하지 못했다. 이유가 옆에 나온다 | `ERROR` |
| **Not checked** (회색) | 아직 검증하지 않았거나, 검증한 뒤 값이 바뀌었다 | |

- 메시지, 문맥, 공개키, 서명, 알고리즘 중 하나라도 바뀌면 판정은 곧바로 지워진다.
- `NOT VALID`는 프로그램 오류가 아니므로 로그의 **Errors only** 에 나오지 않는다.

### 5.4 KAT 레코드 따라가기

Vectors and KAT 탭에서 서명 KAT를 돌리고 **Open in Signature** 를 누르면 seed, 메시지, 문맥, 서명 난수(**KAT**), 키가 채워진다. **Sign** 을 누르면 서명 칸에 `= KAT file` 배지가 붙는다. AIMer의 줄인 형식이면 SHA-256으로 비교한 결과다.

### 5.5 CLI와 파일 주고받기

파일 형식은 KEM과 같다. CLI의 `--sk-out`, `--pk-out`, `--sig-out`으로 만든 파일을 폴더 아이콘으로 읽고, 여기서 저장한 파일을 CLI의 `"@파일"`로 읽는다.

## 6. 아직 없는 것

- 웹(wasm) 빌드. 가능하게만 두었고 아직 내지 않는다.
- 하이브리드 서명.
- 단일 알고리즘 내부 중간값(SMAUG-T의 A, s, e 등) 보기. CLI `trace`와 함께 한다.

## 7. 개발용: 화면 스크린샷

`shot` 기능으로 빌드하면 화면을 차례로 띄워 스크린샷(BMP)을 저장한 뒤 스스로 닫힌다. 화면 배치를 클릭 없이 확인하는 용도이며 보통 빌드에는 들어가지 않는다.

```sh
cargo build -p kpqc-gui --features shot
```

cmd에서는 이렇게 실행한다. 폴더는 아무 곳이나 된다.

```cmd
set KPQC_GUI_SHOT=%TEMP%\kpqc-shots
target\debug\kpqc-gui
```

창 크기를 바꿔 찍으려면 실행하기 전에 `set KPQC_GUI_SIZE=1280x650`처럼 정한다. 이 크기가 1920×1080, 150% 노트북의 최대화한 창과 비슷하다.
