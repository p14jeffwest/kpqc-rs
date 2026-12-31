# Signature Tab: UX Design

- 작성: 2026-12-28 (계산기 창)
- 상태: **확정.** Jeff가 6절의 권장안 네 가지를 모두 골랐다 (2026-12-28). 이대로 GUI와 CLI를 만들었다
- 대상: HAETAE 2, 3, 5와 AIMer 여섯 세트 (2026-12-30 추가). AIMer 때문에 화면 구성을 바꾸지 않았다

> **2026-12-28 메뉴 압축 (Jeff 요청):** 1920×1080, 150% 노트북에서 왼쪽 메뉴를 스크롤 없이 보이게 하려고 동작 하나를 한 줄로 줄였다. 아래 글의 이름은 화면에서 이렇게 바뀌었다: Generate keys → **KeyGen**, Random → **Rand**, Deterministic → **Det**, Fixed rnd → **KAT**, Change one byte → **Flip byte**, Restore → 되돌리기 아이콘. 설명 글은 hover로 옮겼다.

## 1. 결론

- KEM 탭의 틀(왼쪽 설정과 실행, 오른쪽 값, 아래 로그)을 그대로 쓴다. 가운데 값이 **메시지 → 서명 → 검증 결과** 순서로 이어진다.
- KEM과 가장 다른 점은 두 가지다. **메시지는 사용자가 정하는 입력**이고, **검증은 키가 아니라 판정**(맞음, 틀림, 확인 불가)을 낸다.
- 정한 것은 6절의 네 가지다.

## 2. 누가 무엇을 하려고 쓰나

| 사용자 | 하려는 일 |
|---|---|
| 알고리즘을 배우는 사람 | 서명이 무엇에 묶이는지 바꿔 가며 본다 |
| 다른 구현(카드, C, 펌웨어)을 만드는 사람 | 자기가 만든 서명이 맞는지 확인하고, 같은 입력으로 같은 서명이 나오는지 비교한다 |
| 라이브러리를 시험하는 사람 (Jeff) | 크기와 시간을 재고, KAT 한 건을 손으로 따라간다 |

## 3. 작업 흐름

| 흐름 | 필요한 입력 | 단계 |
|---|---|---|
| **A. 처음부터 끝까지** (Both) | 없음. 메시지는 기본 문장이 들어 있다 | Generate keys → Sign → Verify (3번 클릭) |
| **B. 서명만** (Signer) | 내 비밀키, 메시지 | 키 열기 → 메시지 → Sign → 서명 저장 (4단계) |
| **C. 받은 서명만 검증** (Verifier) | 공개키, 메시지, 서명. 서명자가 썼다면 문맥 | 파일 3개 열기 → Verify (4단계) |
| **D. 일부러 바꿔 보기** | A 또는 C의 결과 | 바꿀 대상 고르기 → Change one byte → Verify → Restore (4단계) |
| **E. KAT 한 건 따라가기** | Vectors and KAT 탭에서 고른 레코드 | Open in Signature → Sign → 파일의 서명과 비교 |

**앞 단계 결과의 연결**
- Generate keys는 비밀키와 공개키를 채우고, 옛 서명과 판정을 지운다.
- Sign은 서명을 채우고 판정을 지운다. 비밀키 칸은 채워져 있는데 공개키 칸이 비었으면 비밀키에서 계산해 채운다.
- 메시지, 문맥, 공개키, 서명 중 하나라도 바뀌면 **판정을 바로 지우고** `Not checked` 로 되돌린다. 바뀐 입력 옆에 옛 `Valid`가 남으면 잘못 읽는다.

## 4. 화면 요소

### 4.1 메시지

- **Text / Hex / File** 중에서 고른다. 기본은 Text다.
- Text는 UTF-8 바이트 그대로 서명한다. 줄바꿈은 LF이고 끝에 아무것도 더하지 않는다. 칸 옆에 늘 바이트 수가 나온다 (`15 B`).
- File은 파일의 바이트 그대로 서명한다. 이름, 크기, SHA-256 앞부분만 보이고 내용은 펼치지 않는다. PEM처럼 보이는 파일도 풀지 않는다 (키, 서명 파일과 다른 점).
- 빈 메시지도 서명할 수 있다 (`0 B`).
- **한글:** 지금 GUI 글꼴에는 한글이 없어 메시지에 한글을 넣으면 네모로 보인다. 서명은 맞지만 보기에 나쁘다. Windows의 맑은 고딕이 있으면 예비 글꼴로 읽는다 (실행 파일에 넣지 않으므로 크기와 라이선스 문제가 없다).

### 4.2 덜 쓰는 설정

| 설정 | 위치 | 이유 |
|---|---|---|
| 문맥 (context, 최대 255 B) | 메시지 카드 아래의 접힌 줄 `Context: none` | 서명과 검증이 **함께 쓰는 값**이라 Sign 쪽에 두면 검증하는 사람이 못 찾는다. 비어 있지 않으면 저절로 펼쳐지고 바이트 수가 보인다 |
| 난수 방식 | Sign 버튼 바로 아래 **Random / Deterministic** | KEM의 Random m / Fixed m과 같은 자리다. 기본은 Random |
| 고정 난수 `rnd` | KAT 레코드를 열었을 때만 나온다 | 평소에는 쓸 일이 없다 |
| 키 생성 seed | Generate keys 아래 **Random / Seed** | KEM과 같다 (48 B CTR_DRBG seed) |

### 4.3 판정

세 가지를 색과 문장으로 구분한다. 색만으로 구분하지 않는다.

| 판정 | 색 | 문장의 예 |
|---|---|---|
| **Valid** | 초록 | `Valid signature  Message 15 B, no context, haetae-3` |
| **Not valid** | 빨강 | `Not valid. The signature does not match this message, context and public key.` |
| **Cannot check** | 노랑 | `Cannot check  signature: 2348 B, expected 2349` |

- **Not valid**는 형식은 맞지만 검증이 실패한 것이다. 어느 입력이 틀렸는지는 알고리즘이 알려 주지 않는다. 그래서 추측해서 짚지 않고, 문맥이 비었을 때만 `If the signer used a context, enter it.`을 덧붙인다.
- **Cannot check**는 길이나 형식이 틀려 검증을 시작하지 못한 것이다. 문제가 있는 칸에 빨간 배지도 붙는다.
- 로그도 `VALID`, `NOT VALID`, `ERROR`로 나눈다. `NOT VALID`는 프로그램 오류가 아니므로 "Errors only"에 들지 않는다.

### 4.4 긴 값

- 크기: HAETAE 서명 1,474~2,948 B, AIMer 최대 31,360 B (hex 62,720자).
- 4 KB까지는 KEM처럼 스크롤 칸에 전부 보여 준다. 더 길면 **앞 256 B와 전체 길이**만 보이고 **Show all**로 펼친다 (다시 접기는 **Show less**).
- 복사와 저장은 화면에 보이는 만큼이 아니라 **언제나 전체**다. 복사하면 로그에 `copied 31360 B`가 남는다.
- 파일 형식은 KEM과 같다. `.pem`이면 `KPQC-CALC haetae-3 SIGNATURE` 텍스트, 다른 이름이면 바이너리다.

### 4.5 바꿔 보기 (흐름 D)

- 대상 **Signature / Message / Context / Public key**를 고르고 **Change one byte**를 누른다. 로그에 위치와 값이 남는다.
- **Restore**가 원래 값으로 되돌린다. 되돌린 뒤 Verify하면 다시 Valid가 되어 원인이 그 한 바이트임을 확인할 수 있다.
- 비밀키는 대상에 넣지 않는다. 다른 서명이 나올 뿐이라 거부를 보여 주는 실험이 아니다.

### 4.6 비밀키와 안내

- 비밀키는 가려서 보이고, 눈 아이콘을 켜야 보이고 복사된다 (KEM과 같다). 배지는 `32 B seed ok` 또는 `2112 B expanded ok`다. AIMer는 seed가 없으므로 형식 이름을 코어(`secret_key_form`)에서 받아 `96 B pt|iv|ct ok`로 보인다.
- Verifier 역할에서는 비밀키 칸을 숨긴다.
- 맨 위 안내 띠("For testing and learning …")는 그대로다.

### 4.7 시간

- 서명 시간은 매번 다르다 (거부 표본추출). 릴리스 빌드 실측(200회): 중앙값 6~19 ms, 최대 0.05~0.8 s. 그래서 ×100 결과의 최대값이 커도 이상이 아니라고 도움말에 적는다.
- 한 번 실행도 별도 스레드에서 한다 (2026-12-30). `aimer-256s`는 릴리스에서 약 0.1초지만 debug에서는 5초가 넘기 때문이다. 0.04초 안에 끝나면 바로 끝난 것처럼 보이고, 더 걸리면 타이머 자리에 도는 표시가 나온다. ×100은 몇 초가 걸릴 수 있으므로 별도 스레드에서 돌리고 진행 수와 **Stop**을 보인다.

## 5. KEM, Hybrid 탭과 비교

| | 내용 | 이유 |
|---|---|---|
| **같게** | 왼쪽 1 Setup, 2 Actions / 오른쪽 값 카드 / 아래 로그. Role 3개. hex, base64, PEM. 열기, 저장, 복사 아이콘. 크기 배지. 비밀값 가리기 | 한 번 익힌 것을 그대로 쓴다 |
| **다르게** | 메시지 카드가 맨 위에 있고 Text가 기본 | 메시지는 사람이 정하는 입력이다 |
| **다르게** | 공유키 비교 대신 판정 띠 | 결과가 바이트열이 아니라 맞음, 틀림이다 |
| **다르게** | 바꿔 볼 대상을 고르고 되돌릴 수 있다 | KEM은 ct 하나지만 서명은 네 값에 묶인다 |
| **다르게** | 역할 이름이 Signer, Verifier | 서명에서 쓰는 말이다 |

## 6. 정한 것 (모두 권장안)

| 번호 | 물음 | 선택지 | 권장 |
|---|---|---|---|
| Q1 | 화면 배치 | (가) KEM과 같은 2단: 왼쪽 실행, 오른쪽 값<br>(나) Hybrid처럼 Signer와 Verifier를 나란히 | **(가)**. (나)는 같은 메시지와 공개키가 두 번 나와 길어진다. 검증만 하는 사람에게는 반이 빈다 |
| Q2 | 바꿔 보기 | (가) 대상을 골라 한 바이트씩 바꾸고 되돌리기<br>(나) 버튼 하나로 네 가지를 모두 바꿔 보고 표로 보여 주기 | **(가)**. 직접 바꾸고 결과를 보는 쪽이 이해하기 쉽다. (나)는 자동 시험이 이미 한다 |
| Q3 | 문맥의 위치 | (가) 메시지 카드 안의 접힌 줄<br>(나) 늘 보이는 칸 | **(가)**. 대부분 비워 둔다 |
| Q4 | Sign 뒤 자동 검증 | (가) 하지 않음. Verify를 따로 누른다<br>(나) Sign 직후 자동으로 검증 | **(가)**. 서명과 검증이 다른 사람의 일이라는 점이 보인다 |

## 7. CLI

GUI와 같은 말을 쓴다: Generate keys = `keygen`, Sign = `sign`, Verify = `verify`, Context = `--ctx`, Deterministic = `--deterministic`.

```
kpqc-calc sig keygen --alg haetae-3 --sk-out key.bin --pk-out key.pub
kpqc-calc sig sign   --alg haetae-3 --sk "@key.bin" --msg "hello" --sig-out sig.bin
kpqc-calc sig verify --alg haetae-3 --pk "@key.pub" --msg "hello" --sig "@sig.bin"
kpqc-calc kat        --alg haetae-3 --rsp PQCsignKAT_haetae_mode3.rsp
```

| 옵션 | 뜻 |
|---|---|
| `--msg TEXT` 또는 `--msg "@FILE"` | 메시지. 글자는 UTF-8 그대로, 파일은 바이트 그대로 (PEM을 풀지 않는다) |
| `--msg-hex HEX` | 메시지를 hex로. `@`로 시작하는 글자도 이것으로 넣는다 |
| `--ctx TEXT`, `--ctx-hex HEX` | 문맥. 없으면 빈 값. 서명과 검증에 같은 값을 줘야 한다 |
| `--deterministic` | 난수 없이 서명 (`--seed`와 함께 쓸 수 없다) |
| `--seed`, `--expanded`, `--sk-out`, `--pk-out`, `--format`, `--json` | `kem` 명령과 같다 |

- `verify`의 결과와 종료 코드: `valid` = 0, `not valid` = 1, 입력이 잘못됨 = 2. `kat`의 규칙(불일치 1, 오류 2)과 같다.
- `list`는 서명을 KEM 표 아래의 따로 된 표로 보여 준다 (열이 다르다: `pk`, `sk`, `sk(exp)`, `sig`).
