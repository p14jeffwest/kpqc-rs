# NTRU+ Stage 1: Analysis Report

- 작성: 2026-12-10
- 상태: 승인 (2026-12-10, Jeff). 기준 버전 ADR-0014, 논문 범위 ADR-0013 모두 승인

## 설명

NTRU+의 기준 참조 코드와 명세를 정하고, 변환 환경에서 다시 빌드해 공식 KAT를 재현한다. 대상 코드의 규모와 구조, 위험한 구문, 상수 시간 관점의 의심 지점, 원본 버그, 기존 Rust 구현을 파악한다.

## 1. 기준 버전 (ADR-0014)

| 항목 | 값 |
|---|---|
| 기준 코드 | github.com/ntruplus/ntruplus **`main` 커밋 `0c648674f33c962bd067db0715cf2111f37916ea`** (2026-11-05)의 `Reference_Implementation/` |
| 명세 | "NTRU+: Compact Construction of NTRU Using Simple Encoding Method" (Kim, Park), **2026-07-10 개정**, 52쪽 (`NTRU+_20260710.pdf`) |
| 기준 KAT | 위 커밋의 `KAT/NTRU+{768,864,1152}/PQCkemKAT_{2336,2624,3488}.{req,rsp}` |
| 교차 확인 | 해시로 묶인 `NTRU+.zip` (2026-01-30), KpqClean_ver2 `c20b422` (NTRU+는 `621c667` 기반) |
| 대상 파라미터 | NTRU+768, NTRU+864, NTRU+1152 |

받은 파일의 출처와 해시는 `docs/project/references.md`에 있다.

### 1.1 출처

| 출처 | 내용 |
|---|---|
| www.ntruplus.org (= sites.google.com/view/ntruplus) | 공식 사이트. 명세 페이지에 판별 PDF와 zip이 있고, 파일은 data.ntruplus.org에 있다 |
| github.com/ntruplus/ntruplus | 개발 저장소, MIT. **태그와 릴리스가 없고**, 판은 브랜치(`v1.0` … `v2.2.1`, `KpqC-Final`)로 남긴다 |
| github.com/ntruplus/reference | 명세 표지가 가리키는 저장소. 커밋 하나(`7166f57`, 2026-02-02)에 `NTRU+.zip`만 있다 |
| datatracker.ietf.org draft-jhpark-cfrg-ntruplus-security-considerations-00 (2026-06-21) | 보안 고려사항 초안 (조사 보조 결과로만 확인, 6.3절 참고) |

### 1.2 버전 이력

| 판 | 날짜 | 코드 | KAT | 요약 |
|---|---|---|---|---|
| v2.2.1 | 2024-10-10 | 사이트 zip, 브랜치 `v2.2.1` | 다름 | 576/768/864/1152, KEM과 PKE. `hash_f`가 SHA-256 |
| KpqC Final | 2026-01-30 | 사이트 `NTRU+.zip` = `ntruplus/reference` = 브랜치 `KpqC-Final` `f450762` | 기준과 같음 | 768/864/1152, KEM만. 모든 해시가 SHAKE256(도메인 바이트 0x00/0x01/0x02). **명세 표지 해시로 묶임** |
| 명세 개정 | 2026-07-10 | 새 코드 없음 (`NTRU+_20260710.zip`은 없음) | — | 42쪽에 비정규 인코딩 거부 문장 하나 추가. 표지 해시는 그대로 (안쪽 제목 쪽 날짜는 2026-02-02로 표지와 다름) |
| `main` | 2026-11-05 | 브랜치 `main` `0c64867` | 기준과 같음 | Final 뒤 `Reference_Implementation`에 20커밋. 비정규 인코딩 검사(`e12445a`), 실패 처리와 소거(`7691c1b`, `c5ddfe1`, `12a19d2`, `0c249d5`), SUPERCOP `declassify` 표시(`628fcda`), NTT 코드 정리(`ntt.c`를 `poly.c`로 합침) |

- 명세 두 판의 본문 차이는 PDF 텍스트를 추출해 `diff`로 확인했다. 표지 날짜, 안쪽 날짜, 42쪽 문장 하나가 다르다.
- 정식 변경 이력 문서는 없다. 사이트 소식 목록의 한 줄 설명과 커밋 메시지가 전부다.
- 해시로 묶인 zip과 `KpqC-Final` 브랜치는 줄 끝(CRLF)만 다르다 (`diff -r --strip-trailing-cr` 결과 없음).
- `main`의 864와 1152 폴더 일부는 저장소 안에서 768을 가리키는 심볼릭 링크다. 그래서 WSL에서 받았다. `Reference_Implementation`의 `kem.c`는 세 파라미터가 같다.

### 1.3 명세·코드·KAT·구현 대응표

| 명세 | C 코드 | KAT | `hash_f` | 이 판을 따르는 것 |
|---|---|---|---|---|
| v2.2.1 명세 (2024-10-10) | 사이트 `ntruplus-v2.2.1-full.zip`, 브랜치 `v2.2.1` | v2.2.1 KAT (768 rsp `ad30dbb8…`) | SHA-256 | KpqClean_ver2 `2033b51` 이전의 `NTRU+KEM*` 폴더, **한성대 `kpqc-ntru-plus`** |
| 최종판 명세 `NTRU+.pdf` (2026-01-30) | 사이트 `NTRU+.zip` = `ntruplus/reference` `7166f57` = 브랜치 `KpqC-Final` `f450762`. 표지 해시로 묶임 | 최종판 KAT (768 rsp `22c72039…`) | SHAKE256 | KpqClean_ver2 `2033b51` 이후 (`c20b422`) |
| 개정 명세 `NTRU+_20260710.pdf` (2026-07-10) | 새 패키지 없음. 브랜치 `main` `e12445a` (2026-07-16)부터 비정규 인코딩을 거부 | 최종판 KAT와 같음 | SHAKE256 | crates.io `kpqc` 0.2.1 (`main` `3991b2a`, 2026-08-14를 C로 감쌈) |
| 개정 명세 (2026-07-10) | **브랜치 `main` `0c64867` (2026-11-05)** | **최종판 KAT와 같음** | SHAKE256 | **이 구현 (ADR-0014)** |

- KAT가 갈리는 경계는 v2.2.1과 최종판 사이 하나다 (`hash_f`의 SHA-256 → SHAKE256, 576 제거, PKE 제거). 최종판, 2026-07-10 개정, `main`은 KAT가 모두 같다.
- 2026-07-10 개정은 정상 입력의 출력을 바꾸지 않는다. 비정규 인코딩 입력만 거부하므로, 이 차이는 KAT가 아니라 3단계의 비정규 입력 벡터로만 드러난다.
- crates.io `kpqc`가 감싼 커밋은 조사 보조 결과로만 확인했다 (7절).

### 1.4 고른 이유와 주의점

- 2026-07-10 명세가 요구하는 비정규 인코딩 거부는 `main`에만 있다. 해시로 묶인 zip에는 없다 (BUG-NTRU-001).
- KAT는 zip, `KpqC-Final`, `main`, KpqClean_ver2가 모두 같다 (3절에서 실행으로 확인). 따라서 `main`을 기준으로 해도 해시로 묶인 판과 출력이 같다.
- `main`은 움직이는 브랜치다. 커밋을 고정하고, 뒤에 바뀌어도 기준은 ADR을 고치기 전까지 그대로 둔다.
- SMAUG-T(ADR-0005)에서는 "명세와 해시로 묶인 최신 짝"을 골랐다. NTRU+는 그런 짝이 최신 명세와 어긋나므로 명세의 동작을 우선했다. 방법론 차이로 `methodology-deviations.md`에 남길 필요는 없다고 본다 (기준을 고르는 원칙은 같음).

## 2. 라이선스

| 대상 | 라이선스 | 근거 |
|---|---|---|
| NTRU+ `main` 코드 | MIT, "Copyright (c) 2024-2026 NTRU+ TEAM" | `ntruplus-git/LICENSE` |
| `NTRU+.zip` | MIT | zip의 `LICENSE` |
| 명세 PDF | 표기 없음 | 재배포하지 않는다 (`reference/`에만 둠) |
| KpqClean_ver2 | MIT | `LICENSE` |

→ 이 크레이트는 MIT OR Apache-2.0으로 배포해도 충돌이 없다. KAT 파일은 MIT 범위 안에서 재배포할 수 있다.

## 3. 재현 빌드

- 환경: WSL2 Ubuntu, gcc 15.2.0, clang 21.1.8
- 스크립트: `tools/ref-build/ntru-plus-kat.sh [CC] [OPT] [SRC]`, 여러 조건을 한 번에 도는 `ntru-plus-matrix.sh [SRC]`. SRC는 `main`(기준), `zip`(해시로 묶인 판), `kpqclean`(교차 확인)
- 공식 Makefile과 같은 소스 목록이다. KAT 생성기는 배포본에 든 `kat/aes.c`, `kat/rng.c`를 그대로 쓴다. OpenSSL이 필요 없어 **대체한 것이 없다** (SMAUG-T와 다름).

결과 (`.req`와 `.rsp` 모두 공식 파일과 `cmp`로 같음):

| 컴파일러, 옵션 | main 768 / 864 / 1152 | zip 768 / 864 / 1152 |
|---|---|---|
| gcc -O0 | 통과 | 통과 |
| gcc -O2 | 통과 | 통과 |
| clang -O3 | 통과 | 통과 |
| gcc -O1 + ASan + UBSan | 통과 | 통과 |
| clang -O1 + ASan + UBSan | 통과 | 통과 |
| KpqClean_ver2, gcc -O2 | | 통과 (세 파라미터) |

- 정의되지 않은 동작은 보고되지 않았다.
- 처음에 clang `-fsanitize=integer`도 켰는데, KAT 도구 `kat/aes.c:42`에서 멈췄다. 이 검사는 정의된 동작인 부호 없는 감김까지 잡는다. 그래서 행렬에서는 뺐다. 대신 라이브러리 코드만 보는 `ntru-plus-intprobe.sh`를 따로 만들었다 (5절).
- 경고는 KAT 도구 `rng.c`의 부호 비교 2건뿐이다.

## 4. 규모와 구조

기준(`main`) NTRU+768: 라이브러리 C 약 1,240줄(헤더 포함, `randombytes.c` 제외). 파라미터별로 폴더가 따로 있고 `params.h`, `poly.c`(NTT 층 구성, zeta 표, `baseinv`/`basemul`의 차수 d)만 다르다. `fips202/`와 `randombytes.c`는 변환하지 않는다. 각각 RustCrypto `sha3`와 호출자가 주는 난수(`rand_core`)로 대체한다.

| 파라미터 | n | q | d | NTT 층 (명세 표 5) | pk = ct | sk |
|---|---|---|---|---|---|---|
| NTRU+768 | 768 | 3457 | 4 | 1 / 1 / 5 | 1152 | 2336 |
| NTRU+864 | 864 | 3457 | 3 | 1 / 2 / 4 | 1296 | 2624 |
| NTRU+1152 | 1152 | 3457 | 4 | 1 / 2 / 4 | 1728 | 3488 |

공유키는 모두 32바이트다. 환은 Z_q[x]/(x^n − x^{n/2} + 1)이다.

### 4.1 함수 목록과 등급 후보

등급은 SMAUG-T와 같은 기준이다 (ADR-0009: 상수 시간 핵심만 사람 검토 C, 나머지는 AI 작성과 도구 검증 B, 단순 A). 2단계에서 확정한다.

| 파일 | 함수 | 역할 | 비밀 입력 | 등급 후보 |
|---|---|---|---|---|
| `kem.c` | `crypto_kem_keypair`, `genf_derand`, `geng_derand`, `crypto_kem_keypair_derand` | 키 생성 (f, g 거부 루프) | 예 | B |
| | `crypto_kem_enc`, `crypto_kem_enc_derand` | 캡슐화, pk 검사 | m, r | B |
| | `crypto_kem_dec` | 역캡슐화, 명시적 거부, ss 마스크 | 예 | **C** |
| `poly.c` | `barrett_reduce`, `montgomery_reduce`, `fqmul` | 모듈러 축소 | 예 | B |
| | `poly_ntt`, `poly_invntt` | 혼합 기수(2, 3) NTT | 예 | B |
| | `fqinv`, `baseinv`, `poly_baseinv` | 페르마 역원, 블록 역원, 가역성 판정 | 예 | **C** |
| | `basemul`, `poly_basemul`, `poly_add`, `poly_sub`, `poly_triple` | NTT 영역 연산 | 예 | B |
| | `poly_crepmod3` | mod ±3 | 예 | **C** |
| | `poly_cbd1` | CBD(η=1) 샘플러 | 예 | B |
| | `poly_sotp_encode`, `poly_sotp_decode` | SOTP 인코딩, 복호와 유효성 판정 | 예 | **C** (decode) / B |
| | `poly_tobytes`, `poly_frombytes` | 12비트 직렬화, 정규 인코딩 검사 | 예 | B |
| | `poly_clear` | 소거 | | A (`zeroize`) |
| `symmetric.c` | `hash_f`, `hash_g`, `hash_h` | SHAKE256, 도메인 바이트 0x00/0x01/0x02 | g, h는 예 | A |
| `util.h` | `u8_verify`, `u8_clear`, `i16_clear` | 비교, 소거 | 예 | **C** (verify) / A |

### 4.2 SMAUG-T와 공통으로 쓸 부분

SHAKE256(`sha3`), KEM 트레이트 연결, 소거(`zeroize`), 값 장벽(공통 설계 6.2절)은 SMAUG-T 것을 쓴다. NTT와 Montgomery/Barrett 축소는 SMAUG-T(Toom-Cook)에 없어 새로 쓴다.

## 5. 위험한 구문 (방법론 1.8의 구문 색)

| 색 | 위치 | Rust에서 다룰 방법 |
|---|---|---|
| 노랑: 파라미터별 폴더 복제 | 세 폴더의 `params.h`, `poly.c` | 파라미터 트레이트와 const 제네릭. d=3과 d=4의 `baseinv`/`basemul`은 따로 쓴다 |
| 노랑: `volatile`로 만든 마스크와 소거 | `poly_sotp_decode`의 `volatile uint8_t mask`, `util.h`의 `u8_clear`/`i16_clear` | 값 장벽은 공통 설계 6.2절의 방식을 쓰고, 소거는 `zeroize`를 쓴다 |
| 구현 정의: 음수의 오른쪽 시프트 | `(t >> 15) & Q` (`poly_tobytes`, `poly_crepmod3`), `montgomery_reduce`의 `>> 16`, `barrett_reduce`의 `>> 26` | Rust의 부호 있는 `>>`는 산술 시프트라 결과가 같다 |
| 구현 정의: 축소 변환 | `montgomery_reduce`의 `(int16_t)a * QINV` → `int16_t`, `poly_tobytes`의 바이트 저장 | Rust에서는 `as i16`, `as u8`로 명시한다 |
| 의도한 감김 | `poly_frombytes`의 `(q-1) - t` (부호 없는 감김으로 범위 검사), `poly_sotp_decode`의 `-fail`, `u8_verify`의 `-(uint64_t)acc` | Rust에서는 `wrapping_sub`/`wrapping_neg`. 디버그 빌드의 넘침 panic을 피해야 한다 |
| 경고: `poly_sub`, `poly_triple`은 축소하지 않음 | 다음 `basemul` 입력이 커진다 | 3절의 UBSan과 아래 정수 탐침에서 넘침은 보이지 않았다. Rust에서도 같은 범위 가정을 주석으로 남긴다 |

빨강 구문(스레드, 인라인 어셈블리, 포인터와 정수 변환, 힙)은 기준 코드에 없다. 어셈블리는 `Additional_Implementation/`에만 있고 범위 밖이다.

정수 탐침(`ntru-plus-intprobe.sh`: clang `-fsanitize=implicit-conversion,unsigned-integer-overflow`, KAT 도구와 fips202는 제외)이 KAT 실행에서 찾은 곳은 이렇다. 기준 `main` 768: `poly.c:83`(montgomery 축소 변환), `125`, `126`(`poly_tobytes` 바이트 저장), `260`(sotp `-fail`). 864와 1152는 줄 번호만 다르다. 모두 의도한 동작이며 Rust에서 명시적으로 써야 하는 곳이다.

### 난이도 판정

| 기준 | 판정 | 근거 |
|---|---|---|
| 구문 | L2 | 노랑이 있고 빨강은 없음 |
| 환경 | L1 | 입력만 받아 출력을 냄. 난수는 호출자가 줌 |
| 규모 | L1 | 파라미터당 1,300줄 이하 |
| **종합** | **L2** | |

## 6. 상수 시간 관점

### 6.1 원본이 한 일

- `main`에는 SUPERCOP `crypto_declassify` 표시가 있다 (`util.h`의 `ntruplus_declassify`). 원저자가 "공개해도 되는 값"으로 본 곳은 두 군데다. 하나는 키 생성 거부 루프의 성공 여부(`kem.c:131`, `137`)이고, 다른 하나는 `poly_frombytes`의 정규 인코딩 실패 여부(`poly.c:162`)다. TIMECOP류 검사를 염두에 둔 것으로 보인다.
- SMAUG-T v1.2.1(`ct.h`)과 달리 **값 장벽이 거의 없다.** `volatile`을 쓴 곳은 `poly_sotp_decode`의 마스크 하나(`poly.c:236`)뿐이다. `7691c1b` 메시지는 "keep SOTP failure masking branchless"다. 해시로 묶인 zip에는 이것도 없다.
- 명세 40쪽: 역원은 확장 유클리드 대신 페르마 소정리(a^{q−2})로 구한다. 이유는 부채널 위험을 줄이기 위해서다 (`fqinv`, 고정 덧셈 사슬).

### 6.2 의심 지점

| 위치 (`main` 768) | 내용 | 1차 판단 |
|---|---|---|
| `poly.c:453` `baseinv`의 `if (t3 == 0) return`, `poly.c:489`, `496` | 비밀 f, g의 블록이 가역이 아니면 바로 빠져나간다. `declassify`는 루프가 끝난 뒤(`kem.c:131`)에 있어 이 분기는 표시 밖이다 | 받아들인 f, g는 모든 블록이 가역이므로 실행 경로가 항상 같다. 버린 후보의 정보만 샌다. **동적 도구는 이곳을 누출로 표시할 것이다.** SMAUG-T `hwt` 거부 루프와 같은 오탐 처리 기준을 ct-study에서 정한다 |
| `kem.c:127-138` 키 생성 `do-while` | 반복 횟수가 시드에 따라 달라짐 (1152는 한 번에 가역일 확률이 약 0.51, IETF 초안) | 반복 횟수는 받아들인 키와 독립. 원저자도 `declassify`로 공개 처리 |
| `kem.c:311` `ss[i] = buf2[i] & ~(-fail)` | 비밀 `fail`(int8)로 공유키를 마스크. 값 장벽 없음 | **ct-study 1순위.** SMAUG-T v1.2.1이 장벽을 넣은 `cmov`와 같은 자리다. 컴파일 결과가 분기나 조건 이동으로 바뀌는지 본다 |
| `util.h:32` `u8_verify` | `(-(uint64_t)acc) >> 63`. 값 장벽 없음 | 위와 같은 이유로 1순위 |
| `poly.c:258-263` `poly_sotp_decode` 마스크 | `main`은 `volatile`, zip은 일반 변수 | zip과 `main`을 같은 행렬로 비교하면 `volatile` 하나의 효과를 독립적으로 잴 수 있다 |
| `poly.c:630-632` `poly_crepmod3`, `poly.c:121-123` `poly_tobytes` | `(t >> 15) & Q` 마스크 산술 | SMAUG-T `flipabs`와 같은 유형. 1차 판단은 안전, 바이너리로 확인 |
| `kem.c` `crypto_kem_dec`의 반환값 | 명시적 거부: 실패 여부를 반환값으로 공개 (명세 Algorithm 13의 ⊥) | 설계상 공개. Rust API(`Decapsulate`)에서 실패를 어떻게 돌려줄지는 2단계 결정 사항 |
| `kem.c:277` `poly_frombytes(&f, sk)` 실패 분기 | sk가 비정규면 바로 빠져나감 | sk의 형식 오류는 키마다 고정된 값이라 비밀이 아님. 원저자도 `declassify` 처리 |
| `symmetric.c` `hash_f` | 입력 `data`를 지우지 않음 | 입력이 pk(공개)이므로 문제없음. `hash_g`, `hash_h`는 지운다 |

### 6.3 알려진 공격과 문제 (조사 보조 결과, 원문은 2단계 전까지 확인)

- CCA 공격 (ePrint 2023/1188 "A Novel CCA Attack for NTRU+ KEM", Lee·Lee·Ryu·Park; 원문은 Jeff가 받아 확인, 2026-12-10): 조작된 암호문을 넣으면 SOTP 역변환 Inv의 중간값 M + u2가 이진이 아니게 된다. 당시 구현은 각 성분에 `&0x1`을 붙여 출력을 강제로 이진으로 만들었고, 이 모호성을 이용해 세션키를 복구한다. 모든 파라미터에 해당했다. 논문은 이진이 아니면 거부하도록 고치라고 제안했고, v1.1(2023-09)에서 고쳐졌다. `main`에서는 `poly_sotp_decode`(`poly.c:248`, `257`)가 `fail |= t2`로 중간값을 모아 `fail >>= 1`로 이진 여부를 검사한다. **이 검사가 이 공격의 방어이므로 Rust에서 빠뜨리거나 `& 1`로 바꾸면 안 된다.** 3단계에 Inv 중간값이 2가 되는 암호문 벡터를 넣는다. 등급 C 후보로 둔 이유와 같다 (4절).
- 비정규 인코딩: 2026-07-10 명세, IETF 초안 3.5절, `main` `e12445a`에서 다룬다 (BUG-NTRU-001).
- IETF 초안 3.7절: 역캡슐화 중 G(r)의 누출(UXT21 인용)을 다룬다. 초안은 이 분석이 아직 끝나지 않았다고 쓰고, G를 상수 시간으로 구현하라고 권한다. 검증 과정의 검사도 상수 시간이어야 한다고 쓴다.
- NTRU+ 구현에 대한 부채널 공격 논문은 찾지 못했다 (ADR-0002의 판단과 같음). 2026년 ePrint 4편은 Jeff가 받아 확인했다 (2026-12-10, 원문은 `reference/ntru-plus/downloads/`). 모두 NTRU+ 논문이지만 부채널 공격 논문은 없다.
  - 2026/1191 "Accelerating NTRU+ Key Generation via Hierarchical Batch Inversion" (Kim·Cho·Park): NTT 영역의 base inversion을 Montgomery trick으로 묶어 키 생성을 빠르게 한다. 분모가 0인 표본은 키 생성에서 버려진다고 쓴다. 6.2절의 `baseinv` 조기 반환을 "버린 후보에서만 갈라진다"고 본 판단과 같다.
  - 2026/1410 "A Memory-Efficient and Assembly-Optimized Implementation of NTRU+" (Cho·Bang·Sim·Seo, 한성대): Cortex-M4 메모리 절약과 어셈블리 NTT. 모든 단계를 상수 시간으로 구현했다고 쓴다.
  - 2026/2527 "How Secure are NTRU+ Keys? Analysing the Best Module Attacks" (de Perthuis·Trenkić): 모듈 격자 공격의 이득은 4–10 블록 크기, Core-SVP 기준 최대 3비트 감소. 파라미터는 안전하다고 결론짓는다. 구현에는 영향이 없다.
  - 2026/2568 "Efficient NTRU+ Implementations on Cortex-M" (Cho·Sim·Lee·Chattopadhyay·Lee·Seo, 한성대): Cortex-M0+/M3/M4/M7 구현. M3에서 피연산자에 따라 일찍 끝나는 `UMULL`/`SMULL`을 피한다고 쓴다. 이 구현과는 대상이 다르지만, 논문 관련 연구로 인용할 수 있다.

## 7. 기존 Rust 구현

| 구현 | 따르는 판 | 비고 |
|---|---|---|
| 한성대 `kpqc-ntru-plus` (yulim4hyoung/kpqc-rust `3748ed7`) | **v2.2.1** | 포함된 KAT가 v2.2.1 KEM KAT와 SHA-256까지 같다 (768: `ad30dbb8…`). `hash_f`는 SHA-256이고, 최종판은 SHAKE256이다. 그래서 **최종판 KAT와 출력이 다르다.** `Cargo.toml` 주석은 "KpqClean_ver2 NTRU+ uses SHA-256"이라고 쓴다. 이 주석은 당시에는 맞았다: KpqClean_ver2는 `2033b51`(2026-06-24, "Update 2026-01-30 version") 전까지 `crypto_kem/NTRU+KEM{768,864,1152}/clean`에 `hash_f`가 SHA-256인 판을 두었다. 그 커밋에서 폴더가 `NTRU+{768,864,1152}`로 바뀌고 SHAKE256인 최종판으로 교체됐다. 한성대 구현은 교체 전 KpqClean_ver2를 따랐고, 그 뒤 따라가지 않았다. 현재 KpqClean_ver2(`c20b422`)는 최종판 KAT를 재현한다 (3절). 비정규 인코딩 검사는 없다. `zeroize`는 쓰고, 값 장벽(`black_box` 등)은 없다. 기본 기능은 `forbid(unsafe_code)`이고, `no_std` 선언은 없다 |
| crates.io `kpqc` 0.2.1 (2026-10-09) | 조사 보조 결과: `main` `3991b2a` (2026-08-14) | C를 `cc`로 빌드하는 래퍼다. 저장소 링크(github.com/KpqC/kpqc-rust)는 404 |
| crates.io 이름 | | `ntru-plus`, `ntruplus`, `ntru_plus` 모두 비어 있음 (2026-12-10, crates.io API 404) |

**ct-study에 미치는 영향 (ADR-0013):** 한성대 NTRU+는 최종판과 출력이 다르다. 그래서 C 참조와 같은 입력으로 결과를 비교하는 방식은 쓸 수 없다. 상수 시간 검증 자체(비밀 입력을 바꿔 가며 추적)는 판과 상관없이 할 수 있다. 논문에서는 "v2.2.1 기준"이라고 밝힌다.

**알림:** 한성대 구현이 v2.2.1을 따른다는 점은 원본 버그가 아니므로 `bugs/`에 넣지 않는다. 한성대 팀에는 알리지 않는다 (Jeff 결정, 2026-12-10). NTRU+는 한성대 구현 뒤에 개정됐으므로 최신판이 반영되지 않은 것은 당연하고, 한성대 구현의 결함이 아니다. 따라서 ADR-0001의 "결함을 찾으면 그 팀에 먼저 알린다"에 해당하지 않는다. 새 판이 나왔다는 사실을 따로 알릴 이유도 없다. 논문에서는 "v2.2.1을 따름"을 사실로만 적는다.

이 창에서는 한성대 크레이트를 빌드하지 않았다. 빌드 스크립트(`build.rs`)를 실행하게 되므로 자동 권한에서 막혔다. 위 판단은 파일 해시와 소스 대조에 근거한다.

## 8. 원본 버그

| 번호 | 대상 | 요약 | 상태 |
|---|---|---|---|
| BUG-NTRU-001 | 해시로 묶인 zip (`KpqC-Final`) | 비정규 인코딩(계수 ≥ q)을 받아들임. 2026-07-10 명세 위반 | `main` `e12445a`에서 수정됨. 해시로 묶인 패키지는 그대로라서 알림 (2026-12-10, https://github.com/ntruplus/reference/issues/1) |
| BUG-NTRU-002 | 해시로 묶인 zip, KpqClean_ver2 | NTRU+864만 SOTP 복호 실패 시 `msg`를 지우지 않음. 출력에는 영향 없음 | `main` `7691c1b`에서 수정됨 |

기준 코드(`main` `0c64867`)에서 새로 찾은 원본 버그는 없다.

## 9. 2단계로 넘기는 결정 사항

1. 명시적 거부를 RustCrypto `Decapsulate`로 어떻게 표현할지. 0 공유키를 돌려줄지, `Err`를 돌려줄지.
2. pk, ct, sk의 정규 인코딩 검사를 어디서 할지. 타입을 만들 때(`TryFrom`) 할지, 연산할 때 할지.
3. `ss` 마스크, `u8_verify`, sotp 마스크에 쓸 값 장벽 (공통 설계 6.2절의 방식 재사용).
4. 세 파라미터의 NTT 층 구성을 const 제네릭 하나로 표현할지, 파라미터별 모듈로 둘지.
5. 계산기 API 의견(`docs/calc/API-feedback.md`) 반영.

## 10. 산출물

- [x] 이 보고서
- [x] `docs/project/references.md` NTRU+ 절 (받은 파일의 출처와 해시)
- [x] `tools/ref-build/ntru-plus-kat.sh`, `ntru-plus-matrix.sh` (재현 빌드와 KAT 비교)
- [x] `tools/ref-build/ntru-plus-intprobe.sh` (정수 감김, 축소 변환 위치)
- [x] `bugs/BUG-NTRU-001.md`, `002.md`
- [x] `upstream-notice-draft.md` (BUG-NTRU-001 알림 초안, 2026-12-10 추가)
- [x] ADR-0014 기준 버전 (승인), ADR-0013 논문 범위 (승인)

## 완료 조건

| 조건 | 예/아니오 | 근거 |
|---|---|---|
| 범위와 목표가 합의됨 | 예 | 착수 기술서, ADR-0001, 0002, 0013 |
| 원본이 변환 환경에서 재현됨 | 예 | 3절. 3개 파라미터, 5가지 빌드 조건, 기준 코드와 해시로 묶인 판 모두 KAT 일치 |
| 대상 코드 전체가 파악됨 | 예 | 4~6절 |
| 원본 버그가 기록되고 처리 방침이 정해짐 | 예 | 8절, `bugs/` |
| 라이선스가 확인됨 | 예 | 2절 |
| 기존 구현과 비교됨 | 예 | 7절 (한성대 구현은 정적 확인만) |
| 기준 버전이 승인됨 | 예 | ADR-0014 승인 (2026-12-10) |
