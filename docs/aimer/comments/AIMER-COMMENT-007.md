# AIMER-COMMENT-007 Handling of RNG and allocation failures

- 발견일: 2026-12-26
- 발견 단계: 1
- 종류: 기능 (오류 처리)
- 대상: 참조 코드 `1453a7c` `sign.c`, `common/fips202.c`
- 상태: 원본에 알림 (2026-12-29, 메일)

## 정의

| 곳 | 내용 |
|---|---|
| (a) `sign.c` `crypto_sign_keypair`, `crypto_sign_signature` | `randombytes`의 반환값을 보지 않는다. 난수 생성이 실패하면 초기화하지 않은 스택 값으로 키를 만들거나 서명한다 |
| (b) `sign.c` 563–571행 `crypto_sign_verify_internal` | `malloc`이 실패하면 해시 상태 `ctx_e`, `ctx_h1`, `ctx_h2`를 놓아주지 않고 돌아간다 (메모리 누수) |
| (c) `common/fips202.c` | 상태 할당에 실패하면 `exit(111)`로 프로세스를 끝낸다 |
| (d) `sign.c` `crypto_sign` | `memcpy(sm, m, mlen)`은 `sm == m`이면 정의되지 않은 동작이다. `crypto_sign_open`은 `memmove`를 쓴다 |
| (e) `sign.c` 163행, 634행 | `delta_pt_bytes`의 주소로 이어지는 구조체 멤버까지 읽는다. 원저자가 주석에 적어 두었고, 모든 멤버가 바이트 배열이라 실제로는 붙어 있다 |

## 재현

코드 읽기로 확인했다. 할당 실패나 난수 실패를 일으켜 돌려 보지는 않았다. KAT 도구의 난수 생성기는 실패하지 않으므로 KAT로는 드러나지 않는다. (d)와 (e)는 ASan과 UBSan이 보고하지 않았다 (보고서 3절).

## 올바른 동작

영문 명세 알고리즘 8 5행과 알고리즘 10 4행은 난수 생성에 실패하면 중단하라고 한다.

## 처리 결정

- Rust는 `TryCryptoRng`의 오류를 호출한 쪽에 돌려준다. (b)–(e)는 Rust에 해당하는 코드가 없다.
- 출력에 영향 없음.

## 외부 알림

메일로 알린다 (Jeff 2026-12-29). 본문은 `../upstream-notice-mail-ko.md`. 2026-12-29에 보냈다.
