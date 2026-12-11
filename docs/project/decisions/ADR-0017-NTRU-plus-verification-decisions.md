# ADR-0017 NTRU+ Stage 5 Verification Decisions

- 날짜: 2026-12-11
- 결정한 사람: Jeff
- 상태: 승인 (2026-12-11, V-1~V-4)

## 배경

NTRU+ 5단계. 검증 창이 4단계 구현(`crates/ntru-plus`, 커밋 cb7b51b, 태그 `ntru-plus/stage-4`)을 3단계 시험(T1~T8)과 잠긴 baseline으로 검증한다. 결과는 `docs/ntru-plus/5-conversion-certificate.md`에 있다. 진행 방식은 SMAUG-T 5단계(ADR-0010)와 같다.

- 기능은 C와 같다. KAT 300/300, baseline 157,676건, 누적 시험 30,000회, 무작위 차등 1시간 5,830만 건, 퍼징 4개 대상 × 1시간 870만 회 모두 차이 0, 충돌 0이다.
- 성능은 기준 안이다 (C의 0.77~1.02배).
- **스택은 키 생성에서 기준을 넘는다.** 기준은 연산마다 Rust ≤ 2 × max(C, 16 KiB)다 (ADR-0010 E-1, 공통 품질 기준).
  - `KeyInit`: 31 / 35 / 43 KiB
  - `hazmat::keypair_derand`: 39 / 43 / 59 KiB
  - 값은 768 / 864 / 1152 순서다. C는 모두 16 KiB 이하라 기준은 32 KiB다.
- 24시간 퍼징은 메인 창이 Jeff의 집 Linux 노트북에서 돌린다 (Jeff 승인 "네, 퍼징 포함"). 노트북은 비공개 저장소를 직접 받을 수 없다. C 참조 코드(`reference/`)는 저장소에 없다 (`.gitignore`).

## 결정

1. **V-1: 노트북은 C 참조 코드를 공개 원본에서 받는다.**
   - `verify/scripts/ntru-plus-fetch-ref.sh`가 github.com/ntruplus/ntruplus의 `0c64867`에서 `Reference_Implementation`을 받는다.
   - 받은 파일은 baseline을 만든 해시(`baseline/ntru-plus/ref-sources.sha256`, 57개)로 검사한다.
   - 저장소에 제3자 C 코드를 넣지 않는다. `.gitignore`의 `reference/` 방침과 같다.
2. **V-2: 5단계의 상수 시간 검사는 T8 정적 검토로 한다** (SMAUG-T와 같음).
   - 검토 대상은 비밀값 분기·첨자, 값 장벽, 실패 비트 누적, 소거 지점이다.
   - 컴파일 결과의 측정(동적 추적, 바이너리 분석, 통계)은 ct-study(ADR-0001)에서 한다.
3. **V-3: 1시간 퍼징 말뭉치를 최소화해 커밋한다.**
   - `cargo fuzz cmin`으로 줄여 `verify/fuzz-ntru-plus/corpus/<대상>/`에 둔다 (417개 파일).
   - 24시간 퍼징은 이 말뭉치에서 시작한다.
4. **V-4: 키 생성 스택은 v0.1 전에 구현 창이 기준 안으로 줄인다** (SMAUG-T E-1과 같음).
   - 구현 창의 2차 작업 뒤 검증 창이 T1~T7과 강도·성능·스택 측정을 다시 한다.
   - 기준과 측정 방법(증명서 7절, ADR-0010 R-5의 직접 경로)은 바꾸지 않는다.
   - 24시간 퍼징은 2차 구현을 대상으로 한다.

검증 창이 정한 것 (묻지 않음):

- **Rust 어댑터:** `verify/ntru-plus-tests/src/target_rust.rs`는 검증 창이 직접 썼다 (`4-intervention-log.md` R-2 (a), SMAUG-T ADR-0009 R-3과 같음). 이름 대응은 그 문서 5절만 봤다. 구현 창의 어댑터 전체판(공유 노트 폴더)은 보지 않았다.
- **퍼징 크레이트 위치:** `verify/fuzz-ntru-plus/`에 자체 워크스페이스로 따로 둔다. `verify/fuzz`(SMAUG-T)와 합치면 SMAUG-T C 코드도 있어야 빌드된다. 실행할 때 `--fuzz-dir .`를 준다.
- **스택·성능 측정 연산:**
  - 키 생성은 `kem_keypair_derand`(C `crypto_kem_keypair_derand`)로 잰다.
  - 공개 API `KeyInit`도 따로 잰다 (C는 같은 재유도 규칙의 조합 함수).
  - 캡슐화는 `kem_enc_derand`로, 역캡슐화는 `kem_dec`(`decapsulate_c`)로 잰다. 스택은 공개 API `TryDecapsulate`로 잰다.

## 다른 선택지와 버린 이유

- **V-1 C 코드를 저장소에 포함:** 오프라인 빌드는 되지만 공개될 저장소에 제3자 코드(MIT·NIST·BearSSL 고지)가 들어간다. 공개 원본이 커밋 단위로 남아 있고, 해시 검사로 같은 파일임을 확인할 수 있다.
- **V-2 valgrind 기반 동적 검사 추가:** 5단계를 반나절 늘린다. 같은 종류의 측정을 ct-study에서 구현 간 비교로 하므로 중복이다.
- **V-3 빈 말뭉치로 시작:** 1시간 동안 얻은 커버리지를 노트북이 다시 찾아야 한다. 최소화한 말뭉치는 54 KB다.
- **V-4 기록만 하고 통과:** 공통 품질 기준에 예외가 생긴다. 키 생성은 임베디드(`no_std`) 대상에서도 쓰이고, SMAUG-T는 같은 기준을 2차 구현으로 맞췄다.

## 영향

- 구현 창: 2차 작업(키 생성 스택). ADR-0015의 상수 시간·소거 규칙은 그대로 지킨다. 출력은 바뀌면 안 된다 (baseline 그대로).
- 검증 창: 2차 검증. 증명서를 2차 수치로 갱신한다. baseline은 바꾸지 않는다.
- 메인 창: 24시간 퍼징은 2차 구현 커밋으로 노트북에서 돌린다. 결과는 증명서 4.1절에 넣는다.
