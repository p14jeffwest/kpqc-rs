# AIMER-COMMENT-006 The reference code does not clear secret values

- 발견일: 2026-12-26
- 발견 단계: 1
- 종류: 참고 사항 (비밀값 소거. 명세는 요구하지 않는다)
- 대상: 참조 코드 `1453a7c` `sign.c`, `aim3.c`, `tree.c`, `hash.c`, `common/fips202.c` 전체
- 상태: 원본에 알림 (2026-12-29, 메일)

## 정의

키 생성과 서명이 끝난 뒤 비밀값을 지우는 코드가 없다. 힙은 지우지 않고 `free`하고, 스택 변수와 해시 상태도 그대로 둔다.

| 값 | 곳 |
|---|---|
| `pt`, 체 원소로 바꾼 `pt_gf`, S-box 출력 | 스택: `crypto_sign_keypair`, `aim3_nozeroinpsb`, `run_phase_1` |
| 솔트와 루트 시드를 만든 해시 상태, `root_seeds`, `randomness` | 스택과 힙: `run_phase_1`, `crypto_sign_signature` |
| 모든 시드 노드, 참가자별 몫, α와 v의 몫 | 힙: `nodes`, `mult_chk`, `alpha_shares`, `v_share` |

열리지 않은 참가자의 시드나 몫이 하나라도 남으면 공개된 서명과 합쳐 `pt`를 계산할 수 있다 (모든 몫의 합과 공개된 Δ로 `pt`가 정해진다). 그래서 `pt`뿐 아니라 시드 노드도 비밀키와 같은 등급으로 다뤄야 한다.

## 재현

- 코드 읽기: 소거 함수나 `free` 앞의 `memset`이 한 곳도 없다.
- 스택: `tools/ref-build/aimer-probe.sh mem`. gcc 15.2 -O3에서 키 생성과 서명 뒤에 `pt`가 각각 한 곳 남는다 (여섯 파라미터 모두). clang 21 -O3은 128에서 서명 뒤 한 곳.
- 해제한 힙 블록에서 `pt` 바이트열 자체는 찾지 못했다. 시드 노드와 몫은 코드로만 확인했다.

## 올바른 동작

명세는 소거를 요구하지 않는다. 이 프로젝트의 공통 설계 6.3절은 비밀키, 시드, 비밀을 흡수한 해시 상태를 지우라고 한다.

## 처리 결정

- Rust는 위 표의 값을 모두 지운다. 범위와 비용은 2단계에서 정한다.
- 출력에 영향 없음.
- 5단계: 스택 검사로 `pt`와 시드가 남는지 확인한다.

## 외부 알림

메일로 알린다 (Jeff 2026-12-29). 본문은 `../upstream-notice-mail-ko.md`. 2026-12-29에 보냈다.
