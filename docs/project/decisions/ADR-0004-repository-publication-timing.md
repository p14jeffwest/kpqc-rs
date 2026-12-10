# ADR-0004 Repository Publication Timing

- 날짜: 2026-12-07
- 결정한 사람: Jeff
- 상태: 승인

## 결정

github.com/p14jeffwest/kpqc-rs 를 비공개로 시작한다. SMAUG-T v0.1을 crates.io에 올리는 날 공개로 바꾼다.

## 이유

- 원격 백업과 단계별 이력을 처음부터 남긴다.
- 공개 전에는 계획과 진행 상황을 드러내지 않는다.
- 상수 시간 결함을 발견하면 해당 팀에 먼저 알려야 한다.

## 공개 전에 확인할 것

- `docs/ct-study/`의 미발표 실험 자료를 공개 저장소에 둘지
- 알리지 않은 결함이 기록에 남아 있지 않은지

## 추가 결정 (2026-12-09, Jeff): 공개 뒤의 개발 저장소

저장소를 공개하면 그 뒤에 푸시하는 진행 중인 작업과 알리지 않은 결함 기록이 바로 보인다. 그래서 저장소를 둘로 나눈다.

| 원격 | 저장소 | 공개 | 올리는 것 |
|---|---|---|---|
| `public` (2026-12-10 전에는 `origin`) | github.com/p14jeffwest/kpqc-rs | 공개 | 릴리스된 것만. `main`과 릴리스 태그 |
| `dev` | github.com/p14jeffwest/kpqc-rs-dev | 비공개 | 진행 중인 작업. 알고리즘별 브랜치(예: `ntru-plus`)와 그 단계 태그 |

- 진행 중인 커밋은 `main`이 아니라 브랜치에 두고 `dev`에만 푸시한다.
- 릴리스 때만 공개 저장소 주소를 직접 적어 푸시한다: `git push https://github.com/p14jeffwest/kpqc-rs.git main <태그>`. 그다음 `git fetch public`으로 공개 상태를 갱신한다.
- 알고리즘 하나를 릴리스할 때 원저자 알림을 먼저 끝낸다. 그다음 브랜치를 `main`에 합쳐 공개 저장소에 푸시한다.
- 릴리스와 상관없는 문서 정리(예: 공통 규칙)는 `main`에 바로 커밋해도 된다. 단, 다른 알고리즘의 진행 상황이나 알리지 않은 결함이 들어 있으면 브랜치로 보낸다.
- 이력은 하나로 이어진다. 공통 부분(`docs/project`, `verify/`, `tools/`)도 나누지 않는다.
- 검토한 다른 안: 공개 저장소에서 모두 공개로 개발(알리지 않은 결함이 드러남), 알고리즘별 저장소(공통 부분이 흩어짐), smaug-t만 따로 공개 저장소(crates.io 링크를 바꿔 다시 올려야 함).

### 안전 장치 (2026-12-10, Jeff)

공개 저장소에 진행 중인 작업이 실수로 올라가지 않도록 세 겹으로 막는다.

1. 로컬 `pre-push` 훅. 원본은 `tools/git-hooks/pre-push`이고 `.git/hooks/pre-push`에 복사해 둔다. 공통 `.git`에 있으므로 모든 worktree에 적용된다. 공개 원격(`kpqc-rs`)으로 갈 때만 검사한다.
   - 브랜치는 로컬 `main` → 원격 `main`만 허용한다. 다른 브랜치, 다른 로컬 브랜치를 `main`으로 푸시, 원격 ref 삭제는 거부한다.
   - 태그는 공개 `main`이나 지금 푸시하는 `main`에 포함된 커밋을 가리킬 때만 허용한다.
   - `main` 푸시에서 다음이 있으면 거부한다: 커밋 메시지가 `WIP`, `fixup!`, `squash!`로 시작하거나 `DO-NOT-PUBLISH`를 포함, 추적 파일에 `DO-NOT-PUBLISH` 표시, 상태가 `기록`(아직 알리지 않음)인 `docs/*/bugs/BUG-*.md`.
   - 새로 클론하면 `cp tools/git-hooks/pre-push .git/hooks/`를 다시 하고, 2번 원격 설정도 다시 한다.
2. 원격 설정. 공개 원격 이름은 `public`이고 `origin`은 없다. 그래서 습관적인 `git push origin`은 실패한다. `public`은 받아오기만 하고 푸시 주소는 막아 두었다(`pushurl`을 일부러 잘못된 값으로). `main`은 `dev/main`을 따라가고, `remote.pushDefault=dev`라서 대상 없는 `git push`는 비공개 `dev`로 간다.
3. GitHub `kpqc-rs` Ruleset. `main` 외 브랜치 생성 금지, `main` 삭제와 force push 금지. 훅을 건너뛰거나 다른 PC에서 푸시해도 서버가 막는다.

공개하면 안 되는 파일이나 커밋에는 `DO-NOT-PUBLISH`를 적어 둔다.
