# ADR-0021 Resume HAETAE and AIMer Implementation

- 날짜: 2026-12-26
- 결정한 사람: Jeff (초안: HAETAE 창)
- 상태: 승인 (2026-12-26)

## 배경

- HAETAE 1단계(분석)는 2026-12-12에 끝났다 (ADR-0019, 태그 `haetae/stage-1`). 그때 구현은 뒤로 미뤘다 (`docs/haetae/1-analysis-report.md` 11절 5).
- KpqC의 네 알고리즘 가운데 SMAUG-T와 NTRU+는 crates.io에 0.1.0을 냈다. 남은 것은 서명 두 개, HAETAE와 AIMer다.
- crates.io `kpqc` 0.3.0(2026-12-12)은 네 알고리즘을 모두 순수 Rust로 제공한다. HAETAE는 1.2.0이라 1.2.1과 서명이 호환되지 않고, `std`가 필요하며 `signature` 트레이트가 없다 (2026-12-27에 더한 사실. 결정은 그대로다).
- 2026-12-09에 GitHub에 다른 순수 Rust HAETAE 1.2.1 구현(`f-hc/kpqc-haetae`)이 올라왔다. 이 구현은 crates.io에 없다 (2026-12-26 확인). 이 구현은 `no_std`가 아니다. 2026-12-21의 `develop` 브랜치는 `signature` 트레이트를 더했고, 라이선스를 Anthropic과 그 대리인을 제외하는 조건("NO CLAUDE")을 붙인 MIT·Apache 변형으로 바꿨다.

## 선택지

1. 지금 HAETAE를 다시 시작하고, AIMer는 HAETAE 다음에 한다.
2. 지금 AIMer를 먼저 한다.
3. 둘 다 미룬다.

## 결정

1을 택한다 (Jeff 2026-12-26).

- **HAETAE:** 1단계 보강(줄 단위 대조, 부채널 문헌, 다른 구현 재확인)을 마치고 2단계 설계로 간다. 2단계 결정은 ADR-0022에 모은다.
- **AIMer:** HAETAE 다음이다. 1단계(분석)는 HAETAE 2단계가 승인된 뒤 시작할 수 있다. 분석은 크레이트 코드와 겹치지 않기 때문이다. 2단계(설계)는 HAETAE 4단계가 끝난 뒤 시작한다. HAETAE에서 정한 서명 API 원칙(ADR-0022)을 실제 코드로 확인한 다음에 따르기 위해서다.
- **다른 구현과의 관계:** `f-hc/kpqc-haetae`가 있어도 진행한다. 이 프로젝트의 차별점은 `no_std`, 상수 시간 검증 기록, 방법론 문서다. 이 프로젝트의 코드는 그 구현을 읽거나 참고하지 않는다. `develop` 브랜치의 라이선스가 이 프로젝트의 작업 방식(AI 보조)을 제외하고, 출처를 깨끗하게 지키는 편이 낫기 때문이다. 크레이트 이름(`haetae-sig`)도 그 구현의 이름(`kpqc-haetae`)과 겹치지 않는다.

## 영향

- `docs/haetae/README.md`의 2단계를 "진행 중"으로 바꾼다.
- 1단계 보고서 11절 결정 5(구현을 뒤로 미룸)는 이 ADR로 바뀐다.
- `reference/haetae/others/kpqc-haetae`(로컬 사본, 공개하지 않음)는 지운다 (Jeff 2026-12-26).
- AIMer의 기준 판은 AIMer 1단계에서 정한다.
