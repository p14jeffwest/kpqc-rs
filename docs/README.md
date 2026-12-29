# Project records (docs)

이 폴더는 kpqc-rs의 작업 기록입니다. 절차는 "C to Rust 변환 방법론" 01장(6단계)을 따르고, 암호 구현에 맞게 바꾼 점은 `project/methodology-deviations.md`에 모읍니다.

- 내부 기록은 한국어로 씁니다. 공개용 README, rustdoc, 논문은 영어로 씁니다.
- 문서 제목(파일 이름과 첫 줄 제목)은 영어로 씁니다. 코드 주석에서 문서를 가리킬 때도 영어로 씁니다 (ADR-0003 추가 결정).
- 기록은 이 폴더에만 둡니다. 다른 곳에 옮겨 쓰지 않습니다.

## 구성

| 경로 | 내용 |
|---|---|
| `project/kickoff.md` | 목표, 범위, 품질 기준, 역할, 일정 |
| `project/common-design.md` | 워크스페이스 구조, API 원칙, 의존성 (2단계에서 작성) |
| `project/decisions/` | 결정 기록 (ADR) |
| `project/techniques/` | 기법 카드 (참고 논문과 기법 요약) |
| `project/methodology-deviations.md` | 방법론을 암호 구현에 적용하면서 바꾼 점 |
| `templates/` | 기록 양식 |
| `<알고리즘>/` | 알고리즘별 단계 문서, 원본 버그, 실패 사례 |
| `ct-study/` | 상수 시간 검증 실험 (논문) |
| `calc/` | PQC 암호 계산기 (CLI, GUI) 기획과 API 피드백 (ADR-0011) |

검증 기준 자료(테스트 벡터, 해시 목록)는 `docs/`가 아니라 저장소 최상위의 `baseline/`에 둡니다.

## 알고리즘별 문서

알고리즘마다 같은 틀로 씁니다. 순서는 SMAUG-T → NTRU+ → HAETAE → AIMer입니다 (ADR-0002).

| 파일 | 단계 | 내용 |
|---|---|---|
| `1-analysis-report.md` | 1 | 기준 버전, 재현 빌드, 함수 목록, 위험 구문, 라이선스 |
| `2-conversion-design.md` | 2 | 함수별 등급, 구현 순서, Rust 인터페이스 |
| `3-test-requirements.md` | 3 | 책임자(메인 창)가 검증 창에 주는 요구 |
| `3-test-design.md` | 3 | "같다"의 정의, 벡터 생성 방법, 잠금 해시 |
| `4-intervention-log.md` | 4 | 함수마다 누가 어떻게 썼는지 |
| `5-conversion-certificate.md` | 5 | KAT, 퍼징, 변이 점수, 커버리지, 상수 시간 결과 |
| `6-release-record.md` | 6 | crates.io 공개 기록 (방법론의 "인수 인계"를 대신함) |
| `bugs/BUG-<약어>-NNN.md` | 전 단계 | 원본 버그 기록. AIMer는 `comments/AIMER-COMMENT-NNN.md` |
| `failures/FAIL-<약어>-NNN.md` | 4~5 | 원본과 결과가 달랐던 사례 |

## 운영 규칙

1. **단계 관문.** 단계가 끝나면 그 단계 문서의 완료 조건을 예/아니오로 채운다. Jeff가 승인하면 결정 기록에 남기고 git 태그를 붙인다 (예: `smaug-t/stage-2`).
2. **그때그때 쓴다.** 개입 기록, 원본 버그, 실패 사례는 생길 때 바로 적는다.
3. **역할 분리.** 구현하는 AI 세션과 검증하는 AI 세션은 서로의 대화를 보지 않는다. `baseline/`은 검증 세션만 쓴다.
4. **증명의 문장.** "동등함이 입증되었다"고 쓰지 않는다. "이 테스트 강도에서 차이가 발견되지 않았다"고 쓰고 수치를 붙인다. 상수 시간도 "이 도구와 조건에서 누출을 발견하지 못했다"고 쓴다.
5. **상수 시간 위반은 원본 버그다.** 출력 바이트는 원본과 같게 두고 실행 방식만 고친다. 고친 내용은 원본 버그 기록에 남긴다.
