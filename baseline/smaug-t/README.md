# baseline/smaug-t

SMAUG-T v1.2.1의 기대 결과. 모두 C 참조 코드를 실행해 얻었다 (`gen.sh`). 설계: `docs/smaug-t/3-test-design.md`.

| 경로 | 시험 | 내용 |
|---|---|---|
| `kat/` | T1 | 공식 `.rsp` 4개(업스트림 `SHA256SUMS.upstream`), 각 count의 d·seed·μ (`kat-inputs-<mode>.txt`) |
| `T2/<mode>/<함수>.txt` | T2 | 함수 단위 무작위 벡터 (함수당 1,000건) |
| `T3/<mode>/<함수>.txt` | T3 | 경계·극단값 |
| `T4/<mode>/*.txt` | T4 | 형식이 틀린 입력 |
| `T5/<mode>/*.txt` | T5 | 암묵적 거부, HWT 소진, expand_s 재시도, RNG 실패 |
| `ACC/<mode>.txt` | T5 | 누적 벡터 (100, 1,000, 30,000회) |
| `ref-sources.sha256` | | 생성에 쓴 C 원본 파일의 해시 |
| `SHA256SUMS` | | 잠금. `gen.sh --verify`로 확인 |

파일 형식은 `verify/smaug-t-tests/src/baseline.rs` 첫 주석에 있다. 잠근 뒤에는 결정 기록 없이 바꾸지 않는다.
