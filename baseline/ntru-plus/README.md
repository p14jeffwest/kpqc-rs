# baseline/ntru-plus

NTRU+ (`ntruplus/ntruplus` `main` `0c64867`, ADR-0014)의 기대 결과. 모두 C 참조 코드를 실행해 얻었다 (`gen.sh`). 설계: `docs/ntru-plus/3-test-design.md`, 결정: ADR-0016.

| 경로 | 시험 | 내용 |
|---|---|---|
| `kat/NTRU+<n>/` | T1 | 공식 `.req`/`.rsp` (MIT). `gen.sh`에 고정한 해시로 확인 |
| `kat/kat-inputs-<n>.txt` | T1 | 각 count에서 KAT DRBG가 뽑은 바이트: f용 32 B들(마지막이 가역), g용 32 B들, m (ADR-0016 D-3) |
| `T2/<n>/<함수>.txt` | T2 | 함수 단위 무작위 벡터 (함수당 1,000건, 작은 입력 공간은 전수) |
| `T3/<n>/<함수>.txt` | T3 | 경계·극단값 |
| `T4/<n>/*.txt` | T4 | 형식이 틀린 입력 (비정규 인코딩, 깨진 확장 비밀키) |
| `T5/<n>/*.txt` | T5 | 암묵적 거부, SOTP 이진 검사(ePrint 2023/1188), 비가역 시드, 재시도, `KeyInit` 재유도 |
| `T5/<n>/noninvertible-coins.txt` | T5 | C로 찾은 가역이 아닌 f·g 시드 (864는 300만 번 찾아 없음) |
| `ACC/<n>.txt` | T5 | 누적 벡터 (100, 1,000, 30,000회) |
| `ref-sources.sha256` | | 생성에 쓴 C 원본 파일의 해시 |
| `SHA256SUMS` | | 잠금. `gen.sh --verify`로 확인 |

파일 형식은 `verify/ntru-plus-tests/src/baseline.rs` 첫 주석에 있다. 잠근 뒤에는 결정 기록 없이 바꾸지 않는다.
