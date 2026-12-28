# baseline/haetae

HAETAE 1.2.1(ADR-0019)의 기대 결과. 모두 C 참조 코드를 실행해 얻었다 (`gen.sh`). 설계: `docs/haetae/3-test-design.md`, 결정: ADR-0023.

| 경로 | 시험 | 내용 |
|---|---|---|
| `kat/PQCsignKAT_haetae_mode<m>.{req,rsp}` | T1 | 공식 KAT. `gen.sh`에 고정한 해시로 확인 |
| `kat/LICENSE` | | 원본의 MIT 라이선스 |
| `kat/kat-inputs-<m>.txt` | T1 | count마다 KAT DRBG가 뽑은 바이트: 키 생성 시드, `rnd`, 문맥 |
| `T2/<m>/<함수>.txt` | T2 | 함수 단위 무작위 벡터 |
| `T3/<m>/<함수>.txt` | T3 | 경계·극단값 |
| `T4/<m>/*.txt` | T4 | 형식이 틀린 키, 서명, 문맥, 모자라는 RNG |
| `T5/<m>/*.txt` | T5 | 결정적 서명, 비트 뒤집기, 메시지 길이, N̂의 동률 |
| `T5S/<m>/*.txt` | T5 | C로 찾아낸 드문 경로. 입력을 줄이지 않고 그대로 저장 |
| `ACC/<m>.txt` | T5 | 누적 벡터 (8줄기, 100회와 1,000회) |
| `ref-sources.sha256` | | 생성에 쓴 C 원본 파일의 해시 |
| `SHA256SUMS` | | 잠금. `gen.sh --verify`로 확인 |
| `gen.log`, `gen-env.txt` | | 생성 기록과 환경 (잠금 대상 아님) |

`<m>`은 모드 2, 3, 5다. 모드와 무관한 함수는 2에만 있다. 파일 형식은 `verify/haetae-tests/src/baseline.rs` 첫 주석에 있다. 잠근 뒤에는 결정 기록 없이 바꾸지 않는다.
