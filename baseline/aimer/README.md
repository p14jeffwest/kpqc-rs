# baseline/aimer

AIMer v3.0(커밋 `1453a7c`, ADR-0024)의 기대 결과. 모두 C 참조 코드를 실행해 얻었다 (`gen.sh`). 설계: `docs/aimer/3-test-design.md`.

| 경로 | 시험 | 내용 |
|---|---|---|
| `kat/PQCsignKAT.req` | T1 | 공식 KAT 요청 파일. 여섯 셋이 같아서 하나만 둔다. `gen.sh`에 고정한 해시로 확인 |
| `kat/aimer-<셋>.txt` | T1 | 공식 `.rsp`의 짧은 형태: count마다 KAT DRBG가 뽑은 바이트(pt, iv, ρ), 서명의 SHA-256, pk, sk. 생성할 때 C가 `.rsp` 전체를 다시 만드는지 확인했다 |
| `kat/LICENSE` | | 원본의 MIT 라이선스 |
| `T2/<셋>/<함수>.txt` | T2 | 함수 단위 무작위 벡터 |
| `T3/<셋>/<함수>.txt` | T3 | 경계·극단값 |
| `T4/<셋>/*.txt` | T4 | 형식이 틀린 키, 서명, 문맥, 모자라는 RNG |
| `T5/<셋>/*.txt` | T5 | 결정적 서명, 비트 뒤집기, 조각 메시지, S-box 입력이 0인 키 |
| `T5S/<셋>/*.txt` | T5 | C로 찾아낸 서명 (여는 위치 0, N/2−1, N/2, N−1). 입력을 줄이지 않고 그대로 저장 |
| `ACC/<셋>.txt` | T5 | 누적 벡터 (4줄기, 10회와 100회) |
| `ref-sources.sha256` | | 생성에 쓴 C 원본 파일의 해시 |
| `SHA256SUMS` | | 잠금. `gen.sh --verify`로 확인 |
| `gen.log`, `gen-env.txt` | | 생성 기록과 환경 (잠금 대상 아님) |

`<셋>`은 128f, 128s, 192f, 192s, 256f, 256s다. 파라미터와 무관한 함수(`mul64`, `parity64`)는 128f에만 있다. 파일 형식은 `verify/aimer-tests/src/baseline.rs` 첫 주석에 있다. 잠근 뒤에는 결정 기록 없이 바꾸지 않는다.
