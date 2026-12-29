# References

받은 원본 파일은 `reference/`에 두고 커밋하지 않는다 (`.gitignore`). 이 목록으로 같은 파일을 다시 받아 해시로 확인한다. 받은 파일은 `downloads/`에 받은 그대로 두고, 압축은 버전별 폴더에 푼다.

## SMAUG-T (`reference/smaug-t/`)

| 파일 (`downloads/`) | 출처 | 받은 날 | SHA-256 | 비고 |
|---|---|---|---|---|
| `SMAUG-T-1.2.1-dist.zip` | https://kpqc.cryptolab.co.kr/smaug-t (구글 드라이브 링크) | 2026-12-07 | `3fc6b6bbf85d9f0bd9b96567bab339f781acd63642f93f2b2090caaced5b0fc9` | **기준 코드** (ADR-0005). 명세 표지의 Integrity Hash와 일치 |
| `SMAUG-T-specification-261204.pdf` | https://kpqc.cryptolab.co.kr/smaug-t | 2026-12-07 | `d046922a91c09c027ed4b1a23f84b8e4db81376db1c3ee1b1f74f2bc8f189b7f` | **기준 명세**, 2026-12-04, 42쪽 |
| `SMAUG-T-1.2.0.zip` | github.com/CryptoLabInc/SMAUG-T 태그 `v1.2.0` (커밋 `ae71979`)의 `SMAUG-T.zip` | 2026-12-07 | `ccb58f42043296174e10fc7af520f0a49076d8c2245bd8e66d1b88bcae568c90` | 비교용 |
| `SMAUG-T-1.1.1.zip` | 같은 저장소 커밋 `b6590db`의 `SMAUG-T-1.1.1.zip` | 2026-12-07 | `d7213f1618282cbcb4090abe808a164f9689062f2b65b34fd86496b9923200d7` | 비교용 (BUG-SMAUG-002) |
| `SMAUG-T 곱셈 연산에 대한 단순전력분석 공격 및 대응기법.pdf` | Jeff 제공 (정보보호학회논문지 35(1), 2025, DBpia) | 2026-12-07 | `42efbfba58d28ae3264c20c7fc7fd3f8894e4f4e4084e04a8fd2411ec8e50101` | 기법 카드 `Yu2025-SMAUG-T-multiplication-SPA.md`. 저작권 자료라 재배포하지 않음 |
| `smaug-t-spec-2026-02-04.pdf` | 같은 저장소 커밋 `b6590db`의 `smaug-t.pdf` | 2026-12-07 | `8a7df2bffd838059b62344d295816c51e5aa402b0a63df0368e0e4c424c59255` | 이전 명세. 쓰지 않음 |

| 폴더 | 내용 |
|---|---|
| `v1.2.1/`, `v1.2.0/`, `v1.1.1/` | 위 zip을 푼 것 |
| `cryptolab-git/` | `git -c core.autocrlf=false clone https://github.com/CryptoLabInc/SMAUG-T.git` |

## NTRU+ (`reference/ntru-plus/`)

| 파일 (`downloads/`) | 출처 | 받은 날 | SHA-256 | 비고 |
|---|---|---|---|---|
| `NTRU+.zip` | https://data.ntruplus.org/NTRU+.zip (공식 사이트 www.ntruplus.org 명세 페이지) | 2026-12-10 | `44fa5b5b6edbb2849322f41e6b0e808874caa9f6efcaa83ba72dce0d47512615` | 명세 표지의 Integrity Hash와 일치. github.com/ntruplus/reference 커밋 `7166f57`의 `NTRU+.zip`과 같은 파일. 코드는 GitHub `KpqC-Final` 브랜치 `f450762`와 같음 (줄 끝만 다름) |
| `NTRU+_20260710.pdf` | https://data.ntruplus.org/NTRU+_20260710.pdf | 2026-12-10 | `5899bf061d3814c1c003f69df79b13dbea203b2ac7e6ec52f7c35699f020b2bc` | **기준 명세** (ADR-0014), 2026-07-10, 52쪽. 표지 해시는 위 zip |
| `NTRU+.pdf` | https://data.ntruplus.org/NTRU+.pdf | 2026-12-10 | `144e123f9abbcf865b05c9c206c5dacddf0bbcacac5493fe6b47ad0ed6964a50` | 2026-01-30 명세. 쓰지 않음 (비교용) |
| `ntruplus-v2.2.1-full.zip` | https://data.ntruplus.org/ntruplus-v2.2.1-full.zip | 2026-12-10 | `e3b28f29b7cdee2057554de58d3b3b04d67af50fef433e36c933c69d817ad730` | 이전 판 (2024-10-10). 한성대 구현 비교용 |
| `2023-1188.pdf` | ePrint 2023/1188, Jeff 제공 | 2026-12-10 | `ab97a97125fc61a2d8360f017f6e59732264ba144b421361269a3f82844bf24f` | NTRU+ CCA 공격 (SOTP Inv 모호성). v1.1에서 고쳐짐 |
| `2026-1191.pdf` | ePrint 2026/1191, Jeff 제공 | 2026-12-10 | `929e1bd2e25b8e732aa003a12fb57b54f3f55d550218f989b546bb798fa62761` | NTT 영역 batch inversion으로 키 생성 가속 |
| `2026-1410.pdf` | ePrint 2026/1410, Jeff 제공 | 2026-12-10 | `3dea1e6a06282e4b032669d623f1014d0ec27d6db6522fd0418349bbadb8ea60` | Cortex-M4 메모리 절약·어셈블리 구현 (한성대) |
| `2026-2527.pdf` | ePrint 2026/2527, Jeff 제공 | 2026-12-10 | `b93c9372dd66d4302e55fd85df6dd7c21495c1fae1339a42421c1881b510af1b` | 모듈 격자 공격 분석. 최대 3비트 감소, 파라미터 안전 |
| `2026-2568.pdf` | ePrint 2026/2568, Jeff 제공 | 2026-12-10 | `a2a5bde32230efe5204c54985c38499ff0913d3a5d074561ae469169fa6a01da` | Cortex-M0+/M3/M4/M7 구현 (한성대) |

| 폴더 | 내용 |
|---|---|
| `final/` | `NTRU+.zip`을 푼 것 |
| `v2.2.1/` | `ntruplus-v2.2.1-full.zip`을 푼 것 |
| `ntruplus-git/` | WSL에서 `git -c core.autocrlf=false clone https://github.com/ntruplus/ntruplus.git` (받은 날 `main` = `0c648674f33c962bd067db0715cf2111f37916ea`, 2026-11-05) |
| `git-main/` | `ntruplus-git`의 `0c64867`을 `git archive`로 푼 것. **기준 C 코드** (ADR-0014) |
| `git-kpqc-final/` | `ntruplus-git`의 `KpqC-Final` 브랜치 `f4507621e2111af52bb87b1950249baac683a37d`를 `git archive`로 푼 것 |
| `reference-git/` | `git clone https://github.com/ntruplus/reference.git` (커밋 `7166f57807899de407458fa46ce8929ac6491903`) |

## HAETAE (`reference/haetae/`)

공식 사이트 https://kpqc.cryptolab.co.kr/haetae 의 구글 드라이브 링크에서 받았다 (`drive.usercontent.google.com/download?id=…&export=download`). zip 해시는 사이트에 적힌 SHA-256과 같다.

| 파일 (`downloads/`) | 출처 (드라이브 id) | 받은 날 | SHA-256 | 비고 |
|---|---|---|---|---|
| `HAETAE-1.2.1.zip` | 사이트 "Version 1.2.1 [code]" (`1BtAKLJGRyk49aux6gXAV9mQXkIkQE8Ra`) | 2026-12-12 | `337dc78247124081efa27f23ae4fda2379c77367560430a7235f2beaffb83d29` | **기준 코드** (ADR-0019). 명세 261204 표지의 Integrity Hash와 일치 |
| `HAETAE-spec-261204.pdf` | 사이트 "Version 261204 [spec]" (`1n4hQAVpUn5c3-wb3FbGoHJXUGvdZvjtm`) | 2026-12-12 | `cc8224e43c20d40f8fd0c9aadbdcdce4e9470d49883f69965856db7ab7a6a27a` | **기준 명세**, 2026-12-04, 54쪽. 부록 D에 판별 차이 |
| `HAETAE-1.2.0.zip` | "Version 1.2.0 [code]" (`1pW6YS1wZ1gm8Neb8pY5EyYTkkdRIDmJ6`) | 2026-12-12 | `e54f8f962eefadbb2929bca292797bc7ca18769fb9a273c10204f3887fd83e84` | 비교용. 명세 260825/260904 표지 해시와 일치 |
| `HAETAE-spec-260904.pdf` | "Version 260904 [spec]" (`1H2SFqZFG5BcWH--bJKssvXaSG0Sd3mUx`) | 2026-12-12 | `4ce676c483dd2797f4da01a1e8b65817cb6c9c3711a9cb23e50903e8e8576217` | 1.2.0 명세 재발행 (감사의 글만 추가) |
| `HAETAE-spec-260825.pdf` | "Version 260825 [spec]" (`1cWFC5PrqK1GkZR6BMobQvF7-W-goa6kr`) | 2026-12-12 | `fe76b0cdecb0aa1eb5746a1629c0794f4dd7efaf4f08a308145eb9579469f064` | 1.2.0 명세 |
| `HAETAE-1.1.2.zip` | "Version 1.1.2 [code]" (`1rgVckJYPws-dJSDSDC3jxK299p3FLHeI`) | 2026-12-12 | `9b69afb55ed96a20d9626b3ea729c291f9e4bfd8d880b740fcb30f6955c4ca72` | 비교용. github.com/CryptoLabInc/HAETAE `743c31d`의 `HAETAE.zip`과 같은 파일. KpqClean_ver2와 한성대 구현이 따르는 판 |
| `HAETAE-spec-260204.pdf` | "Version 260204 [spec]" (`1IkjSlnc6P7VXZ8ssQ6zFaCQb-446C60I`) | 2026-12-12 | `80d28b3af9af2a27dba0eb4746f9b5755e05cb9a86bb6596f45fda06c605f3f6` | 1.1.2 명세. GitHub `18a469e`의 `haetae.pdf`와 같은 파일 |
| `HAETAE-standard-1.2.0-preview.docx` | 사이트 "Standards (Version 1.2.0 Preview) [standard]" (`1xRzMD6vfXLeIIP39SLTOzM7fzgRu81tL`) | 2026-12-12 | `977019e05b6d4db84178e0b3a31af2c70fad3cf5971fe4efcc952b9f56f748bb` | 한국어 KS 표준 초안 "디지털 서명 알고리즘 HAETAE", 2026-08-31 배포. 코드 주석의 "Algorithm NN" 번호가 이 문서를 가리킨다 |
| `kpqc-0.2.1.crate` | https://static.crates.io/crates/kpqc/kpqc-0.2.1.crate | 2026-12-12 | `fff59dbae283c7b084da9749db8e443408bb2c8b6747586e5dfa72ee6206862b` | crates.io `kpqc` 0.2.1 (C 래퍼). `others/kpqc-0.2.1/`에 풂 |

- 명세 PDF의 `.txt`는 pypdf로 뽑은 텍스트다 (대조용).
- 1.2.1 패키지 README는 "코드와 명세 모두 MIT"라고 쓴다. 그래도 PDF는 저장소에 넣지 않는다.

| 폴더 | 내용 |
|---|---|
| `v1.2.1/`, `v1.2.0/`, `v1.1.2/` | 위 zip을 푼 것 (`HAETAE-<판>/`) |
| `haetae-git/` | WSL에서 `git -c core.autocrlf=false clone https://github.com/CryptoLabInc/HAETAE.git`. 커밋 두 개뿐 (`18a469e` 2026-02-04 "HAETAE-1.1.2", `743c31d` 2026-02-05). 1.2.0 이후는 GitHub에 없다 |
| `others/kpqc-haetae/` | `git clone https://github.com/f-hc/kpqc-haetae.git` (커밋 `7b3b4c3`, 2026-12-09). 순수 Rust, 1.2.1, Apache-2.0 / MIT |
| `others/haetae_lowstack/` | `git clone https://github.com/smallhaetae/haetae_lowstack.git` (커밋 `a4e7ff3`, 2026-10-25). TCHES 2026 "Low-Stack HAETAE" 산출물, 1.2.0 기반 |
| `others/kpqc-0.2.1/` | `kpqc-0.2.1.crate`를 푼 것 |

## 기존 Rust 구현 (`reference/kpqc-rust-hansung/`)

| 폴더 | 출처 | 버전 | 비고 |
|---|---|---|---|
| `reference/kpqc-rust-hansung/` | WSL에서 `git -c core.autocrlf=false clone https://github.com/yulim4hyoung/kpqc-rust.git` | 커밋 `3748ed7` (2026-09-30) | MIT OR Apache-2.0. 읽기만 한다. 빌드 스크립트(`build.rs`)가 있어 이 창에서는 실행하지 않았다 |

## AIMer (`reference/AIMer/`)

공식 사이트는 https://aimer-signature.org 이고 코드는 https://github.com/samsungsds-opensource/AIMer 에 있다 (`AIMer.zip` 하나를 커밋마다 바꾼다. 태그 없음).

| 파일 | 출처 | 받은 날 | SHA-256 | 비고 |
|---|---|---|---|---|
| `AIMer.zip` | 위 저장소, Jeff 제공 | 2026-12-26 | `e9a6ad1c16eaaaf7abe6ae9f953b40d9c4addf1adedaca00539077d409682139` | **기준 코드** (ADR-0024). 커밋 `1453a7c3a76d763b23f6459a50bf815d8eb32dc0` (2026-12-05)의 파일과 내용이 같다. 명세 표지 해시와는 다르다 |
| `AIMer-specification-v3 (Eng).pdf` | aimer-signature.org `/docs/`, Jeff 제공 | 2026-12-26 | `66565068f6712dd44920523ee9221e4f528169cd544a6dd04ed72b42dc925549` | **기준 명세** v3.0, 표지 2026-07-31, 59쪽. 사이트 파일과 해시가 같다 (2026-12-26 확인) |
| `AIMer-specification-v3 (Kor).pdf` | 같음 | 2026-12-26 | `8becb94c4fcbe5b71bf1c9f8fc688e4dab419f5ff4e84afa01811a30b370870a` | 보조 명세 v3.0, 32쪽, 표준 문서 양식. 사이트 파일과 해시가 같다 |

논문 (`reference/papers/`, Jeff 제공, 2026-12-26). 요지는 `docs/aimer/1-analysis-report.md` 8.2절에 있다.

| 파일 | 출처 | SHA-256 | 비고 |
|---|---|---|---|
| `2026-2795.pdf` | ePrint 2026/2795 | `229c1f504fd09de4a318fd93ad6f4c81fdb2d938cb585e398dbd08881d77e643` | 행렬·벡터 곱 단일 파형 공격 (키 생성, 서명) |
| `2026-2859.pdf` | ePrint 2026/2859 | `766eac35fdfbf1829822111d93cce2a933086aa455b6ba1d652dd54359e01b00` | 같은 연산, 학습을 쓴 단일 파형 공격 (서명) |

비교용으로 받은 이전 판과 작업 파일은 `reference/build/aimer-v3/`에 있다.

| 폴더 | 내용 |
|---|---|
| `zip/` | 위 `AIMer.zip`을 푼 것 |
| `aimer-git/` | 저장소 clone (커밋 3개) |
| `up/734cc76/` | 커밋 `734cc76fa4695ca8c8eaa070508db8ff62205e68` (2026-08-25)의 `AIMer.zip`, SHA-256 `4b67f9bd41005de6789bc24b86279f1c0ecf685b9de80397d8cb459bcd1bee81`. **명세 표지의 Integrity Hash와 일치** |
| `up/e47c497/` | 커밋 `e47c497f3552c234e0ca8368df9bb629af9608ce` (2026-01-30)의 `AIMer-package.zip`, SHA-256 `d7bbdb28e70dad021da2057bc0b4802585770cbc2d7449acfcd770d8bc624521`. 이전 설계(AIM2) |

공식 KAT 해시 (`KAT/aimer-*/`, `734cc76`과 `1453a7c`가 같음). `.req`는 여섯 파라미터가 모두 `81ff60e3ef698751e5572f0bb7f831f069605229c220ee1cf27a92572d6ebc7e`다.

| 파라미터 | `.rsp` SHA-256 |
|---|---|
| 128f | `be34ec6df94f4d6ebf7907bfb4931016ac61e66bffb044c28628aafcdc33ca2e` |
| 128s | `bc342cd9bf8d772e23c44832d6149b55c2b23e4d2f2e764797a5205854682a99` |
| 192f | `99bac16644518d92b5538ae04a31db106be20f05264f5393e31af661ac8f3f1a` |
| 192s | `731a3fe5598c404d8e013d110a8b9e546857159b6ed10a4904734fd888af67ff` |
| 256f | `98fc8688751b59eceb5253dcf6975b2b2b980f0abfb856fc36240a477c287215` |
| 256s | `bf98e99b4539abbcd79af642acddd8783c2f55d1e5a3d89a5858145f92cf6693` |

## 여러 알고리즘 공통

| 폴더 | 출처 | 버전 | 비고 |
|---|---|---|---|
| `reference/KpqClean_ver2/` | `git -c core.autocrlf=false clone https://github.com/kpqc-cryptocraft/KpqClean_ver2.git` | 커밋 `c20b422` (2026-06-24) | MIT. 교차 확인용, `common/rng.c`·`aes.c`는 KAT 재현 빌드에 씀 |

## 정책 자료 (`reference/policy/`)

GVI 등은 "무단 전재, 재배포 금지"이므로 저장소에 넣지 않는다. 요지는 `docs/calc/1-plan.md` 2절에 있다.

| 파일 | 출처 | 받은 날 | SHA-256 | 비고 |
|---|---|---|---|---|
| `양자내성암호 검증대상 후보군 및 추진 일정 공지.pdf` | 국가정보원 암호모듈 검증제도 정책 공지 (2026-09-01), Jeff 제공 | 2026-12-09 | `2ef935fa1c531b4acdf98d02fb3a4e08dac9c75f1e28191702d28bbc4aa46d55` | 후보 7종, 일정, 하이브리드 필수 |
| `암호모듈 구현안내서 Part 1(25년 12월).pdf` | 국가보안기술연구소, Jeff 제공 | 2026-12-09 | `b0f4acf644dc6b9230905b330ae1c2a0a87348fa9b04617207d7172fbd928ef1` | 부속서 C.5 하이브리드 방식 |
| `암호모듈 구현안내서(GVI part 2)(25.10).pdf` | 국가보안기술연구소, Jeff 제공 | 2026-12-09 | `6f8812914bf3f25ae9d4641a6ce401b0225a2e50b7b4fdf2a59cc98d9850e89c` | 검증대상 암호알고리즘 |
| `국가공공기관_양자내성암호_전환_가이드북(Draft)_261116.pdf` | Jeff 제공 | 2026-12-09 | `b61db5358b3482dbf34883a3d4f55e82090a9473a65ede0ee48df6763905d358` | Draft. 텍스트 추출 불가 (글꼴 인코딩) |
| `국가공공기관_암호_안전성_기준(Draft)_261116.pdf` | Jeff 제공 | 2026-12-09 | `61253120d22a4089c63f51dc65602b124aa0c6de625b85c4cc154d975685fa25` | Draft. 텍스트 추출 불가. 아직 읽지 않음 |

## 빌드 결과

`reference/build/`에 생긴다. 지워도 스크립트로 다시 만들 수 있다.
