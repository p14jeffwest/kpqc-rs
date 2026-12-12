# Upstream Notice Draft: NTRU+ (BUG-NTRU-001)

- 작성: 2026-12-10 (NTRU+ 메인 창). 보내는 것은 Jeff
- 받는 곳: NTRU+ 팀, GitHub issue (Jeff 결정, 2026-12-10). 실제로는 github.com/ntruplus/reference에 올렸다 (아래 "기록"). 처음 제안은 다음과 같았다. 저장소는 github.com/ntruplus/ntruplus. 이 저장소가 개발 저장소이고, 마지막 갱신은 2026-11-05이다. 표지 해시가 가리키는 패키지를 둔 github.com/ntruplus/reference에도 issue를 열 수 있지만, 커밋 하나짜리 배포용 저장소라 개발 저장소를 고른다
- 위험: 낮다. `main`에서 이미 고쳐졌고, 정상 입력의 출력은 바뀌지 않는다. 공개 issue로 보내도 된다
- BUG-NTRU-002는 보내지 않는다. `main`에서 고쳐졌고 출력에 영향이 없다
- 한성대 구현팀에는 알리지 않는다 (아래 "알리지 않는 곳")
- 보낸 날짜와 회신은 아래 "기록"에 적는다

## 본문 (영어)

**Title:** Hash-bound NTRU+.zip (2026-01-30) does not reject non-canonical encodings required by the 2026-07-10 specification

Dear NTRU+ team,

While porting NTRU+ to pure Rust, we compared the hash-bound package with the current `main` branch and the revised specification. We found one inconsistency between the published package and the specification. It does not affect the official KAT values.

**Non-canonical encodings are accepted by the hash-bound package**

The specification cover (both the 2026-01-30 and the 2026-07-10 PDFs) gives the integrity hash `44fa5b5b6edbb2849322f41e6b0e808874caa9f6efcaa83ba72dce0d47512615`, which matches `NTRU+.zip` on data.ntruplus.org and in github.com/ntruplus/reference (commit `7166f57`). Its code is the same as the `KpqC-Final` branch (`f450762`).

In this package, `poly_frombytes` in `poly.c` returns `void` and reads each 12-bit coefficient with `& 0xFFF` only, so coefficients in [q, 4095] are accepted. A public key, ciphertext or secret key with a non-canonical encoding (for example 3458 instead of 1) is processed by encapsulation and decapsulation without error. This applies to all three parameter sets.

The 2026-07-10 specification (Section 6.3.1, page 42) requires all algorithms to abort when Decode_q outputs a coefficient outside 0..q-1. The `main` branch already implements this since commit `e12445a` (2026-07-16): `poly_frombytes` returns a failure flag, and encapsulation and decapsulation clear their outputs and return an error.

So the code in the `main` branch follows the revised specification, but the package bound by the cover hash does not. Implementers who start from the hash-bound package, as the cover suggests, will miss the check. KpqClean_ver2 (`crypto_kem/NTRU+768/clean/poly.c`) also does not have it.

We would suggest publishing an updated package that includes the check (for example from the current `main`), and updating the integrity hash on the specification cover. A short note in the package README would also help.

Our Rust port follows the `main` branch (commit `0c64867`) and the 2026-07-10 specification, and rejects non-canonical encodings of public keys, ciphertexts and secret keys. It will be published under MIT OR Apache-2.0, with your MIT notice retained. Thank you for publishing the specification, the reference implementation and the development history.

Best regards,
Heejin Park

## Jeff가 올리는 방법

1. 브라우저에서 https://github.com/ntruplus/ntruplus/issues/new 를 연다 (GitHub 로그인 필요).
2. Title 칸에 위 **Title** 줄의 문장을 그대로 넣는다 (`**Title:**`은 빼고).
3. 본문 칸에 "Dear NTRU+ team,"부터 "Heejin Park"까지 붙여 넣는다. 본문은 GitHub Markdown 그대로 쓸 수 있다.
4. "Preview" 탭에서 굵은 글씨와 코드 표시가 제대로 보이는지 확인하고 "Submit new issue"를 누른다.
5. 생긴 issue 주소를 이 창이나 메인 창에 알려 주면 아래 "기록"과 BUG-NTRU-001의 "외부 알림"에 적는다.

## 알리지 않는 곳

| 대상 | 결정 | 이유 |
|---|---|---|
| 한성대 구현팀 (yulim4hyoung/kpqc-rust `kpqc-ntru-plus`) | 알리지 않는다 (Jeff 결정, 2026-12-10) | 한성대 구현은 v2.2.1을 따른다. NTRU+는 그 구현 뒤에 개정됐으므로(최종판 2026-01-30, 개정 명세 2026-07-10) 최신판이 반영되지 않은 것은 당연하다. 이는 한성대 구현의 결함이 아니고, 새 판이 나왔다는 사실을 따로 알릴 이유가 없다. ADR-0001의 "결함을 찾으면 그 팀에 먼저 알린다"에 해당하지 않는다 |

## 기록

| 날짜 | 내용 |
|---|---|
| 2026-12-10 | 초안 작성. 보내는 경로는 GitHub issue로 결정 (Jeff) |
| 2026-12-10 | 보냄 (Jeff). 실제로 올린 곳은 표지 해시 패키지를 둔 저장소: https://github.com/ntruplus/reference/issues/1 |
