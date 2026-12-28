# Upstream Notice Draft: HAETAE (BUG-HAETAE-001, 002)

- 작성: 2026-12-12 (HAETAE 1단계 창). 게시는 Jeff
- 근거: Jeff 결정 (2026-12-12 3a, 2026-12-13 3b 변경. 1-analysis-report 11절)
- 1절: 원저자에게 (BUG-HAETAE-001, 002). GitHub 이슈 하나
- 2절: BUG-HAETAE-003은 보내지 않음 (2026-12-13 결정 변경)
- 위험: 낮다. 001과 002는 명세 표기와 결정적 모드의 정의 문제이고, 공식 KAT(무작위 서명)에는 영향이 없다. 공개 이슈로 내도 된다
- 진행 중인 작업(이 저장소, 구현 계획)은 적지 않는다 (ADR-0004 추가 결정). 본문은 "포팅을 준비하며 비교했다" 정도로만 쓴다
- 게시한 날짜, 링크, 회신은 맨 아래 "기록"에 적는다

## 1. 원저자: github.com/CryptoLabInc/HAETAE

GitHub 저장소에는 1.1.2 zip만 있지만, 명세 표지가 가리키는 팀 저장소는 이곳뿐이라 여기에 연다. 이슈를 열 수 없으면 명세 표지의 연락처로 같은 본문을 보낸다 (주소는 명세 PDF 1쪽에 있다).

### 본문 (영어)

**Title:** Specification 261204 (v1.2.1): deterministic signing and norm bounds differ from the reference implementation

Dear HAETAE team,

While preparing a port of HAETAE 1.2.1, we compared the specification of December 4, 2026 (Version 261204) with the hash-bound reference implementation `HAETAE-1.2.1.zip` (SHA-256 `337dc782…ffb83d29`). The official KAT reproduces exactly. We found two places where the document and the code differ. Neither affects the KAT.

**1. Deterministic signing**

Figure 8 (line 2) and Figure 14 (line 4) define the deterministic version as `seed_ybb := H_gen(K, μ)`. The reference implementation always absorbs a 32-byte `rnd`: `crypto_sign_signature_internal` computes `SHAKE256(K ‖ rnd ‖ μ)` (`src/sign.c`, lines 240–242), and there is no path without `rnd`. The introduction of Section 5 also says that the internal signing algorithm always takes the 256-bit seed `seed_sign`, `seed_ybb = H_gen(K, seed_sign, μ)`, but the document does not say which value of `seed_sign` gives the deterministic version. So the deterministic signature of the figures cannot be produced by the reference code.

The Korean standard draft linked from your homepage (Version 1.2.0 Preview, August 31, 2026, Algorithm 52) says that the deterministic mode uses `seed_sig ← 0^32`. This matches the code and the deterministic variant of FIPS 204. Could the specification state the same, for example in Section 4.2 and in Figures 8 and 14? Implementers who follow the figures would otherwise produce deterministic signatures that no other implementation reproduces.

**2. Norm bounds in Figures 14 and 15**

Figure 14 (line 17) writes `‖(z1, z2)‖ < B'` and Figure 15 (line 11) writes `‖(z̃1, z̃2)‖ < B''`, with strict inequalities and real radii. Section 5.3 and the code use integer comparisons with the floor of the squared radius: a candidate is rejected if `‖Nz‖² > ⌊B'²⌋N²`, and a signature is accepted only if `‖(z̃1, z̃2)‖² ≤ ⌊B''²⌋` (`src/sign.c`, lines 312–315 and 561). Section 5.3 says that the norm checks are exact integer comparisons, so this is only a matter of presentation. Writing the same bounds in the figures would avoid differences at the boundary in implementations that follow the figures.

Thank you for the detailed Appendix D and for publishing each version with its integrity hash. It made the comparison straightforward.

Best regards,
Heejin Park

### Jeff가 올리는 방법

1. https://github.com/CryptoLabInc/HAETAE/issues/new 를 연다 (GitHub 로그인 필요).
2. Title 칸에 **Title** 줄의 문장을 넣는다 (`**Title:**`은 뺀다).
3. 본문 칸에 "Dear HAETAE team,"부터 "Heejin Park"까지 붙여 넣는다.
4. Preview 탭에서 표시를 확인하고 "Submit new issue"를 누른다. 이슈 기능이 꺼져 있으면 명세 표지 연락처로 같은 본문을 메일로 보낸다.

## 2. BUG-HAETAE-003: 보내지 않음

Jeff 결정 변경 (2026-12-13): BUG-HAETAE-003은 따로 알리지 않는다. 원저자가 1.2.1에서 고쳤고 명세 부록 D.3에 이미 공개했다. 옛 판에 머문 구현에 알릴 의무는 없다 (NTRU+ 때의 "판이 늦은 것은 결함이 아니다"와 같은 방침).

- crates.io `kpqc`, KpqClean_ver2: 알리지 않는다.
- 한성대 kpqc-rust: 판 정보를 나중에 따로 알린다.
- 2026-12-12에 쓴 세 곳용 초안은 게시하지 않았다.

## 기록

| 받는 곳 | 게시일 | 링크 | 회신 |
|---|---|---|---|
| CryptoLabInc/HAETAE (001, 002) | 2026-12-13 | https://github.com/CryptoLabInc/HAETAE/issues/1 | 없음 (2026-12-13 기준) |
