# Upstream Notice Draft: AIMer (AIMER-COMMENT-001 to 004)

- 작성: 2026-12-26 (AIMer 1단계 창). 게시는 Jeff. **올리지 않는다.** 7건을 한국어 메일로 알리기로 했다 (Jeff 2026-12-29, `upstream-notice-mail-ko.md`)
- 근거: Jeff 결정 (2026-12-26, 1-analysis-report 11절 3)
- 받는 곳: github.com/samsungsds-opensource/AIMer, 이슈 하나
- 위험: 낮다. 모두 명세 표기 문제이고 비밀값 누출이나 위조와 관계가 없다. AIMER-COMMENT-005~007은 보내지 않는다
- 진행 중인 작업(이 저장소, 구현 계획)은 적지 않는다 (ADR-0004 추가 결정)
- 게시한 날짜, 링크, 회신은 맨 아래 "기록"에 적는다

## 본문 (영어)

**Title:** Specification v3.0: H3 input order and GenerateLinear differ from the reference implementation

Dear AIMer team,

We compared the AIMer v3.0 specifications (English and Korean) with the reference implementation of December 5, 2026 (commit `1453a7c`). The official KAT of all six parameter sets reproduces with the reference code. An implementation written only from the specification does not reproduce it, because of the first two items below. With both items changed to match the code, our independent implementation gives the same keys and signatures as the first KAT entry of all six sets.

**1. Input order of H3**

The specification computes the salt and root seeds as `H3(µ, pt, ρ)` (English Algorithm 11, line 4, and Korean Algorithm 10). The code absorbs `pt` before `µ`: `0x03 ‖ pt ‖ µ ‖ ρ` (`run_phase_1` in `sign.c`). Signatures made with the order of the specification still verify, but they differ from the KAT.

**2. AIM3_GenerateLinear**

English Algorithm 4, line 14, sets `A_j ← L_j · U_j`, with the tape written to `L_j[c][r]` and `U_j[c][r]`. Reading `X[a][b]` as row `a`, column `b`, this gives a different matrix from the code, so the public key differs from the KAT. Reading it as column `a`, row `b` gives the transpose of the code's matrix. That matches only if the remark in Section 4.1.4 about the transposed form is also applied, but Algorithm 5 uses `A_j · pt` without a transpose. In our tests, `A_j ← U_j · L_j` with the row-column reading matches the code (`squeeze_invertible_matrix` in `aim3.c`). The Korean Algorithm 4 matches only if its remark about `[column][row]` and `[row][column]` access is applied to the product as well.

**3. Korean specification**

- Algorithm 3 (`AIM3_NoZeroInpSB`) never outputs ⊥, because the check for a zero S-box input is missing. English Algorithm 5, lines 8–9, has it, and key generation (Algorithm 21) relies on it.
- Algorithm 26 (verification), lines 21–25, computes `α_k` and the `v` shares inside the loop over the parties, before all `α^(i)` are available. Line 24 writes `α_k` where `α_{k,j}` seems to be meant.
- Algorithm 26 computes `h2′` from `h1′`, while the English specification and the code use `h1`. The set of accepted signatures is the same.

**4. Bit order and Section 6.5 (English)**

- Sections 1.2 and 4.1.1 do not fix how the bits of a field element map to the bytes read from and written to SHAKE, and their examples disagree. In 1.2, bit 0 is the leading bit (`0x0603[0:8] = 0x06`), so the rule in 4.1.1 would map `0xA0 0…0 01` to `X^127 + X^2 + 1`, but the text gives `X^127 + X^125 + 1`. The code uses little-endian order: coefficient `i` is bit `i mod 8` of byte `⌊i/8⌋`. Stating this would let implementers match the KAT without reading the code.
- Section 6.5 says that field multiplication uses a temporary table based on the first input. The multiplication in the v3.0 reference code does not use a table.

We also noticed that the integrity hash on the cover of the English specification matches the `AIMer.zip` of August 25, 2026 (commit `734cc76`), not the current one. The KAT files of the two are identical.

Thank you for publishing the specification and the code.

Best regards,
Heejin Park

## Jeff가 올리는 방법

1. https://github.com/samsungsds-opensource/AIMer/issues/new 를 연다 (GitHub 로그인 필요).
2. Title 칸에 **Title** 줄의 문장을 넣는다 (`**Title:**`은 뺀다).
3. 본문 칸에 "Dear AIMer team,"부터 "Heejin Park"까지 붙여 넣는다.
4. Preview 탭에서 확인하고 이슈를 등록한다. 이슈 기능이 꺼져 있으면 명세 표지의 연락처로 같은 본문을 보낸다.

## 기록

| 받는 곳 | 게시일 | 링크 | 회신 |
|---|---|---|---|
| samsungsds-opensource/AIMer (001~004) | 아직 | | |
