//! 기대 결과 예외 표: 메인 창 결정으로 Rust가 C와 다르게 동작해야 하는 사례.
//!
//! baseline은 C 출력 그대로 둔다 (잠금). 결정을 따르는 대상(Rust)을 시험할 때만 이 표가 기대 결과를 바꾼다.
//! C 참조 코드 자체를 시험할 때는 쓰지 않는다 ([`crate::target::Target::follows_decisions`]).

use crate::Mode;

/// C 출력 대신 기대하는 결과
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// 입력을 거부한다 (`Err`). 어댑터는 [`crate::target::CallError::Rejected`]를 돌려준다
    Reject,
}

/// 라벨 맞춤: 정확히 같음 또는 접두어
#[derive(Clone, Copy, Debug)]
pub enum Label {
    Is(&'static str),
    Prefix(&'static str),
}

impl Label {
    fn matches(&self, l: &str) -> bool {
        match *self {
            Label::Is(x) => l == x,
            Label::Prefix(p) => l.starts_with(p),
        }
    }
}

pub struct Exception {
    pub suite: &'static str,
    pub func: &'static str,
    pub labels: &'static [Label],
    pub expect: Expect,
    /// 근거 (결정 기록)
    pub why: &'static str,
}

/// 예외 표. 바꿀 때는 결정 기록(ADR)이 있어야 한다.
pub const TABLE: &[Exception] = &[Exception {
    // T4 kem_dec-bad-sk 중 s에 2비트 패턴 11이 있는 사례
    suite: "T4",
    func: "kem_dec",
    labels: &[
        Label::Is("s-byte0=ff"),
        Label::Is("s-last=ff"),
        Label::Is("s-all=ff"),
        Label::Is("s-one11@mid"),
        Label::Prefix("s-random"),
        Label::Is("all-ff"),
    ],
    expect: Expect::Reject,
    why: "ADR-0008 D-1: from_expanded_bytes는 s의 패턴 11을 거부",
}];

/// baseline 사례의 예외를 찾는다.
pub fn lookup(suite: &str, func: &str, label: &str) -> Option<&'static Exception> {
    TABLE
        .iter()
        .find(|e| e.suite == suite && e.func == func && e.labels.iter().any(|l| l.matches(label)))
}

/// 입력 자체로 판단한다 (T7 diff처럼 라벨이 없는 입력용). 표와 같은 규칙이어야 한다
/// (`tests/baseline.rs`의 `d1_exceptions_match_inputs`가 확인).
pub fn by_input(mode: Mode, func: &str, input: &[u8]) -> Option<Expect> {
    match func {
        "kem_dec" => {
            let s = input.get(..mode.params().pke_sk_bytes)?;
            s_has_pattern_11(s).then_some(Expect::Reject)
        }
        _ => None,
    }
}

/// 확장 비밀키의 s 부분(2비트씩 계수)에 패턴 11이 있는가
pub fn s_has_pattern_11(s: &[u8]) -> bool {
    s.iter().any(|&b| (0..4).any(|k| (b >> (2 * k)) & 3 == 3))
}
