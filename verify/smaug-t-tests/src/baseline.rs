//! baseline 파일 형식과 비교.
//!
//! 파일: `baseline/smaug-t/<시험>/<모드>/<묶음>.txt`
//!
//! ```text
//! # 머리말 (주석)
//! suite T2
//! mode mode1
//! func poly_mul_acc
//! form digest            (digest 또는 full)
//! cases 1000
//! inputs-sha256 <hex>    (모든 입력: u32 길이 LE ‖ 바이트, 차례로)
//! outputs-sha256 <hex>   (모든 출력, 같은 방식)
//! <라벨> <출력 SHA-256 앞 8바이트 hex>                  (digest)
//! <라벨> <입력 hex> <출력 hex>                          (full)
//! ```
//!
//! 한 파일의 입력과 출력을 hex로 적은 크기가 [`FULL_LIMIT`] 이하면 full, 넘으면 digest 형식이다.
//! digest 형식의 입력은 생성기가 같은 시드로 다시 만든다 (`inputs-sha256`으로 고정).

use crate::exceptions::{self, Expect};
use crate::inputs::Case;
use crate::target::{call_guarded, CallError, Target};
use crate::{hex, sha256, unhex, Mode};
use sha2::Digest;
use std::fmt::Write as _;
use std::path::Path;

pub const FULL_LIMIT: usize = 32 * 1024;

pub struct File {
    pub suite: String,
    pub mode: String,
    pub func: String,
    pub full: bool,
    pub inputs_sha256: String,
    pub outputs_sha256: String,
    /// (라벨, 입력(full만), 출력 또는 출력 요약)
    pub cases: Vec<(String, Option<Vec<u8>>, Vec<u8>)>,
}

fn list_digest<'a>(items: impl Iterator<Item = &'a [u8]>) -> String {
    let mut h = sha2::Sha256::new();
    for b in items {
        h.update((b.len() as u32).to_le_bytes());
        h.update(b);
    }
    hex(&h.finalize())
}

pub fn out_digest(out: &[u8]) -> Vec<u8> {
    sha256(out)[..8].to_vec()
}

pub fn render(suite: &str, mode: Mode, func: &str, cases: &[Case], outputs: &[Vec<u8>]) -> String {
    let size: usize = cases.iter().zip(outputs).map(|((_, i), o)| 2 * (i.len() + o.len())).sum();
    let full = size <= FULL_LIMIT;
    let mut s = String::new();
    let _ = writeln!(s, "# SMAUG-T v1.2.1 baseline. C 참조 코드를 실행해 얻은 값. 손으로 고치지 않는다.");
    let _ = writeln!(s, "# 만든 도구: verify/smaug-t-tests (smaugt-verify gen). 형식: src/baseline.rs");
    let _ = writeln!(s, "suite {suite}");
    let _ = writeln!(s, "mode {}", mode.name());
    let _ = writeln!(s, "func {func}");
    let _ = writeln!(s, "form {}", if full { "full" } else { "digest" });
    let _ = writeln!(s, "cases {}", cases.len());
    let _ = writeln!(s, "inputs-sha256 {}", list_digest(cases.iter().map(|(_, i)| i.as_slice())));
    let _ = writeln!(s, "outputs-sha256 {}", list_digest(outputs.iter().map(|o| o.as_slice())));
    for ((label, input), out) in cases.iter().zip(outputs) {
        if full {
            let _ = writeln!(s, "{label} {} {}", hex(input), hex(out));
        } else {
            let _ = writeln!(s, "{label} {}", hex(&out_digest(out)));
        }
    }
    s
}

pub fn parse(text: &str) -> Result<File, String> {
    let mut f = File {
        suite: String::new(),
        mode: String::new(),
        func: String::new(),
        full: false,
        inputs_sha256: String::new(),
        outputs_sha256: String::new(),
        cases: Vec::new(),
    };
    let mut header = true;
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if header {
            match parts[0] {
                "suite" => f.suite = parts[1].into(),
                "mode" => f.mode = parts[1].into(),
                "func" => f.func = parts[1].into(),
                "form" => f.full = parts[1] == "full",
                "cases" => {}
                "inputs-sha256" => f.inputs_sha256 = parts[1].into(),
                "outputs-sha256" => {
                    f.outputs_sha256 = parts[1].into();
                    header = false;
                }
                x => return Err(format!("머리말 오류: {x}")),
            }
            continue;
        }
        let bad = || format!("줄 형식 오류: {}", &line[..line.len().min(60)]);
        if f.full {
            if parts.len() != 3 {
                return Err(bad());
            }
            f.cases.push((parts[0].into(), Some(unhex(parts[1]).ok_or_else(bad)?), unhex(parts[2]).ok_or_else(bad)?));
        } else {
            if parts.len() != 2 {
                return Err(bad());
            }
            f.cases.push((parts[0].into(), None, unhex(parts[1]).ok_or_else(bad)?));
        }
    }
    Ok(f)
}

/// 한 파일의 비교 결과
#[derive(Default, Debug)]
pub struct Report {
    pub pass: usize,
    pub fail: usize,
    pub unsupported: usize,
    pub panics: usize,
    /// 예외 표(exceptions.rs)로 기대 결과를 바꾼 사례 수 (pass·fail에도 들어감)
    pub excepted: usize,
    /// 생성기가 만든 입력이 baseline과 다름 (생성기나 빌더가 바뀜)
    pub input_mismatch: bool,
    pub first_failures: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.fail == 0 && self.panics == 0 && !self.input_mismatch
    }
}

/// baseline 파일과 대상 구현을 비교한다. `cases`는 생성기가 다시 만든 입력이다.
pub fn check(t: &dyn Target, mode: Mode, file: &File, cases: &[Case]) -> Report {
    let mut r = Report::default();
    let in_d = list_digest(cases.iter().map(|(_, i)| i.as_slice()));
    let labels_ok = cases.len() == file.cases.len() && cases.iter().zip(&file.cases).all(|(a, b)| a.0 == b.0);
    if in_d != file.inputs_sha256 || !labels_ok {
        r.input_mismatch = true;
        r.first_failures.push(format!(
            "입력이 baseline과 다름 (생성기 또는 빌더 구현이 바뀜). 다시 만든 입력 {} / baseline {}",
            &in_d[..16],
            &file.inputs_sha256[..16.min(file.inputs_sha256.len())]
        ));
        if !file.full {
            return r;
        }
    }
    let mut outs: Vec<Vec<u8>> = Vec::new();
    for (idx, (label, stored_in, want)) in file.cases.iter().enumerate() {
        // full 형식은 저장된 입력을 쓴다 (생성기와 무관하게 비교 가능)
        let input: &[u8] = match stored_in {
            Some(i) => i,
            None => &cases[idx].1,
        };
        let exc = if t.follows_decisions() { exceptions::lookup(&file.suite, &file.func, label) } else { None };
        if let Some(e) = exc {
            r.excepted += 1;
            match (e.expect, call_guarded(t, mode, &file.func, input)) {
                (Expect::Reject, Err(CallError::Rejected)) => r.pass += 1,
                (_, Err(CallError::Unsupported)) => r.unsupported += 1,
                (_, Err(CallError::Panic(m))) => {
                    r.panics += 1;
                    if r.first_failures.len() < 5 {
                        r.first_failures.push(format!("{label}: panic: {m}"));
                    }
                }
                (Expect::Reject, _) => {
                    r.fail += 1;
                    if r.first_failures.len() < 5 {
                        r.first_failures.push(format!("{label}: 거부해야 함 ({})", e.why));
                    }
                }
            }
            continue;
        }
        match call_guarded(t, mode, &file.func, input) {
            Err(CallError::Rejected) => {
                r.fail += 1;
                if r.first_failures.len() < 5 {
                    r.first_failures.push(format!("{label}: 거부함 (기대: C 출력, 예외 표에 없음)"));
                }
            }
            Ok(out) => {
                let got = if file.full { out.clone() } else { out_digest(&out) };
                if &got == want {
                    r.pass += 1;
                } else {
                    r.fail += 1;
                    if r.first_failures.len() < 5 {
                        r.first_failures.push(format!("{label}: 출력이 다름 (얻음 {}…, 기대 {}…)", short(&got), short(want)));
                    }
                }
                outs.push(out);
            }
            Err(CallError::Unsupported) => {
                r.unsupported += 1;
            }
            Err(CallError::Panic(m)) => {
                r.panics += 1;
                if r.first_failures.len() < 5 {
                    r.first_failures.push(format!("{label}: panic: {m}"));
                }
            }
            Err(CallError::BadInput) => {
                r.fail += 1;
                r.first_failures.push(format!("{label}: 입력 형식 오류 (실행기 버그)"));
            }
        }
    }
    // 예외 사례가 있으면 출력 목록이 baseline과 다르므로 목록 요약은 비교하지 않는다
    if r.fail == 0 && r.panics == 0 && r.unsupported == 0 && r.excepted == 0 {
        let out_d = list_digest(outs.iter().map(|o| o.as_slice()));
        if out_d != file.outputs_sha256 {
            r.fail += 1;
            r.first_failures.push("outputs-sha256이 다름".into());
        }
    }
    r
}

fn short(b: &[u8]) -> String {
    hex(&b[..b.len().min(12)])
}

pub fn read(path: &Path) -> Result<File, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&t)
}
