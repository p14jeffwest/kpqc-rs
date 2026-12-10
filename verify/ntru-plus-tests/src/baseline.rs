//! Baseline file format and comparison.
//!
//! File: `baseline/ntru-plus/<suite>/<param>/<group>.txt`
//!
//! ```text
//! # header (comments)
//! suite T2
//! param 768
//! func poly_ntt
//! form digest            (digest or full)
//! cases 1000
//! inputs-sha256 <hex>    (all inputs: u32 length LE || bytes, in order)
//! outputs-sha256 <hex>   (all outputs, the same way)
//! <label> <first 8 bytes of SHA-256 of the output, hex>     (digest)
//! <label> <input hex> <output hex>                          (full)
//! ```
//!
//! A file is written in full form if its inputs and outputs in hex fit in [`FULL_LIMIT`], else in
//! digest form. Inputs of a digest file are rebuilt by the generator from the same seed (pinned by
//! `inputs-sha256`).

use crate::inputs::Case;
use crate::target::{call_guarded, CallError, Target};
use crate::{hex, sha256, unhex, Param};
use sha2::Digest;
use std::fmt::Write as _;
use std::path::Path;

pub const FULL_LIMIT: usize = 32 * 1024;

pub struct File {
    pub suite: String,
    pub param: String,
    pub func: String,
    pub full: bool,
    pub inputs_sha256: String,
    pub outputs_sha256: String,
    /// (label, input (full only), output or output digest)
    pub cases: Vec<(String, Option<Vec<u8>>, Vec<u8>)>,
}

pub fn list_digest<'a>(items: impl Iterator<Item = &'a [u8]>) -> String {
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

pub fn render(suite: &str, p: Param, func: &str, cases: &[Case], outputs: &[Vec<u8>]) -> String {
    let size: usize = cases.iter().zip(outputs).map(|((_, i), o)| 2 * (i.len() + o.len())).sum();
    let full = size <= FULL_LIMIT;
    let mut s = String::new();
    let _ = writeln!(s, "# NTRU+ baseline (C main 0c64867, ADR-0014). Outputs of the C reference code. Do not edit by hand.");
    let _ = writeln!(s, "# Made by verify/ntru-plus-tests (ntrup-verify gen). Format: src/baseline.rs");
    let _ = writeln!(s, "suite {suite}");
    let _ = writeln!(s, "param {}", p.name());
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
        param: String::new(),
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
                "param" => f.param = parts[1].into(),
                "func" => f.func = parts[1].into(),
                "form" => f.full = parts[1] == "full",
                "cases" => {}
                "inputs-sha256" => f.inputs_sha256 = parts[1].into(),
                "outputs-sha256" => {
                    f.outputs_sha256 = parts[1].into();
                    header = false;
                }
                x => return Err(format!("header error: {x}")),
            }
            continue;
        }
        let bad = || format!("line format error: {}", &line[..line.len().min(60)]);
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

/// Result of comparing one file
#[derive(Default, Debug)]
pub struct Report {
    pub pass: usize,
    pub fail: usize,
    pub unsupported: usize,
    pub panics: usize,
    /// The inputs rebuilt by the generator differ from the baseline (generator or builder changed)
    pub input_mismatch: bool,
    pub first_failures: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.fail == 0 && self.panics == 0 && !self.input_mismatch
    }
}

/// Compares a baseline file with an implementation. `cases` are the inputs rebuilt by the generator.
pub fn check(t: &dyn Target, p: Param, file: &File, cases: &[Case]) -> Report {
    let mut r = Report::default();
    let in_d = list_digest(cases.iter().map(|(_, i)| i.as_slice()));
    let labels_ok = cases.len() == file.cases.len() && cases.iter().zip(&file.cases).all(|(a, b)| a.0 == b.0);
    if in_d != file.inputs_sha256 || !labels_ok {
        r.input_mismatch = true;
        r.first_failures.push(format!(
            "inputs differ from the baseline (generator or builder changed): rebuilt {} / baseline {}",
            &in_d[..16],
            &file.inputs_sha256[..16.min(file.inputs_sha256.len())]
        ));
        if !file.full {
            return r;
        }
    }
    let mut outs: Vec<Vec<u8>> = Vec::new();
    for (idx, (label, stored_in, want)) in file.cases.iter().enumerate() {
        // full form uses the stored input (comparable without the generator)
        let input: &[u8] = match stored_in {
            Some(i) => i,
            None => &cases[idx].1,
        };
        let note = |r: &mut Report, m: String| {
            if r.first_failures.len() < 5 {
                r.first_failures.push(format!("{label}: {m}"));
            }
        };
        match call_guarded(t, p, &file.func, input) {
            Ok(out) => {
                let got = if file.full { out.clone() } else { out_digest(&out) };
                if &got == want {
                    r.pass += 1;
                } else {
                    r.fail += 1;
                    note(&mut r, format!("output differs (got {}…, want {}…)", short(&got), short(want)));
                }
                outs.push(out);
            }
            Err(CallError::Unsupported) => r.unsupported += 1,
            Err(CallError::Panic(m)) => {
                r.panics += 1;
                note(&mut r, format!("panic: {m}"));
            }
            Err(CallError::BadInput) => {
                r.fail += 1;
                note(&mut r, "input format error (runner bug)".into());
            }
        }
    }
    if r.fail == 0 && r.panics == 0 && r.unsupported == 0 {
        let out_d = list_digest(outs.iter().map(|o| o.as_slice()));
        if out_d != file.outputs_sha256 {
            r.fail += 1;
            r.first_failures.push("outputs-sha256 differs".into());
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
