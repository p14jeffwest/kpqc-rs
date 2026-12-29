//! Every function of the catalog on raw input bytes. Input: set 1 B || function 1 B || case 1 B
//! || offset 2 B || bytes. The bytes overwrite a T2 case from the offset on. C refuses malformed
//! inputs (out-of-range repetition, party, index or S-box number).
#![no_main]
use aimer_tests::catalog::FUNCS;
use aimer_tests::fuzzing::{differential, pool, Data};
use aimer_tests::Param;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// T2 cases of every function and set as starting points
fn seeds(p: Param, f: usize) -> &'static [Vec<u8>] {
    static S: OnceLock<Vec<Vec<Vec<u8>>>> = OnceLock::new();
    let all = S.get_or_init(|| {
        Param::ALL.iter().flat_map(|&p| FUNCS.iter().map(move |f| {
            let mut f = *f;
            if !f.applies(p) {
                return vec![];
            }
            f.t2 = (f.t2.0.min(16), f.t2.1.min(16));
            pool(p).t2(&f, "FUZZ").into_iter().map(|c| c.1).collect()
        })).collect()
    });
    &all[p as usize * FUNCS.len() + f]
}

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, f) = (d.param(), d.u8() as usize % FUNCS.len());
    // the entry points have their own targets, and are slow
    if FUNCS[f].name.starts_with("api_") || matches!(FUNCS[f].name, "params" | "sign_internal" | "sign_mu" | "verify_internal" | "phase1" | "phase2" | "sk_from_bytes" | "vk_from_bytes") {
        return;
    }
    let s = seeds(p, f);
    if s.is_empty() {
        return;
    }
    let mut input = s[d.u8() as usize % s.len()].clone();
    let at = if input.is_empty() { 0 } else { d.u16() % input.len() };
    let x = d.rest();
    let n = x.len().min(input.len() - at);
    input[at..at + n].copy_from_slice(&x[..n]);
    differential(p, FUNCS[f].name, &input);
});
