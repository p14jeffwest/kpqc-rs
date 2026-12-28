//! Every function of the catalog on raw input bytes. Input: mode 1 B || function 1 B || bytes
//! The input is filled up to the length of a T2 case. C refuses inputs outside its domain.
#![no_main]
use haetae_tests::catalog::FUNCS;
use haetae_tests::fuzzing::{differential, pool, Data};
use haetae_tests::Param;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// T2 cases of every function and mode as starting points
fn seeds(p: Param, f: usize) -> &'static [Vec<u8>] {
    static S: OnceLock<Vec<Vec<Vec<u8>>>> = OnceLock::new();
    let all = S.get_or_init(|| {
        Param::ALL.iter().flat_map(|&p| FUNCS.iter().map(move |f| {
            let mut f = *f;
            f.t2 = f.t2.min(16);
            pool(p).t2(&f, "FUZZ").into_iter().map(|c| c.1).collect()
        })).collect()
    });
    &all[p as usize * FUNCS.len() + f]
}

fuzz_target!(|data: &[u8]| {
    let mut d = Data(data);
    let (p, f) = (d.param(), d.u8() as usize % FUNCS.len());
    // the others have their own targets, and are slow
    if FUNCS[f].c_file.contains("composite") || matches!(FUNCS[f].name, "api_generate" | "sign_accept" | "keypair_internal" | "sign_internal" | "sign_mu") {
        return;
    }
    let s = seeds(p, f);
    if s.is_empty() {
        return;
    }
    let mut input = s[d.u8() as usize % s.len()].clone();
    let at = if input.is_empty() { 0 } else { u16::from_le_bytes([d.u8(), d.u8()]) as usize * 8 % input.len() };
    let x = d.rest();
    let n = x.len().min(input.len() - at);
    input[at..at + n].copy_from_slice(&x[..n]);
    differential(p, FUNCS[f].name, &input);
});
