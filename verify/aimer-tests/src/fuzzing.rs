//! Shared part of coverage-guided fuzzing (T6, T7) for AIMer. The targets live in
//! `verify/fuzz-aimer/fuzz_targets/`.
//!
//! Every target gives the same input to C and Rust and compares ([`differential`]); a panic of
//! Rust, a sanitizer report or a difference stops libFuzzer, which keeps the input. There is no
//! exception table: an `Err` of the API is the C return value 1 of the same function.

use crate::codec::W;
use crate::inputs::Gen;
use crate::target::{CallError, Target};
use crate::target_c::CRef;
use crate::target_rust::RustImpl;
use crate::{hex, Param};
use aimer_ref::Form;
use std::sync::OnceLock;

static C: CRef = CRef(Form::Main);

/// Fixed keys and signatures (made by C), so that most of the time goes into the function under test
pub fn pool(p: Param) -> &'static Gen<'static> {
    static POOL: OnceLock<Vec<Gen<'static>>> = OnceLock::new();
    &POOL.get_or_init(|| Param::ALL.into_iter().map(|p| Gen::new(p, &C)).collect())[p as usize]
}

/// Reader of fuzz data; gives zeros after the end
pub struct Data<'a>(pub &'a [u8]);
impl<'a> Data<'a> {
    pub fn u8(&mut self) -> u8 {
        let Some((&x, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        x
    }
    pub fn u16(&mut self) -> usize {
        u16::from_le_bytes([self.u8(), self.u8()]) as usize
    }
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let k = n.min(self.0.len());
        let mut v = self.0[..k].to_vec();
        self.0 = &self.0[k..];
        v.resize(n, 0);
        v
    }
    /// The f sets three times as often as the s sets, which are slow
    pub fn param(&mut self) -> Param {
        const P: [Param; 9] = [Param::P128f, Param::P128f, Param::P128s, Param::P192f, Param::P192f, Param::P192s, Param::P256f, Param::P256f, Param::P256s];
        P[self.u8() as usize % P.len()]
    }
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    /// Changes up to 8 places of `b[range]`: (position u16, xor u8) per change
    pub fn edit_in(&mut self, b: &mut [u8], start: usize, len: usize) {
        if len == 0 {
            return;
        }
        for _ in 0..self.u8() % 9 {
            let at = start + self.u16() % len;
            b[at] ^= self.u8();
        }
    }
    pub fn edit(&mut self, b: &mut [u8]) {
        let n = b.len();
        self.edit_in(b, 0, n);
    }
}

/// Compares C and Rust and returns the output. `None` if C refuses the input as malformed;
/// Rust is not called then.
pub fn differential(p: Param, func: &str, input: &[u8]) -> Option<Vec<u8>> {
    let a = match C.call(p, func, input) {
        Ok(a) => a,
        Err(CallError::BadInput) => return None,
        Err(e) => panic!("C {} {func}: {e:?}", p.name()),
    };
    let b = RustImpl.call(p, func, input);
    assert!(b.as_ref() == Ok(&a), "difference: {} {func} input {}", p.name(), hex(input));
    Some(a)
}

/// A function that must accept this input
pub fn same(p: Param, func: &str, input: W) -> Vec<u8> {
    let i = input.done();
    differential(p, func, &i).unwrap_or_else(|| panic!("{} {func}: refused input {}", p.name(), hex(&i)))
}
