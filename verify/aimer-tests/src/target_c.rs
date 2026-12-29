//! The C reference code (v3.0, 1453a7c) as a [`Target`]. Expected results come from the main form.

use crate::target::{CallError, Target};
use crate::Param;
use aimer_ref::{Error, Form};

pub struct CRef(pub Form);

impl Target for CRef {
    fn name(&self) -> &str {
        if self.0 == Form::Main { "c" } else { "c-alt" }
    }
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        aimer_ref::call(p as usize, self.0, func, input).map_err(|e| match e {
            Error::BadInput => CallError::BadInput,
            Error::UnknownFunction => CallError::Unsupported,
            Error::SelfMismatch => CallError::SelfMismatch,
        })
    }
}

/// Calls a C function that must accept its input.
pub fn c(p: Param, func: &str, input: &[u8]) -> Vec<u8> {
    CRef(Form::Main).call(p, func, input).unwrap_or_else(|e| panic!("C {} {func}: {e:?}", p.name()))
}
