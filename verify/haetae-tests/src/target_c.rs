//! The C reference code (1.2.1) as a [`Target`]. Expected results come from here.
//!
//! The shim (`verify/haetae-ref/csrc/shim_mode.c`) refuses inputs for which the C code has
//! undefined behaviour (ADR-0023 D-1).

use crate::target::{CallError, Target};
use crate::Param;
use haetae_ref::{Error, Form};

pub struct CRef(pub Form);

impl Target for CRef {
    fn name(&self) -> &str {
        if self.0 == Form::Native { "c" } else { "c32" }
    }
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        // the catalog lists the forms for 32-bit targets as functions of their own
        let (func, form) = match func.strip_suffix("_limb32").or(func.strip_suffix("_split32")) {
            Some(f) => (f, Form::Word32),
            None => (func, self.0),
        };
        haetae_ref::call(p.mode(), form, func, input).map_err(|e| match e {
            Error::BadInput => CallError::BadInput,
            Error::UnknownFunction => CallError::Unsupported,
        })
    }
}

/// Calls a C function that must accept its input.
pub fn c(p: Param, func: &str, input: &[u8]) -> Vec<u8> {
    CRef(Form::Native).call(p, func, input).unwrap_or_else(|e| panic!("C {} {func}: {e:?}", p.name()))
}
