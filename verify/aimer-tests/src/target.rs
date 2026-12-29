//! Common interface of the implementations under test.

use crate::Param;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The implementation does not expose this function (an optional one): SKIP
    Unsupported,
    /// Malformed input, or outside the domain of the function (runner bug)
    BadInput,
    /// Two C paths that must agree did not (C target only): a finding about the C code
    SelfMismatch,
    /// The implementation panicked: failure
    Panic(String),
}

/// Calls a function by catalog name with an input in canonical form ([`crate::codec`]).
pub trait Target: Sync {
    fn name(&self) -> &str;
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError>;
}

/// Catches panics as `CallError::Panic`. `AIMER_TRACE=<file>` keeps the input of the last call,
/// for the case that a sanitizer stops the process (use it with `AIMER_THREADS=1`).
pub fn call_guarded(t: &dyn Target, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    if let Some(path) = std::env::var_os("AIMER_TRACE") {
        let _ = std::fs::write(path, format!("{} {} {}\n", p.name(), func, crate::hex(input)));
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.call(p, func, input))).unwrap_or_else(|e| {
        let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
        Err(CallError::Panic(msg.unwrap_or_default()))
    })
}

/// A target whose output of one function is corrupted (one bit flipped, chosen by the input).
/// The runner's `faults` command uses it to show that every group detects a wrong result.
pub struct Faulty<'a> {
    pub inner: &'a dyn Target,
    pub func: String,
}

impl Target for Faulty<'_> {
    fn name(&self) -> &str {
        "faulty"
    }
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        let mut out = self.inner.call(p, func, input)?;
        if func == self.func && !out.is_empty() {
            let h = crate::sha256(input);
            let bit = u32::from_le_bytes(h[..4].try_into().unwrap()) as usize % (8 * out.len());
            out[bit / 8] ^= 1 << (bit % 8);
        }
        Ok(out)
    }
}
