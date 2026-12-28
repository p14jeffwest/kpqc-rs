//! Common interface of the implementations under test.

use crate::Param;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The implementation does not expose this function (an optional one, ADR-0023 D-4): SKIP
    Unsupported,
    /// Malformed input, or outside the domain where the C code is defined (runner bug)
    BadInput,
    /// The implementation panicked: failure
    Panic(String),
}

/// Calls a function by catalog name with an input in canonical form ([`crate::codec`]).
pub trait Target: Sync {
    fn name(&self) -> &str;
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError>;
}

/// Catches panics as `CallError::Panic`. `HAETAE_TRACE=<file>` keeps the input of the last call,
/// for the case that a sanitizer stops the process (use it with `HAETAE_THREADS=1`).
pub fn call_guarded(t: &dyn Target, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    if let Some(path) = std::env::var_os("HAETAE_TRACE") {
        let _ = std::fs::write(path, format!("{} {} {}\n", p.name(), func, crate::hex(input)));
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.call(p, func, input))).unwrap_or_else(|e| {
        let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
        Err(CallError::Panic(msg.unwrap_or_default()))
    })
}
