//! Common interface of the implementations under test.

use crate::Param;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The implementation does not expose this function (e.g. an optional internal function
    /// missing from Rust `hazmat`, ADR-0016 D-4). Counted as SKIP.
    Unsupported,
    /// Malformed input (runner bug)
    BadInput,
    /// The implementation panicked (T6: failure)
    Panic(String),
}

/// Calls a function by catalog name with a canonical-form input.
///
/// API-level rejections (`Err(InvalidKey)`, `Err(DecapsulationError)`) are not errors here: the
/// adapter turns them into the C failure output of the same function (3-test-design.md section 9),
/// so there is no expected-result exception table for NTRU+.
pub trait Target: Sync {
    fn name(&self) -> &str;
    fn call(&self, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError>;
}

/// Catches panics as `CallError::Panic` (T6).
pub fn call_guarded(t: &dyn Target, p: Param, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    if let Some(path) = std::env::var_os("NTRUP_TRACE") {
        // keeps the last input when a sanitizer stops the process
        let _ = std::fs::write(path, format!("{} {} {}\n", p.name(), func, crate::hex(input)));
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.call(p, func, input))) {
        Ok(r) => r,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            Err(CallError::Panic(msg))
        }
    }
}
