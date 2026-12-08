//! 시험 대상 구현의 공통 인터페이스.

use crate::Mode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// 이 구현이 이 함수를 노출하지 않는다 (예: Rust `hazmat`에 없는 내부 함수)
    Unsupported,
    /// 입력 형식이 틀렸다 (실행기 버그)
    BadInput,
    /// 구현이 panic했다 (T6: 실패)
    Panic(String),
    /// 구현이 입력을 거부했다 (Rust `Err`). 예외 표([`crate::exceptions`])에 있을 때만 통과
    Rejected,
}

/// 함수 이름(카탈로그의 `name`)과 정규 형식 입력으로 함수를 부른다.
pub trait Target: Sync {
    fn name(&self) -> &str;
    fn call(&self, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError>;
    /// 메인 창 결정(예외 표)을 따르는 구현인가. C 참조 코드는 기준 자체이므로 `false`
    fn follows_decisions(&self) -> bool {
        true
    }
}

/// panic을 잡아 `CallError::Panic`으로 바꾼다 (T6).
pub fn call_guarded(t: &dyn Target, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    if let Some(path) = std::env::var_os("SMAUGT_TRACE") {
        // 새니타이저가 프로세스를 멈출 때 마지막 입력을 알 수 있게 남긴다.
        let _ = std::fs::write(path, format!("{} {} {}\n", mode.name(), func, crate::hex(input)));
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.call(mode, func, input))) {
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
