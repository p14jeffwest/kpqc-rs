//! Rust 구현(crates/smaug-t, `hazmat` 기능)을 [`Target`]으로 감싼다.
//!
//! **구현 전이라 컴파일되지 않는다.** 연결 방법 (3-테스트설계서.md 9절):
//! 1. `Cargo.toml`의 `smaug-t = { path = "../../crates/smaug-t", features = ["hazmat"], optional = true }`
//!    주석을 풀고, `rust-impl = ["dep:smaug-t"]`로 바꾼다.
//! 2. 아래 `call`의 각 함수 이름에 hazmat 함수를 연결한다. 입력·출력 형식은 `target_c.rs`와 같다
//!    (형식: `codec.rs`, 함수별 인자: `catalog.rs`).
//! 3. hazmat에 없는 함수는 `Unsupported`를 돌려준다. 실행기는 이를 SKIP으로 세고, 메인 창에 올린
//!    노출 요청 목록(설계서 10절)과 대조한다.
//!
//! 아래 이름(`smaug_t::hazmat::…`)은 2-변환설계서.md 2절의 예시를 따른 가정이다. 실제 이름은
//! 구현 창이 정한 대로 고친다 (이 파일은 검증 창이 관리한다: 고칠 때 메인 창을 거친다).

use crate::codec::{R, W};
use crate::target::{CallError, Target};
use crate::Mode;
use smaug_t::hazmat;

pub struct RustImpl;

impl Target for RustImpl {
    fn name(&self) -> &str {
        "rust smaug-t (hazmat)"
    }

    fn call(&self, mode: Mode, func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
        match mode {
            Mode::Mode1 => call_p::<smaug_t::SmaugT1>(func, input),
            Mode::Mode3 => call_p::<smaug_t::SmaugT3>(func, input),
            Mode::Mode5 => call_p::<smaug_t::SmaugT5>(func, input),
            Mode::ModeT => call_p::<smaug_t::SmaugTiMER>(func, input),
        }
    }
}

fn call_p<P: smaug_t::ParameterSet>(func: &str, input: &[u8]) -> Result<Vec<u8>, CallError> {
    let mut i = R::new(input);
    let mut o = W::new();
    let bad = || CallError::BadInput;
    match func {
        "kem_keypair_internal" => {
            let d: [u8; 32] = i.arr().ok_or_else(bad)?;
            let seed: [u8; 32] = i.arr().ok_or_else(bad)?;
            let (dk, ek) = hazmat::keypair_internal::<P>(&d, &seed);
            o.bytes(&ek.to_bytes()).bytes(&dk.to_expanded_bytes());
        }
        "kem_enc_internal" => {
            let pk = i.bytes(P::PK_BYTES).ok_or_else(bad)?;
            let mu = i.bytes(P::MSG_BYTES).ok_or_else(bad)?;
            let ek = smaug_t::EncapsulationKey::<P>::from_bytes(pk.try_into().map_err(|_| bad())?);
            let (ct, ss) = hazmat::encapsulate_internal(&ek, mu.try_into().map_err(|_| bad())?);
            o.bytes(&ct).bytes(&ss);
        }
        "kem_dec" => {
            let sk = i.bytes(P::SK_BYTES).ok_or_else(bad)?;
            let ct = i.bytes(P::CT_BYTES).ok_or_else(bad)?;
            // ADR-0008 D-1: s의 패턴 11은 거부한다. 기대 결과는 예외 표(exceptions.rs)가 정한다
            let dk = smaug_t::DecapsulationKey::<P>::from_expanded_bytes(sk.try_into().map_err(|_| bad())?)
                .map_err(|_| CallError::Rejected)?;
            o.bytes(&hazmat::decapsulate(&dk, ct.try_into().map_err(|_| bad())?));
        }
        // 함수 단위 비교: hazmat 노출 목록이 확정되면 여기에 더한다 (catalog.rs의 이름 그대로)
        _ => return Err(CallError::Unsupported),
    }
    if !i.is_empty() {
        return Err(CallError::BadInput);
    }
    Ok(o.done())
}
