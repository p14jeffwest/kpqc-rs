//! T6 stack, direct path (ADR-0010 R-5).
//!
//! Builds a small closure that calls a single operation, bypassing the adapter's (`Target::call`)
//! function-name dispatch and input parsing. Inputs (keys, ciphertexts) are prepared on the heap
//! outside the closure; the closure only runs the operation. C and Rust are measured the same way.
//! - C: the KEM functions of `smaug_t_ref::Ref` (output buffers are heap `Vec`s).
//! - Rust: public API `KeyInit::new` (key generation), `hazmat::encapsulate_internal`,
//!   `hazmat::decapsulate`. Return values (keys, ciphertexts) are returned by value, so they count toward the stack.
//! - `none`: a closure that does nothing; the baseline cost of starting the thread.

use crate::Mode;

/// 스레드 안에서 실행할 연산. 입력 준비는 이미 끝난 상태다.
pub type Op = Box<dyn FnOnce() -> bool + Send>;

/// 입력: keygen은 d‖seed 64바이트, encaps는 pk‖mu, decaps는 sk‖ct.
pub fn prepare(target: &str, mode: Mode, op: &str, input: &[u8]) -> Op {
    if op == "none" {
        return Box::new(|| true);
    }
    match target {
        #[cfg(feature = "c-ref")]
        "c" => c_op(mode, op, input),
        #[cfg(feature = "rust-impl")]
        "rust" => match mode {
            Mode::Mode1 => rust_op::<smaug_t::SmaugT1>(op, input),
            Mode::Mode3 => rust_op::<smaug_t::SmaugT3>(op, input),
            Mode::Mode5 => rust_op::<smaug_t::SmaugT5>(op, input),
            Mode::ModeT => rust_op::<smaug_t::SmaugTiMER>(op, input),
        },
        _ => panic!("대상 {target} 없음"),
    }
}

#[cfg(feature = "c-ref")]
fn c_op(mode: Mode, op: &str, input: &[u8]) -> Op {
    let p = mode.params();
    let input = input.to_vec();
    match op {
        "keygen" => Box::new(move || {
            let r = cref(mode);
            let d: [u8; 32] = input[..32].try_into().unwrap();
            let seed: [u8; 32] = input[32..64].try_into().unwrap();
            let (pk, sk) = r.kem_keypair_internal(&d, &seed);
            std::hint::black_box((pk, sk));
            true
        }),
        "encaps" => Box::new(move || {
            let r = cref(mode);
            let (pk, mu) = input.split_at(p.pk_bytes);
            std::hint::black_box(r.kem_enc_internal(pk, mu));
            true
        }),
        "decaps" => Box::new(move || {
            let r = cref(mode);
            let (sk, ct) = input.split_at(p.kem_sk_bytes);
            std::hint::black_box(r.kem_dec(sk, ct));
            true
        }),
        _ => panic!("연산 {op} 없음"),
    }
}

#[cfg(feature = "rust-impl")]
fn rust_op<P: smaug_t::ParameterSet + 'static>(op: &str, input: &[u8]) -> Op {
    use hybrid_array::Array;
    use smaug_t::hazmat;
    use smaug_t::{DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, KeyInit};
    match op {
        "keygen" => {
            let seed = Box::new(Array::try_from(&input[..64]).unwrap());
            Box::new(move || {
                let dk = DecapsulationKey::<P>::new(&seed);
                std::hint::black_box(&dk);
                true
            })
        }
        "encaps" => {
            let (pk, mu) = input.split_at(P::PK_BYTES);
            let ek = Box::new(EncapsulationKey::<P>::from_bytes(&Array::try_from(pk).unwrap()));
            let mu = Box::new(Array::try_from(mu).unwrap());
            Box::new(move || {
                std::hint::black_box(hazmat::encapsulate_internal::<P>(&ek, &mu));
                true
            })
        }
        "decaps" => {
            let (sk, ct) = input.split_at(P::SK_BYTES);
            let dk = Box::new(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&Array::try_from(sk).unwrap()).unwrap());
            let ct = Box::new(Array::try_from(ct).unwrap());
            Box::new(move || {
                std::hint::black_box(hazmat::decapsulate::<P>(&dk, &ct));
                true
            })
        }
        _ => panic!("연산 {op} 없음"),
    }
}

#[cfg(feature = "c-ref")]
fn cref(mode: Mode) -> smaug_t_ref::Ref {
    smaug_t_ref::Ref::new(match mode {
        Mode::Mode1 => smaug_t_ref::Mode::Mode1,
        Mode::Mode3 => smaug_t_ref::Mode::Mode3,
        Mode::Mode5 => smaug_t_ref::Mode::Mode5,
        Mode::ModeT => smaug_t_ref::Mode::ModeT,
    })
}
