//! T6 stack, direct path (as SMAUG-T ADR-0010 R-5).
//!
//! Builds a small closure that calls a single operation, bypassing the adapter's (`Target::call`)
//! function-name dispatch and input parsing. Inputs (keys, ciphertexts) are prepared on the heap
//! outside the closure; the closure only runs the operation. C and Rust are measured the same way.
//! - C: `crypto_kem_keypair_derand` (composite of `genf/geng_derand`), `crypto_kem_enc_derand`,
//!   `crypto_kem_dec` through `ntru_plus_ref::Ref` (output buffers are heap `Vec`s).
//! - Rust: `hazmat::keypair_derand`, `hazmat::encapsulate_derand` on a loaded
//!   `EncapsulationKey`, `TryDecapsulate` on a loaded `ExpandedDecapsulationKey`. Return values
//!   (keys, ciphertexts) are returned by value, so they count toward the stack.
//! - `keygen-seed`: public `KeyInit::new` (C: the composite `keypair_seed` with the same
//!   re-derivation rule), same 64-byte input.
//! - `none`: a closure that does nothing; the baseline cost of starting the thread.

use crate::Param;

/// Operation to run in the thread. Input preparation is already done.
pub type Op = Box<dyn FnOnce() -> bool + Send>;

/// Inputs: keygen coins_f || coins_g (64 B, both invertible), encaps pk || m, decaps sk || ct.
pub fn prepare(target: &str, p: Param, op: &str, input: &[u8]) -> Op {
    if op == "none" {
        return Box::new(|| true);
    }
    match target {
        #[cfg(feature = "c-ref")]
        "c" => c_op(p, op, input),
        #[cfg(feature = "rust-impl")]
        "rust" => match p {
            Param::P768 => rust_op::<ntru_plus::NtruPlus768>(op, input),
            Param::P864 => rust_op::<ntru_plus::NtruPlus864>(op, input),
            Param::P1152 => rust_op::<ntru_plus::NtruPlus1152>(op, input),
        },
        _ => panic!("no target {target}"),
    }
}

#[cfg(feature = "c-ref")]
fn c_op(p: Param, op: &str, input: &[u8]) -> Op {
    let pp = p.params();
    let input = input.to_vec();
    match op {
        "keygen" => Box::new(move || {
            let r = ntru_plus_ref::param(pp.n);
            let cf: [u8; 32] = input[..32].try_into().unwrap();
            let cg: [u8; 32] = input[32..64].try_into().unwrap();
            let (ret, pk, sk) = r.keypair_derand(&cf, &cg);
            std::hint::black_box((pk, sk));
            ret == 0
        }),
        "keygen-seed" => Box::new(move || {
            let r = ntru_plus_ref::param(pp.n);
            let seed: [u8; 64] = input[..64].try_into().unwrap();
            std::hint::black_box(r.keypair_seed(&seed));
            true
        }),
        "encaps" => Box::new(move || {
            let r = ntru_plus_ref::param(pp.n);
            let (pk, m) = input.split_at(pp.pk_bytes);
            let (ret, ct, ss) = r.enc_derand(pk, m);
            std::hint::black_box((ct, ss));
            ret == 0
        }),
        "decaps" => Box::new(move || {
            let r = ntru_plus_ref::param(pp.n);
            let (sk, ct) = input.split_at(pp.sk_bytes);
            let (ret, ss) = r.kem_dec(sk, ct);
            std::hint::black_box(ss);
            ret == 0
        }),
        _ => panic!("no operation {op}"),
    }
}

#[cfg(feature = "rust-impl")]
fn rust_op<P>(op: &str, input: &[u8]) -> Op
where
    P: ntru_plus::ParameterSet
        + ntru_plus::Kem<
            EncapsulationKey = ntru_plus::EncapsulationKey<P>,
            CiphertextSize = <P as ntru_plus::ParameterSet>::PolyBytes,
            SharedKeySize = ntru_plus::SharedKeySize,
        > + 'static,
{
    use hybrid_array::Array;
    use ntru_plus::hazmat;
    use ntru_plus::{EncapsulationKey, ExpandedDecapsulationKey, TryDecapsulate};
    match op {
        "keygen" => {
            let cf: Box<[u8; 32]> = Box::new(input[..32].try_into().unwrap());
            let cg: Box<[u8; 32]> = Box::new(input[32..64].try_into().unwrap());
            Box::new(move || {
                let r = hazmat::keypair_derand::<P>(&cf, &cg);
                let ok = r.is_ok();
                let _ = std::hint::black_box(r);
                ok
            })
        }
        "keygen-seed" => {
            use ntru_plus::KeyInit;
            let seed = Box::new(Array::try_from(&input[..64]).unwrap());
            Box::new(move || {
                let dk = ntru_plus::DecapsulationKey::<P>::new(&seed);
                std::hint::black_box(&dk);
                true
            })
        }
        "encaps" => {
            let (pk, m) = input.split_at(P::PK_BYTES);
            let ek = Box::new(EncapsulationKey::<P>::from_bytes(&Array::try_from(pk).unwrap()).unwrap());
            let m = Box::new(Array::try_from(m).unwrap());
            Box::new(move || {
                std::hint::black_box(hazmat::encapsulate_derand::<P>(&ek, &m));
                true
            })
        }
        "decaps" => {
            let (sk, ct) = input.split_at(P::SK_BYTES);
            let dk = Box::new(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&Array::try_from(sk).unwrap()).unwrap());
            let ct = Box::new(Array::try_from(ct).unwrap());
            Box::new(move || {
                let r = dk.try_decapsulate(&ct);
                let ok = r.is_ok();
                let _ = std::hint::black_box(r);
                ok
            })
        }
        _ => panic!("no operation {op}"),
    }
}
