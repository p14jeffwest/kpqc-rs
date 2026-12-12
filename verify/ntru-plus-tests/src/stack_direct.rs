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
//! - `keygen-rng`: public `Generate::try_generate_from_rng` replaying the same 64 bytes (C: the
//!   same as `keygen`; C `crypto_kem_keypair` runs the same code after `randombytes`).
//! - `<op>-np` (Rust): the same public function called through a function pointer hidden by
//!   `black_box`, so it cannot be inlined into the closure. This is the frame a caller gets when
//!   the compiler does not inline the entry point (another crate, another optimization level,
//!   `dyn` use). Without `-np` the compiler may inline it. C is never inlined (FFI): `-np` is the
//!   same as without it.
//! - Results are kept with `black_box(&r)` (by reference), so the closure does not copy them
//!   again; the returned value itself counts toward the stack.
//! - `none`: a closure that does nothing; the baseline cost of starting the thread.

use crate::Param;

/// Operation to run in the thread. Input preparation is already done.
pub type Op = Box<dyn FnOnce() -> bool + Send>;

/// Inputs: keygen coins_f || coins_g (64 B, both invertible), encaps pk || m, decaps sk || ct.
pub fn prepare(target: &str, p: Param, op: &str, input: &[u8]) -> Op {
    if op == "none" {
        return Box::new(|| true);
    }
    #[cfg(feature = "c-ref")]
    if target == "c" {
        let base = op.strip_suffix("-np").unwrap_or(op);
        return c_op(p, if base == "keygen-rng" { "keygen" } else { base }, input);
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
#[allow(clippy::type_complexity)] // the function pointer types spell out each public signature
fn rust_op<P>(op: &str, input: &[u8]) -> Op
where
    P: ntru_plus::ParameterSet
        + ntru_plus::Kem<
            EncapsulationKey = ntru_plus::EncapsulationKey<P>,
            CiphertextSize = <P as ntru_plus::ParameterSet>::PolyBytes,
            SharedKeySize = ntru_plus::SharedKeySize,
        > + 'static,
{
    use crate::target_rust::ReplayRng;
    use hybrid_array::Array;
    use ntru_plus::hazmat;
    use ntru_plus::{
        Ciphertext, CtAndKey, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, Generate, KeyInit,
        NotInvertible, SharedKey, TryDecapsulate,
    };
    use std::hint::black_box;
    type Seed = Array<u8, ntru_plus::SeedSize>;
    type KeyPair<P> = (DecapsulationKey<P>, EncapsulationKey<P>);
    // `-np`: the entry point through a function pointer the compiler cannot see through
    let (base, np) = match op.strip_suffix("-np") {
        Some(b) => (b, true),
        None => (op, false),
    };
    match base {
        "keygen" => {
            let cf: Box<[u8; 32]> = Box::new(input[..32].try_into().unwrap());
            let cg: Box<[u8; 32]> = Box::new(input[32..64].try_into().unwrap());
            if np {
                let f: fn(&[u8; 32], &[u8; 32]) -> Result<KeyPair<P>, NotInvertible> = hazmat::keypair_derand::<P>;
                Box::new(move || {
                    let r = black_box(f)(&cf, &cg);
                    black_box(&r).is_ok()
                })
            } else {
                Box::new(move || {
                    let r = hazmat::keypair_derand::<P>(&cf, &cg);
                    black_box(&r).is_ok()
                })
            }
        }
        "keygen-seed" => {
            let seed: Box<Seed> = Box::new(Array::try_from(&input[..64]).unwrap());
            if np {
                let f: fn(&Seed) -> DecapsulationKey<P> = <DecapsulationKey<P> as KeyInit>::new;
                Box::new(move || {
                    let dk = black_box(f)(&seed);
                    black_box(&dk);
                    true
                })
            } else {
                Box::new(move || {
                    let dk = DecapsulationKey::<P>::new(&seed);
                    black_box(&dk);
                    true
                })
            }
        }
        "keygen-rng" => {
            // leaked (one probe process per measurement) so the RNG type has one lifetime
            let buf: &'static [u8] = Box::leak(input[..64].into());
            if np {
                let f: fn(&mut ReplayRng<'static>) -> Result<DecapsulationKey<P>, _> =
                    <DecapsulationKey<P> as Generate>::try_generate_from_rng::<ReplayRng<'static>>;
                Box::new(move || {
                    let mut rng = ReplayRng::new(buf);
                    let r = black_box(f)(&mut rng);
                    black_box(&r).is_ok()
                })
            } else {
                Box::new(move || {
                    let mut rng = ReplayRng::new(buf);
                    let r = DecapsulationKey::<P>::try_generate_from_rng(&mut rng);
                    black_box(&r).is_ok()
                })
            }
        }
        "encaps" => {
            let (pk, m) = input.split_at(P::PK_BYTES);
            let ek = Box::new(EncapsulationKey::<P>::from_bytes(&Array::try_from(pk).unwrap()).unwrap());
            let m: Box<Array<u8, P::MsgSize>> = Box::new(Array::try_from(m).unwrap());
            if np {
                let f: fn(&EncapsulationKey<P>, &Array<u8, P::MsgSize>) -> CtAndKey<P> =
                    hazmat::encapsulate_derand::<P>;
                Box::new(move || {
                    let r = black_box(f)(&ek, &m);
                    black_box(&r);
                    true
                })
            } else {
                Box::new(move || {
                    let r = hazmat::encapsulate_derand::<P>(&ek, &m);
                    black_box(&r);
                    true
                })
            }
        }
        "decaps" => {
            let (sk, ct) = input.split_at(P::SK_BYTES);
            let dk = Box::new(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&Array::try_from(sk).unwrap()).unwrap());
            let ct: Box<Ciphertext<P>> = Box::new(Array::try_from(ct).unwrap());
            if np {
                let f: fn(&ExpandedDecapsulationKey<P>, &Ciphertext<P>) -> Result<SharedKey, _> =
                    <ExpandedDecapsulationKey<P> as TryDecapsulate>::try_decapsulate;
                Box::new(move || {
                    let r = black_box(f)(&dk, &ct);
                    black_box(&r).is_ok()
                })
            } else {
                Box::new(move || {
                    let r = dk.try_decapsulate(&ct);
                    black_box(&r).is_ok()
                })
            }
        }
        _ => panic!("no operation {op}"),
    }
}
