//! `cargo test` checks the baseline: T1, T3, T4, T5, T5S and 100 iterations of the accumulated
//! vector. T2 and the full accumulated vector run with `aimer-verify check`.
//!
//! Targets: the C reference code built by two compilers (feature `c-ref`, which shows that the
//! baseline reproduces) and `crates/aimer-sig` (feature `rust-impl`, also without C).

#![cfg(any(feature = "c-ref", feature = "rust-impl"))]

use aimer_tests::baseline::{check_accumulated, check_suite, SEARCHED};
use aimer_tests::inputs::Gen;
use aimer_tests::target::Target;
use aimer_tests::{kat, Param};
use std::path::PathBuf;

const TARGETS: &[&dyn Target] = &[
    #[cfg(feature = "c-ref")]
    &aimer_tests::target_c::CRef(aimer_ref::Form::Main),
    // the C code built by the other compiler
    #[cfg(feature = "c-ref")]
    &aimer_tests::target_c::CRef(aimer_ref::Form::Alt),
    #[cfg(feature = "rust-impl")]
    &aimer_tests::target_rust::RustImpl,
];

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/aimer")
}

/// The C code keeps large arrays on the stack; the test threads have 2 MiB
fn big_stack(f: impl FnOnce() + Send) {
    std::thread::scope(|s| std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(s, f).unwrap().join().unwrap());
}

fn suite(name: &str) {
    big_stack(|| suite_inner(name));
}

fn suite_inner(name: &str) {
    let mut bad = Vec::new();
    for p in Param::ALL {
        let g = Gen::new(p, TARGETS[0]);
        for t in TARGETS {
            let r = check_suite(*t, &g, name, &dir(), None);
            assert!(!r.is_empty());
            bad.extend(r.into_iter().filter(|x| !x.1.ok() || x.1.unsupported > 0).map(|(id, r)| format!("{} {} {id}: {:?}", t.name(), p.name(), r.first_failures)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn t1_kat() {
    big_stack(t1_kat_inner);
}
fn t1_kat_inner() {
    for p in Param::ALL {
        for t in TARGETS {
            let r = kat::check(*t, p, &dir().join("kat")).unwrap();
            assert_eq!(r.pass, 100, "{} {}: {:?}", t.name(), p.name(), r.failures);
        }
    }
}
#[test]
fn t3_boundary() {
    suite("T3");
}
#[test]
fn t4_malformed() {
    suite("T4");
}
#[test]
fn t5_special() {
    suite("T5");
}
#[test]
fn t5_searched() {
    suite(SEARCHED);
}
#[test]
fn accumulated() {
    big_stack(|| for p in Param::ALL {
        for t in TARGETS {
            assert!(check_accumulated(*t, p, &dir(), 100).is_ok_and(|n| n > 0), "{} {}", t.name(), p.name());
        }
    });
}

/// The sizes of the runner are those of params.h (function `params` of the shim)
#[cfg(feature = "c-ref")]
#[test]
fn sizes() {
    big_stack(|| for p in Param::ALL {
        let o = TARGETS[0].call(p, "params", &[]).unwrap();
        let pp = p.params();
        let w: Vec<usize> = o.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()) as usize).collect();
        assert_eq!(&w[..8], &[pp.bits, pp.l, pp.t, pp.n, pp.logn, pp.vk_bytes, pp.sk_bytes, pp.sig_bytes], "{}", p.name());
    });
}

/// The sizes of the runner are the constants of the Rust crate
#[cfg(feature = "rust-impl")]
#[test]
fn sizes_rust() {
    use aimer_sig::ParameterSet;
    fn of<P: ParameterSet>() -> [usize; 6] {
        [P::SECURITY_BITS, P::T, P::N, P::VK_BYTES, P::SK_BYTES, P::SIG_BYTES]
    }
    let rust = [
        of::<aimer_sig::Aimer128f>(),
        of::<aimer_sig::Aimer128s>(),
        of::<aimer_sig::Aimer192f>(),
        of::<aimer_sig::Aimer192s>(),
        of::<aimer_sig::Aimer256f>(),
        of::<aimer_sig::Aimer256s>(),
    ];
    for (p, r) in Param::ALL.into_iter().zip(rust) {
        let pp = p.params();
        assert_eq!(r, [pp.bits, pp.t, pp.n, pp.vk_bytes, pp.sk_bytes, pp.sig_bytes], "{}", p.name());
    }
}
