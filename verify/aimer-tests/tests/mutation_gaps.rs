//! Tests for the gaps that mutation testing showed (5-verification-certificate.md 8.1, I-3):
//! inputs that random data and the baseline do not reach. With `c-ref` the result is compared
//! with C as well.
#![cfg(feature = "rust-impl")]

use aimer_tests::codec::W;
use aimer_tests::inputs::{gf2, Gen};
use aimer_tests::rng::Rng;
use aimer_tests::target::Target;
use aimer_tests::target_rust::RustImpl;
use aimer_tests::Param;

/// The output of the Rust code, after a comparison with C
fn both(p: Param, func: &str, input: &[u8]) -> Vec<u8> {
    let out = RustImpl.call(p, func, input).unwrap();
    #[cfg(feature = "c-ref")]
    assert_eq!(out, aimer_tests::target_c::c(p, func, input), "{func} {}", p.name());
    out
}

/// S-box inputs that are not zero but that a weaker zero test takes for zero: words whose
/// XOR is zero (`gf.rs` 28 `|`→`^`), and the single bit 2^63 (`gf.rs` 30, `any | -any`).
fn special_inputs(b: usize) -> Vec<(&'static str, Vec<u8>)> {
    let words = b / 8;
    let mut out = Vec::new();
    // words 0 and 1 equal, the rest zero
    let mut x = vec![0u8; b];
    x[..8].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    x[8..16].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    out.push(("xor0-w01", x));
    // one bit in every word, all at the same place
    let mut x = vec![0u8; b];
    for w in 0..words {
        x[8 * w] = 1;
    }
    if words % 2 == 0 {
        out.push(("xor0-all", x));
    }
    // only bit 63 of word 0, and of the last word
    let mut x = vec![0u8; b];
    x[7] = 0x80;
    out.push(("bit63-w0", x));
    let mut x = vec![0u8; b];
    x[b - 1] = 0x80;
    out.push(("bit63-last", x));
    out
}

/// Keys whose input S-box `j` gets one of `special_inputs`: pt·A_j + b_j = x. They must be
/// accepted, and `ct` must be the one of C.
fn check(p: Param) {
    let g = Gen { param: p, p: p.params(), builder: &RustImpl, keys: vec![], sigs: vec![] };
    let b = g.p.b;
    let mut r = Rng::from_label(&format!("T8/is-zero/{}", p.name()));
    let mut n = 0;
    for j in 0..g.p.l {
        for (label, x) in special_inputs(b) {
            let (pt, iv) = loop {
                let iv = r.bytes(b);
                let (ms, vs) = (g.matrices(&iv), g.vectors(&iv));
                let t: Vec<u8> = vs[j].iter().zip(&x).map(|(v, x)| v ^ x).collect();
                if let Some(pt) = gf2::solve(&ms[j], &t, g.p.bits) {
                    break (pt, iv);
                }
            };
            let out = both(p, "keypair_internal", &W::new().bytes(&pt).bytes(&iv).done());
            assert_eq!(out[0], 0, "{} j{j} {label}: key rejected", p.name());
            assert_eq!(out.len(), 1 + b);
            n += 1;
        }
    }
    assert!(n >= 3);
}

macro_rules! sets {
    ($($name:ident $p:ident;)*) => {$(
        #[test]
        fn $name() {
            // the s sets need more than the 2 MiB of a test thread
            std::thread::Builder::new().stack_size(64 << 20).spawn(|| check(Param::$p)).unwrap().join().unwrap();
        }
    )*};
}
sets! {
    is_zero_special_128f P128f;
    is_zero_special_128s P128s;
    is_zero_special_192f P192f;
    is_zero_special_192s P192s;
    is_zero_special_256f P256f;
    is_zero_special_256s P256s;
}
