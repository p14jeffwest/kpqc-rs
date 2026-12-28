//! Tests for the gaps that mutation testing showed (5-conversion-certificate.md 8.2): inputs
//! that random data and the baseline do not reach. Where the C code has the function, the
//! result is compared with C as well.
#![cfg(feature = "rust-impl")]

use haetae_sig::hazmat as h;
use haetae_sig::{ExpandedSigningKey, Haetae2, Haetae3, Haetae5, ParameterSet};
use haetae_tests::codec::W;
use haetae_tests::rng::Rng;
use haetae_tests::target::Target;
use haetae_tests::target_rust::RustImpl;
use haetae_tests::Param;
use hybrid_array::Array;

const Q: i64 = haetae_tests::Q as i64;

/// The output of the Rust code, after a comparison with C
fn both(p: Param, func: &str, input: &[u8]) -> Vec<u8> {
    let out = RustImpl.call(p, func, input).unwrap();
    #[cfg(feature = "c-ref")]
    assert_eq!(out, haetae_tests::target_c::c(p, func, input), "{func} {}", p.name());
    out
}

/// Every value of the hint around the alphabet: exactly the `count` values of the alphabet have
/// a code, and it decodes to the value.
#[test]
fn hint_alphabet_is_exact() {
    fn check<P: ParameterSet>(p: Param) {
        let c = h::constants::<P>();
        let (count, offset) = (c[22] as i32, c[23] as i32);
        let cut = (count - 1) / 2;
        for x in (-600..=600).chain([i32::MIN, i32::MAX]) {
            let mut v = vec![0i32; 256 * P::K];
            v[100] = x;
            let out = both(p, "encode_h", &W::new().i32s(&v).done());
            let ok = (0..=cut).contains(&x) || (cut + 1 + offset..count + offset).contains(&x);
            assert_eq!(out[0] == 0, ok, "{x}");
            if ok {
                let code = W::new().u32(out.len() as u32 - 1).bytes(&out[1..]).done();
                assert_eq!(both(p, "decode_h", &code), W::new().u8(0).i32s(&v).done(), "{x}");
            }
        }
    }
    check::<Haetae2>(Param::M2);
    check::<Haetae3>(Param::M3);
    check::<Haetae5>(Param::M5);
}

/// A code whose state is exactly the lower bound `2^23` between two symbols: the decoder must
/// not read another byte there.
#[test]
fn rans_state_at_the_lower_bound() {
    const FREQ: [u32; 13] = [1, 1, 1, 5, 58, 246, 398, 247, 59, 5, 1, 1, 1];
    let mut r = Rng::from_label("T8/rans-low");
    let mut found = 0;
    while found < 3 {
        let mut v = vec![0i32; 1024];
        let (mut x, mut hit) = (1u32 << 23, false);
        for i in (0..1024).rev() {
            let s = if r.below(10) == 0 {
                0
            } else {
                let mut slot = r.below(1024) as u32;
                FREQ.iter().position(|&f| slot < f || { slot -= f; false }).unwrap()
            };
            let (f, start) = (FREQ[s], FREQ[..s].iter().sum::<u32>());
            while x >= f << 21 {
                x >>= 8;
            }
            x = ((x / f) << 10) + x % f + start;
            hit |= x == 1 << 23 && i > 0 && i < 1000;
            v[i] = s as i32 - 6;
        }
        if hit {
            let out = both(Param::M2, "encode_hb_z1", &W::new().i32s(&v).done());
            assert_eq!(out[0], 0);
            let code = W::new().u32(out.len() as u32 - 1).bytes(&out[1..]).done();
            assert_eq!(both(Param::M2, "decode_hb_z1", &code), W::new().u8(0).i32s(&v).done());
            found += 1;
        }
    }
}

/// `fixpoint_square_rnd` where the rounding of the low product decides the rounding of the
/// result: `x^2 / 2^48` is just below `m 2^28 + 2^27`.
#[test]
fn square_rounds_both_steps() {
    let mut r = Rng::from_label("T8/square-rnd");
    let mut xs = Vec::new();
    while xs.len() < 160 {
        let m = r.next_u64() >> 44; // 20 bits
        let target = (((m as u128) << 28) + (1 << 27)) << 48;
        let x = (target - 1).isqrt();
        if target - x * x <= 1 << 47 {
            xs.push(x as u64);
        }
    }
    for b in xs.as_chunks::<16>().0 {
        let input = b.iter().fold(W::new(), |w, &x| w.u64(x).u64(0)).done();
        let out = both(Param::M2, "fixpoint_square_rnd", &input);
        for (&x, o) in b.iter().zip(out.as_chunks::<16>().0) {
            let low = (x as u128 * x as u128 + (1 << 47)) >> 48;
            let want = ((low + (1 << 27)) >> 28) as u64;
            assert_eq!(o[..], W::new().u64(want).u64(0).done(), "{x}");
        }
    }
}

/// A Gaussian candidate with two equal words is not zero, so it is not dropped.
#[test]
fn equal_words_are_not_zero() {
    let mut r = Rng::from_label("T8/sigma76");
    let mut input = Vec::new();
    for _ in 0..16 {
        let mut b = [0u8; 26];
        r.fill(&mut b);
        let hi = u32::from_le_bytes([b[8], b[9], b[10], 0]) & 0x7_ffff;
        let x = h::sample_gauss83(u64::from_le_bytes(b[..8].try_into().unwrap()), hi);
        b[11..17].fill(0); // accepted, and the bit that drops a zero is set to "drop"
        let word = (x << 24 | (r.next_u64() & 0xff_ffff) | 1).to_le_bytes();
        b[17..23].copy_from_slice(&word[..6]);
        b[23..].copy_from_slice(&word[..3]);
        input.extend(b);
    }
    for o in both(Param::M2, "sample_gauss_sigma76", &input).as_chunks::<33>().0 {
        assert_eq!(o[1..9], o[9..17]);
        assert_eq!(o[0], 1);
    }
}

/// A signing key with the given secret, where the verification key belongs to it. `s1` is a
/// lower value for one coefficient, in modes 2 and 3 with the parity that the key needs.
fn signing_key<P: ParameterSet>(s0: &h::PolyVec<P::M>, low: i32) -> Array<u8, P::SkSize> {
    let seed = [7; 32];
    let r = (1i64 << 32) % Q;
    let mut s0hat = s0.clone();
    s0hat.iter_mut().for_each(h::poly_ntt);
    let mut s1: h::PolyVec<P::K> = Array::from_fn(|_| [0; 256]);
    let mut b: h::PolyVec<P::K> = Array::from_fn(|_| [0; 256]);
    for i in 0..P::K {
        let mut sum = [0i32; 256];
        for (j, s) in s0hat.iter().enumerate() {
            let a = h::poly_uniform(&seed, ((i << 8) + j) as u16);
            for (x, y) in sum.iter_mut().zip(h::poly_pointwise_montgomery(&a, s)) {
                *x = (*x + y) % Q as i32;
            }
        }
        if P::D == 0 {
            if i == 0 {
                s1[0][3] = low;
            }
            let mut s1hat = s1[i];
            h::poly_ntt(&mut s1hat);
            for ((b, x), s) in b[i].iter_mut().zip(sum).zip(s1hat) {
                *b = (-2 * (x as i64 * r + s as i64)).rem_euclid(Q) as i32;
            }
        } else {
            h::poly_invntt_tomont(&mut sum);
            let a = h::poly_uniform(&seed, ((P::K << 8) + P::M + i) as u16);
            for n in 0..256 {
                let t = (sum[n] as i64 + a[n] as i64).rem_euclid(Q) as i32;
                let s = if (i, n) == (0, 3) { low } else { 0 };
                s1[i][n] = s - ((t + s) & 1);
                b[i][n] = (t + s1[i][n]) / 2;
                assert!(t + s1[i][n] >= 0);
            }
        }
    }
    h::pack_sk::<P>(&h::pack_vk::<P>(&b, &seed), s0, &s1, &[9; 32])
}

/// The check of an imported signing key refuses secret coefficients below their range, also if
/// the verification key belongs to them. (C has no such check.)
#[test]
fn imported_key_with_wrong_secret_range() {
    fn check<P: ParameterSet>() {
        let load = |sk: &Array<u8, P::SkSize>| ExpandedSigningKey::<P>::from_expanded_bytes(sk).is_ok();
        let mut r = Rng::from_label("T8/check-sk");
        let mut s0: h::PolyVec<P::M> = Array::from_fn(|_| std::array::from_fn(|_| r.below(3) as i32 - 1));
        assert!(load(&signing_key::<P>(&s0, 0)));
        assert!(load(&signing_key::<P>(&s0, -1)));
        // modes 2 and 3: -3 or -4 (range from -2); mode 5: -2 (range from -1)
        assert!(!load(&signing_key::<P>(&s0, -2 - P::D as i32)));
        s0[P::M - 1][200] = -2;
        assert!(!load(&signing_key::<P>(&s0, 0)));
    }
    check::<Haetae2>();
    check::<Haetae3>();
    check::<Haetae5>();
}

/// `hazmat::verify_internal`: contexts of 255 and 256 bytes, and a signature that is valid for
/// a verification key with a coefficient `b + q` (possible in mode 5 only).
#[test]
fn verify_internal_input_checks() {
    fn contexts<P: ParameterSet>() {
        let sk = h::keypair_internal::<P>(&[1; 32]);
        let vk = Array::try_from(&sk[..P::VK_BYTES]).unwrap();
        let ctx = [5; 256];
        let sig = h::sign_internal::<P>(&sk, &[2; 32], &ctx[..255], b"m").unwrap();
        assert!(h::verify_internal::<P>(&vk, &ctx[..255], b"m", sig.as_ref()).is_ok());
        assert!(h::sign_internal::<P>(&sk, &[2; 32], &ctx, b"m").is_err());
        // the context length is one byte of the hash input, so a signature for the message
        // `ctx || m` with an empty context has the same `mu` as one with 256 bytes of context
        let msg = [&ctx[..], b"m"].concat();
        let sig = h::sign_internal::<P>(&sk, &[2; 32], b"", &msg).unwrap();
        assert!(h::verify_internal::<P>(&vk, b"", &msg, sig.as_ref()).is_ok());
        assert!(h::verify_internal::<P>(&vk, &ctx, b"m", sig.as_ref()).is_err());
    }
    contexts::<Haetae2>();
    contexts::<Haetae3>();
    contexts::<Haetae5>();

    let mut sk = h::keypair_internal::<Haetae5>(&[1; 32]);
    let coeff = |sk: &[u8], i: usize| u16::from_le_bytes([sk[32 + 2 * i], sk[33 + 2 * i]]);
    let i = (0..1024).find(|&i| coeff(&sk, i) < 1023).unwrap();
    let big = coeff(&sk, i) + Q as u16;
    sk[32 + 2 * i..34 + 2 * i].copy_from_slice(&big.to_le_bytes());
    let sig = h::sign_internal::<Haetae5>(&sk, &[2; 32], b"", b"m").unwrap();
    let vk = &sk[..Haetae5::VK_BYTES];
    let input = W::new().bytes(vk).u32(0).u32(1).bytes(b"m").u32(sig.len() as u32).bytes(&sig).done();
    assert_eq!(both(Param::M5, "verify_internal", &input), [1]);
}
