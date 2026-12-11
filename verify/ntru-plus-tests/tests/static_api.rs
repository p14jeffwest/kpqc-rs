//! The parts of the T8 static checks that a test can confirm (3-test-design.md T8 "secret value
//! types", T4 "wrong lengths"), plus small API properties that catch mutants.
#![cfg(feature = "rust-impl")]

use ntru_plus::hazmat;
use ntru_plus::{
    DecapsulationKey, ExpandedDecapsulationKey, KeyExport, KeyInit, NtruPlus768, NtruPlus864, NtruPlus1152,
    ParameterSet, TryDecapsulate,
};

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

fn contains_bytes(text: &str, bytes: &[u8]) -> bool {
    let dec = bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    text.contains(&dec) || text.contains(&hex)
}

fn debug_has_no_secret<P: ParameterSet>() {
    let seed = hybrid_array::Array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let dk = DecapsulationKey::<P>::new(&seed);
    let sk = dk.to_expanded_bytes();
    let exp = dk.expanded().clone();
    for text in [format!("{dk:?}"), format!("{dk:#?}"), format!("{exp:?}"), format!("{exp:#?}")] {
        // seed, f (start of sk), h^-1 (middle of sk) must not be printed as a decimal list or hex
        let pb = P::POLY_BYTES;
        for (what, bytes) in [("seed", &seed[..8]), ("f", &sk[..16]), ("hinv", &sk[pb..pb + 16])] {
            assert!(!contains_bytes(&text, bytes), "{}: {what} appears in Debug", P::NAME);
        }
    }
}

#[test]
fn secret_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<DecapsulationKey<NtruPlus768>>();
    assert_zeroize_on_drop::<DecapsulationKey<NtruPlus864>>();
    assert_zeroize_on_drop::<DecapsulationKey<NtruPlus1152>>();
    assert_zeroize_on_drop::<ExpandedDecapsulationKey<NtruPlus768>>();
    assert_zeroize_on_drop::<ExpandedDecapsulationKey<NtruPlus864>>();
    assert_zeroize_on_drop::<ExpandedDecapsulationKey<NtruPlus1152>>();
}

#[test]
fn debug_output_has_no_secrets() {
    debug_has_no_secret::<NtruPlus768>();
    debug_has_no_secret::<NtruPlus864>();
    debug_has_no_secret::<NtruPlus1152>();
}

fn api_props<P>()
where
    P: ParameterSet
        + ntru_plus::Kem<
            EncapsulationKey = ntru_plus::EncapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = ntru_plus::SharedKeySize,
        >,
{
    let s = |a: u8, b: u8| hybrid_array::Array::from_fn(|i| if i < 32 { a } else { b });
    let dk1 = DecapsulationKey::<P>::new(&s(1, 2));
    let dk1b = DecapsulationKey::<P>::new(&s(1, 2));
    let dk2 = DecapsulationKey::<P>::new(&s(1, 3));
    let dk3 = DecapsulationKey::<P>::new(&s(4, 2));
    // equality: same input equal, a different seed half differs
    assert!(dk1 == dk1b && dk1.expanded() == dk1b.expanded(), "{}", P::NAME);
    assert!(dk1 != dk2 && dk1 != dk3 && dk1.expanded() != dk2.expanded(), "{}", P::NAME);
    assert!(dk1.encapsulation_key() == dk1b.encapsulation_key() && dk1.encapsulation_key() != dk2.encapsulation_key());
    // KeyExport gives the seed back; the encapsulation key export equals to_bytes
    assert_eq!(KeyExport::to_bytes(&dk1), s(1, 2), "{}", P::NAME);
    let ek1 = dk1.encapsulation_key();
    assert_eq!(KeyExport::to_bytes(ek1).as_slice(), ek1.to_bytes().as_slice(), "{}", P::NAME);
    // Debug shows the type and parameter names
    let text = format!("{ek1:?} {dk1:?} {:?}", dk1.expanded());
    for w in ["EncapsulationKey", "DecapsulationKey", "ExpandedDecapsulationKey", P::NAME] {
        assert!(text.contains(w), "{text}");
    }
    // expanded format round trip, and the loaded key decapsulates like the seed key
    let e = ExpandedDecapsulationKey::<P>::from_expanded_bytes(&dk1.to_expanded_bytes()).unwrap();
    assert!(&e == dk1.expanded() && e.encapsulation_key() == ek1);
    let (ct, ss) = hazmat::encapsulate_derand::<P>(ek1, &hybrid_array::Array::from_fn(|i| i as u8));
    assert_eq!(dk1.try_decapsulate(&ct).unwrap(), ss);
    assert_eq!(e.try_decapsulate(&ct).unwrap(), ss);
    assert!(dk2.try_decapsulate(&ct).is_err());
    // T4 wrong lengths: the slice path rejects every length but the right one
    for len in [0, 1, P::POLY_BYTES - 1, P::POLY_BYTES + 1, 2 * P::POLY_BYTES] {
        let v = vec![0u8; len];
        assert!(dk1.try_decapsulate_slice(&v).is_err(), "{} len {len}", P::NAME);
    }
    assert_eq!(dk1.try_decapsulate_slice(&ct).unwrap(), ss);
}

#[test]
fn api_properties() {
    api_props::<NtruPlus768>();
    api_props::<NtruPlus864>();
    api_props::<NtruPlus1152>();
}

// ---- Gaps found by the first mutation run (5-conversion-certificate.md 5.2) ----

/// 12-bit coefficient `i` of an Encode_q byte string.
fn coeff(b: &[u8], i: usize) -> u16 {
    let t = &b[3 * (i / 2)..3 * (i / 2) + 3];
    if i.is_multiple_of(2) { t[0] as u16 | ((t[1] as u16 & 0xF) << 8) } else { (t[1] >> 4) as u16 | ((t[2] as u16) << 4) }
}

fn set_coeff(b: &mut [u8], i: usize, v: u16) {
    let t = &mut b[3 * (i / 2)..3 * (i / 2) + 3];
    if i.is_multiple_of(2) {
        t[0] = v as u8;
        t[1] = (t[1] & 0xF0) | ((v >> 8) as u8 & 0xF);
    } else {
        t[1] = (t[1] & 0x0F) | ((v as u8 & 0xF) << 4);
        t[2] = (v >> 4) as u8;
    }
}

/// Replaces one coefficient `x < 4096 - q` by `x + q`: a non-canonical encoding of the same
/// residue. The value mod q is unchanged, so only the canonical check can reject it (T4 had only
/// non-congruent values >= q, which other checks reject as well).
fn congruent_noncanonical(b: &mut [u8]) {
    let q = 3457u16;
    let i = (0..b.len() * 2 / 3).find(|&i| coeff(b, i) < 4096 - q).expect("small coefficient");
    let x = coeff(b, i);
    set_coeff(b, i, x + q);
    assert_eq!(coeff(b, i), x + q);
}

fn noncanonical_rejected<P: ParameterSet>() {
    use hybrid_array::Array;
    let pb = P::POLY_BYTES;
    let dk = DecapsulationKey::<P>::new(&Array::from_fn(|i| i as u8 ^ 0x5A));
    let sk = dk.to_expanded_bytes();
    let ek = dk.encapsulation_key().clone();
    let (ct, ss) = hazmat::encapsulate_derand::<P>(&ek, &Array::from_fn(|i| (i as u8).wrapping_mul(3)));
    assert_eq!(hazmat::decapsulate_c::<P>(&sk, &ct), (ss, 0), "{}", P::NAME);

    // (f, h^-1, ct) non-canonical in every non-empty combination
    for mask in 1u8..8 {
        let mut sk2 = sk.clone();
        let mut ct2 = ct.clone();
        if mask & 1 != 0 {
            congruent_noncanonical(&mut sk2[..pb]);
        }
        if mask & 2 != 0 {
            congruent_noncanonical(&mut sk2[pb..2 * pb]);
        }
        if mask & 4 != 0 {
            congruent_noncanonical(&mut ct2);
        }
        let (ss2, fail) = hazmat::decapsulate_c::<P>(&sk2, &ct2);
        assert_eq!((fail, ss2.iter().all(|&x| x == 0)), (1, true), "{} decapsulate_c mask {mask}", P::NAME);
        if mask & 3 != 0 {
            assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&sk2).is_err(), "{} sk mask {mask}", P::NAME);
        }
    }
    let mut pk = ek.to_bytes();
    congruent_noncanonical(&mut pk);
    assert!(ntru_plus::EncapsulationKey::<P>::from_bytes(&pk).is_err(), "{}", P::NAME);
}

#[test]
fn congruent_noncanonical_encodings_rejected() {
    noncanonical_rejected::<NtruPlus768>();
    noncanonical_rejected::<NtruPlus864>();
    noncanonical_rejected::<NtruPlus1152>();
}

fn baseinv_clears<P: ParameterSet>() {
    // only the first block is zero (not invertible), the others invert to non-zero values;
    // r must be cleared as a whole (hazmat docs, C poly_clear)
    let a = hazmat::Poly::<P>::from_fn(|i| if i < P::D { 0 } else { (i % 97 + 1) as i16 });
    let mut r = hazmat::Poly::<P>::from_fn(|i| i as i16);
    assert_eq!(hazmat::poly_baseinv::<P>(&mut r, &a), 1);
    assert!(r.iter().all(|&x| x == 0), "{}", P::NAME);
    let mut a2 = a;
    a2[0] = 1;
    let mut r2 = hazmat::Poly::<P>::default();
    if hazmat::poly_baseinv::<P>(&mut r2, &a2) == 0 {
        assert!(r2.iter().any(|&x| x != 0));
    }
    let mut r = hazmat::Poly::<P>::from_fn(|i| i as i16);
    assert_eq!(hazmat::poly_frombytes::<P>(&mut r, &hybrid_array::Array::from_fn(|_| 0xFF)), 1);
    assert!(r.iter().all(|&x| x == 0), "{}", P::NAME);
    assert_eq!(P::MSG_BYTES, P::N / 8);
}

#[test]
fn failure_outputs_cleared_and_sizes() {
    baseinv_clears::<NtruPlus768>();
    baseinv_clears::<NtruPlus864>();
    baseinv_clears::<NtruPlus1152>();
}

#[test]
fn key_equality_compares_seeds() {
    // two seeds whose f half differs but gives the same f after the KeyInit re-derivation
    // (non-invertible coins from the baseline): same expanded key, different keys
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/ntru-plus");
    let ni = ntru_plus_tests::suites::NonInv::read(&base, ntru_plus_tests::Param::P768);
    let c = ni.f[0];
    let r = ntru_plus_tests::suites::rederive(&c);
    let seed = |h: &[u8; 32]| hybrid_array::Array::from_fn(|i| if i < 32 { h[i] } else { 7 });
    let a = DecapsulationKey::<NtruPlus768>::new(&seed(&c));
    let b = DecapsulationKey::<NtruPlus768>::new(&seed(&r));
    assert!(a.expanded() == b.expanded());
    assert!(a != b);
}

fn keypair_derand_seed<P: ParameterSet>() {
    // hazmat::keypair_derand keeps coins_f || coins_g as the seed, the same key as KeyInit
    let cf = [0x11u8; 32];
    let cg = [0x22u8; 32];
    let (dk, ek) = hazmat::keypair_derand::<P>(&cf, &cg).expect("invertible test coins");
    let seed = dk.to_bytes();
    assert_eq!(&seed[..32], &cf[..], "{}", P::NAME);
    assert_eq!(&seed[32..], &cg[..], "{}", P::NAME);
    let again = DecapsulationKey::<P>::new(&seed);
    assert!(dk == again, "{}", P::NAME);
    assert!(ek == *again.encapsulation_key(), "{}", P::NAME);
}

#[test]
fn keypair_derand_keeps_seed() {
    keypair_derand_seed::<NtruPlus768>();
    keypair_derand_seed::<NtruPlus864>();
    keypair_derand_seed::<NtruPlus1152>();
}

#[test]
fn error_display() {
    assert!(!ntru_plus::DecapsulationError.to_string().is_empty());
    assert!(!ntru_plus::NotInvertible.to_string().is_empty());
}
