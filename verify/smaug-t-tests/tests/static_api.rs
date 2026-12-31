//! The parts of the T8 static checks that a test can confirm (3-test-design.md T8 "secret value types").
#![cfg(feature = "rust-impl")]

use smaug_t::hazmat;
use smaug_t::{DecapsulationKey, ExpandedDecapsulationKey, ParameterSet, SmaugT1, SmaugT3, SmaugT5, SmaugTiMER};
use zeroize_check::assert_zeroize_on_drop;

mod zeroize_check {
    pub fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
}

fn debug_has_no_secret<P: ParameterSet>() {
    let d = [0xA5u8; 32];
    let seed = [0x3Cu8; 32];
    let (dk, _) = hazmat::keypair_internal::<P>(&d, &seed);
    let s = format!("{dk:?}");
    let alt = format!("{dk:#?}");
    for text in [&s, &alt] {
        // d, seed, s(직렬화 앞 16바이트)가 10진 목록이나 hex로 찍히면 안 된다
        let sk = dk.to_expanded_bytes();
        for (what, bytes) in [("d", &d[..8]), ("seed", &seed[..8]), ("s", &sk[..16])] {
            let dec = bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            assert!(!text.contains(&dec) && !text.contains(&hex), "{}: {what}가 Debug에 나옴", P::NAME);
        }
    }
}

#[test]
fn secret_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<DecapsulationKey<SmaugT1>>();
    assert_zeroize_on_drop::<DecapsulationKey<SmaugT3>>();
    assert_zeroize_on_drop::<DecapsulationKey<SmaugT5>>();
    assert_zeroize_on_drop::<DecapsulationKey<SmaugTiMER>>();
    assert_zeroize_on_drop::<ExpandedDecapsulationKey<SmaugT1>>();
    assert_zeroize_on_drop::<ExpandedDecapsulationKey<SmaugTiMER>>();
}

#[test]
fn debug_output_has_no_secrets() {
    debug_has_no_secret::<SmaugT1>();
    debug_has_no_secret::<SmaugT3>();
    debug_has_no_secret::<SmaugT5>();
    debug_has_no_secret::<SmaugTiMER>();
}

// ---- 공개 API의 작은 성질 (변이 시험에서 살아남은 변이를 잡는다) ----

fn api_props<P: ParameterSet>() {
    use smaug_t::KeyExport;
    let (dk1, ek1) = hazmat::keypair_internal::<P>(&[1; 32], &[2; 32]);
    let (dk1b, ek1b) = hazmat::keypair_internal::<P>(&[1; 32], &[2; 32]);
    let (dk2, ek2) = hazmat::keypair_internal::<P>(&[1; 32], &[3; 32]);
    let (dk3, _) = hazmat::keypair_internal::<P>(&[4; 32], &[2; 32]);
    // 같음 비교: 같은 입력은 같고, seed나 d가 다르면 다르다
    assert!(ek1 == ek1b && dk1 == dk1b, "{}", P::NAME);
    assert!(ek1 != ek2 && dk1 != dk2 && dk1 != dk3, "{}", P::NAME);
    // KeyExport는 고유 메서드 to_bytes와 같다
    assert_eq!(KeyExport::to_bytes(&ek1).as_slice(), ek1.to_bytes().as_slice(), "{}", P::NAME);
    // Debug는 타입과 파라미터 이름을 보여 준다
    let s = format!("{ek1:?} {dk1:?}");
    assert!(s.contains("EncapsulationKey") && s.contains("DecapsulationKey") && s.contains(P::NAME), "{s}");
    // 확장 형식 왕복 (0.2: 확장 형식은 별도 타입, 시드 키는 KeyExport로 시드를 낸다)
    let dk1c = ExpandedDecapsulationKey::<P>::from_expanded_bytes(&dk1.to_expanded_bytes()).unwrap();
    assert!(&dk1c == dk1.expanded());
    assert_eq!(KeyExport::to_bytes(&dk1)[..32], [1u8; 32]);
    assert_eq!(KeyExport::to_bytes(&dk1)[32..], [2u8; 32]);
}

#[test]
fn api_properties() {
    api_props::<SmaugT1>();
    api_props::<SmaugT3>();
    api_props::<SmaugT5>();
    api_props::<SmaugTiMER>();
}
