//! keygen -> encap -> decap for every supported name, plus length and error checks.

use calc_core::{Error, OsRng, kem_by_name, kem_names};

#[test]
fn every_name_round_trips() {
    let names = kem_names();
    assert_eq!(names.len(), 10 + 10 * 2);
    for name in &names {
        let kem = kem_by_name(name).unwrap();
        assert_eq!(kem.name(), name);
        let s = kem.sizes();
        let (sk, pk) = kem.keygen(&mut OsRng).unwrap();
        assert_eq!(sk.len(), s.secret_key, "{name} sk");
        assert_eq!(pk.len(), s.public_key, "{name} pk");
        assert_eq!(kem.public_key(&sk).unwrap(), pk, "{name} pk from sk");

        let (ct, k1) = kem.encap(&pk, &mut OsRng).unwrap();
        assert_eq!(ct.len(), s.ciphertext, "{name} ct");
        assert_eq!(k1.len(), s.shared_key, "{name} ss");
        let k2 = kem.decap(&sk, &ct).unwrap();
        assert_eq!(k1, k2, "{name} decap");

        // A changed ciphertext gives another key (implicit rejection for the PQ part,
        // a different FixedInfo for hybrids), or an error where the PQ part rejects
        // explicitly. The last byte is in the PQ ciphertext.
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        if kem.explicit_rejection() {
            assert!(
                matches!(kem.decap(&sk, &bad), Err(Error::Invalid(_))),
                "{name} tampered ct"
            );
        } else {
            assert_ne!(kem.decap(&sk, &bad).unwrap(), k1, "{name} tampered ct");
        }

        // `encap_random` is what encapsulation draws, and it fixes the result.
        let mut fixed = calc_core::rng::FixedRng::new(vec![7; s.encap_random]);
        let first = kem.encap(&pk, &mut fixed).unwrap();
        let mut fixed = calc_core::rng::FixedRng::new(vec![7; s.encap_random]);
        assert_eq!(
            kem.encap(&pk, &mut fixed).unwrap(),
            first,
            "{name} fixed input"
        );
        let mut short = calc_core::rng::FixedRng::new(vec![7; s.encap_random - 1]);
        let r =
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| kem.encap(&pk, &mut short)));
        assert!(r.is_err(), "{name} draws fewer than encap_random bytes");

        // The expanded secret key, where supported, decapsulates too.
        match kem.expanded_secret_key(&sk) {
            Ok(esk) => {
                assert_eq!(Some(esk.len()), s.expanded_secret_key, "{name} esk len");
                assert_eq!(kem.decap(&esk, &ct).unwrap(), k1, "{name} decap esk");
                assert_eq!(kem.public_key(&esk).unwrap(), pk, "{name} pk from esk");
            }
            Err(Error::Unsupported(_)) => assert_eq!(s.expanded_secret_key, None, "{name}"),
            Err(e) => panic!("{name}: {e}"),
        }
    }
}

#[test]
fn wrong_lengths_are_errors() {
    for name in kem_names() {
        let kem = kem_by_name(&name).unwrap();
        let (sk, pk) = kem.keygen(&mut OsRng).unwrap();
        let (ct, _) = kem.encap(&pk, &mut OsRng).unwrap();
        assert!(
            matches!(kem.encap(&pk[1..], &mut OsRng), Err(Error::Length { .. })),
            "{name}"
        );
        assert!(
            matches!(kem.decap(&sk[1..], &ct), Err(Error::Length { .. })),
            "{name}"
        );
        assert!(
            matches!(kem.decap(&sk, &ct[1..]), Err(Error::Length { .. })),
            "{name}"
        );
    }
}

/// A changed expanded NTRU+ key is rejected when it is loaded (it holds a hash of pk),
/// and so is a public key with a coefficient >= q.
#[test]
fn ntru_plus_rejects_bad_keys() {
    let kem = kem_by_name("ntru-plus-768").unwrap();
    let (sk, pk) = kem.keygen(&mut OsRng).unwrap();
    let (ct, _) = kem.encap(&pk, &mut OsRng).unwrap();
    let mut esk = kem.expanded_secret_key(&sk).unwrap();
    assert_eq!(kem.expanded_secret_key(&esk).unwrap(), esk);
    *esk.last_mut().unwrap() ^= 1;
    assert!(matches!(kem.decap(&esk, &ct), Err(Error::Invalid(_))));
    let mut bad = pk;
    bad[..2].fill(0xff);
    assert!(matches!(
        kem.encap(&bad, &mut OsRng),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn hybrid_rejects_bad_points() {
    let kem = kem_by_name("p256+smaug-t-1/hkdf-sha256").unwrap();
    let (sk, mut pk) = kem.keygen(&mut OsRng).unwrap();
    let (mut ct, _) = kem.encap(&pk, &mut OsRng).unwrap();
    pk[64] ^= 1; // y-coordinate: off the curve
    assert!(matches!(kem.encap(&pk, &mut OsRng), Err(Error::Invalid(_))));
    ct[64] ^= 1;
    assert!(matches!(kem.decap(&sk, &ct), Err(Error::Invalid(_))));
}

#[test]
fn unknown_names() {
    for n in [
        "",
        "smaug-t-2",
        "ml-kem",
        "ntru-plus",
        "ntru+768",
        "x25519+smaug-t-3/hkdf-sha256",
        "p256+smaug-t-3/md5",
        "p256+smaug-t-3",
        "p256+p256+smaug-t-3/hkdf-sha256",
    ] {
        assert!(
            matches!(kem_by_name(n), Err(Error::UnknownAlgorithm(_))),
            "{n}"
        );
    }
}
