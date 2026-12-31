//! Signatures through the name-based API: round trips, rejected inputs, official KAT.

use calc_core::kat::{
    load_sig_kat, parse_short_sig_kat, parse_sig_rsp, replay_sig, run_sig_record, sig_mismatches,
};
use calc_core::rng::FixedRng;
use calc_core::sig::with_large_stack;
use calc_core::{Error, OsRng, SIGNATURES, sig_by_name};
use std::path::PathBuf;

const MSG: &[u8] = b"message to sign";
const CTX: &[u8] = b"context";

#[test]
fn every_name_round_trips() {
    for name in SIGNATURES {
        let alg = sig_by_name(name).unwrap();
        let s = alg.sizes();
        assert_eq!(alg.name(), *name);
        let (sk, pk) = alg.keygen(&mut OsRng).unwrap();
        assert_eq!((sk.len(), pk.len()), (s.secret_key, s.public_key), "{name}");
        assert_eq!(alg.public_key(&sk).unwrap(), pk, "{name}");

        for (ctx, msg) in [
            (CTX, MSG),
            (&[][..], &[][..]),
            (&[7; 255][..], &[1; 5000][..]),
        ] {
            let sig = alg.sign(&sk, ctx, msg, &mut OsRng).unwrap();
            assert_eq!(sig.len(), s.signature, "{name}");
            alg.verify(&pk, ctx, msg, &sig).unwrap();
        }

        // Randomized by default; deterministic on request; `sign_random` is what is drawn.
        let r = |_| alg.sign(&sk, CTX, MSG, &mut OsRng).unwrap();
        assert_ne!(r(0), r(1), "{name}");
        let det = alg.sign_deterministic(&sk, CTX, MSG).unwrap();
        assert_eq!(
            det,
            alg.sign_deterministic(&sk, CTX, MSG).unwrap(),
            "{name}"
        );
        alg.verify(&pk, CTX, MSG, &det).unwrap();
        let fixed = |_| {
            alg.sign(&sk, CTX, MSG, &mut FixedRng::new(vec![9; s.sign_random]))
                .unwrap()
        };
        assert_eq!(fixed(0), fixed(1), "{name}");

        // The longer key format signs the same.
        if let Some(n) = s.expanded_secret_key {
            let esk = alg.expanded_secret_key(&sk).unwrap();
            assert_eq!(esk.len(), n, "{name}");
            assert_eq!(alg.expanded_secret_key(&esk).unwrap(), esk, "{name}");
            assert_eq!(alg.public_key(&esk).unwrap(), pk, "{name}");
            assert_eq!(
                alg.sign_deterministic(&esk, CTX, MSG).unwrap(),
                det,
                "{name}"
            );
        }
    }
}

/// A change of any input is a failed verification, not a format error (a changed public
/// key may also be rejected as malformed).
#[test]
fn changed_inputs_do_not_verify() {
    for name in SIGNATURES {
        let alg = sig_by_name(name).unwrap();
        let (sk, pk) = alg.keygen(&mut OsRng).unwrap();
        let sig = alg.sign(&sk, CTX, MSG, &mut OsRng).unwrap();
        for i in [0, 1, sig.len() / 2, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert_eq!(
                alg.verify(&pk, CTX, MSG, &bad),
                Err(Error::BadSignature),
                "{name} sig[{i}]"
            );
        }
        assert_eq!(
            alg.verify(&pk, CTX, b"message to sigm", &sig),
            Err(Error::BadSignature),
            "{name} msg"
        );
        assert_eq!(
            alg.verify(&pk, CTX, &MSG[1..], &sig),
            Err(Error::BadSignature),
            "{name} short msg"
        );
        assert_eq!(
            alg.verify(&pk, b"Context", MSG, &sig),
            Err(Error::BadSignature),
            "{name} ctx"
        );
        assert_eq!(
            alg.verify(&pk, b"", MSG, &sig),
            Err(Error::BadSignature),
            "{name} no ctx"
        );
        for i in [0, pk.len() / 2, pk.len() - 1] {
            let mut bad = pk.clone();
            bad[i] ^= 1;
            let r = alg.verify(&bad, CTX, MSG, &sig);
            assert!(
                matches!(r, Err(Error::BadSignature | Error::Invalid(_))),
                "{name} pk[{i}]: {r:?}"
            );
        }
        let (_, other) = alg.keygen(&mut OsRng).unwrap();
        assert_eq!(
            alg.verify(&other, CTX, MSG, &sig),
            Err(Error::BadSignature),
            "{name} other pk"
        );
    }
}

#[test]
fn malformed_inputs_are_format_errors() {
    for name in SIGNATURES {
        let alg = sig_by_name(name).unwrap();
        let (sk, pk) = alg.keygen(&mut OsRng).unwrap();
        let sig = alg.sign_deterministic(&sk, CTX, MSG).unwrap();
        let is_len = |r: Result<(), Error>, want: &str| {
            assert!(
                matches!(&r, Err(Error::Length { what, .. }) if *what == want),
                "{name}: {r:?}"
            );
        };
        let longer = |b: &[u8]| [b, &[0]].concat();
        for bad in [&sig[1..], &[], &longer(&sig)] {
            is_len(alg.verify(&pk, CTX, MSG, bad), "signature");
        }
        for bad in [&pk[1..], &[], &longer(&pk)] {
            is_len(alg.verify(bad, CTX, MSG, &sig), "public key");
        }
        for bad in [&sk[1..], &[], &longer(&sk)] {
            is_len(
                alg.sign_deterministic(bad, CTX, MSG).map(drop),
                "secret key",
            );
            is_len(alg.public_key(bad).map(drop), "secret key");
        }
        let long = [0; 256];
        assert!(matches!(
            alg.verify(&pk, &long, MSG, &sig),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            alg.sign(&sk, &long, MSG, &mut OsRng),
            Err(Error::Invalid(_))
        ));
        if alg.sizes().expanded_secret_key.is_some() {
            let mut esk = alg.expanded_secret_key(&sk).unwrap();
            esk[40] ^= 1; // in the public key part
            assert!(
                matches!(
                    alg.sign_deterministic(&esk, CTX, MSG),
                    Err(Error::Invalid(_))
                ),
                "{name}"
            );
        } else {
            // AIMer: ct is computed again from pt and iv.
            assert!(
                matches!(alg.expanded_secret_key(&sk), Err(Error::Unsupported(_))),
                "{name}"
            );
            for i in [0, sk.len() / 2, sk.len() - 1] {
                let mut bad = sk.clone();
                bad[i] ^= 1;
                assert!(
                    matches!(
                        alg.sign_deterministic(&bad, CTX, MSG),
                        Err(Error::Invalid(_))
                    ),
                    "{name} sk[{i}]"
                );
                assert!(
                    matches!(alg.public_key(&bad), Err(Error::Invalid(_))),
                    "{name} sk[{i}]"
                );
            }
        }
    }
    for n in [
        "",
        "haetae",
        "haetae-4",
        "haetae_mode2",
        "aimer-128",
        "aimer128f",
        "smaug-t-3",
    ] {
        assert!(
            matches!(sig_by_name(n), Err(Error::UnknownAlgorithm(_))),
            "{n}"
        );
    }
}

/// Every operation of every algorithm, also through `dyn DynSig` and without
/// optimization, runs with a quarter of the stack that [`with_large_stack`] gives.
#[test]
fn large_stack_has_room() {
    let all = || {
        for name in SIGNATURES {
            let alg = sig_by_name(name).unwrap();
            let (sk, pk) = alg.keygen(&mut OsRng).unwrap();
            let sig = alg.sign(&sk, CTX, MSG, &mut OsRng).unwrap();
            alg.verify(&pk, CTX, MSG, &sig).unwrap();
        }
    };
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(all)
        .unwrap()
        .join()
        .unwrap();
}

/// The large-stack helper returns results and passes panics on.
#[test]
fn large_stack() {
    let sig = with_large_stack(|| {
        let alg = sig_by_name("aimer-256f").unwrap();
        let (sk, _) = alg.keygen(&mut OsRng).unwrap();
        alg.sign(&sk, CTX, MSG, &mut OsRng).unwrap()
    });
    assert_eq!(sig.len(), 31_360);
    assert!(std::panic::catch_unwind(|| with_large_stack(|| panic!("inside"))).is_err());
}

fn read(mode: u32) -> Option<String> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../baseline/haetae/kat/PQCsignKAT_haetae_mode{mode}.rsp"
    ));
    let t = std::fs::read_to_string(&p).ok();
    if t.is_none() {
        eprintln!("SKIP: {} not found", p.display());
    }
    t
}

fn run(mode: u32) {
    let Some(rsp) = read(mode) else { return };
    let records = parse_sig_rsp(&rsp).unwrap();
    assert_eq!(records.len(), 100);
    let alg = sig_by_name(&format!("haetae-{mode}")).unwrap();
    for r in &records {
        let o = run_sig_record(alg.as_ref(), r).unwrap();
        assert!(
            o.passed(),
            "haetae-{mode} count {}: {:?}",
            o.count,
            o.mismatches
        );
    }
}

#[test]
fn kat_haetae_2() {
    run(2);
}

#[test]
fn kat_haetae_3() {
    run(3);
}

#[test]
fn kat_haetae_5() {
    run(5);
}

/// The short form of the AIMer files (SHA-256 of the signatures), all 100 records.
fn run_aimer(set: &str) {
    let name = format!("aimer-{set}");
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../baseline/aimer/kat/{name}.txt"));
    if !p.is_file() {
        eprintln!("SKIP: {} not found", p.display());
        return;
    }
    let records = load_sig_kat(&p).unwrap();
    assert_eq!(records.len(), 100);
    let alg = sig_by_name(&name).unwrap();
    with_large_stack(|| {
        for r in &records {
            assert!(r.sig.is_empty() && r.sig_sha256.is_some());
            let o = run_sig_record(alg.as_ref(), r).unwrap();
            assert!(o.passed(), "{name} count {}: {:?}", o.count, o.mismatches);
        }
        // Fixed input reproduces the signature, and changes are found.
        let mut r = records[1].clone();
        let got = replay_sig(alg.as_ref(), &r).unwrap();
        assert!(got.context.is_empty());
        assert_eq!(got.sign_input.len(), alg.sizes().sign_random);
        let mut rng = FixedRng::new(got.sign_input.clone());
        assert!(r.is_sig(&alg.sign(&r.sk, &[], &r.msg, &mut rng).unwrap()));
        r.sig_sha256.as_mut().unwrap()[0] ^= 1;
        assert_eq!(sig_mismatches(&r, &got), ["sig"]);
        r.pk[0] ^= 1;
        assert_eq!(
            sig_mismatches(&r, &replay_sig(alg.as_ref(), &r).unwrap()),
            ["pk", "sig", "verify"]
        );
    });
}

macro_rules! kat_aimer {
    ($($test:ident $set:literal),*) => {$(
        #[test]
        fn $test() {
            run_aimer($set);
        }
    )*};
}
kat_aimer!(
    kat_aimer_128f "128f", kat_aimer_128s "128s", kat_aimer_192f "192f",
    kat_aimer_192s "192s", kat_aimer_256f "256f", kat_aimer_256s "256s"
);

#[test]
fn short_kat_format() {
    let req = "count = 0\nseed = 00\nmlen = 1\nmsg = AA\npk =\nsk =\nsmlen =\nsm =\n\ncount = 1\nseed = 01\nmlen = 1\nmsg = BB\npk =\nsk =\nsmlen =\nsm =\n";
    let hash = "11".repeat(32);
    let line = |c: u32| format!("{c} 0a0b {hash} 02 03\n");
    let r = parse_short_sig_kat(&format!("# head\n{}{}", line(0), line(1)), req).unwrap();
    assert_eq!(
        (
            r.len(),
            r[1].count,
            r[1].msg.as_slice(),
            r[1].seed.as_slice()
        ),
        (2, 1, &[0xbb][..], &[1][..])
    );
    assert_eq!(
        (r[1].pk.as_slice(), r[1].sk.as_slice(), r[1].sig_sha256),
        (&[2][..], &[3][..], Some([0x11; 32]))
    );
    assert!(
        parse_short_sig_kat(&line(2), req).is_err(),
        "not in the request file"
    );
    for bad in ["0 0a", "x 00 00 00 00", "0 00 0011 02 03", "0 00 zz 02 03"] {
        assert!(parse_short_sig_kat(bad, req).is_err(), "{bad}");
    }
    assert!(
        parse_sig_rsp(req).is_err(),
        "a request file has no signatures"
    );
    assert!(load_sig_kat(std::path::Path::new("does/not/exist")).is_err());
}

/// The recorded signing input and context reproduce the signature with the file's key,
/// and a changed record is reported.
#[test]
fn kat_values_can_be_replayed_and_changes_are_found() {
    let Some(rsp) = read(2) else { return };
    let mut r = parse_sig_rsp(&rsp).unwrap().remove(0);
    let alg = sig_by_name("haetae-2").unwrap();
    let got = replay_sig(alg.as_ref(), &r).unwrap();
    let mut rng = FixedRng::new(got.sign_input.clone());
    assert_eq!(
        alg.sign(&r.sk, &got.context, &r.msg, &mut rng).unwrap(),
        r.sig
    );
    r.sig[100] ^= 1;
    assert_eq!(
        sig_mismatches(&r, &replay_sig(alg.as_ref(), &r).unwrap()),
        ["sig", "verify"]
    );
}

#[test]
fn rsp_formats() {
    let head = "# x\n\ncount = 0\nseed = 00\nmlen = 2\nmsg = AAbb\npk = 01\nsk = 02\n";
    for tail in [
        "sig = 0506\n",
        "smlen = 4\nsm = 0506AABB\n",
        "sm = aabb0506\n",
    ] {
        let r = parse_sig_rsp(&format!("{head}{tail}")).unwrap();
        assert_eq!(
            (r.len(), r[0].sig.as_slice(), r[0].msg.as_slice()),
            (1, &[5, 6][..], &[0xaa, 0xbb][..])
        );
    }
    assert!(parse_sig_rsp(&format!("{head}sm = 0506\n")).is_err());
    assert!(
        parse_sig_rsp(&format!("{head}ct = 0506\nss = 07\n")).is_err(),
        "a KEM file"
    );
}
