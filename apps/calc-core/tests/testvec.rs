//! The CLI test-vector folders (`apps/kpqc-cli/testdata/`) through `calc_core::testvec`.

use calc_core::testvec::{VectorData, check, load_all};
use std::path::PathBuf;

#[test]
fn cli_vectors_pass() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kpqc-cli/testdata");
    let vs = load_all(&root).unwrap();
    assert_eq!(vs.len(), 10);
    for v in &vs {
        let r = check(v).unwrap();
        assert!(r.passed(), "{}: {r:?}", v.name());
    }
}

#[test]
fn tampered_vector_fails() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kpqc-cli/testdata");
    let mut kinds = [0, 0];
    for mut v in load_all(&root).unwrap() {
        match &mut v.data {
            VectorData::Kem { ss, .. } => {
                ss[0] ^= 1;
                kinds[0] += 1;
            }
            VectorData::Sig { msg, .. } => {
                msg[0] ^= 1;
                kinds[1] += 1;
            }
        }
        let r = check(&v).unwrap();
        assert!(
            !r.answer && r.keygen_pk && r.round_trip && !r.passed(),
            "{}: {r:?}",
            v.name()
        );
        v.seed[0] ^= 1;
        assert!(!check(&v).unwrap().keygen_pk, "{}", v.name());
    }
    assert_eq!(kinds, [6, 4]);
}
