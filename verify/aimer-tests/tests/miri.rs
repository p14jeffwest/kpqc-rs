//! One key, signature and verification of AIMer-128f, small enough for Miri (T6):
//! `cargo +nightly miri test -p aimer-tests --no-default-features --features rust-impl --test miri`
#![cfg(feature = "rust-impl")]

use aimer_sig::hazmat as h;
use aimer_sig::signature::{Keypair, Signer, Verifier};
use aimer_sig::{Aimer128f, Signature, SigningKey};
use hybrid_array::Array;

#[test]
fn round_trip() {
    let pt = [1; 16];
    let iv = [2; 16];
    let ct = h::keypair_internal::<Aimer128f>(&pt, &iv).unwrap();
    let sk_bytes: Vec<u8> = [&pt[..], &iv, &ct].concat();
    let sk = SigningKey::<Aimer128f>::try_from(&sk_bytes[..]).unwrap();
    let vk = sk.verifying_key();
    let sig = sk.sign(b"m");
    assert!(vk.verify(b"m", &sig).is_ok());
    let mut bad = sig.to_bytes();
    bad[100] ^= 1;
    assert!(vk.verify(b"m", &Signature::try_from(&bad[..]).unwrap()).is_err());
    let vkb = Array::try_from(vk.as_bytes()).unwrap();
    assert!(h::verify_internal::<Aimer128f>(&vkb, b"", b"m", sig.as_bytes()).is_ok());
}
