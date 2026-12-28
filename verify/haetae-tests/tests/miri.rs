//! One key, signature and verification in mode 2, small enough for Miri (T6):
//! `cargo +nightly miri test -p haetae-tests --no-default-features --features rust-impl --test miri`
#![cfg(feature = "rust-impl")]

use haetae_sig::hazmat as h;
use haetae_sig::{Haetae2, ParameterSet};
use hybrid_array::Array;

#[test]
fn round_trip() {
    let sk = h::keypair_internal::<Haetae2>(&[1; 32]);
    let vk = Array::try_from(&sk[..Haetae2::VK_BYTES]).unwrap();
    let mut sig = h::sign_internal::<Haetae2>(&sk, &[2; 32], b"ctx", b"m").unwrap();
    assert!(h::verify_internal::<Haetae2>(&vk, b"ctx", b"m", &sig).is_ok());
    sig[100] ^= 1;
    assert!(h::verify_internal::<Haetae2>(&vk, b"ctx", b"m", &sig).is_err());
}
