#![allow(clippy::unwrap_used, clippy::panic)]
//! Public API behavior (2-conversion-design section 2, ADR-0022).

use haetae_sig::signature::{
    Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner, RandomizedSigner,
    SignatureEncoding, Signer, Verifier,
};
use haetae_sig::{
    ExpandedSigningKey, Haetae2, Haetae3, Haetae5, InvalidKey, ParameterSet, Signature, SigningKey,
    VerifyingKey,
};

/// Counter RNG that fails on call number `fail` (0-based) and records the request sizes.
struct Rng {
    state: u8,
    calls: Vec<usize>,
    fail: Option<usize>,
}
#[derive(Debug, PartialEq)]
struct Fail;
impl core::fmt::Display for Fail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("rng failure")
    }
}
impl core::error::Error for Fail {}
impl rand_core::TryRng for Rng {
    type Error = Fail;
    fn try_next_u32(&mut self) -> Result<u32, Fail> {
        Err(Fail)
    }
    fn try_next_u64(&mut self) -> Result<u64, Fail> {
        Err(Fail)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Fail> {
        self.calls.push(dst.len());
        if self.fail == Some(self.calls.len() - 1) {
            return Err(Fail);
        }
        for b in dst {
            self.state = self.state.wrapping_mul(5).wrapping_add(17);
            *b = self.state;
        }
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Rng {}

fn rng(fail: Option<usize>) -> Rng {
    Rng {
        state: 1,
        calls: Vec::new(),
        fail,
    }
}

/// What the traits of one signing key type give.
fn sign_all<P, K>(key: &K, vk: &VerifyingKey<P>)
where
    P: ParameterSet,
    K: Keypair<VerifyingKey = VerifyingKey<P>>
        + Signer<Signature<P>>
        + MultipartSigner<Signature<P>>
        + RandomizedSigner<Signature<P>>
        + RandomizedMultipartSigner<Signature<P>>,
{
    assert_eq!(&key.verifying_key(), vk);
    let sig = key.sign(b"message");
    assert_eq!(key.multipart_sign(&[b"mess", b"", b"age"]), sig);
    vk.verify(b"message", &sig).unwrap();
    vk.multipart_verify(&[b"m", b"essage"], &sig).unwrap();
    vk.verify_with_context(b"", b"message", &sig).unwrap();
    assert!(vk.verify(b"messagE", &sig).is_err());
    assert!(vk.verify_with_context(b"c", b"message", &sig).is_err());

    let mut r = rng(None);
    let a = key.try_sign_with_rng(&mut r, b"message").unwrap();
    let b = key.try_sign_with_rng(&mut r, b"message").unwrap();
    assert_eq!(r.calls, [32, 32]);
    assert!(a != b && a != sig);
    vk.verify(b"message", &a).unwrap();
    vk.verify(b"message", &b).unwrap();
    let mut r = rng(None);
    assert_eq!(
        key.try_multipart_sign_with_rng(&mut r, &[b"mes", b"sage"])
            .unwrap(),
        a
    );
    assert!(
        key.try_sign_with_rng(&mut rng(Some(0)), b"message")
            .is_err()
    );
}

fn encoding<P: ParameterSet>(sig: &Signature<P>)
where
    Signature<P>: SignatureEncoding,
{
    assert_eq!(sig.encoded_len(), P::SIG_BYTES);
    assert_eq!(SignatureEncoding::to_bytes(sig).as_ref(), sig.as_bytes());
}

fn api<P: ParameterSet>() {
    let mut r = rng(None);
    let sk = SigningKey::<P>::try_generate(&mut r).unwrap();
    assert_eq!(r.calls, [32]);
    assert_eq!(
        SigningKey::<P>::try_generate(&mut rng(Some(0))).unwrap_err(),
        Fail
    );
    assert_eq!(
        SigningKey::<P>::generate(&mut rand_core::UnwrapErr(rng(None))),
        sk
    );
    assert_eq!(SigningKey::<P>::from_seed(&sk.to_seed()), sk);
    assert_ne!(SigningKey::<P>::from_seed(&[9; 32]), sk);

    let vk = sk.verifying_key();
    let xk = sk.to_expanded();
    assert_eq!(
        ExpandedSigningKey::<P>::from_expanded_bytes(&xk.to_expanded_bytes()).unwrap(),
        xk
    );
    sign_all(&sk, &vk);
    sign_all(&xk, &vk);

    // context strings
    let ctx = [7u8; 256];
    let sig = sk.sign_with_context(&ctx[..255], b"m").unwrap();
    assert_eq!(xk.sign_with_context(&ctx[..255], b"m").unwrap(), sig);
    vk.verify_with_context(&ctx[..255], b"m", &sig).unwrap();
    assert!(vk.verify_with_context(&ctx, b"m", &sig).is_err());
    assert!(sk.sign_with_context(&ctx, b"m").is_err());
    let mut r = rng(None);
    assert!(sk.try_sign_with_context_rng(&mut r, &ctx, b"m").is_err());
    assert_eq!(r.calls, [0usize; 0]);

    // signature encoding
    assert_eq!(sig.as_bytes().len(), P::SIG_BYTES);
    assert_eq!(Signature::<P>::try_from(sig.as_bytes()).unwrap(), sig);
    assert!(Signature::<P>::try_from(&sig.as_bytes()[1..]).is_err());
    // the last bytes are padding: a change there makes no second valid signature
    for pos in [0, 40, P::SIG_BYTES - 1] {
        let mut bad = sig.to_bytes();
        bad.as_mut()[pos] ^= 1;
        let bad = Signature::<P>::try_from(bad.as_ref()).unwrap();
        assert!(
            vk.verify_with_context(&ctx[..255], b"m", &bad).is_err(),
            "byte {pos}"
        );
    }

    // no secret in the Debug output
    for s in [format!("{sk:?}"), format!("{xk:?}")] {
        assert!(s.contains(P::NAME) && s.len() < 80, "{s}");
    }
}

fn import_checks<P: ParameterSet>() {
    let sk = SigningKey::<P>::from_seed(&[3; 32]);
    let vk = sk.verifying_key();
    assert_eq!(VerifyingKey::<P>::try_from(vk.as_bytes()).unwrap(), vk);
    assert_eq!(VerifyingKey::<P>::from_bytes(&vk.to_bytes()).unwrap(), vk);
    assert_eq!(
        VerifyingKey::<P>::try_from(&vk.as_bytes()[1..]),
        Err(InvalidKey)
    );
    let mut bad = vk.to_bytes();
    bad[32..34].fill(0xff);
    assert_eq!(VerifyingKey::<P>::from_bytes(&bad), Err(InvalidKey));

    let good = sk.to_expanded().to_expanded_bytes();
    let check = |pos: usize, bit: u8| {
        let mut b = good.clone();
        b[pos] ^= 1 << bit;
        ExpandedSigningKey::<P>::from_expanded_bytes(&b).is_ok()
    };
    // matrix seed, b, s0, s1: every change is found
    let key = P::SK_BYTES - 32;
    for pos in [
        0,
        31,
        32,
        P::VK_BYTES - 1,
        P::VK_BYTES,
        P::VK_BYTES + 70,
        key - 1,
    ] {
        assert!((0..8).all(|bit| !check(pos, bit)), "byte {pos}");
    }
    // K cannot be checked (documented)
    assert!(check(key, 0) && check(P::SK_BYTES - 1, 7));
}

#[test]
fn api_2() {
    api::<Haetae2>();
    import_checks::<Haetae2>();
}

#[test]
fn api_3() {
    api::<Haetae3>();
    import_checks::<Haetae3>();
}

#[test]
fn api_5() {
    api::<Haetae5>();
    import_checks::<Haetae5>();
}

/// The conversions that need a concrete parameter set.
#[test]
fn signature_array() {
    let sk = SigningKey::<Haetae2>::from_seed(&[1; 32]);
    let sig = sk.sign(b"m");
    encoding(&sig);
    encoding(&SigningKey::<Haetae3>::from_seed(&[1; 32]).sign(b"m"));
    encoding(&SigningKey::<Haetae5>::from_seed(&[1; 32]).sign(b"m"));
    let bytes: [u8; 1474] = sig.into();
    assert_eq!(bytes, sig.to_bytes());
}

#[cfg(feature = "getrandom")]
#[test]
fn system_rng() {
    let sk = SigningKey::<Haetae2>::try_generate(&mut haetae_sig::SysRng).unwrap();
    let sig = sk.try_sign_with_rng(&mut haetae_sig::SysRng, b"m").unwrap();
    sk.verifying_key().verify(b"m", &sig).unwrap();
}
