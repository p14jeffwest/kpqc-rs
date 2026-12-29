#![allow(clippy::unwrap_used, clippy::panic)]
//! Public API behavior (2-conversion-design section 2, ADR-0025).

use aimer_sig::signature::{
    Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner, RandomizedSigner,
    SignatureEncoding, Signer, Verifier,
};
use aimer_sig::{
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, InvalidKey, ParameterSet,
    Signature, SigningKey, VerifyingKey,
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

fn key<P: ParameterSet>() -> SigningKey<P> {
    SigningKey::try_generate(&mut rng(None)).unwrap()
}

fn sizes<P: ParameterSet>() {
    let block = P::SECURITY_BITS / 8;
    assert_eq!((P::VK_BYTES, P::SK_BYTES), (2 * block, 3 * block));
    let sk = key::<P>();
    assert_eq!(sk.to_bytes().len(), P::SK_BYTES);
    assert_eq!(sk.verifying_key().as_bytes().len(), P::VK_BYTES);
    assert_eq!(&sk.to_bytes()[block..], sk.verifying_key().as_bytes());
}

fn generate<P: ParameterSet>() {
    let block = P::SECURITY_BITS / 8;
    let mut r = rng(None);
    let sk = SigningKey::<P>::try_generate(&mut r).unwrap();
    // `pt` and `iv` with one call each
    assert_eq!(r.calls, [block; 2]);
    assert_eq!(
        SigningKey::<P>::generate(&mut rand_core::UnwrapErr(rng(None))),
        sk
    );
    assert_ne!(SigningKey::<P>::try_generate(&mut r).unwrap(), sk);
    for call in 0..2 {
        let e = SigningKey::<P>::try_generate(&mut rng(Some(call))).unwrap_err();
        assert_eq!(e, Fail);
    }
}

fn sign<P: ParameterSet>() {
    let sk = key::<P>();
    let vk = sk.verifying_key();
    let sig = sk.sign(b"message");
    assert_eq!(key::<P>().sign(b"message"), sig);
    assert_eq!(sk.multipart_sign(&[b"mess", b"", b"age"]), sig);
    assert_eq!(sk.sign_with_context(b"", b"message").unwrap(), sig);
    vk.verify(b"message", &sig).unwrap();
    vk.multipart_verify(&[b"m", b"essage"], &sig).unwrap();
    vk.verify_with_context(b"", b"message", &sig).unwrap();
    assert!(vk.verify(b"messagE", &sig).is_err());
    assert!(vk.multipart_verify(&[b"message", b"!"], &sig).is_err());
    assert!(vk.verify_with_context(b"c", b"message", &sig).is_err());

    let mut r = rng(None);
    let a = sk.try_sign_with_rng(&mut r, b"message").unwrap();
    let b = sk.try_sign_with_rng(&mut r, b"message").unwrap();
    assert_eq!(r.calls, [P::SECURITY_BITS / 8; 2]);
    assert!(a != b && a != sig);
    vk.verify(b"message", &a).unwrap();
    vk.verify(b"message", &b).unwrap();
    let mut r = rng(None);
    let c = sk.try_multipart_sign_with_rng(&mut r, &[b"mes", b"sage"]);
    assert_eq!(c.unwrap(), a);
    let c = sk.try_sign_with_context_rng(&mut rng(None), b"", b"message");
    assert_eq!(c.unwrap(), a);
    let mut r = rng(Some(0));
    assert!(sk.try_sign_with_rng(&mut r, b"message").is_err());
}

fn context<P: ParameterSet>() {
    let sk = key::<P>();
    let vk = sk.verifying_key();
    let ctx = [7u8; 256];
    let sig = sk.sign_with_context(&ctx[..255], b"m").unwrap();
    vk.verify_with_context(&ctx[..255], b"m", &sig).unwrap();
    assert!(vk.verify_with_context(&ctx[..254], b"m", &sig).is_err());
    assert!(vk.verify_with_context(&ctx, b"m", &sig).is_err());
    assert!(sk.sign_with_context(&ctx, b"m").is_err());
    let mut r = rng(None);
    assert!(sk.try_sign_with_context_rng(&mut r, &ctx, b"m").is_err());
    assert_eq!(r.calls, [0usize; 0]);
    // the length of the context is part of the message hash
    let sig = sk.sign_with_context(b"ab", b"c").unwrap();
    assert!(vk.verify_with_context(b"a", b"bc", &sig).is_err());
}

fn signature_bytes<P: ParameterSet>() {
    let sk = key::<P>();
    let vk = sk.verifying_key();
    let sig = sk.sign(b"m");
    assert_eq!(sig.as_bytes().len(), P::SIG_BYTES);
    assert_eq!(sig.to_bytes().as_ref(), sig.as_ref());
    assert_eq!(Signature::<P>::try_from(sig.as_bytes()).unwrap(), sig);
    assert!(Signature::<P>::try_from(&sig.as_bytes()[1..]).is_err());
    assert!(Signature::<P>::try_from(&[sig.as_bytes(), &[0]].concat()[..]).is_err());

    // one bit in the salt, h1, h2, in every part of the first repetition, and at the end
    let block = P::SECURITY_BITS / 8;
    let log_n = P::N.ilog2() as usize;
    let parts = (0..5 + (P::SIG_BYTES / block - 5) / P::T).map(|k| k * block);
    assert!(parts.len() > 5 + log_n + 2);
    for pos in parts.chain([P::SIG_BYTES - 1]) {
        let mut bad = sig.to_bytes();
        bad.as_mut()[pos] ^= 1;
        let bad = Signature::<P>::try_from(bad.as_ref()).unwrap();
        assert!(vk.verify(b"m", &bad).is_err(), "byte {pos}");
    }

    let debug = format!("{sig:?}");
    assert!(debug.contains(P::NAME) && debug.len() < 100, "{debug}");
}

fn import_checks<P: ParameterSet>() {
    let sk = key::<P>();
    let vk = sk.verifying_key();
    assert_eq!(VerifyingKey::<P>::try_from(vk.as_bytes()).unwrap(), vk);
    assert_eq!(VerifyingKey::<P>::from_bytes(&vk.to_bytes()), vk);
    let short = VerifyingKey::<P>::try_from(&vk.as_bytes()[1..]);
    assert_eq!(short, Err(InvalidKey));

    let good = sk.to_bytes();
    assert_eq!(SigningKey::<P>::from_bytes(&good).unwrap(), sk);
    assert_eq!(SigningKey::<P>::try_from(&good[..]).unwrap(), sk);
    assert_eq!(SigningKey::<P>::try_from(&good[1..]), Err(InvalidKey));
    // `pt`, `iv` and `ct`: every change is found
    for pos in 0..P::SK_BYTES {
        let mut bad = good.clone();
        bad[pos] ^= 1 << (pos % 8);
        let bad = SigningKey::<P>::from_bytes(&bad);
        assert_eq!(bad, Err(InvalidKey), "byte {pos}");
    }

    // no secret in the Debug output
    let debug = format!("{sk:?}");
    assert!(debug.contains(P::NAME) && debug.len() < 80, "{debug}");
}

macro_rules! api {
    ($($module:ident $p:ty, $sig:literal);* $(;)?) => {$(
        mod $module {
            use super::*;

            #[test]
            fn sizes() {
                super::sizes::<$p>();
            }
            #[test]
            fn generate() {
                super::generate::<$p>();
            }
            #[test]
            fn sign() {
                super::sign::<$p>();
            }
            #[test]
            fn context() {
                super::context::<$p>();
            }
            #[test]
            fn signature_bytes() {
                super::signature_bytes::<$p>();
            }
            #[test]
            fn import_checks() {
                super::import_checks::<$p>();
            }
            /// The conversions that need a concrete parameter set.
            #[test]
            fn signature_encoding() {
                let sig = key::<$p>().sign(b"m");
                assert_eq!(sig.encoded_len(), $sig);
                assert_eq!(SignatureEncoding::to_bytes(&sig)[..], sig.as_bytes()[..]);
                let bytes: [u8; $sig] = sig.clone().into();
                assert_eq!(bytes[..], sig.as_bytes()[..]);
            }
        }
    )*};
}
api!(
    aimer_128f Aimer128f, 6944;
    aimer_128s Aimer128s, 4704;
    aimer_192f Aimer192f, 15408;
    aimer_192s Aimer192s, 10320;
    aimer_256f Aimer256f, 31360;
    aimer_256s Aimer256s, 20224;
);

/// Keys that key generation rejects: `pt` solves `pt M_j + b_j = 0` for the first or the second
/// input S-box of AIMer-128. `ct` is what the function would give without the check.
#[cfg(feature = "hazmat")]
#[test]
fn zero_sbox_input() {
    use aimer_sig::hazmat;
    type P = Aimer128f;
    let word = |v: &[u64; 2]| u128::from(v[1]) << 64 | u128::from(v[0]);
    for seed in 0..3u8 {
        let iv = [seed; 16];
        let (m, b) = hazmat::generate_linear::<P>(&iv);
        for j in 0..2 {
            // Gauss elimination on (row of M, unit vector)
            let mut rows: Vec<(u128, u128)> = m[j]
                .iter()
                .enumerate()
                .map(|(i, r)| (word(r), 1 << i))
                .collect();
            let mut t = (word(&b[j]), 0);
            for c in 0..128 {
                let p = (c..128).find(|&i| rows[i].0 >> c & 1 == 1).unwrap();
                rows.swap(c, p);
                let pivot = rows[c];
                for (i, r) in rows.iter_mut().enumerate() {
                    if i != c && r.0 >> c & 1 == 1 {
                        *r = (r.0 ^ pivot.0, r.1 ^ pivot.1);
                    }
                }
                if t.0 >> c & 1 == 1 {
                    t = (t.0 ^ pivot.0, t.1 ^ pivot.1);
                }
            }
            assert_eq!(t.0, 0);
            let pt = t.1.to_le_bytes();
            assert_eq!(hazmat::keypair_internal::<P>(&pt, &iv), None);

            // the S-boxes give 1 for 0, so the rest of the function is defined
            let sk = [pt, iv, [0; 16]].concat();
            let (x, _) = hazmat::sbox_values::<P>(sk[..].try_into().unwrap());
            assert_eq!(x[j], [0; 2]);
            let last = hazmat::sbox::<P>(&x[2], 2);
            let ct = (word(&last) ^ t.1).to_le_bytes();
            for ct in [ct, [0; 16]] {
                let sk = SigningKey::<P>::try_from(&[pt, iv, ct].concat()[..]);
                assert_eq!(sk, Err(InvalidKey));
            }
        }
    }
}

#[cfg(feature = "getrandom")]
#[test]
fn system_rng() {
    let sk = SigningKey::<Aimer128f>::try_generate(&mut aimer_sig::SysRng).unwrap();
    let sig = sk.try_sign_with_rng(&mut aimer_sig::SysRng, b"m").unwrap();
    sk.verifying_key().verify(b"m", &sig).unwrap();
}
