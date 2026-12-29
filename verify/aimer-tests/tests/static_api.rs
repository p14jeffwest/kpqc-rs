//! Properties of the public API of `crates/aimer-sig` that a comparison with C cannot show:
//! traits, RNG use, `Debug`, comparison, lengths, context binding (T8, 3-test-design.md 7).

#![cfg(feature = "rust-impl")]

use aimer_sig::hazmat as h;
use aimer_sig::signature::{
    Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner, RandomizedSigner, SignatureEncoding, Signer, Verifier,
};
use aimer_sig::{Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, InvalidKey, ParameterSet, Signature, SigningKey, VerifyingKey};
use aimer_tests::rng::Rng;
use hybrid_array::Array;
use rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

/// Fixed bytes; counts calls and bytes
struct Count {
    rng: Rng,
    calls: usize,
    bytes: usize,
}
impl Count {
    fn new(s: u64) -> Self {
        Count { rng: Rng::from_seed(s), calls: 0, bytes: 0 }
    }
}
impl TryRng for Count {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("only fill_bytes is expected")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("only fill_bytes is expected")
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), Infallible> {
        self.rng.fill(b);
        (self.calls, self.bytes) = (self.calls + 1, self.bytes + b.len());
        Ok(())
    }
}
impl TryCryptoRng for Count {}

/// One test per property, all six sets in it; the s sets only where a signature is cheap enough
macro_rules! sets {
    ($($name:ident => $f:ident;)*) => {$(
        #[test]
        fn $name() {
            $f::<Aimer128f>();
            $f::<Aimer192f>();
            $f::<Aimer256f>();
            $f::<Aimer128s>();
            $f::<Aimer192s>();
            $f::<Aimer256s>();
        }
    )*};
}
sets! {
    debug_shows_no_secret => debug;
    comparison => compare;
    rng_draws => rng_use;
    traits_agree => traits;
    wrong_lengths => lengths;
    other_key_context_message => binding;
    secrets_are_zeroize_on_drop => zeroize_bound;
    signature_encoding => encoding;
}

fn key<P: ParameterSet>(s: u64) -> SigningKey<P> {
    SigningKey::generate(&mut Count::new(s))
}
fn block<P: ParameterSet>() -> usize {
    P::SECURITY_BITS / 8
}
/// A `P::Block` with these bytes (the associated type has no constructor of its own)
fn blk<P: ParameterSet>(bytes: &[u8]) -> <P as h::Internals>::Block {
    let mu = h::mu::<P>(&Array::default(), b"", b"").unwrap();
    let mut b = h::gf_to_bytes::<P>(&h::expand_h1::<P>(&mu, 0).as_ref()[0]);
    b.as_mut().copy_from_slice(bytes);
    b
}

fn debug<P: ParameterSet>() {
    let (a, b) = (key::<P>(0xa7), key::<P>(0x31));
    // the same text for every key: nothing of the key is in it
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert!(format!("{a:?}").contains(P::NAME));
    // the verification key is public and shown; a signature shows its length only
    assert!(format!("{:?}", a.verifying_key()).contains(P::NAME));
    assert_eq!(format!("{:?}", a.sign(b"x")), format!("{:?}", b.sign(b"y")));
    assert!(!InvalidKey.to_string().is_empty());
}

#[allow(clippy::clone_on_copy)] // Clone is what the test checks
fn compare<P: ParameterSet>() {
    let (a, b) = (key::<P>(1), key::<P>(2));
    assert!(a == a.clone() && a != b);
    assert!(a.verifying_key() == a.verifying_key() && a.verifying_key() != b.verifying_key());
    let (s, t) = (a.sign(b"x"), a.sign(b"y"));
    assert!(s == s.clone() && s != t);
    // signing keys that differ in pt alone are different (iv and ct are the same here)
    let bytes = a.to_bytes();
    assert_eq!(SigningKey::<P>::from_bytes(&bytes).unwrap(), a);
}

/// Key generation: pt and iv, one call each, per attempt. Signing: SECURITY_BITS / 8 bytes in
/// one call; none if the context is too long
fn rng_use<P: ParameterSet>() {
    let b = block::<P>();
    let mut r = Count::new(1);
    let k = SigningKey::<P>::generate(&mut r);
    assert_eq!((r.calls, r.bytes), (2, 2 * b));
    let mut seed = vec![0; 2 * b];
    Rng::from_seed(1).fill(&mut seed);
    let want = h::keypair_internal::<P>(&blk::<P>(&seed[..b]), &blk::<P>(&seed[b..])).unwrap();
    assert_eq!(&k.to_bytes()[..2 * b], &seed[..]);
    assert_eq!(&k.to_bytes()[2 * b..], want.as_ref());
    assert!(k == SigningKey::try_generate(&mut Count::new(1)).unwrap());
    let uses: [&dyn Fn(&mut Count) -> bool; 6] = [
        &|r| k.try_sign_with_context_rng(r, b"c", b"m").is_ok(),
        &|r| k.try_sign_with_rng(r, b"m").is_ok(),
        &|r| k.try_multipart_sign_with_rng(r, &[b"m"]).is_ok(),
        &|r| k.try_sign_with_context_rng(r, &[0; 255], b"m").is_ok(),
        &|r| !k.try_sign_with_context_rng(r, &[0; 256], b"m").is_ok(),
        &|r| {
            let _ = k.sign_with_rng(r, b"m");
            true
        },
    ];
    for (i, f) in uses.iter().enumerate() {
        let mut r = Count::new(2);
        assert!(f(&mut r), "{i}");
        assert_eq!((r.calls, r.bytes), if i == 4 { (0, 0) } else { (1, b) }, "{i}");
    }
}

fn traits<P: ParameterSet>() {
    let b = block::<P>();
    let k = key::<P>(3);
    let vk = k.verifying_key();
    let msg = b"one two three";
    let parts: [&[u8]; 4] = [b"one ", b"", b"two", b" three"];
    let s = k.sign_with_context(b"", msg).unwrap();
    // deterministic signing is rho = 0
    let sk = k.to_bytes();
    let zero = vec![0u8; b];
    assert_eq!(h::sign_internal::<P>(&sk, &blk::<P>(&zero), b"", msg).unwrap().as_ref(), s.as_bytes());
    for t in [k.sign(msg), k.multipart_sign(&parts), k.try_sign(msg).unwrap(), k.try_multipart_sign(&parts).unwrap()] {
        assert!(s == t);
    }
    let r = k.try_sign_with_context_rng(&mut Count::new(9), b"", msg).unwrap();
    assert!(r != s);
    for t in [k.sign_with_rng(&mut Count::new(9), msg), k.multipart_sign_with_rng(&mut Count::new(9), &parts), k.try_sign_with_rng(&mut Count::new(9), msg).unwrap()] {
        assert!(r == t);
    }
    for s in [&s, &r] {
        vk.verify(msg, s).unwrap();
        vk.multipart_verify(&parts, s).unwrap();
        vk.verify_with_context(b"", msg, s).unwrap();
        assert!(vk.multipart_verify(&parts[..3], s).is_err());
    }
    assert!(VerifyingKey::<P>::from_bytes(&vk.to_bytes()) == vk);
    assert_eq!((vk.as_bytes(), vk.as_ref()), (&vk.to_bytes()[..], &sk[b..]));
    assert_eq!((s.as_ref(), s.to_bytes().as_ref()), (s.as_bytes(), s.as_bytes()));
}

fn lengths<P: ParameterSet>() {
    let k = key::<P>(4);
    let (vk, sig, sk) = (k.verifying_key().to_bytes().to_vec(), k.sign(b"m").as_bytes().to_vec(), k.to_bytes().to_vec());
    assert_eq!((vk.len(), sig.len(), sk.len()), (P::VK_BYTES, P::SIG_BYTES, P::SK_BYTES));
    for n in [0, 1, P::VK_BYTES - 1, P::VK_BYTES + 1, 2 * P::VK_BYTES] {
        assert_eq!(VerifyingKey::<P>::try_from(&[&vk[..], &vk].concat()[..n]).err(), Some(InvalidKey), "{n}");
    }
    for n in [0, 1, P::SK_BYTES - 1, P::SK_BYTES + 1, 2 * P::SK_BYTES] {
        assert_eq!(SigningKey::<P>::try_from(&[&sk[..], &sk].concat()[..n]).err(), Some(InvalidKey), "{n}");
    }
    let vka = Array::try_from(&vk[..]).unwrap();
    for n in [0, 1, P::SIG_BYTES - 1, P::SIG_BYTES + 1, 2 * P::SIG_BYTES] {
        assert!(Signature::<P>::try_from(&[&sig[..], &sig].concat()[..n]).is_err(), "{n}");
        assert!(h::verify_internal::<P>(&vka, b"", b"m", &[&sig[..], &sig].concat()[..n]).is_err());
    }
    let rnd = vec![0u8; block::<P>()];
    assert!(h::mu::<P>(&vka, &[0; 256], b"").is_none());
    assert!(h::sign_internal::<P>(&k.to_bytes(), &blk::<P>(&rnd), &[0; 256], b"").is_err());
    assert!(h::verify_internal::<P>(&vka, &[0; 256], b"m", &sig).is_err());
}

fn binding<P: ParameterSet>() {
    let (k, o) = (key::<P>(5), key::<P>(6));
    let s = k.sign_with_context(b"ctx", b"msg").unwrap();
    let vk = k.verifying_key();
    vk.verify_with_context(b"ctx", b"msg", &s).unwrap();
    assert!(o.verifying_key().verify_with_context(b"ctx", b"msg", &s).is_err());
    // the length byte keeps context and message apart
    for (c, m) in [(&b"ct"[..], &b"xmsg"[..]), (b"ctxm", b"sg"), (b"", b"ctxmsg"), (b"ctx", b"msg\0"), (b"ctx", b"")] {
        assert!(vk.verify_with_context(c, m, &s).is_err());
    }
    // the traits use the empty context
    assert!(vk.verify(b"msg", &s).is_err());
    let long = k.sign_with_context(&[7; 255], b"").unwrap();
    vk.verify_with_context(&[7; 255], b"", &long).unwrap();
    assert!(vk.verify_with_context(&[7; 256], b"", &long).is_err() && k.sign_with_context(&[7; 256], b"").is_err());
}

fn zeroize_bound<P: ParameterSet>() {
    fn z<T: zeroize::ZeroizeOnDrop>() {}
    fn send_sync<T: Send + Sync>() {}
    z::<SigningKey<P>>();
    send_sync::<SigningKey<P>>();
    send_sync::<VerifyingKey<P>>();
    send_sync::<Signature<P>>();
    let _: zeroize::Zeroizing<_> = key::<P>(1).to_bytes();
}

fn encoding<P: ParameterSet>() {
    let s = key::<P>(7).sign(b"m");
    assert_eq!(s.to_bytes().as_ref(), s.as_bytes());
    assert_eq!(s.as_bytes().len(), P::SIG_BYTES);
}

#[test]
fn signature_encoding_trait() {
    fn check<P: ParameterSet>()
    where
        Signature<P>: SignatureEncoding,
    {
        let s = key::<P>(7).sign(b"m");
        assert_eq!(SignatureEncoding::to_bytes(&s).as_ref(), s.as_bytes());
        assert_eq!(s.encoded_len(), P::SIG_BYTES);
    }
    check::<Aimer128f>();
    check::<Aimer128s>();
    check::<Aimer192f>();
    check::<Aimer192s>();
    check::<Aimer256f>();
    check::<Aimer256s>();
}

/// The products of `mul64` on the whole range, against u128
#[test]
fn products_on_the_whole_range() {
    let mut r = Rng::from_label("T8/products");
    let edge = [0, 1, u32::MAX as u64, 1 << 32, (1 << 48) - 1, 1 << 63, u64::MAX - 1, u64::MAX];
    // carry-less product, bit by bit
    let clmul = |a: u64, b: u64| (0..64).filter(|i| b >> i & 1 == 1).fold(0u128, |acc, i| acc ^ ((a as u128) << i));
    for i in 0..100_000 {
        let mut pick = |j: usize| if i % 3 == j { edge[r.below(8) as usize] } else { r.next_u64() >> r.below(64) };
        let (a, b) = (pick(0), pick(1));
        let p = clmul(a, b);
        assert_eq!(h::mul64(a, b), ((p >> 64) as u64, p as u64), "{a:x} {b:x}");
    }
}
