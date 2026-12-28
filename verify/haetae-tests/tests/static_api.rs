//! Properties of the public API of `crates/haetae-sig` that a comparison with C cannot show:
//! traits, RNG use, `Debug`, comparison, lengths (T8, 3-test-design.md 4).

#![cfg(feature = "rust-impl")]

use haetae_sig::hazmat as h;
use haetae_sig::signature::{
    Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner, RandomizedSigner, SignatureEncoding, Signer, Verifier,
};
use haetae_sig::{ExpandedSigningKey, Haetae2, Haetae3, Haetae5, InvalidKey, ParameterSet, Signature, SigningKey, VerifyingKey};
use haetae_tests::rng::Rng;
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

macro_rules! modes {
    ($($name:ident => $f:ident;)*) => {$(
        #[test]
        fn $name() {
            $f::<Haetae2>();
            $f::<Haetae3>();
            $f::<Haetae5>();
        }
    )*};
}
modes! {
    debug_shows_no_secret => debug;
    comparison => compare;
    rng_draws => rng_use;
    traits_agree => traits;
    wrong_lengths => lengths;
    secrets_are_zeroize_on_drop => zeroize_bound;
    other_key_context_message => binding;
}

fn key<P: ParameterSet>(s: u8) -> SigningKey<P> {
    SigningKey::from_seed(&[s; 32])
}

fn debug<P: ParameterSet>() {
    let (a, b) = (key::<P>(0xa7), key::<P>(0x31));
    // the same text for every key: nothing of the key is in it
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(format!("{:?}", a.to_expanded()), format!("{:?}", b.to_expanded()));
    assert!(format!("{a:?}").contains(P::NAME));
    assert!(format!("{:?}", a.verifying_key()).contains(P::NAME));
    assert!(format!("{:?}", a.sign(b"")).contains(P::NAME));
    assert!(!InvalidKey.to_string().is_empty());
}

#[allow(clippy::clone_on_copy)] // Clone is what the test checks
fn compare<P: ParameterSet>() {
    let (a, b) = (key::<P>(1), key::<P>(2));
    assert!(a == a.clone() && a != b);
    assert!(a.to_expanded() == a.to_expanded() && a.to_expanded() != b.to_expanded());
    assert!(a.verifying_key() == a.verifying_key() && a.verifying_key() != b.verifying_key());
    // a difference in the last byte (K) counts
    let mut e = a.to_expanded().to_expanded_bytes();
    *e.last_mut().unwrap() ^= 0x80;
    let e = ExpandedSigningKey::<P>::from_expanded_bytes(&e).unwrap();
    assert!(e != a.to_expanded() && e.verifying_key() == a.verifying_key());
    let (s, t) = (a.sign(b"x"), a.sign(b"y"));
    assert!(s == s.clone() && s != t);
    assert_eq!(a.to_seed(), [1; 32]);
}

/// 32 bytes with one call for a key and for a signature; none if the context is too long
fn rng_use<P: ParameterSet>() {
    let mut r = Count::new(1);
    let k = SigningKey::<P>::generate(&mut r);
    assert_eq!((r.calls, r.bytes), (1, 32));
    let mut seed = [0; 32];
    Rng::from_seed(1).fill(&mut seed);
    assert!(k == SigningKey::from_seed(&seed) && k == SigningKey::try_generate(&mut Count::new(1)).unwrap());
    let e = k.to_expanded();
    let uses: [&dyn Fn(&mut Count) -> bool; 6] = [
        &|r| k.try_sign_with_context_rng(r, b"c", b"m").is_ok(),
        &|r| e.try_sign_with_context_rng(r, b"c", b"m").is_ok(),
        &|r| k.try_sign_with_rng(r, b"m").is_ok(),
        &|r| e.try_multipart_sign_with_rng(r, &[b"m"]).is_ok(),
        &|r| k.try_sign_with_context_rng(r, &[0; 255], b"m").is_ok(),
        &|r| !k.try_sign_with_context_rng(r, &[0; 256], b"m").is_ok(),
    ];
    for (i, f) in uses.iter().enumerate() {
        let mut r = Count::new(2);
        assert!(f(&mut r), "{i}");
        assert_eq!((r.calls, r.bytes), if i == 5 { (0, 0) } else { (1, 32) }, "{i}");
    }
}

fn traits<P: ParameterSet>() {
    let k = key::<P>(3);
    let (e, vk) = (k.to_expanded(), k.verifying_key());
    let msg = b"one two three";
    let parts: [&[u8]; 4] = [b"one ", b"", b"two", b" three"];
    let s = k.sign_with_context(b"", msg).unwrap();
    // deterministic signing is rnd = 0^32 (BUG-HAETAE-001)
    let sk = e.to_expanded_bytes();
    assert_eq!(h::sign_internal::<P>(&sk, &[0; 32], b"", msg).unwrap().as_ref(), s.as_bytes());
    for t in [k.sign(msg), e.sign(msg), k.multipart_sign(&parts), e.multipart_sign(&parts), e.sign_with_context(b"", msg).unwrap()] {
        assert!(s == t);
    }
    let r = k.try_sign_with_context_rng(&mut Count::new(9), b"", msg).unwrap();
    assert!(r != s);
    for t in [
        k.sign_with_rng(&mut Count::new(9), msg),
        e.sign_with_rng(&mut Count::new(9), msg),
        k.multipart_sign_with_rng(&mut Count::new(9), &parts),
        e.multipart_sign_with_rng(&mut Count::new(9), &parts),
    ] {
        assert!(r == t);
    }
    for s in [&s, &r] {
        vk.verify(msg, s).unwrap();
        vk.multipart_verify(&parts, s).unwrap();
        vk.verify_with_context(b"", msg, s).unwrap();
        assert!(vk.multipart_verify(&parts[..3], s).is_err());
    }
    assert!(e.verifying_key() == vk && VerifyingKey::<P>::from_bytes(&vk.to_bytes()).unwrap() == vk);
    assert_eq!((vk.as_bytes(), vk.as_ref()), (&vk.to_bytes()[..], &sk[..P::VK_BYTES]));
    assert_eq!((s.as_ref(), s.to_bytes().as_ref()), (s.as_bytes(), s.as_bytes()));
}

fn lengths<P: ParameterSet>() {
    let k = key::<P>(4);
    let (vk, sig) = (k.verifying_key().to_bytes().to_vec(), k.sign(b"m").as_bytes().to_vec());
    assert_eq!((vk.len(), sig.len()), (P::VK_BYTES, P::SIG_BYTES));
    assert_eq!(k.to_expanded().to_expanded_bytes().len(), P::SK_BYTES);
    for n in [0, 1, P::VK_BYTES - 1, P::VK_BYTES + 1, 2 * P::VK_BYTES] {
        assert_eq!(VerifyingKey::<P>::try_from(&[&vk[..], &vk].concat()[..n]).err(), Some(InvalidKey), "{n}");
    }
    for n in [0, 1, P::SIG_BYTES - 1, P::SIG_BYTES + 1, 2 * P::SIG_BYTES] {
        assert!(Signature::<P>::try_from(&[&sig[..], &sig].concat()[..n]).is_err(), "{n}");
        assert!(h::verify_internal::<P>(&Array::try_from(&vk[..]).unwrap(), b"", b"m", &[&sig[..], &sig].concat()[..n]).is_err());
        assert!(h::unpack_sig::<P>(&[&sig[..], &sig].concat()[..n]).is_none());
    }
    assert!(h::mu::<P>(&Array::try_from(&vk[..]).unwrap(), &[0; 256], b"").is_none());
    assert!(h::sign_internal::<P>(&k.to_expanded().to_expanded_bytes(), &[0; 32], &[0; 256], b"").is_err());
    assert!(h::verify_internal::<P>(&Array::try_from(&vk[..]).unwrap(), &[0; 256], b"m", &sig).is_err());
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
    let long = k.sign_with_context(&[7; 255], b"").unwrap();
    vk.verify_with_context(&[7; 255], b"", &long).unwrap();
    assert!(vk.verify_with_context(&[7; 256], b"", &long).is_err() && k.sign_with_context(&[7; 256], b"").is_err());
}

fn zeroize_bound<P: ParameterSet>() {
    fn z<T: zeroize::ZeroizeOnDrop>() {}
    z::<SigningKey<P>>();
    z::<ExpandedSigningKey<P>>();
    let _: zeroize::Zeroizing<_> = key::<P>(1).to_expanded().to_expanded_bytes();
}

#[test]
fn signature_encoding() {
    fn check<P: ParameterSet>()
    where
        Signature<P>: SignatureEncoding,
    {
        let s = key::<P>(7).sign(b"m");
        assert_eq!(SignatureEncoding::to_bytes(&s).as_ref(), s.as_bytes());
        assert_eq!(s.encoded_len(), P::SIG_BYTES);
    }
    check::<Haetae2>();
    check::<Haetae3>();
    check::<Haetae5>();
    let s = key::<Haetae2>(7).sign(b"m");
    let b: [u8; 1474] = s.into();
    assert_eq!(b, s.to_bytes());
}

/// The 32-bit products keep the carry that the C form loses (BUG-HAETAE-006)
#[test]
fn products_on_the_whole_range() {
    let mut r = Rng::from_label("T8/products");
    let edge = [0, 1, u32::MAX as u64, 1 << 32, (1 << 48) - 1, 1 << 63, u64::MAX - 1, u64::MAX];
    for i in 0..200_000 {
        let mut pick = |j: usize| if i % 3 == j { edge[r.below(8) as usize] } else { r.next_u64() >> r.below(64) };
        let (a, b) = (pick(0), pick(1));
        let w = |x: u128| [x as u64, (x >> 64) as u64];
        assert_eq!(h::mul64_split32(a, b), w(a as u128 * b as u128));
        assert_eq!(h::mul64(a, b), w(a as u128 * b as u128));
        assert_eq!(h::sq64_split32(a), w(a as u128 * a as u128));
        let y = b >> 16;
        let c = (a as i64 as i128 * y as i128 + (1 << 48) - 1) >> 48;
        assert_eq!((h::smulh48(a as i64, y), h::smulh48_split32(a as i64, y)), (c as i64, c as i64));
    }
}

/// The sampler continues in the middle of an array, as the "one more block" loops of
/// `poly_uniform` and `poly_uniform_eta` do, and gives the same as one call
#[test]
fn rejection_sampling_resumes() {
    let mut r = Rng::from_label("T8/resume");
    for _ in 0..200 {
        // many rejected values, so that a poly needs several blocks of the real sizes
        let bytes: Vec<u8> = (0..168 * 40).map(|_| if r.below(2) == 0 { 0xff } else { r.u8() }).collect();
        for (block, f) in [(168, h::rej_uniform as fn(&mut [i32], &[u8]) -> usize), (136, h::rej_eta)] {
            let mut whole = [0; 256];
            assert_eq!(f(&mut whole, &bytes), 256);
            let (mut a, mut n) = ([0; 256], 0);
            for b in bytes.chunks_exact(block) {
                n += f(&mut a[n..], b);
            }
            assert_eq!((n, a), (256, whole));
        }
    }
}
