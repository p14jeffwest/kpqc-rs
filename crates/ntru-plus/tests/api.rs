#![allow(clippy::unwrap_used, clippy::panic)]
//! Public API behavior: round trips, RNG failure, canonical-encoding checks, explicit
//! rejection, seed re-derivation (2-conversion-design section 2, ADR-0015).

use ntru_plus::{
    DecapsulationError, DecapsulationKey, Encapsulate, EncapsulationKey, ExpandedDecapsulationKey,
    FromSeed, Generate, InvalidKey, Kem, KeyExport, KeyInit, NtruPlus768, NtruPlus864,
    NtruPlus1152, ParameterSet, SharedKeySize, TryDecapsulate, TryKeyInit,
};

/// Counter RNG that fails on call number `fail` (0-based).
struct Rng {
    state: u64,
    call: u32,
    fail: Option<u32>,
}
#[derive(Debug)]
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
        let c = self.call;
        self.call += 1;
        if Some(c) == self.fail {
            return Err(Fail);
        }
        for b in dst {
            self.state = self.state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            *b = (self.state >> 56) as u8;
        }
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Rng {}

fn rng(seed: u64) -> Rng {
    Rng { state: seed, call: 0, fail: None }
}

/// Sets the 12-bit coefficient `pos` of an encoding.
fn set_coeff(enc: &mut [u8], pos: usize, v: u16) {
    let i = 3 * (pos / 2);
    if pos.is_multiple_of(2) {
        enc[i] = v as u8;
        enc[i + 1] = (enc[i + 1] & 0xF0) | (v >> 8) as u8;
    } else {
        enc[i + 1] = (enc[i + 1] & 0x0F) | ((v << 4) as u8);
        enc[i + 2] = (v >> 4) as u8;
    }
}

fn api<P>()
where
    P: ParameterSet
        + Kem<
            EncapsulationKey = EncapsulationKey<P>,
            DecapsulationKey = DecapsulationKey<P>,
            CiphertextSize = <P as ParameterSet>::PolyBytes,
            SharedKeySize = SharedKeySize,
        >,
{
    let mut r = rand_core::UnwrapErr(rng(P::N as u64));
    let (dk, ek) = P::generate_keypair_from_rng(&mut r);
    let (ct, k) = ek.encapsulate_with_rng(&mut r);
    assert_eq!(dk.try_decapsulate(&ct).unwrap(), k);
    assert_eq!(dk.try_decapsulate_slice(&ct).unwrap(), k);
    assert_eq!(dk.try_decapsulate_slice(&ct[1..]), Err(DecapsulationError));

    // seed round trip and FromSeed
    let seed = dk.to_bytes();
    let (dk2, ek2) = P::from_seed(&seed);
    assert_eq!(dk2, dk);
    assert_eq!(ek2, ek);

    // expanded format round trip
    let x = ExpandedDecapsulationKey::<P>::from_expanded_bytes(&dk.to_expanded_bytes()).unwrap();
    assert_eq!(x.encapsulation_key(), &ek);
    assert_eq!(x.try_decapsulate(&ct).unwrap(), k);

    // explicit rejection: every single-bit flip of the first bytes fails
    for bit in 0..64 {
        let mut c2 = ct.clone();
        c2[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(dk.try_decapsulate(&c2), Err(DecapsulationError), "bit {bit}");
    }
    // non-canonical ciphertext coefficient
    let mut c2 = ct.clone();
    set_coeff(&mut c2, P::N - 1, 3457);
    assert_eq!(dk.try_decapsulate(&c2), Err(DecapsulationError));

    // non-canonical public key (BUG-NTRU-001)
    let mut pk = ek.to_bytes();
    set_coeff(&mut pk, 0, 4095);
    assert_eq!(EncapsulationKey::<P>::new(&pk), Err(InvalidKey));
    let mut pk = ek.to_bytes();
    set_coeff(&mut pk, 1, 3456);
    assert!(EncapsulationKey::<P>::new(&pk).is_ok());

    // broken expanded keys
    let sk = dk.to_expanded_bytes();
    let pb = P::POLY_BYTES;
    for (pos, v) in [(0usize, 3457u16), (pb, 4095)] {
        let mut s = sk.clone();
        let (part, coeff) = (pos / pb, 5);
        set_coeff(&mut s[part * pb..], coeff, v);
        assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&s).is_err());
    }
    let mut s = sk.clone();
    s[2 * pb] ^= 1;
    assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&s).is_err());
    let zero = hybrid_array::Array::default();
    assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&zero).is_err());

    // RNG failures are passed through, at key generation and encapsulation
    for fail in 0..2 {
        let mut r = Rng { state: 1, call: 0, fail: Some(fail) };
        assert!(DecapsulationKey::<P>::try_generate_from_rng(&mut r).is_err());
    }
    let mut r = Rng { state: 1, call: 0, fail: Some(0) };
    assert!(ek.try_encapsulate_with_rng(&mut r).is_err());

    // Debug shows no secret
    let s = format!("{dk:?}");
    assert!(s.contains(P::NAME) && !s.contains("seed") && !s.contains("sk"));
}

#[test]
fn api_768() {
    api::<NtruPlus768>();
}
#[test]
fn api_864() {
    api::<NtruPlus864>();
}
#[test]
fn api_1152() {
    api::<NtruPlus1152>();
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `KeyInit` with a seed half whose `f` is not invertible: the key equals the key of the
/// re-derived coins `SHAKE256(0xFF || coins)[..32]`, and the seed is kept as given
/// (2-conversion-design 2.1). The coins were found with the C code (baseline T5).
#[test]
fn keyinit_rederives_noninvertible_f() {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let bad_f = unhex("a9901afca019a92450c294680399f6e49a623f8fb09c1f381bd766a4a4e031b2");
    let mut seed = [7u8; 64];
    seed[..32].copy_from_slice(&bad_f);
    let dk = DecapsulationKey::<NtruPlus1152>::new(&seed.into());
    assert_eq!(dk.to_bytes().as_slice(), &seed[..]);

    // re-derive by hand until invertible: the key must equal one made from those coins
    let mut coins = bad_f.clone();
    for _ in 0..100 {
        let mut h = Shake256::default();
        h.update(&[0xFF]);
        h.update(&coins);
        let mut out = [0u8; 32];
        h.finalize_xof().read(&mut out);
        coins = out.to_vec();
        let mut s2 = seed;
        s2[..32].copy_from_slice(&coins);
        let dk2 = DecapsulationKey::<NtruPlus1152>::new(&s2.into());
        if dk2.to_expanded_bytes() == dk.to_expanded_bytes() {
            return;
        }
    }
    panic!("re-derived key not found");
}
