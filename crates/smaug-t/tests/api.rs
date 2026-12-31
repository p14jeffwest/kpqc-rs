#![allow(clippy::unwrap_used, clippy::panic)]
//! Public API behavior: round trips, RNG failure, expanded-key checks (ADR-0008 D-1).

use smaug_t::{
    Decapsulate, DecapsulationKey, Encapsulate, ExpandedDecapsulationKey, FromSeed, Generate, Kem, KeyExport,
    KeyInit, ParameterSet, SmaugT1, SmaugT3, SmaugT5, SmaugTiMER,
};

/// Counter RNG that fails on call number `fail` (0-based), like the C KAT shim.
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

struct Ok64(Rng);
impl rand_core::TryRng for Ok64 {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(dst).map_err(|_| unreachable!())
    }
}
impl rand_core::TryCryptoRng for Ok64 {}

fn run<P>()
where
    P: ParameterSet + Kem<DecapsulationKey = DecapsulationKey<P>, EncapsulationKey = smaug_t::EncapsulationKey<P>>,
    DecapsulationKey<P>: Decapsulate<Kem = P>,
    ExpandedDecapsulationKey<P>: Decapsulate<Kem = P>,
    smaug_t::EncapsulationKey<P>: Encapsulate<Kem = P>,
{
    let mut rng = Ok64(Rng { state: 1, call: 0, fail: None });
    let (dk, ek) = P::generate_keypair_from_rng(&mut rng);
    for _ in 0..20 {
        let (ct, k1) = ek.encapsulate_with_rng(&mut rng);
        assert_eq!(dk.decapsulate(&ct), k1);
        // implicit rejection: a modified ciphertext gives another key
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(dk.decapsulate(&bad), k1);
    }

    // seed round trip and FromSeed
    let seed = dk.to_bytes();
    let (dk2, ek2) = P::from_seed(&seed);
    assert_eq!(dk2, dk);
    assert_eq!(ek2, ek);
    assert_eq!(DecapsulationKey::<P>::new(&seed), dk);

    // RNG failure on the first (d) or second (seed) call; success when the failing
    // call number is past the calls made
    for (fail, ok) in [(0, false), (1, false), (2, true)] {
        let mut r = Rng { state: 9, call: 0, fail: Some(fail) };
        assert_eq!(DecapsulationKey::<P>::try_generate_from_rng(&mut r).is_ok(), ok);
    }
    let mut r = Rng { state: 9, call: 0, fail: Some(0) };
    assert!(ek.try_encapsulate_with_rng(&mut r).is_err());

    // expanded key: same key without the seed; the pattern 11 in s is rejected (ADR-0008 D-1)
    let sk = dk.to_expanded_bytes();
    let ex = ExpandedDecapsulationKey::<P>::from_expanded_bytes(&sk).unwrap();
    assert_eq!(&ex, dk.expanded());
    assert_eq!(ex.encapsulation_key(), &ek);
    assert_eq!(ex.to_expanded_bytes(), sk);
    let (ct, k1) = ek.encapsulate_with_rng(&mut rng);
    assert_eq!(ex.decapsulate(&ct), k1);
    for pos in [0, P::PKE_SK_BYTES / 2, P::PKE_SK_BYTES - 1] {
        let mut bad = sk.clone();
        bad[pos] |= 0x0c; // field 1 of the byte becomes 11
        assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&bad).is_err());
    }
    // the embedded public key and d are not checked
    let mut other = sk.clone();
    other[P::PKE_SK_BYTES] ^= 0xff;
    other[P::SK_BYTES - 1] ^= 0xff;
    assert!(ExpandedDecapsulationKey::<P>::from_expanded_bytes(&other).is_ok());

    // Debug shows no secret
    let dbg = format!("{dk:?}");
    assert!(dbg.starts_with("DecapsulationKey"));
    assert!(!dbg.contains(" s:") && !dbg.contains(" d:") && !dbg.contains("seed"));
    let dbg = format!("{ex:?}");
    assert!(dbg.starts_with("ExpandedDecapsulationKey"));
    assert!(!dbg.contains(" s:") && !dbg.contains(" d:"));
}

#[test]
fn api_mode1() {
    run::<SmaugT1>();
}
#[test]
fn api_mode3() {
    run::<SmaugT3>();
}
#[test]
fn api_mode5() {
    run::<SmaugT5>();
}
#[test]
fn api_modet() {
    run::<SmaugTiMER>();
}
