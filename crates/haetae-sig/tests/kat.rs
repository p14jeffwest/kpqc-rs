#![allow(clippy::unwrap_used, clippy::panic)]
//! Official KAT reproduction (T1) through the public API only.
//!
//! Reads `baseline/haetae/kat/` (read-only): the official `.rsp` files and
//! `kat-inputs-<m>.txt`, which lists what the KAT DRBG produced for each count: the key seed,
//! `rnd` and the context string. The test is skipped when the files are not present (e.g. in
//! the published crate).

use haetae_sig::signature::Keypair;
use haetae_sig::{
    ExpandedSigningKey, Haetae2, Haetae3, Haetae5, ParameterSet, Signature, SigningKey,
    VerifyingKey,
};
use std::path::PathBuf;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RNG that replays fixed bytes and counts them.
struct Replay(Vec<u8>, usize);
impl rand_core::TryRng for Replay {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.copy_from_slice(&self.0[self.1..self.1 + dst.len()]);
        self.1 += dst.len();
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Replay {}

fn run<P: ParameterSet>() {
    let mode = P::NAME.strip_prefix("haetae_mode").unwrap();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../baseline/haetae/kat");
    let Ok(rsp) = std::fs::read_to_string(dir.join(format!("PQCsignKAT_{}.rsp", P::NAME))) else {
        eprintln!("SKIP: KAT files not found in {}", dir.display());
        return;
    };
    let inputs = std::fs::read_to_string(dir.join(format!("kat-inputs-{mode}.txt"))).unwrap();
    let field = |name: &str| -> Vec<Vec<u8>> {
        let prefix = format!("{name} = ");
        rsp.lines()
            .filter_map(|l| l.strip_prefix(&prefix))
            .map(unhex)
            .collect()
    };
    let (msgs, pks, sks, sigs) = (field("msg"), field("pk"), field("sk"), field("sig"));
    let lines: Vec<&str> = inputs.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        [lines.len(), msgs.len(), pks.len(), sks.len(), sigs.len()],
        [100; 5]
    );

    for (n, line) in lines.iter().enumerate() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(cols[0].parse::<usize>().unwrap(), n);
        let (seed, rnd, ctx) = (unhex(cols[1]), unhex(cols[2]), unhex(cols[3]));
        let (msg, pk, sk_bytes, sig_bytes) = (&msgs[n], &pks[n], &sks[n], &sigs[n]);

        // the RNG calls are those of the C code: 32 bytes for the key, 32 bytes to sign
        let mut rng = Replay([seed.clone(), rnd].concat(), 0);
        let sk = SigningKey::<P>::generate(&mut rng);
        assert_eq!(rng.1, 32);
        assert_eq!(sk.to_seed(), seed[..]);
        let vk = sk.verifying_key();
        assert_eq!(vk.as_bytes(), &pk[..], "{mode} count {n} pk");
        assert_eq!(
            &sk.to_expanded().to_expanded_bytes()[..],
            &sk_bytes[..],
            "{mode} count {n} sk"
        );
        let sig = sk.try_sign_with_context_rng(&mut rng, &ctx, msg).unwrap();
        assert_eq!(rng.1, 64);
        assert_eq!(sig.as_bytes(), &sig_bytes[..], "{mode} count {n} sig");

        // from the bytes of the file
        let vk2 = VerifyingKey::<P>::try_from(&pk[..]).unwrap();
        assert_eq!(vk2, vk);
        let sig2 = Signature::<P>::try_from(&sig_bytes[..]).unwrap();
        vk2.verify_with_context(&ctx, msg, &sig2).unwrap();
        let sk2 =
            ExpandedSigningKey::<P>::from_expanded_bytes(sk_bytes[..].try_into().unwrap()).unwrap();
        assert_eq!(sk2, sk.to_expanded());
    }
}

#[test]
fn kat_2() {
    run::<Haetae2>();
}

#[test]
fn kat_3() {
    run::<Haetae3>();
}

#[test]
fn kat_5() {
    run::<Haetae5>();
}
