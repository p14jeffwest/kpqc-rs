#![allow(clippy::unwrap_used, clippy::panic)]
//! Official KAT reproduction through the public API only.
//!
//! Reads `baseline/aimer/kat/` (read-only, ADR-0026 decision 5): the official request file
//! `PQCsignKAT.req`, and for each set a short form of the official `.rsp` file with the keys, the
//! SHA-256 of the signature and the bytes that the KAT generator draws from its DRBG
//! (3-test-design section 4, T1). Without the `baseline` folder of the repository (e.g. in a
//! copy of this crate alone) the tests are skipped. If only a file is missing, they fail.
//!
//! The randomness comes from the DRBG of the NIST KAT generator, made from the `seed` of the
//! request, and is passed to the crate as an RNG. So the test covers the RNG calls, too.

use aimer_sig::signature::{Keypair, RandomizedSigner, Verifier};
use aimer_sig::{
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, ParameterSet, Signature,
    SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};
use std::path::Path;

/// AES-256 encryption of one block, slow and simple.
fn aes256(key: &[u8; 32], block: [u8; 16]) -> [u8; 16] {
    fn mul2(x: u8) -> u8 {
        (x << 1) ^ (0x1b * (x >> 7))
    }
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            r ^= a * (b & 1);
            a = mul2(a);
            b >>= 1;
        }
        r
    }
    static SBOX: std::sync::LazyLock<[u8; 256]> = std::sync::LazyLock::new(|| {
        core::array::from_fn(|x| {
            // x^254 is the inverse
            let i = (0..254).fold(1, |r, _| mul(r, x as u8));
            (0..5).fold(0x63, |r, k| r ^ i.rotate_left(k))
        })
    });
    let mut w = [[0u8; 4]; 60];
    for i in 0..60 {
        w[i] = if i < 8 {
            key[4 * i..4 * i + 4].try_into().unwrap()
        } else {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t.rotate_left(1);
            }
            if i % 4 == 0 {
                t = t.map(|b| SBOX[b as usize]);
            }
            if i % 8 == 0 {
                t[0] ^= 1 << (i / 8 - 1);
            }
            core::array::from_fn(|k| t[k] ^ w[i - 8][k])
        };
    }
    let add = |s: &mut [u8; 16], r: usize| {
        for (i, b) in s.iter_mut().enumerate() {
            *b ^= w[4 * r + i / 4][i % 4];
        }
    };
    let mut s = block;
    add(&mut s, 0);
    for r in 1..=14 {
        // SubBytes and ShiftRows
        let t: [u8; 16] = core::array::from_fn(|i| SBOX[s[(i + 4 * (i % 4)) % 16] as usize]);
        s = t;
        if r < 14 {
            for c in s.chunks_exact_mut(4) {
                let a = [c[0], c[1], c[2], c[3]];
                for k in 0..4 {
                    c[k] = mul2(a[k] ^ a[(k + 1) % 4])
                        ^ a[(k + 1) % 4]
                        ^ a[(k + 2) % 4]
                        ^ a[(k + 3) % 4];
                }
            }
        }
        add(&mut s, r);
    }
    s
}

/// `randombytes` of the NIST KAT generator (AES-256 CTR_DRBG). C: `rng.c`.
struct Drbg {
    key: [u8; 32],
    v: u128,
    /// What each call gave.
    calls: Vec<Vec<u8>>,
}
impl Drbg {
    fn new(seed: &[u8]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: 0,
            calls: Vec::new(),
        };
        d.update(seed);
        d
    }
    fn block(&mut self) -> [u8; 16] {
        self.v = self.v.wrapping_add(1);
        aes256(&self.key, self.v.to_be_bytes())
    }
    fn update(&mut self, data: &[u8]) {
        let mut t = [self.block(), self.block(), self.block()].concat();
        for (t, d) in t.iter_mut().zip(data) {
            *t ^= d;
        }
        self.key.copy_from_slice(&t[..32]);
        self.v = u128::from_be_bytes(t[32..].try_into().unwrap());
    }
}
impl rand_core::TryRng for Drbg {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for c in dst.chunks_mut(16) {
            c.copy_from_slice(&self.block()[..c.len()]);
        }
        self.update(&[]);
        self.calls.push(dst.to_vec());
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Drbg {}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn aes256_fips197() {
    let key = core::array::from_fn(|i| i as u8);
    let block = core::array::from_fn(|i| 0x11 * i as u8);
    assert_eq!(
        aes256(&key, block)[..],
        unhex("8ea2b7ca516745bfeafc49904b496089")
    );
}

/// The seeds and messages of the request file.
fn requests(req: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let field = |name: &str| -> Vec<Vec<u8>> {
        let prefix = format!("{name} = ");
        req.lines()
            .filter_map(|l| l.strip_prefix(&prefix))
            .map(unhex)
            .collect()
    };
    let (seeds, msgs) = (field("seed"), field("msg"));
    assert_eq!(seeds.len(), msgs.len());
    seeds.into_iter().zip(msgs).collect()
}

fn run<P: ParameterSet>() {
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../baseline");
    if !baseline.exists() {
        eprintln!("SKIP: not in the repository, no {}", baseline.display());
        return;
    }
    let read = |name: &str| {
        let file = baseline.join("aimer/kat").join(name);
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    };
    let requests = requests(&read("PQCsignKAT.req"));
    let expected = read(&format!("{}.txt", P::NAME));
    let expected: Vec<&str> = expected.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!((requests.len(), expected.len()), (100, 100));

    for (n, ((seed, msg), line)) in requests.iter().zip(expected).enumerate() {
        let (count, fields) = line.split_once(' ').unwrap();
        assert_eq!(count, n.to_string());
        let fields: Vec<_> = fields.split(' ').map(unhex).collect();
        let [drawn, sig_hash, pk, sk_bytes] = &fields[..] else {
            panic!("count {n}: number of fields");
        };

        let mut rng = Drbg::new(seed);
        let sk = SigningKey::<P>::generate(&mut rng);
        assert_eq!(&sk.to_bytes()[..], &sk_bytes[..], "count {n} sk");
        let vk = sk.verifying_key();
        assert_eq!(vk.as_bytes(), &pk[..], "count {n} pk");
        let sig = sk.sign_with_rng(&mut rng, msg);
        assert_eq!(sig.as_bytes().len(), P::SIG_BYTES);
        assert_eq!(
            Sha256::digest(sig.as_bytes())[..],
            sig_hash[..],
            "count {n} sig"
        );
        // `pt`, `iv` (both again if refused) and `rho`, with one call each
        let draws: Vec<_> = drawn.chunks(P::SECURITY_BITS / 8).collect();
        assert_eq!(rng.calls, draws, "count {n} RNG calls");

        // from bytes
        assert_eq!(SigningKey::<P>::try_from(&sk_bytes[..]).unwrap(), sk);
        let vk = VerifyingKey::<P>::try_from(&pk[..]).unwrap();
        let sig = Signature::<P>::try_from(sig.as_bytes()).unwrap();
        vk.verify(msg, &sig).unwrap();
    }
    println!("{}: 100 of 100", P::NAME);
}

macro_rules! kat {
    ($($test:ident $p:ty),* $(,)?) => {$(
        #[test]
        fn $test() {
            run::<$p>();
        }
    )*};
}
kat!(
    kat_128f Aimer128f,
    kat_128s Aimer128s,
    kat_192f Aimer192f,
    kat_192s Aimer192s,
    kat_256f Aimer256f,
    kat_256s Aimer256s,
);
