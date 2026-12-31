//! Random number sources: the OS RNG and the NIST PQC AES-256 CTR_DRBG (`rng.c` of the
//! NIST KAT generator) for deterministic runs and KAT replay.

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// An object-safe random source. Infallible: the OS source panics if the OS fails.
///
/// `Send`, so that an operation can run on a thread with a larger stack
/// ([`crate::sig::with_large_stack`]).
pub trait CalcRng: Send {
    /// Fills `dst` with random bytes.
    fn fill(&mut self, dst: &mut [u8]);
}

/// The operating system RNG (`getrandom`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl CalcRng for OsRng {
    fn fill(&mut self, dst: &mut [u8]) {
        // A calculator cannot continue without randomness.
        #[allow(clippy::expect_used)]
        getrandom::fill(dst).expect("OS random number generator failed");
    }
}

/// Bridges a `&mut dyn CalcRng` to the `rand_core` 0.10 traits the algorithm crates take.
pub(crate) struct Bridge<'a>(pub(crate) &'a mut dyn CalcRng);

impl TryRng for Bridge<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for Bridge<'_> {}

/// NIST AES-256 CTR_DRBG without derivation function, as in the NIST PQC KAT
/// generator (`rng.c`: `randombytes_init`, `randombytes`). Each [`CalcRng::fill`] call
/// is one `randombytes` call, so the call pattern of the KEM matters, exactly as in C.
///
/// **Deterministic: for tests and KAT replay only.**
pub struct CtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl CtrDrbg {
    /// `randombytes_init(entropy_input, NULL, 256)`.
    #[must_use]
    pub fn new(entropy_input: &[u8; 48]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy_input));
        d
    }

    fn increment_v(&mut self) {
        for b in self.v.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    fn block(&self) -> [u8; 16] {
        let cipher = Aes256::new(&self.key.into());
        let mut block = self.v.into();
        cipher.encrypt_block(&mut block);
        block.into()
    }

    /// `AES256_CTR_DRBG_Update`.
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_exact_mut(16) {
            self.increment_v();
            chunk.copy_from_slice(&self.block());
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
        temp.zeroize();
    }
}

impl CalcRng for CtrDrbg {
    /// `randombytes`.
    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(16) {
            self.increment_v();
            let mut b = self.block();
            chunk.copy_from_slice(&b[..chunk.len()]);
            b.zeroize();
        }
        self.update(None);
    }
}

impl Drop for CtrDrbg {
    fn drop(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
    }
}

impl ZeroizeOnDrop for CtrDrbg {}

impl core::fmt::Debug for CtrDrbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CtrDrbg").finish_non_exhaustive()
    }
}

/// Replays fixed bytes, then panics. For tests that know the exact bytes a KEM draws.
#[derive(Debug)]
pub struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    /// A source that returns `bytes` in order.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl CalcRng for FixedRng {
    fn fill(&mut self, dst: &mut [u8]) {
        let end = self.pos + dst.len();
        assert!(end <= self.bytes.len(), "FixedRng exhausted");
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
    }
}

impl Drop for FixedRng {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
