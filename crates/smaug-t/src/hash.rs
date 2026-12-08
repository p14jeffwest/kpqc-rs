//! Hash functions (spec Section 2 "Symmetric primitives"; C: `hash.c`, `fips202.c`).
//!
//! The C `fips202.c` is replaced by the `sha3` and `shake` crates. Their states are
//! zeroized on drop (`zeroize` feature), which covers the clearing of hash states
//! that absorbed a secret (C: `smaugt_secure_clear(&state, ...)`).

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

/// `H`: SHA3-256. C: `hash.h` `hash_h` (`sha3_256`).
#[must_use]
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    Sha3_256::digest(input).into()
}

/// SHA3-512, used to expand the PKE key generation seed (spec Figure 7, A.3).
/// C: `fips202.c` `sha3_512`.
#[must_use]
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    Sha3_512::digest(input).into()
}

/// SHAKE128 with a single input. C: `fips202.c` `shake128`.
pub fn shake128(out: &mut [u8], input: &[u8]) {
    let mut h = Shake128::default();
    h.update(input);
    h.finalize_xof().read(out);
}

/// SHAKE256 with a single input. C: `fips202.c` `shake256`.
pub fn shake256(out: &mut [u8], input: &[u8]) {
    let mut h = Shake256::default();
    h.update(input);
    h.finalize_xof().read(out);
}

/// `G`: SHAKE256 over two inputs (spec Figure 8).
/// C: `hash.c` `shake256_absorb_twice_squeeze` (`hash_g`).
pub fn hash_g(out: &mut [u8], in1: &[u8], in2: &[u8]) {
    let mut h = Shake256::default();
    h.update(in1);
    h.update(in2);
    h.finalize_xof().read(out);
}

/// SHAKE256 reader over a single input, for callers that squeeze in parts.
pub(crate) fn shake256_reader(input: &[u8]) -> impl XofReader {
    let mut h = Shake256::default();
    h.update(input);
    h.finalize_xof()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> [u8; 64] {
        let mut s = [0u8; 64];
        for (i, x) in b.iter().take(32).enumerate() {
            let d = b"0123456789abcdef";
            s[2 * i] = d[(x >> 4) as usize];
            s[2 * i + 1] = d[(x & 15) as usize];
        }
        s
    }

    #[test]
    fn known_answers() {
        // FIPS 202 empty-string digests
        assert_eq!(
            &hex(&sha3_256(b"")),
            b"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        let mut out = [0u8; 32];
        shake256(&mut out, b"");
        assert_eq!(
            &hex(&out),
            b"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        shake128(&mut out, b"");
        assert_eq!(
            &hex(&out),
            b"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        // G(a, b) = SHAKE256(a || b)
        let mut g = [0u8; 40];
        let mut s = [0u8; 40];
        hash_g(&mut g, b"abc", b"defg");
        shake256(&mut s, b"abcdefg");
        assert_eq!(g, s);
    }
}
