//! Hash functions `F`, `G`, `H` (spec 2026-07-10 Section 6; C: `symmetric.c`).
//!
//! All three are SHAKE256 over a domain byte and the input: `F` = 0x00, `G` = 0x01,
//! `H` = 0x02. The C `fips202.c` is replaced by the `shake` crate. C copies the input into
//! a local buffer behind the domain byte and clears it in `hash_g` and `hash_h`; here the
//! domain byte and the input are absorbed one after the other, so there is no copy. The
//! hash state is zeroized on drop (`zeroize` feature of `shake`).

use crate::params::ParameterSet;
use hybrid_array::Array;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// Domain byte of `F`.
const DOMAIN_F: u8 = 0x00;
/// Domain byte of `G`.
const DOMAIN_G: u8 = 0x01;
/// Domain byte of `H`.
const DOMAIN_H: u8 = 0x02;
/// Domain byte of the seed re-derivation of [`crate::DecapsulationKey`]'s `KeyInit`
/// (2-conversion-design 2.1). Not in the C code or the spec.
pub(crate) const DOMAIN_REDERIVE: u8 = 0xFF;

/// SHAKE256 with a single input. C: `fips202.c` `shake256`.
pub fn shake256(out: &mut [u8], input: &[u8]) {
    let mut h = Shake256::default();
    h.update(input);
    h.finalize_xof().read(out);
}

/// SHAKE256 over a domain byte and the input.
fn shake256_domain(out: &mut [u8], domain: u8, input: &[u8]) {
    let mut h = Shake256::default();
    h.update(&[domain]);
    h.update(input);
    h.finalize_xof().read(out);
}

/// `F`: 32 bytes from an encoded polynomial (the public key). C: `symmetric.c` `hash_f`.
#[must_use]
pub fn hash_f<P: ParameterSet>(input: &Array<u8, P::PolyBytes>) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256_domain(&mut out, DOMAIN_F, input);
    out
}

/// `G`: `n/4` bytes from an encoded polynomial. C: `symmetric.c` `hash_g`.
#[must_use]
pub fn hash_g<P: ParameterSet>(input: &Array<u8, P::PolyBytes>) -> Array<u8, P::BufSize> {
    let mut out = Array::<u8, P::BufSize>::default();
    shake256_domain(&mut out, DOMAIN_G, input);
    out
}

/// `H`: `32 + n/4` bytes from `m || F(pk)`. C: `symmetric.c` `hash_h`.
#[must_use]
pub fn hash_h<P: ParameterSet>(input: &Array<u8, P::HashHIn>) -> Array<u8, P::HashHOut> {
    let mut out = Array::<u8, P::HashHOut>::default();
    shake256_domain(&mut out, DOMAIN_H, input);
    out
}

/// `SHAKE256(0xFF || coins)[..32]`: replaces a seed half that gives a non-invertible
/// polynomial (2-conversion-design 2.1, ADR-0015 decision 1).
pub(crate) fn rederive(coins: &mut [u8; 32]) {
    let mut out = [0u8; 32];
    shake256_domain(&mut out, DOMAIN_REDERIVE, coins);
    *coins = out;
    zeroize::Zeroize::zeroize(&mut out);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::params::NtruPlus768;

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
        // FIPS 202 empty-string digest
        let mut out = [0u8; 32];
        shake256(&mut out, b"");
        assert_eq!(&hex(&out), b"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
        // F(x) = SHAKE256(0x00 || x)
        let x = Array::<u8, <NtruPlus768 as ParameterSet>::PolyBytes>::from_fn(|i| i as u8);
        let mut buf = [0u8; 1 + 1152];
        buf[1..].copy_from_slice(&x);
        let mut want = [0u8; 32];
        shake256(&mut want, &buf);
        assert_eq!(hash_f::<NtruPlus768>(&x), want);
        // G uses 0x01
        buf[0] = 1;
        let mut want = [0u8; 192];
        shake256(&mut want, &buf);
        assert_eq!(hash_g::<NtruPlus768>(&x).as_slice(), &want[..]);
    }
}
