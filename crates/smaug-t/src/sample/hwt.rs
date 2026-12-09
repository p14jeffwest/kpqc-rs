//! Fixed Hamming weight sampler for the secret key (spec Figures 2 and 3; C: `hwt.c`).
//!
//! Isochronous sampling after Gazzoni Filho, Silva and López, ePrint 2024/548.

use crate::hash::shake256_reader;
use crate::params::{N, ParameterSet};
use crate::poly::Poly;
use shake::XofReader;
use zeroize::Zeroize;

/// Number of 16-bit random words (C: `SMAUGT_HWTSEEDBYTES / 2`).
pub const HWT_RAND_WORDS: usize = 308;
/// Bytes of rejection-sampling randomness (C: `SMAUGT_HWTSEEDBYTES`).
pub const HWT_SEED_BYTES: usize = 2 * HWT_RAND_WORDS;
/// Bytes of the XOF stream used by [`hwt`]: randomness, then 64 sign bytes.
pub const HWT_STREAM_BYTES: usize = HWT_SEED_BYTES + N / 4;

/// Loads 16-bit little-endian words. C: `hwt.c` `load16_littleendian`.
#[must_use]
pub fn load16_le(input: &[u8; HWT_SEED_BYTES]) -> [u16; HWT_RAND_WORDS] {
    let mut out = [0u16; HWT_RAND_WORDS];
    for (o, c) in out.iter_mut().zip(input.chunks_exact(2)) {
        *o = u16::from(c[0]) | (u16::from(c[1]) << 8);
    }
    out
}

/// Samples `si[i]` uniformly in `[0, 256 - i]` for `0 <= i < 256` by rejection,
/// using the extra words `rand[256..308]` for rejected draws. Returns `None` when the
/// randomness runs out (C returns -1).
///
/// Spec: Figure 2 (RejSampleMod). C: `hwt.c` `rej_sample_mod`.
///
/// Constant-time exception (common-design 6.1 rule 6, 2-conversion-design section 4): the number of
/// iterations of the inner `while` depends on the randomness, but whether a draw is
/// rejected is independent of the accepted value. `65536 % s` divides by the public
/// value `s = 256 - i`.
#[must_use]
pub fn rej_sample_mod(rand: &[u16; HWT_RAND_WORDS]) -> Option<[i16; N]> {
    let mut si = [0i16; N];
    let mut j = N;
    for i in 0..N {
        let s = (N - i) as u32;
        let t = (65536 % s) as u16;
        let mut m = u32::from(rand[i]) * s;
        let mut l = m as u16;
        while l < t {
            let r = rand.get(j)?; // all randomness used
            j += 1;
            m = u32::from(*r) * s;
            l = m as u16;
        }
        si[i] = (m >> 16) as i16;
    }
    Some(si)
}

/// [`hwt`] from its XOF output: `stream[..616]` is the rejection-sampling randomness
/// and `stream[616..680]` the sign bytes (only the first 32 are used, as in C).
///
/// Spec: Figure 3 (HWT). C: `hwt.c` `hwt` after `shake256_squeeze`.
/// Branch-free on the secret positions and signs.
#[must_use]
pub fn hwt_from_stream<P: ParameterSet>(stream: &[u8; HWT_STREAM_BYTES]) -> Option<Poly> {
    let (buf, sign) = stream.split_at(HWT_SEED_BYTES);
    let mut buf_arr = [0u8; HWT_SEED_BYTES];
    buf_arr.copy_from_slice(buf);
    let mut rand = load16_le(&buf_arr);
    buf_arr.zeroize();
    let Some(mut si) = rej_sample_mod(&rand) else {
        rand.zeroize();
        return None;
    };
    rand.zeroize();

    let mut res = [0i16; N];
    let mut c0 = (N as i16) - P::HS as i16;
    for (i, r) in res.iter_mut().enumerate() {
        // t0 = -1 while fewer than c0 zeros remain to be placed, else 0
        let t0 = ((i32::from(si[i]) - i32::from(c0)) >> 15) as i16;
        c0 += t0;
        let nz = 1 + t0;
        // sign bit: byte (i / 128) * 16 + (i % 16), bit (i / 16) % 8
        let b = sign[((i >> 7) << 4) + (i & 0x0f)] >> ((i >> 4) & 0x07);
        let pm = ((i16::from(b) << 1) & 0x02) - 1;
        *r = nz.wrapping_neg() & pm;
    }
    si.zeroize();
    Some(res)
}

/// Fixed Hamming weight polynomial from a 34-byte seed (`seed || i*k || j`): exactly
/// `h_s/k` nonzero coefficients in {-1, 1}. Returns `None` if the rejection sampler
/// runs out of randomness (C returns -1).
///
/// Spec: Figure 3 (HWT). C: `hwt.c` `hwt`.
#[must_use]
pub fn hwt<P: ParameterSet>(seed: &[u8; 34]) -> Option<Poly> {
    let mut stream = [0u8; HWT_STREAM_BYTES];
    shake256_reader(seed).read(&mut stream);
    let r = hwt_from_stream::<P>(&stream);
    stream.zeroize();
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;
    use crate::params::{SmaugT1, SmaugT3, SmaugT5};

    fn weight<P: ParameterSet>() {
        for j in 0..20u8 {
            let mut seed = [7u8; 34];
            seed[33] = j;
            let p = hwt::<P>(&seed).expect("hwt");
            let w = p.iter().filter(|&&c| c != 0).count();
            assert_eq!(w, P::HS as usize);
            assert!(p.iter().all(|&c| (-1..=1).contains(&c)));
        }
    }

    #[test]
    fn hamming_weight() {
        weight::<SmaugT1>();
        weight::<SmaugT3>();
        weight::<SmaugT5>();
    }

    #[test]
    fn exhausted_randomness() {
        // all-zero words: t = 65536 % s > 0 rejects every draw for s not a power of 2
        assert!(rej_sample_mod(&[0u16; HWT_RAND_WORDS]).is_none());
        assert!(hwt_from_stream::<SmaugT1>(&[0u8; HWT_STREAM_BYTES]).is_none());
        // all-ones words are never rejected
        assert!(rej_sample_mod(&[0xffff; HWT_RAND_WORDS]).is_some());
    }
}
