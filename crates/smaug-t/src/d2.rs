//! D2 encoding of the 128-bit TiMER message (spec Figure 6, A.3; C: `poly.c`).

use crate::ct::{value_barrier_i32, value_barrier_u32};
use crate::params::N;
use crate::poly::Poly;

/// `q/2 - 1` scaled to 16 bits (C: `SMAUGT_MODULUS_SCALED_Q_HALF` = 32767).
const Q_HALF: u16 = 32767;

/// TiMER message bytes.
pub const D2_MSG_BYTES: usize = 16;

/// `|(x mod q) - q/2|` on 16-bit scaled values. The sign mask goes through the value
/// barrier (C v1.2.1): `x` is a decrypted coefficient.
///
/// Spec: Figure 6 (D2 decoding). C: `poly.c` `flipabs`.
#[must_use]
pub fn flipabs(x: u16) -> u16 {
    // C: `int16_t r = x - 32767` (the `int` difference truncated to 16 bits)
    let r = x.wrapping_sub(Q_HALF) as i16;
    let m = value_barrier_i32(i32::from(r) >> 15);
    ((i32::from(r) + m) ^ m) as u16
}

/// Encodes a 16-byte message: bit `8i + j` sets coefficients `8i + j` and
/// `8i + j + 128` to `q/2 - 1` (spec A.3: 1 maps to `q/2 - 1`). The bit mask goes
/// through the value barrier.
///
/// Spec: Figure 6 (D2 encoding). C: `poly.c` `d2_ecd`.
#[must_use]
pub fn d2_ecd(msg: &[u8; D2_MSG_BYTES]) -> Poly {
    let mut r = [0i16; N];
    for (i, m) in msg.iter().enumerate() {
        for j in 0..8 {
            let mask = value_barrier_u32(0u32.wrapping_sub(u32::from((m >> j) & 1))) & u32::from(Q_HALF);
            r[8 * i + j] = mask as i16;
            r[8 * i + j + 128] = mask as i16;
        }
    }
    r
}

/// Decodes a 16-byte message from the coefficients before rounding (spec A.3): bit
/// `i` is set when `flipabs(x[i]) + flipabs(x[i + 128]) >= q/2 - 1` (mod 2^16).
///
/// Spec: Figure 6 (D2 decoding). C: `poly.c` `d2_dcd`. Branch-free.
#[must_use]
pub fn d2_dcd(x: &Poly) -> [u8; D2_MSG_BYTES] {
    let mut msg = [0u8; D2_MSG_BYTES];
    for i in 0..N / 2 {
        let mut t = flipabs(x[i] as u16).wrapping_add(flipabs(x[i + 128] as u16));
        t = t.wrapping_sub(Q_HALF);
        t >>= 15;
        msg[i >> 3] |= (t << (i & 7)) as u8;
    }
    msg
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::cast_lossless, clippy::verbose_bit_mask)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let msg: [u8; 16] = core::array::from_fn(|i| (i * 37 + 5) as u8);
        assert_eq!(d2_dcd(&d2_ecd(&msg)), msg);
    }

    #[test]
    fn flipabs_values() {
        assert_eq!(flipabs(32767), 0);
        assert_eq!(flipabs(0), 32767);
        assert_eq!(flipabs(65535), 32768);
        assert_eq!(flipabs(32768), 1);
    }
}
