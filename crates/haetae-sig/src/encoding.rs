//! Entropy coding of the hint `h` and of `HighBits(z1)` (spec 261204 Section 5.4;
//! C: `encoding.c`). Public values.

use crate::params::{ParameterSet, Poly};
use crate::rans::{Decoder, Encoder};

/// Encodes `h` (`k` polynomials) into `buf`, whose length must be `k * n`, and returns the
/// length of the code. `None` if a value has no symbol or the code is too long.
pub(crate) fn encode_h<P: ParameterSet>(buf: &mut [u8], h: &[Poly]) -> Option<usize> {
    let t = P::RANS_H;
    let cut = (t.count - 1) >> 1;
    let mut e = Encoder::new(buf);
    for &x in h.as_flattened().iter().rev() {
        // values are 0..=cut or, for small negative hints, cut + offset + 1 ..
        let s = if (0..=cut).contains(&x) {
            x
        } else if (cut + 1..t.count).contains(&x.checked_sub(t.offset)?) {
            x - t.offset
        } else {
            return None;
        };
        e.put(t, s as usize)?;
    }
    Some(e.finish())
}

/// Decodes `h`. `None` unless `buf` is exactly one canonical code.
pub(crate) fn decode_h<P: ParameterSet>(h: &mut [Poly], buf: &[u8]) -> Option<()> {
    let t = P::RANS_H;
    let cut = (t.count - 1) >> 1;
    let mut d = Decoder::new(buf)?;
    for x in h.as_flattened_mut() {
        let s = d.get(t);
        *x = if s > cut { s + t.offset } else { s };
    }
    d.finish()
}

/// Encodes `HighBits(z1)` (`l` polynomials) into `buf`, whose length must be `l * n`, and
/// returns the length of the code. `None` if a value has no symbol or the code is too long.
pub(crate) fn encode_hb_z1<P: ParameterSet>(buf: &mut [u8], hb: &[Poly]) -> Option<usize> {
    let t = P::RANS_HB;
    let mut e = Encoder::new(buf);
    for &x in hb.as_flattened().iter().rev() {
        let s = x.checked_add(t.offset)?;
        if !(0..t.count).contains(&s) {
            return None;
        }
        e.put(t, s as usize)?;
    }
    Some(e.finish())
}

/// Decodes `HighBits(z1)`. `None` unless `buf` is exactly one canonical code.
pub(crate) fn decode_hb_z1<P: ParameterSet>(hb: &mut [Poly], buf: &[u8]) -> Option<()> {
    let t = P::RANS_HB;
    let mut d = Decoder::new(buf)?;
    for x in hb.as_flattened_mut() {
        *x = d.get(t) - t.offset;
    }
    d.finish()
}
