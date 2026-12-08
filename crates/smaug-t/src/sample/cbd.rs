//! Samplers for the ephemeral vector `r` (spec Figure 4; C: `cbd.c`).
//!
//! The mask that selects 0 or the sign goes through the value barrier, as in C
//! v1.2.1: which coefficients of `r` are nonzero is secret.

use crate::ct::value_barrier_u32;
use crate::params::{N, ParameterSet, RSampler};
use crate::poly::Poly;

#[inline(always)]
fn select_sign(d_bit: u32, s_bit: u32) -> i16 {
    let nz = value_barrier_u32(0u32.wrapping_sub(d_bit & 1));
    // s = 0 -> +1, s = 1 -> -1
    (nz & (((s_bit & 1).wrapping_sub(1) ^ (-2i32 as u32)) | 1)) as i16
}

/// Sparse CBD with P(0) = 3/4, P(±1) = 1/8, from 96 bytes.
///
/// Spec: Figure 4 (spCBD). C: `cbd.c` `sp_cbd1` (Mode 1, TiMER).
#[must_use]
pub fn sp_cbd1(buf: &[u8; 3 * N / 8]) -> Poly {
    sp_cbd1_slice(buf)
}

fn sp_cbd1_slice(buf: &[u8]) -> Poly {
    let mut r = [0i16; N];
    for (c, x) in r.chunks_exact_mut(8).zip(buf.chunks_exact(3)) {
        let t = u32::from(x[0]) | (u32::from(x[1]) << 8) | (u32::from(x[2]) << 16);
        let mut d = t & 0x0024_9249;
        d &= (t >> 1) & 0x0024_9249;
        let s = (t >> 2) & 0x0024_9249;
        for (j, v) in c.iter_mut().enumerate() {
            *v = select_sign(d >> (3 * j), s >> (3 * j));
        }
    }
    r
}

/// Centered binomial distribution with eta = 1, from 64 bytes.
///
/// Spec: Figure 4 (CBD, Mode 3; A.3). C: `cbd.c` `cbd`. Arithmetic only.
#[must_use]
pub fn cbd1(buf: &[u8; 2 * N / 8]) -> Poly {
    cbd1_slice(buf)
}

fn cbd1_slice(buf: &[u8]) -> Poly {
    let mut r = [0i16; N];
    for (c, x) in r.chunks_exact_mut(16).zip(buf.chunks_exact(4)) {
        let t = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
        for (j, v) in c.iter_mut().enumerate() {
            let a = ((t >> (2 * j)) & 1) as i16;
            let b = ((t >> (2 * j + 1)) & 1) as i16;
            *v = a - b;
        }
    }
    r
}

/// Sparse CBD with P(0) = 5/8, P(±1) = 3/16, from 128 bytes.
///
/// Spec: Figure 4 (spCBD). C: `cbd.c` `sp_cbd2` (Mode 5).
#[must_use]
pub fn sp_cbd2(buf: &[u8; 4 * N / 8]) -> Poly {
    sp_cbd2_slice(buf)
}

fn sp_cbd2_slice(buf: &[u8]) -> Poly {
    let mut r = [0i16; N];
    for (c, x) in r.chunks_exact_mut(8).zip(buf.chunks_exact(4)) {
        let t = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
        let mut d = t & 0x1111_1111;
        d |= (t >> 1) & 0x1111_1111;
        d &= (t >> 2) & 0x1111_1111;
        let s = (t >> 3) & 0x1111_1111;
        for (j, v) in c.iter_mut().enumerate() {
            *v = select_sign(d >> (4 * j), s >> (4 * j));
        }
    }
    r
}

/// The `r` sampler of the parameter set, from `P::CBDSEED_BYTES` bytes.
///
/// Spec: Figure 4. C: `cbd.c` `sp_cbd`. The choice is a public constant.
#[must_use]
pub fn sp_cbd<P: ParameterSet>(buf: &[u8]) -> Poly {
    match P::R_SAMPLER {
        RSampler::SpCbd1 => sp_cbd1_slice(buf),
        RSampler::Cbd1 => cbd1_slice(buf),
        RSampler::SpCbd2 => sp_cbd2_slice(buf),
    }
}
