//! Value barriers for code that must not branch on secret data (common-design 6.2).
//!
//! C v1.2.1 hides a mask from the compiler with an XOR against a `volatile` zero
//! (`ct.h`). Rust has no safe equivalent; this crate uses [`core::hint::black_box`],
//! which is documented as best effort. This module is the only place where the
//! barrier is defined, so that the ct-study can swap the implementation.

use core::hint::black_box;

/// Value barrier for `u32`. C: `ct.h` `ct_value_barrier_u32`.
#[inline(always)]
pub(crate) fn value_barrier_u32(x: u32) -> u32 {
    black_box(x)
}

/// Value barrier for `i32`. C: `ct.h` `ct_value_barrier_i32`.
#[inline(always)]
pub(crate) fn value_barrier_i32(x: i32) -> i32 {
    black_box(x)
}
