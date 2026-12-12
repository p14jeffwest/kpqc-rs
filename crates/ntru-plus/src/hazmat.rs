//! Deterministic and internal functions, for known-answer and function-level tests.
//!
//! **No semver guarantees.** Misuse (reusing `m`, non-uniform coins) breaks security.
//! Names follow the C function names (3-test-design appendix A); the table in
//! `docs/ntru-plus/4-intervention-log.md` maps the catalog names to these functions.
//!
//! The polynomial functions take and return [`Poly`] values with the same coefficients as
//! the C `poly`, and give the same bits as C over the input range where C has no undefined
//! behaviour (ADR-0016 D-1).

use crate::kem::{DecapsulationKey, EncapsulationKey, NotInvertible, seed_of};
use crate::params::ParameterSet;

pub use crate::hash::{hash_f, hash_g, hash_h, shake256};
pub use crate::kem::{CtAndKey, decapsulate_c, encapsulate_derand, genf_derand, geng_derand};
pub use crate::ntt::{poly_basemul, poly_baseinv, poly_invntt, poly_ntt};
pub use crate::pack::{poly_frombytes, poly_tobytes};
pub use crate::params::Q;
pub use crate::poly::{Poly, poly_add, poly_cbd1, poly_crepmod3, poly_sub, poly_triple};
pub use crate::reduce::{barrett_reduce, fqinv, fqmul, montgomery_reduce};
pub use crate::sotp::{poly_sotp_decode, poly_sotp_encode};

/// Largest NTT block degree `d`.
const D_MAX: usize = 4;

/// Copies the first `d` entries of `a` (zero padded) into a fixed block.
fn block<P: ParameterSet>(a: &[i16]) -> [i16; D_MAX] {
    let mut b = [0i16; D_MAX];
    for (x, y) in b.iter_mut().zip(a.iter().take(P::D)) {
        *x = *y;
    }
    b
}

/// `r = a * b` in one NTT block `Z_q[x]/(x^d - zeta)`. Uses the first `d` entries of each
/// slice (missing entries count as 0; extra entries of `r` are left as they are).
/// C: `poly.c` `basemul`.
pub fn basemul<P: ParameterSet>(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    let mut out = [0i16; D_MAX];
    crate::ntt::basemul::<P>(&mut out, &block::<P>(a), &block::<P>(b), zeta);
    for (x, y) in r.iter_mut().zip(out.iter().take(P::D)) {
        *x = *y;
    }
}

/// `r = a^-1` in one NTT block. Returns `1` if `a` is not invertible (`r` is then
/// meaningless; C leaves it unwritten or partly written), else `0`. Slices as in
/// [`basemul`]. C: `poly.c` `baseinv`.
pub fn baseinv<P: ParameterSet>(r: &mut [i16], a: &[i16], zeta: i16) -> u32 {
    let mut out = [0i16; D_MAX];
    let fail = crate::ntt::baseinv::<P>(&mut out, &block::<P>(a), zeta);
    for (x, y) in r.iter_mut().zip(out.iter().take(P::D)) {
        *x = *y;
    }
    fail
}

/// The NTT twiddle factors of `P` (C `poly.c` `zetas`).
#[must_use]
pub fn zetas<P: ParameterSet>() -> &'static [i16] {
    P::ZETAS
}

/// Deterministic key generation from `coins_f` and `coins_g` (32 bytes each). The key's
/// seed is `coins_f || coins_g`.
///
/// Spec: Algorithm 11. C: `kem.c` `genf_derand`, `geng_derand`,
/// `crypto_kem_keypair_derand`.
///
/// # Errors
/// [`NotInvertible`] if `f` or `g` is not invertible (C returns 1; [`crate::KeyInit`]
/// re-derives the coins instead).
#[inline]
pub fn keypair_derand<P: ParameterSet>(
    coins_f: &[u8; 32],
    coins_g: &[u8; 32],
) -> Result<(DecapsulationKey<P>, EncapsulationKey<P>), NotInvertible> {
    // The working polynomials live only in the non-inlined `fill_from_coins`. `#[inline]`:
    // inlined into the caller, the result is not copied again (measured, ADR-0017 V-4).
    let mut kp = (DecapsulationKey::<P>::empty(seed_of(coins_f, coins_g)), EncapsulationKey::<P>::empty());
    kp.0.fill_from_coins(coins_f, coins_g)?;
    kp.1.clone_from(kp.0.encapsulation_key());
    Ok(kp)
}
