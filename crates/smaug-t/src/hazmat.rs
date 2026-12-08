//! Deterministic and internal functions, for known-answer and function-level tests.
//!
//! **No semver guarantees.** Misuse (reusing `mu`, a non-uniform seed) breaks
//! security. Names follow the C function names (3-테스트설계서 부록 A); see the
//! table in `docs/smaug-t/4-개입기록.md`.

use crate::kem::{CtAndKey, DecapsulationKey, EncapsulationKey};
use crate::params::ParameterSet;
use rand_core::{TryCryptoRng, TryRng};

pub use crate::d2::{D2_MSG_BYTES, d2_dcd, d2_ecd, flipabs};
pub use crate::hash::{hash_g, sha3_256, sha3_512, shake128, shake256};
pub use crate::kem::{decapsulate, encapsulate_internal};
pub use crate::mul::{karatsuba_simple, poly_mul_acc, toom_cook_4way};
pub use crate::pack::{
    pack_bits, pack_ct, pack_deck, pack_enck, pack_r2, pack_ring, pack_ring_mat, pack_ring_p,
    pack_ring_p_prime, pack_ring_p_vec, pack_ring_vec, pack_s_poly, unpack_bits, unpack_ct,
    unpack_deck, unpack_r2, unpack_ring, unpack_ring_mat, unpack_ring_p, unpack_ring_p_prime,
    unpack_ring_p_vec, unpack_ring_vec, unpack_s_poly,
};
pub use crate::params::N;
pub use crate::pke::{
    compute_c1, compute_c2, expand_a, expand_b, expand_r, expand_s, expand_s_with, gen_pub_key,
    indcpa_dec, indcpa_enc, indcpa_keypair, round1, round2, unpack_enck,
};
pub use crate::poly::{
    Matrix, Poly, PolyVec, matrix_vec_mult_add, matrix_vec_mult_sub, poly_add, poly_sub, shl16,
    vec_vec_mult, vec_vec_mult_add, zero_mat, zero_vec,
};
pub use crate::sample::cbd::{cbd1, sp_cbd, sp_cbd1, sp_cbd2};
pub use crate::sample::dg::{DG_SEED_WORDS, d_gaussian, d_gaussian_poly, load64_le};
pub use crate::sample::hwt::{
    HWT_RAND_WORDS, HWT_SEED_BYTES, HWT_STREAM_BYTES, hwt, hwt_from_stream, load16_le,
    rej_sample_mod,
};

/// Deterministic key generation from `d` (implicit rejection value) and the PKE seed.
///
/// Spec: Figure 8 (KeyGen). C: `kem.c` `crypto_kem_keypair_internal`.
#[must_use]
pub fn keypair_internal<P: ParameterSet>(
    d: &[u8; 32],
    seed: &[u8; 32],
) -> (DecapsulationKey<P>, EncapsulationKey<P>) {
    let dk = DecapsulationKey::<P>::from_d_seed(d, seed);
    let ek = dk.encapsulation_key().clone();
    (dk, ek)
}

/// Key generation with a fallible RNG: `d`, then the seed, in two calls.
///
/// C: `kem.c` `crypto_kem_keypair` (returns -1 on RNG failure).
///
/// # Errors
/// The error of `rng`.
pub fn try_keypair_with_rng<P: ParameterSet, R: TryCryptoRng + ?Sized>(
    rng: &mut R,
) -> Result<(DecapsulationKey<P>, EncapsulationKey<P>), <R as TryRng>::Error> {
    let dk = <DecapsulationKey<P> as crate::Generate>::try_generate_from_rng(rng)?;
    let ek = dk.encapsulation_key().clone();
    Ok((dk, ek))
}

/// Encapsulation with a fallible RNG: `mu` in one call.
///
/// C: `kem.c` `crypto_kem_enc` (returns -1 on RNG failure).
///
/// # Errors
/// The error of `rng`.
pub fn try_encapsulate_with_rng<P: ParameterSet, R: TryCryptoRng + ?Sized>(
    ek: &EncapsulationKey<P>,
    rng: &mut R,
) -> Result<CtAndKey<P>, <R as TryRng>::Error> {
    ek.try_encapsulate_with_rng(rng)
}
