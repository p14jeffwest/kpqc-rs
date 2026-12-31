#![no_std]
#![forbid(unsafe_code)]
#![doc = "Pure Rust implementation of SMAUG-T, the KpqC post-quantum key encapsulation mechanism."]
#![doc = ""]
#![doc = "Reference: SMAUG-T specification 2026-12-04 and C reference implementation v1.2.1."]
#![doc = "Outputs are byte-for-byte equal to the C reference (official KAT)."]
#![doc = ""]
#![doc = "Four parameter sets: [`SmaugT1`], [`SmaugT3`], [`SmaugT5`], [`SmaugTiMER`]. The API"]
#![doc = "follows the RustCrypto [`kem`](::kem) 0.3 traits."]
#![doc = ""]
#![doc = "Secrets are zeroized with `zeroize`. Copies kept in registers or on the stack by"]
#![doc = "the compiler cannot be cleared."]

// Internal functions used only through `hazmat` are dead without it.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

mod ct;
mod d2;
mod hash;
mod kem;
mod mul;
mod pack;
mod params;
mod pke;
mod poly;
mod sample;

#[cfg(feature = "hazmat")]
pub mod hazmat;

pub use crate::kem::{CtAndKey, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey};
pub use crate::params::{
    ParameterSet, RSampler, SeedSize, SharedKeySize, SmaugT1, SmaugT3, SmaugT5, SmaugTiMER,
};
pub use ::kem::{Decapsulate, Encapsulate, FromSeed, Generate, InvalidKey, Kem, KeyExport, KeyInit, TryKeyInit};

/// Ciphertext of parameter set `P`.
pub type Ciphertext<P> = hybrid_array::Array<u8, <P as ParameterSet>::CiphertextSize>;
/// Shared key (32 bytes).
pub type SharedKey = hybrid_array::Array<u8, SharedKeySize>;

macro_rules! impl_kem {
    ($($p:ty),*) => {$(
        impl ::kem::Kem for $p {
            type DecapsulationKey = DecapsulationKey<$p>;
            type EncapsulationKey = EncapsulationKey<$p>;
            type SharedKeySize = SharedKeySize;
            type CiphertextSize = <$p as ParameterSet>::CiphertextSize;
        }
    )*};
}
impl_kem!(SmaugT1, SmaugT3, SmaugT5, SmaugTiMER);
