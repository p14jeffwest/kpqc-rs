#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
// Internal functions used only through `hazmat` are dead without it.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

#[cfg(test)]
extern crate std;

mod ct;
mod hash;
mod kem;
mod ntt;
mod pack;
mod params;
mod poly;
mod reduce;
mod sotp;

#[cfg(feature = "hazmat")]
pub mod hazmat;

pub use crate::kem::{
    CtAndKey, DecapsulationError, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey,
    NotInvertible,
};
pub use crate::params::{
    NtruPlus768, NtruPlus864, NtruPlus1152, ParameterSet, SeedSize, SharedKeySize,
};
pub use ::kem::{
    Decapsulator, Encapsulate, FromSeed, Generate, InvalidKey, Kem, KeyExport, KeyInit,
    TryDecapsulate, TryKeyInit,
};

/// Ciphertext of parameter set `P` (`3n/2` bytes).
pub type Ciphertext<P> = hybrid_array::Array<u8, <P as ParameterSet>::PolyBytes>;
/// Shared key (32 bytes).
pub type SharedKey = hybrid_array::Array<u8, SharedKeySize>;

macro_rules! impl_kem {
    ($($p:ty),*) => {$(
        impl ::kem::Kem for $p {
            type DecapsulationKey = DecapsulationKey<$p>;
            type EncapsulationKey = EncapsulationKey<$p>;
            type SharedKeySize = SharedKeySize;
            type CiphertextSize = <$p as ParameterSet>::PolyBytes;
        }
    )*};
}
impl_kem!(NtruPlus768, NtruPlus864, NtruPlus1152);
