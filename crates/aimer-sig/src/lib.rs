#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
// Internal functions used only through `hazmat` are dead without it.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

#[cfg(test)]
extern crate std;

mod aim3;
mod gf;
mod hash;
mod keys;
mod matrix;
mod params;
mod sign;
mod tree;

#[cfg(feature = "hazmat")]
pub mod hazmat;

pub use crate::keys::{InvalidKey, Signature, SigningKey, VerifyingKey};
pub use crate::params::{
    Aimer128f, Aimer128s, Aimer192f, Aimer192s, Aimer256f, Aimer256s, ParameterSet,
};
/// The system RNG, for [`SigningKey::try_generate`] and randomized signing.
#[cfg(feature = "getrandom")]
pub use getrandom::SysRng;
pub use signature;
