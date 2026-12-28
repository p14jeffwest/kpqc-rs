#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
// Internal functions used only through `hazmat` are dead without it.
#![cfg_attr(not(feature = "hazmat"), allow(dead_code))]

#[cfg(test)]
extern crate std;

mod ct;
mod decompose;
mod encoding;
mod fixpoint;
mod hash;
mod hyperball;
mod keyrej;
mod keys;
mod ntt;
mod pack;
mod params;
mod poly;
mod rans;
mod reduce;
mod sampler;
mod sign;

#[cfg(feature = "hazmat")]
pub mod hazmat;

pub use crate::keys::{ExpandedSigningKey, InvalidKey, Signature, SigningKey, VerifyingKey};
pub use crate::params::{Haetae2, Haetae3, Haetae5, ParameterSet};
/// The system RNG, for [`SigningKey::try_generate`] and randomized signing.
#[cfg(feature = "getrandom")]
pub use getrandom::SysRng;
pub use signature;
