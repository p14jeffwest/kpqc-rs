//! Canonical byte form of inputs and outputs. Everything is little endian without padding.
//!
//! - Field element: λ/8 bytes, the `gf_to_bytes` form (coefficient i is bit i mod 8 of byte i/8,
//!   AIMER-COMMENT-004). Its 64-bit words in little endian give the same bytes.
//! - Matrix: n rows, each a field element; row i is M[i], and v·M = XOR of the rows M[i] for the
//!   bits i of v (2-conversion-design.md 4.1). Not transposed unless the function says so.
//! - Tape: pt share, y shares (ℓ), a shares (ℓ+1), c share, as the hash squeezes them.
//! - Fixed-length byte strings: as is. Variable length: u32 length, then the bytes.
//! - Small integers (repetition, party, index, S-box number): one byte.
//! - Return value: one byte, 0 = success, 1 = failure. After a failure no output follows.

#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn new() -> W {
        W(Vec::new())
    }
    pub fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn var(self, b: &[u8]) -> Self {
        self.u32(b.len() as u32).bytes(b)
    }
    pub fn u8(self, x: u8) -> Self {
        self.bytes(&[x])
    }
    pub fn u32(self, x: u32) -> Self {
        self.bytes(&x.to_le_bytes())
    }
    pub fn u64(self, x: u64) -> Self {
        self.bytes(&x.to_le_bytes())
    }
    /// message in parts: u32 number of parts, then each part as a variable-length string
    pub fn parts(self, parts: &[&[u8]]) -> Self {
        parts.iter().fold(self.u32(parts.len() as u32), |w, p| w.var(p))
    }
    pub fn done(self) -> Vec<u8> {
        self.0
    }
}

pub fn u64s(b: &[u8]) -> Vec<u64> {
    b.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect()
}
