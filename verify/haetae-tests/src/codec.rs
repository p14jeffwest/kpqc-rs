//! Canonical byte form of inputs and outputs. Everything is little endian without padding.
//!
//! - Polynomial: 256 coefficients, i32 (1024 bytes). Vectors: the polynomials in order.
//! - 96-bit fixed point value (C `fp96_76`): two u64 words, each below 2^48, low word first.
//! - Byte strings of fixed length: as is. Variable length: u32 length, then the bytes.
//! - Return value (int): one byte, 0 = success, 1 = failure. After a failure no output follows.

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
    pub fn u16(self, x: u16) -> Self {
        self.bytes(&x.to_le_bytes())
    }
    pub fn u32(self, x: u32) -> Self {
        self.bytes(&x.to_le_bytes())
    }
    pub fn u64(self, x: u64) -> Self {
        self.bytes(&x.to_le_bytes())
    }
    pub fn i32s(mut self, p: &[i32]) -> Self {
        for v in p {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }
    pub fn done(self) -> Vec<u8> {
        self.0
    }
}

pub fn i32s(b: &[u8]) -> Vec<i32> {
    b.chunks_exact(4).map(|c| i32::from_le_bytes(c.try_into().unwrap())).collect()
}
pub fn i64s(b: &[u8]) -> Vec<i64> {
    b.chunks_exact(8).map(|c| i64::from_le_bytes(c.try_into().unwrap())).collect()
}

/// Bit field at `bit` (least significant bit first, as all HAETAE key packings)
pub fn get_bits(b: &[u8], bit: usize, n: usize) -> u32 {
    (0..n).map(|i| (((b[(bit + i) / 8] >> ((bit + i) % 8)) & 1) as u32) << i).sum()
}
pub fn set_bits(b: &mut [u8], bit: usize, n: usize, v: u32) {
    for i in 0..n {
        let (j, s) = ((bit + i) / 8, (bit + i) % 8);
        b[j] = (b[j] & !(1 << s)) | ((((v >> i) & 1) as u8) << s);
    }
}
