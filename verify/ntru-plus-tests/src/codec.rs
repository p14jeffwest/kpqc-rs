//! Canonical byte form of inputs and outputs.
//!
//! - Polynomial: n coefficients, each i16 little endian (2n bytes). Same values as the C `poly`.
//! - Block (basemul/baseinv): d coefficients, i16 LE.
//! - i32/u32: little endian. Byte strings: as is. Return values (int): one byte, 0 or 1.
//! - Variable-length bytes: u16 length LE + bytes.

pub type Poly = Vec<i16>;

#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn new() -> W {
        W(Vec::new())
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn u8(&mut self, x: u8) -> &mut Self {
        self.0.push(x);
        self
    }
    pub fn u16(&mut self, x: u16) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn i16(&mut self, x: i16) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn i32(&mut self, x: i32) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn u32(&mut self, x: u32) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn i16s(&mut self, p: &[i16]) -> &mut Self {
        for v in p {
            self.i16(*v);
        }
        self
    }
    pub fn done(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// Reads an input. `None` means a format error (runner bug).
pub struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> {
        R { b }
    }
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len() < n {
            return None;
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Some(a)
    }
    pub fn arr<const L: usize>(&mut self) -> Option<[u8; L]> {
        self.bytes(L).map(|s| s.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|s| s[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    pub fn i16(&mut self) -> Option<i16> {
        self.bytes(2).map(|s| i16::from_le_bytes([s[0], s[1]]))
    }
    pub fn i32(&mut self) -> Option<i32> {
        self.bytes(4).map(|s| i32::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.bytes(4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn i16s(&mut self, n: usize) -> Option<Vec<i16>> {
        (0..n).map(|_| self.i16()).collect()
    }
    /// u16 length + bytes
    pub fn var(&mut self) -> Option<&'a [u8]> {
        let l = self.u16()? as usize;
        self.bytes(l)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
}

/// Output "ret || payload if ret == 0" (C failure paths compare the return value only;
/// 3-test-design.md section 2).
pub fn ret_then(ret: i32, payload: impl FnOnce(&mut W)) -> Vec<u8> {
    let mut w = W::new();
    w.u8(if ret == 0 { 0 } else { 1 });
    if ret == 0 {
        payload(&mut w);
    }
    w.done()
}
