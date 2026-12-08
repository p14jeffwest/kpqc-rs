//! 입력·출력 바이트의 정규 형식.
//!
//! - 다항식: 계수 256개, 각 계수 i16 리틀 엔디언 (512 B). C `poly`와 같은 값이다 (mod 2¹⁶).
//! - 다항식 벡터: 다항식 k개를 이어 붙임. 행렬: k·k개, 행 우선 (C `polyvec A[K]`의 `A[i].vec[j]`).
//! - u16/u32/u64 배열: 리틀 엔디언. 바이트열: 그대로. 반환값(int)은 i8 1바이트 (0 또는 -1).

use crate::N;

pub type Poly = [i16; N];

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
    pub fn i8(&mut self, x: i8) -> &mut Self {
        self.0.push(x as u8);
        self
    }
    pub fn u16(&mut self, x: u16) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn u32(&mut self, x: u32) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn u16s(&mut self, x: &[u16]) -> &mut Self {
        for v in x {
            self.u16(*v);
        }
        self
    }
    pub fn u64s(&mut self, x: &[u64]) -> &mut Self {
        for v in x {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }
    pub fn poly(&mut self, p: &Poly) -> &mut Self {
        for v in p {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }
    pub fn polys(&mut self, v: &[Poly]) -> &mut Self {
        for p in v {
            self.poly(p);
        }
        self
    }
    pub fn done(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// 입력을 읽는다. 길이가 모자라면 `None`(형식 오류)이다.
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
    pub fn i8(&mut self) -> Option<i8> {
        self.u8().map(|x| x as i8)
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    pub fn u16s(&mut self, n: usize) -> Option<Vec<u16>> {
        (0..n).map(|_| self.u16()).collect()
    }
    pub fn poly(&mut self) -> Option<Poly> {
        let s = self.bytes(2 * N)?;
        let mut p = [0i16; N];
        for (i, c) in s.chunks_exact(2).enumerate() {
            p[i] = i16::from_le_bytes([c[0], c[1]]);
        }
        Some(p)
    }
    pub fn polys(&mut self, n: usize) -> Option<Vec<Poly>> {
        (0..n).map(|_| self.poly()).collect()
    }
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
}
