//! Byte-wise rANS coder (spec 261204 Section 5.4; C: `rans_byte.h`, after Fabian Giesen's
//! public domain `ryg_rans`). Only public signature values pass through it.
//!
//! The C symbol tables follow from the symbol frequencies alone, so they are computed at
//! compile time.

/// Precision of the frequencies: they sum to `2^10`. C: `SCALE_BITS`.
const SCALE_BITS: u32 = 10;
const SCALE: usize = 1 << SCALE_BITS;
/// Lower bound of the normalization interval. C: `RANS_BYTE_L`.
const LOW: u32 = 1 << 23;
/// Largest alphabet (`h` in mode 5).
const MAX_SYMBOLS: usize = 33;

/// C: `RansEncSymbol`.
#[derive(Clone, Copy, Debug)]
struct EncSymbol {
    x_max: u32,
    rcp_freq: u32,
    bias: u32,
    cmpl_freq: u32,
    rcp_shift: u32,
}

impl EncSymbol {
    /// C: `RansEncSymbolInit`.
    const fn new(start: u32, freq: u32) -> Self {
        let x_max = ((LOW >> SCALE_BITS) << 8) * freq;
        let cmpl_freq = (1 << SCALE_BITS) - freq;
        if freq < 2 {
            let bias = start + (1 << SCALE_BITS) - 1;
            return Self {
                x_max,
                rcp_freq: u32::MAX,
                bias,
                cmpl_freq,
                rcp_shift: 0,
            };
        }
        let mut shift = 0;
        while freq > (1 << shift) {
            shift += 1;
        }
        let rcp_freq = (1u64 << (shift + 31)).div_ceil(freq as u64) as u32;
        Self {
            x_max,
            rcp_freq,
            bias: start,
            cmpl_freq,
            rcp_shift: shift - 1,
        }
    }
}

/// Tables of one code. C: `esyms_*`, `dsyms_*`, `symbol_*`.
#[derive(Debug)]
pub struct RansTable {
    enc: [EncSymbol; MAX_SYMBOLS],
    /// `(start, freq)`
    dec: [(u32, u32); MAX_SYMBOLS],
    symbol: [u8; SCALE],
    /// Alphabet size. C: `M_H`, `M_HB_Z1`.
    pub(crate) count: i32,
    /// C: `OFFSET_H`, `OFFSET_HB_Z1`.
    pub(crate) offset: i32,
}

impl RansTable {
    pub(crate) const fn new(freq: &[u16], offset: i32) -> Self {
        let mut t = Self {
            enc: [EncSymbol {
                x_max: 0,
                rcp_freq: 0,
                bias: 0,
                cmpl_freq: 0,
                rcp_shift: 0,
            }; MAX_SYMBOLS],
            dec: [(0, 0); MAX_SYMBOLS],
            symbol: [0; SCALE],
            count: freq.len() as i32,
            offset,
        };
        let mut start = 0;
        let mut s = 0;
        while s < freq.len() {
            let f = freq[s] as u32;
            t.enc[s] = EncSymbol::new(start, f);
            t.dec[s] = (start, f);
            let end = start + f;
            while start < end {
                t.symbol[start as usize] = s as u8;
                start += 1;
            }
            s += 1;
        }
        assert!(start as usize == SCALE);
        t
    }
}

/// Encoder that writes a buffer from its end to its start.
pub(crate) struct Encoder<'a> {
    x: u32,
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Encoder<'a> {
    /// C: `RansEncInit`.
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        let pos = buf.len();
        Self { x: LOW, buf, pos }
    }

    /// Encodes one symbol. `None` if fewer than 4 free bytes remain afterwards.
    /// C: `RansEncPutSymbol` and the check that follows it in `encoding.c`.
    pub(crate) fn put(&mut self, t: &RansTable, symbol: usize) -> Option<()> {
        let sym = &t.enc[symbol];
        while self.x >= sym.x_max {
            self.pos -= 1;
            self.buf[self.pos] = self.x as u8;
            self.x >>= 8;
        }
        let q = ((self.x as u64 * sym.rcp_freq as u64) >> 32) as u32 >> sym.rcp_shift;
        self.x = self
            .x
            .wrapping_add(sym.bias)
            .wrapping_add(q.wrapping_mul(sym.cmpl_freq));
        (self.pos >= 4).then_some(())
    }

    /// Writes the state, moves the code to the start of the buffer and returns its length.
    /// C: `RansEncFlush`.
    pub(crate) fn finish(mut self) -> usize {
        self.pos -= 4;
        self.buf[self.pos..self.pos + 4].copy_from_slice(&self.x.to_le_bytes());
        let len = self.buf.len() - self.pos;
        self.buf.copy_within(self.pos.., 0);
        len
    }
}

/// Decoder. Only the canonical code is accepted: initial state in the normalization
/// interval, final state equal to the initial state of the encoder, all input used.
pub(crate) struct Decoder<'a> {
    x: u32,
    input: &'a [u8],
}

impl<'a> Decoder<'a> {
    /// C: `RansDecInit` and the length check before it.
    pub(crate) fn new(input: &'a [u8]) -> Option<Self> {
        let (head, input) = input.split_first_chunk::<4>()?;
        let x = u32::from_le_bytes(*head);
        (LOW..LOW << 8).contains(&x).then_some(Self { x, input })
    }

    /// Decodes one symbol. C: `RansDecGet`, `RansDecAdvanceSymbol`.
    pub(crate) fn get(&mut self, t: &RansTable) -> i32 {
        let slot = self.x & (SCALE as u32 - 1);
        let s = t.symbol[slot as usize];
        let (start, freq) = t.dec[s as usize];
        self.x = freq * (self.x >> SCALE_BITS) + slot - start;
        while self.x < LOW {
            let Some((&b, rest)) = self.input.split_first() else {
                break;
            };
            self.x = (self.x << 8) | b as u32;
            self.input = rest;
        }
        s as i32
    }

    /// C: `RansDecVerify` and the length check after it.
    pub(crate) fn finish(self) -> Option<()> {
        (self.x == LOW && self.input.is_empty()).then_some(())
    }
}
