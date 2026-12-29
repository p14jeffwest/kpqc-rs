//! Fixed-seed random numbers (input generation only, not for cryptography).
//!
//! - Generator: xoshiro256** (Blackman, Vigna 2018); the state is filled by SplitMix64.
//! - Seed: 64-bit FNV-1a hash of a label, e.g. `"T2/128f/gf_mul"`.
//!
//! Changing this file changes every input; `inputs-sha256` in the baseline shows it at once.

pub fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    pub fn from_label(label: &str) -> Rng {
        Rng::from_seed(fnv1a64(label))
    }
    pub fn from_seed(seed: u64) -> Rng {
        let mut x = seed;
        let mut sm = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Rng { s: [sm(), sm(), sm(), sm()] }
    }
    pub fn next_u64(&mut self) -> u64 {
        let r = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        r
    }
    pub fn u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }
    pub fn u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
    /// [0, n), n < 2^32 (the bias is negligible here)
    pub fn below(&mut self, n: u64) -> u64 {
        ((self.next_u64() >> 32) * n) >> 32
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u8()).collect()
    }
    pub fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.u8();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_values() {
        // the generator is unchanged (the baseline inputs depend on it)
        assert_eq!(fnv1a64(""), 0xcbf2_9ce4_8422_2325);
        let mut r = Rng::from_seed(0);
        assert_eq!(r.next_u64(), 0x99ec_5f36_cb75_f2b4);
    }
}
