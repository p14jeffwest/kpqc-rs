//! SHAKE128 (128-bit sets) and SHAKE256 (the others) with the domain prefixes of AIMer
//! (C: `hash.c`). `fips202.c` is replaced by the `shake` crate, whose states are zeroized on
//! drop (`zeroize` feature).

use crate::gf::{Gf, from_bytes, to_bytes};
use shake::{
    ExtendableOutput, Shake128, Shake128Reader, Shake256, Shake256Reader, Update, XofReader,
};
use zeroize::Zeroize;

/// Bytes of the longest field element.
const MAX_BYTES: usize = 32;

/// Prefix of `H1`, which gives `h1`.
pub(crate) const H1: u8 = 1;
/// Prefix of `H2`, which gives `h2`.
pub(crate) const H2: u8 = 2;
/// Prefix of `H3`, which gives the salt and the root seeds.
pub(crate) const H3: u8 = 3;
/// Prefix of `H4`, the seed tree.
pub(crate) const H4: u8 = 4;
/// Prefix of `H5`, commitment and tape.
pub(crate) const H5: u8 = 5;

/// Absorbing state for elements of `W` words. C: `hash_instance`.
pub(crate) enum Hash<const W: usize> {
    S128(Shake128),
    S256(Shake256),
}

/// Squeezing state. C: `hash_instance` after `hash_final`.
#[derive(Clone)]
pub(crate) enum Reader<const W: usize> {
    S128(Shake128Reader),
    S256(Shake256Reader),
}

impl<const W: usize> Hash<W> {
    /// Without a prefix. C: `hash_init`.
    #[inline]
    pub(crate) fn new() -> Self {
        if W == 2 {
            Self::S128(Shake128::default())
        } else {
            Self::S256(Shake256::default())
        }
    }

    /// C: `hash_init_prefix`.
    #[inline]
    pub(crate) fn with_prefix(prefix: u8) -> Self {
        let mut h = Self::new();
        h.update(&[prefix]);
        h
    }

    /// C: `hash_update`.
    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::S128(h) => h.update(data),
            Self::S256(h) => h.update(data),
        }
    }

    /// Absorbs a public element.
    #[inline]
    pub(crate) fn update_gf(&mut self, a: &Gf<W>) {
        let mut buf = [0; MAX_BYTES];
        to_bytes(&mut buf[..8 * W], a);
        self.update(&buf[..8 * W]);
    }

    /// C: `hash_final`.
    #[inline]
    pub(crate) fn finalize(self) -> Reader<W> {
        match self {
            Self::S128(h) => Reader::S128(h.finalize_xof()),
            Self::S256(h) => Reader::S256(h.finalize_xof()),
        }
    }
}

impl<const W: usize> Reader<W> {
    /// C: `hash_squeeze`.
    #[inline]
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            Self::S128(r) => r.read(out),
            Self::S256(r) => r.read(out),
        }
    }

    /// Squeezes one public element.
    #[inline]
    pub(crate) fn read_gf(&mut self) -> Gf<W> {
        let mut buf = [0; MAX_BYTES];
        self.read(&mut buf[..8 * W]);
        from_bytes(&buf[..8 * W])
    }

    /// Squeezes one secret element.
    #[inline]
    pub(crate) fn read_secret(&mut self, out: &mut Gf<W>) {
        let mut buf = [0; MAX_BYTES];
        self.read(&mut buf[..8 * W]);
        *out = from_bytes(&buf[..8 * W]);
        buf.zeroize();
    }
}

/// `prefix || salt || rep || index || seed`, the input of `H4` and `H5`. The buffer with the
/// seed is wiped.
#[inline]
pub(crate) fn seed_hash<const W: usize>(
    prefix: u8,
    salt: &Gf<W>,
    rep: usize,
    index: usize,
    seed: &Gf<W>,
) -> Reader<W> {
    let mut buf = [0; 3 + 2 * MAX_BYTES];
    let input = &mut buf[..3 + 16 * W];
    input[0] = prefix;
    to_bytes(&mut input[1..=8 * W], salt);
    input[1 + 8 * W] = rep as u8;
    input[2 + 8 * W] = index as u8;
    to_bytes(&mut input[3 + 8 * W..], seed);
    let mut h = Hash::new();
    h.update(input);
    buf.zeroize();
    h.finalize()
}

/// `mu = H0(iv || ct || |ctx| || ctx || msg)`, `16 W` bytes. The message comes in parts.
/// C: `sign.c` `run_phase_1`, `crypto_sign_verify_internal`.
///
/// The caller has checked that `ctx` is at most 255 bytes long.
pub(crate) fn mu<const W: usize>(out: &mut [u8], prefix: u8, vk: &[u8], ctx: &[u8], msg: &[&[u8]]) {
    let mut h = Hash::<W>::with_prefix(prefix);
    h.update(vk);
    h.update(&[ctx.len() as u8]);
    h.update(ctx);
    for part in msg {
        h.update(part);
    }
    h.finalize().read(out);
}

/// Salt and root seeds, `H3(pt || mu || rnd)`. C: `sign.c` `run_phase_1`.
///
/// The specification writes `mu || pt || rnd`. The code and the KAT have `pt` first
/// (AIMER-COMMENT-001).
pub(crate) fn salt_and_roots<const W: usize>(
    roots: &mut [Gf<W>],
    pt: &[u8],
    mu: &[u8],
    rnd: &[u8],
) -> Gf<W> {
    let mut h = Hash::with_prefix(H3);
    h.update(pt);
    h.update(mu);
    h.update(rnd);
    let mut r = h.finalize();
    let salt = r.read_gf();
    for root in roots {
        r.read_secret(root);
    }
    salt
}

/// Stream of the challenges `epsilon`, `ExpandH1(h1)`. The repetitions read on from one stream.
/// C: `sign.c` `run_phase_2_and_3` (`ctx_e`).
pub(crate) fn expand_h1<const W: usize>(h1: &[u8]) -> Reader<W> {
    let mut h = Hash::new();
    h.update(h1);
    h.finalize()
}

/// The parties that stay hidden, `ExpandH2(h2)`. C: `sign.c`, phase 4 (`indices`).
pub(crate) fn expand_h2<const W: usize, const T: usize, const N: usize>(h2: &[u8]) -> [u8; T] {
    let mut h = Hash::<W>::new();
    h.update(h2);
    let mut indices = [0; T];
    h.finalize().read(&mut indices);
    // N is 16 or 256
    indices.map(|i| i & (N - 1) as u8)
}
