//! SHAKE128 and SHAKE256: seeded streams, `mu` and the hyperball seed
//! (C: `symmetric-shake.c`, `sign.c`). `fips202.c` is replaced by the `shake` crate, whose
//! states are zeroized on drop (`zeroize` feature).

use crate::params::{CRH_BYTES, SEED_BYTES};
use shake::{
    ExtendableOutput, Shake128, Shake128Reader, Shake256, Shake256Reader, Update, XofReader,
};

/// SHAKE128 block. C: `STREAM128_BLOCKBYTES`.
pub(crate) const RATE128: usize = 168;
/// SHAKE256 block. C: `STREAM256_BLOCKBYTES`, `XOF256_BLOCKBYTES`.
pub(crate) const RATE256: usize = 136;

/// SHAKE256 over the concatenation of `parts`, as a reader. C: `xof256_absorb_*`.
pub(crate) fn xof256(parts: &[&[u8]]) -> Shake256Reader {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof()
}

/// SHAKE256 over the concatenation of `parts`.
pub(crate) fn shake256(out: &mut [u8], parts: &[&[u8]]) {
    xof256(parts).read(out);
}

/// SHAKE128 over the concatenation of `parts`.
pub(crate) fn shake128(out: &mut [u8], parts: &[&[u8]]) {
    let mut h = Shake128::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// Stream `SHAKE128(seed || nonce)`, nonce in little endian. C: `shake128_stream_init`.
pub(crate) fn stream128(seed: &[u8; SEED_BYTES], nonce: u16) -> Shake128Reader {
    let mut h = Shake128::default();
    h.update(seed);
    h.update(&nonce.to_le_bytes());
    h.finalize_xof()
}

/// Stream `SHAKE256(seed || nonce)`, nonce in little endian. C: `shake256_stream_init`.
pub(crate) fn stream256(seed: &[u8; CRH_BYTES], nonce: u16) -> Shake256Reader {
    xof256(&[seed, &nonce.to_le_bytes()])
}

/// `mu = SHAKE256(vk || |ctx| || ctx || msg)`, 64 bytes. The message comes in parts.
/// C: `sign.c` `crypto_sign_signature_internal`, `crypto_sign_verify_internal`.
///
/// The caller has checked that `ctx` is at most 255 bytes long.
pub(crate) fn mu(vk: &[u8], ctx: &[u8], msg: &[&[u8]]) -> [u8; CRH_BYTES] {
    let mut h = Shake256::default();
    h.update(vk);
    h.update(&[ctx.len() as u8]);
    h.update(ctx);
    for part in msg {
        h.update(part);
    }
    let mut out = [0u8; CRH_BYTES];
    h.finalize_xof().read(&mut out);
    out
}

/// Seed of the hyperball sampler, `SHAKE256(key || rnd || mu)`, 64 bytes.
/// C: `sign.c` `crypto_sign_signature_internal` (`seedbuf`).
pub(crate) fn seed_ybb(
    out: &mut [u8; CRH_BYTES],
    key: &[u8; SEED_BYTES],
    rnd: &[u8; SEED_BYTES],
    mu: &[u8; CRH_BYTES],
) {
    shake256(out, &[key, rnd, mu]);
}
