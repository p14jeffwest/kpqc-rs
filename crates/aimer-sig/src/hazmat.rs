//! Deterministic and internal functions, for known-answer and function-level tests.
//!
//! **No semver guarantees.** Misuse (unchecked keys, repeated or biased randomness, seeds of
//! hidden parties) breaks security. The names are those of `docs/aimer/2-conversion-design.md`
//! section 7, which maps them to the C functions.
//!
//! The types of a parameter set are plain arrays, see [`Internals`]. All functions give the same
//! result as C. A `rep`, `party` or `index` out of range gives an unspecified result or a panic.

use crate::aim3::{self, Linear};
use crate::gf;
use crate::hash;
use crate::keys::MAX_CONTEXT;
use crate::matrix;
use crate::params::{ParameterSet, for_each_parameter_set};
use crate::sign::{self, Signer};
use crate::tree::{self, Source};
use core::fmt::Debug;
use hybrid_array::Array;
use signature::Error;
use zeroize::Zeroizing;

/// The array types of a parameter set, with `W = SECURITY_BITS / 64` words, `l` input S-boxes,
/// `tau` repetitions and `N` parties. Its functions are those of this module without the
/// parameter; use the module.
pub trait Internals: Sized {
    /// Field element `[u64; W]`, least significant word first.
    type Gf: Copy + Debug + Eq + AsRef<[u64]> + AsMut<[u64]> + Send + Sync + 'static;
    /// `[Gf; l]`.
    type GfL: Copy + Debug + Eq + AsRef<[Self::Gf]> + AsMut<[Self::Gf]> + Send + Sync + 'static;
    /// `[Gf; l + 1]`.
    type GfL1: Copy + Debug + Eq + AsRef<[Self::Gf]> + AsMut<[Self::Gf]> + Send + Sync + 'static;
    /// Matrix `[Gf; SECURITY_BITS]`, one row per element, **not** transposed.
    type Matrix: Copy + Debug + Eq + AsRef<[Self::Gf]> + AsMut<[Self::Gf]> + Send + Sync + 'static;
    /// `[Matrix; 2 l]`.
    type Matrices: Copy + Debug + Eq + AsRef<[Self::Matrix]> + Send + Sync + 'static;
    /// `[u8; SECURITY_BITS / 8]`.
    type Block: Copy + Debug + Eq + AsRef<[u8]> + AsMut<[u8]> + Send + Sync + 'static;
    /// `[u8; SECURITY_BITS / 4]`.
    type Hash: Copy + Debug + Eq + AsRef<[u8]> + AsMut<[u8]> + Send + Sync + 'static;
    /// `[u8; tau]`.
    type Indices: Copy + Debug + Eq + AsRef<[u8]> + AsMut<[u8]> + Send + Sync + 'static;
    /// Root seeds `[Block; tau]`.
    type SigSeeds: Copy
        + Debug
        + Eq
        + AsRef<[Self::Block]>
        + AsMut<[Self::Block]>
        + Send
        + Sync
        + 'static;
    /// Seeds of the parties `[Block; N]`.
    type Leaves: Copy
        + Debug
        + Eq
        + AsRef<[Self::Block]>
        + AsMut<[Self::Block]>
        + Send
        + Sync
        + 'static;
    /// Sibling seeds from the leaf up, `[Block; log2 N]`.
    type Path: Copy
        + Debug
        + Eq
        + AsRef<[Self::Block]>
        + AsMut<[Self::Block]>
        + Send
        + Sync
        + 'static;
    /// Corrections of one repetition, `[Block; l + 2]`: `pt`, `y`, `c`, as in the signature.
    type Delta: Copy
        + Debug
        + Eq
        + AsRef<[Self::Block]>
        + AsMut<[Self::Block]>
        + Send
        + Sync
        + 'static;
    /// `[Delta; tau]`.
    type Deltas: Copy
        + Debug
        + Eq
        + AsRef<[Self::Delta]>
        + AsMut<[Self::Delta]>
        + Send
        + Sync
        + 'static;

    #[doc(hidden)]
    const ZERO_HASH: Self::Hash;
    #[doc(hidden)]
    fn h3(pt: &Self::Block, mu: &Self::Hash, rnd: &Self::Block) -> (Self::Block, Self::SigSeeds);
    #[doc(hidden)]
    fn expand_h1(h1: &Self::Hash, rep: usize) -> Self::GfL1;
    #[doc(hidden)]
    fn expand_h2(h2: &Self::Hash) -> Self::Indices;
    #[doc(hidden)]
    fn commit_and_expand_tape(
        salt: &Self::Block,
        rep: usize,
        party: usize,
        seed: &Self::Block,
    ) -> (Self::Hash, Tape<Self>);
    #[doc(hidden)]
    fn gf_mul(a: &Self::Gf, b: &Self::Gf) -> Self::Gf;
    #[doc(hidden)]
    fn gf_sqr(a: &Self::Gf) -> Self::Gf;
    #[doc(hidden)]
    fn gf_inv(a: &Self::Gf) -> Self::Gf;
    #[doc(hidden)]
    fn gf_from_bytes(bytes: &Self::Block) -> Self::Gf;
    #[doc(hidden)]
    fn gf_to_bytes(a: &Self::Gf) -> Self::Block;
    #[doc(hidden)]
    fn generate_linear(iv: &Self::Block) -> (Self::Matrices, Self::GfL1);
    #[doc(hidden)]
    fn mat_vec_mul(v: &Self::Gf, m: &Self::Matrix) -> Self::Gf;
    #[doc(hidden)]
    fn transpose(m: &Self::Matrix) -> Self::Matrix;
    #[doc(hidden)]
    fn sbox(x: &Self::Gf, j: usize) -> Self::Gf;
    #[doc(hidden)]
    fn sbox_values(sk: &[u8]) -> (Self::GfL1, Self::GfL1);
    #[doc(hidden)]
    fn mpc(
        iv: &Self::Block,
        ct: &Self::Block,
        tape: &Tape<Self>,
        party: usize,
    ) -> (Self::GfL1, Self::GfL1, Self::GfL1);
    #[doc(hidden)]
    fn expand_leaves(salt: &Self::Block, rep: usize, root: &Self::Block) -> Self::Leaves;
    #[doc(hidden)]
    fn open_path(
        salt: &Self::Block,
        rep: usize,
        root: &Self::Block,
        index: usize,
    ) -> (Self::Path, Self::Block);
    #[doc(hidden)]
    fn reconstruct_leaves(
        salt: &Self::Block,
        rep: usize,
        path: &Self::Path,
        index: usize,
    ) -> Self::Leaves;
    #[doc(hidden)]
    fn phase1(
        sk: &[u8],
        salt: &Self::Block,
        roots: &Self::SigSeeds,
        mu: &Self::Hash,
    ) -> (Self::Hash, Self::Deltas);
    #[doc(hidden)]
    fn phase2(
        sk: &[u8],
        salt: &Self::Block,
        roots: &Self::SigSeeds,
        deltas: &Self::Deltas,
        h1: &Self::Hash,
    ) -> Self::Hash;
}

/// Share of one party, in the order of the hash output. C: `tape_t`. **Not wiped on drop.**
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tape<P: Internals> {
    /// Share of `pt`.
    pub pt: P::Gf,
    /// Shares of the outputs of the input S-boxes.
    pub y: P::GfL,
    /// Shares of `a`.
    pub a: P::GfL1,
    /// Share of `c`.
    pub c: P::Gf,
}

/// Corrections of one repetition ([`Internals::Delta`]).
pub type Deltas<P> = <P as Internals>::Deltas;
/// Root seeds ([`Internals::SigSeeds`]).
pub type SigSeeds<P> = <P as Internals>::SigSeeds;

// ---- entry points

/// `ct` for `pt` and `iv`, or `None` if the input of an S-box is zero.
#[must_use]
pub fn keypair_internal<P: ParameterSet>(pt: &P::Block, iv: &P::Block) -> Option<P::Block> {
    let mut ct = *iv;
    P::evaluate(ct.as_mut(), pt.as_ref(), iv.as_ref()).then_some(ct)
}

/// Signs with the given randomness. `sk` is **not checked**.
///
/// # Errors
/// [`Error`] if `ctx` is longer than 255 bytes.
pub fn sign_internal<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    rnd: &P::Block,
    ctx: &[u8],
    msg: &[u8],
) -> Result<P::SigBytes, Error> {
    let mu = mu_of::<P>(&sk[P::BLOCK..], ctx, msg).ok_or_else(Error::new)?;
    Ok(sign_mu::<P>(sk, rnd, &mu))
}

/// Signs `mu` with the given randomness. `sk` is **not checked**.
#[must_use]
pub fn sign_mu<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    rnd: &P::Block,
    mu: &P::Hash,
) -> P::SigBytes {
    let mut sig = P::ZERO_SIG;
    P::sign_mu(sig.as_mut(), sk, rnd.as_ref(), mu.as_ref());
    sig
}

/// Verifies a signature of any length.
///
/// # Errors
/// [`Error`] if the signature is not valid, has a wrong length, or `ctx` is longer than 255
/// bytes.
pub fn verify_internal<P: ParameterSet>(
    vk: &Array<u8, P::VkSize>,
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let mu = mu::<P>(vk, ctx, msg).ok_or_else(Error::new)?;
    P::verify_mu(vk, mu.as_ref(), sig)
}

// ---- hashes

/// `H0(vk || |ctx| || ctx || msg)`. `None` if `ctx` is longer than 255 bytes.
#[must_use]
pub fn mu<P: ParameterSet>(vk: &Array<u8, P::VkSize>, ctx: &[u8], msg: &[u8]) -> Option<P::Hash> {
    mu_of::<P>(vk, ctx, msg)
}

fn mu_of<P: ParameterSet>(vk: &[u8], ctx: &[u8], msg: &[u8]) -> Option<P::Hash> {
    let mut out = P::ZERO_HASH;
    (ctx.len() <= MAX_CONTEXT).then(|| {
        P::mu(out.as_mut(), vk, ctx, &[msg]);
        out
    })
}

/// Salt and root seeds, `H3(pt || mu || rnd)`.
#[must_use]
pub fn h3<P: ParameterSet>(pt: &P::Block, mu: &P::Hash, rnd: &P::Block) -> (P::Block, P::SigSeeds) {
    P::h3(pt, mu, rnd)
}

/// The challenges `epsilon` of repetition `rep`.
#[must_use]
pub fn expand_h1<P: ParameterSet>(h1: &P::Hash, rep: usize) -> P::GfL1 {
    <P as Internals>::expand_h1(h1, rep)
}

/// The hidden party of every repetition.
#[must_use]
pub fn expand_h2<P: ParameterSet>(h2: &P::Hash) -> P::Indices {
    <P as Internals>::expand_h2(h2)
}

/// Commitment and tape of one party, before the correction.
#[must_use]
pub fn commit_and_expand_tape<P: ParameterSet>(
    salt: &P::Block,
    rep: usize,
    party: usize,
    seed: &P::Block,
) -> (P::Hash, Tape<P>) {
    <P as Internals>::commit_and_expand_tape(salt, rep, party, seed)
}

// ---- field

/// `a b`.
#[must_use]
pub fn gf_mul<P: ParameterSet>(a: &P::Gf, b: &P::Gf) -> P::Gf {
    <P as Internals>::gf_mul(a, b)
}

/// `a^2`.
#[must_use]
pub fn gf_sqr<P: ParameterSet>(a: &P::Gf) -> P::Gf {
    <P as Internals>::gf_sqr(a)
}

/// The inverse of `a`, or 0 for 0.
#[must_use]
pub fn gf_inv<P: ParameterSet>(a: &P::Gf) -> P::Gf {
    <P as Internals>::gf_inv(a)
}

/// Element from bytes.
#[must_use]
pub fn gf_from_bytes<P: ParameterSet>(bytes: &P::Block) -> P::Gf {
    <P as Internals>::gf_from_bytes(bytes)
}

/// Element to bytes.
#[must_use]
pub fn gf_to_bytes<P: ParameterSet>(a: &P::Gf) -> P::Block {
    <P as Internals>::gf_to_bytes(a)
}

/// Carry-less product of two words, `(high, low)`.
#[must_use]
pub fn mul64(x: u64, y: u64) -> (u64, u64) {
    gf::mul64(x, y)
}

// ---- matrices

/// The matrices (input layer, output layer) and vectors made from `iv`. The result is large.
#[must_use]
pub fn generate_linear<P: ParameterSet>(iv: &P::Block) -> (P::Matrices, P::GfL1) {
    <P as Internals>::generate_linear(iv)
}

/// `v M`, the XOR of the rows `M[i]` with `v[i] = 1`.
#[must_use]
pub fn mat_vec_mul<P: ParameterSet>(v: &P::Gf, m: &P::Matrix) -> P::Gf {
    <P as Internals>::mat_vec_mul(v, m)
}

/// The transposed matrix.
#[must_use]
pub fn transpose<P: ParameterSet>(m: &P::Matrix) -> P::Matrix {
    <P as Internals>::transpose(m)
}

/// Bit `j` of the result is the parity of `s[j]`.
#[must_use]
pub fn parity64(s: &[u64; 64]) -> u64 {
    matrix::parity64(&mut { *s })
}

// ---- AIM3

/// S-box `j`: `x^(2^e_j - 1) + x^-1`, and 1 for `x` = 0.
#[must_use]
pub fn sbox<P: ParameterSet>(x: &P::Gf, j: usize) -> P::Gf {
    <P as Internals>::sbox(x, j)
}

/// Inputs and outputs of all S-boxes. `sk` is not checked.
#[must_use]
pub fn sbox_values<P: ParameterSet>(sk: &Array<u8, P::SkSize>) -> (P::GfL1, P::GfL1) {
    <P as Internals>::sbox_values(sk)
}

/// Shares `x`, `z` and `b` of one party. The tape of the last party has the correction added already, as in C.
#[must_use]
pub fn mpc<P: ParameterSet>(
    iv: &P::Block,
    ct: &P::Block,
    tape: &Tape<P>,
    party: usize,
) -> (P::GfL1, P::GfL1, P::GfL1) {
    <P as Internals>::mpc(iv, ct, tape, party)
}

// ---- seed trees

/// The seeds of all parties.
#[must_use]
pub fn expand_leaves<P: ParameterSet>(salt: &P::Block, rep: usize, root: &P::Block) -> P::Leaves {
    <P as Internals>::expand_leaves(salt, rep, root)
}

/// The sibling seeds that open all parties but `index` (from the leaf up), and the hidden seed of `index`.
#[must_use]
pub fn open_path<P: ParameterSet>(
    salt: &P::Block,
    rep: usize,
    root: &P::Block,
    index: usize,
) -> (P::Path, P::Block) {
    <P as Internals>::open_path(salt, rep, root, index)
}

/// The seeds of all parties but `index`, whose place is zero.
#[must_use]
pub fn reconstruct_leaves<P: ParameterSet>(
    salt: &P::Block,
    rep: usize,
    path: &P::Path,
    index: usize,
) -> P::Leaves {
    <P as Internals>::reconstruct_leaves(salt, rep, path, index)
}

// ---- phases of signing

/// `h1` and the corrections of every repetition, for a given salt and given root seeds.
#[must_use]
pub fn phase1<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    salt: &P::Block,
    roots: &P::SigSeeds,
    mu: &P::Hash,
) -> (P::Hash, P::Deltas) {
    <P as Internals>::phase1(sk, salt, roots, mu)
}

/// `h2` for a given `h1`. `deltas` must be the output of [`phase1`] for the same key, salt and root seeds: the function relies on shares that add up to the S-box inputs.
#[must_use]
pub fn phase2<P: ParameterSet>(
    sk: &Array<u8, P::SkSize>,
    salt: &P::Block,
    roots: &P::SigSeeds,
    deltas: &P::Deltas,
    h1: &P::Hash,
) -> P::Hash {
    <P as Internals>::phase2(sk, salt, roots, deltas, h1)
}

macro_rules! internals {
    (
        $(#[$doc:meta])* $name:ident, $str:literal,
        w: $w:literal, bits: $bits:literal, l: $l:literal, l1: $l1:literal, l2: $l2:literal,
        l_2: $l_2:literal, t: $t:literal, n: $n:literal, log_n: $log_n:literal,
        block: $block:literal, hash: $hash:literal, prefix: $prefix:literal,
        exponents: $e:expr,
        vk: $vk:literal $vkt:ty, sk: $sk:literal $skt:ty, sig: $sig:literal
    ) => {
        impl Internals for crate::params::$name {
            type Gf = [u64; $w];
            type GfL = [[u64; $w]; $l];
            type GfL1 = [[u64; $w]; $l1];
            type Matrix = [[u64; $w]; $bits];
            type Matrices = [[[u64; $w]; $bits]; $l2];
            type Block = [u8; $block];
            type Hash = [u8; $hash];
            type Indices = [u8; $t];
            type SigSeeds = [[u8; $block]; $t];
            type Leaves = [[u8; $block]; $n];
            type Path = [[u8; $block]; $log_n];
            type Delta = [[u8; $block]; $l_2];
            type Deltas = [[[u8; $block]; $l_2]; $t];
            const ZERO_HASH: [u8; $hash] = [0; $hash];

            fn h3(pt: &Self::Block, mu: &Self::Hash, rnd: &Self::Block) -> (Self::Block, Self::SigSeeds) {
                let mut roots = Zeroizing::new([[0; $w]; $t]);
                let salt = hash::salt_and_roots(&mut roots[..], pt, mu, rnd);
                let mut out = [0; $block];
                gf::to_bytes(&mut out, &salt);
                let seeds = roots.map(|r| {
                    let mut b = [0; $block];
                    gf::to_bytes(&mut b, &r);
                    b
                });
                (out, seeds)
            }
            fn expand_h1(h1: &Self::Hash, rep: usize) -> Self::GfL1 {
                let mut r = hash::expand_h1(h1);
                for _ in 0..rep * $l1 {
                    r.read_gf();
                }
                let mut epsilon = [[0; $w]; $l1];
                for e in &mut epsilon {
                    *e = r.read_gf();
                }
                epsilon
            }
            fn expand_h2(h2: &Self::Hash) -> Self::Indices {
                hash::expand_h2::<$w, $t, $n>(h2)
            }
            fn commit_and_expand_tape(salt: &Self::Block, rep: usize, party: usize, seed: &Self::Block) -> (Self::Hash, Tape<Self>) {
                let mut commitment = [0; $hash];
                let mut t = aim3::Tape::<$w, $l, $l1>::ZERO;
                let (salt, seed) = (gf::from_bytes(salt), gf::from_bytes(seed));
                t.expand(&mut commitment, &salt, rep, party, &seed);
                let tape = Tape { pt: t.pt, y: t.y, a: t.a, c: t.c };
                (commitment, tape)
            }
            fn gf_mul(a: &Self::Gf, b: &Self::Gf) -> Self::Gf {
                gf::mul(a, b)
            }
            fn gf_sqr(a: &Self::Gf) -> Self::Gf {
                gf::sqr(a)
            }
            fn gf_inv(a: &Self::Gf) -> Self::Gf {
                gf::inv(a)
            }
            fn gf_from_bytes(bytes: &Self::Block) -> Self::Gf {
                gf::from_bytes(bytes)
            }
            fn gf_to_bytes(a: &Self::Gf) -> Self::Block {
                let mut out = [0; $block];
                gf::to_bytes(&mut out, a);
                out
            }
            fn generate_linear(iv: &Self::Block) -> (Self::Matrices, Self::GfL1) {
                let mut lin = Linear::<$w, $bits, $l1, $l2>::ZERO;
                lin.generate(iv);
                for m in &mut lin.mt {
                    matrix::transpose(m);
                }
                (lin.mt, lin.b)
            }
            fn mat_vec_mul(v: &Self::Gf, m: &Self::Matrix) -> Self::Gf {
                let mut mt = *m;
                matrix::transpose(&mut mt);
                matrix::vec_mul(v, &mt)
            }
            fn transpose(m: &Self::Matrix) -> Self::Matrix {
                let mut mt = *m;
                matrix::transpose(&mut mt);
                mt
            }
            fn sbox(x: &Self::Gf, j: usize) -> Self::Gf {
                const E: [usize; $l1] = $e;
                aim3::sbox(x, E[j])
            }
            fn sbox_values(sk: &[u8]) -> (Self::GfL1, Self::GfL1) {
                let mut s = Signer::<$w, $bits, $l, $l1, $l2, $t, $n>::new(&$e);
                s.load(sk);
                (s.x, s.y)
            }
            fn mpc(iv: &Self::Block, ct: &Self::Block, tape: &Tape<Self>, party: usize) -> (Self::GfL1, Self::GfL1, Self::GfL1) {
                const E: [usize; $l1] = $e;
                let mut lin = Linear::<$w, $bits, $l1, $l2>::ZERO;
                lin.generate(iv);
                let t = aim3::Tape { pt: tape.pt, y: tape.y, a: tape.a, c: tape.c };
                let last = party == $n - 1;
                let mut x = [[0; $w]; $l1];
                let mut b = [[0; $w]; $l1];
                t.x_shares(&mut x, &lin, last);
                t.b_shares(&mut b, &gf::from_bytes(ct), last);
                let mut z = x;
                for (z, e) in z.iter_mut().zip(E) {
                    *z = aim3::z_share(z, e, last);
                }
                (x, z, b)
            }
            fn expand_leaves(salt: &Self::Block, rep: usize, root: &Self::Block) -> Self::Leaves {
                let root = gf::from_bytes(root);
                let mut out = [[0; $block]; $n];
                let salt = gf::from_bytes::<$w>(salt);
                tree::for_each_leaf($n, &salt, rep, Source::Root(&root), |party, seed| {
                    if let Some(seed) = seed {
                        gf::to_bytes(&mut out[party], seed);
                    }
                });
                out
            }
            fn open_path(salt: &Self::Block, rep: usize, root: &Self::Block, index: usize) -> (Self::Path, Self::Block) {
                let mut path = [[0; $block]; $log_n];
                let root = gf::from_bytes::<$w>(root);
                let salt = gf::from_bytes(salt);
                let seed =
                    tree::open_path(path.as_flattened_mut(), $n, &salt, rep, &root, index);
                let mut hidden = [0; $block];
                gf::to_bytes(&mut hidden, &seed);
                (path, hidden)
            }
            fn reconstruct_leaves(salt: &Self::Block, rep: usize, path: &Self::Path, index: usize) -> Self::Leaves {
                let source = Source::Path { siblings: path.as_flattened(), hidden: index };
                let mut out = [[0; $block]; $n];
                let salt = gf::from_bytes::<$w>(salt);
                tree::for_each_leaf($n, &salt, rep, source, |party, seed| {
                    if let Some(seed) = seed {
                        gf::to_bytes(&mut out[party], seed);
                    }
                });
                out
            }
            fn phase1(sk: &[u8], salt: &Self::Block, roots: &Self::SigSeeds, mu: &Self::Hash) -> (Self::Hash, Self::Deltas) {
                let mut s = Signer::<$w, $bits, $l, $l1, $l2, $t, $n>::new(&$e);
                s.load(sk);
                s.set_seeds(&gf::from_bytes(salt), &roots.map(|r| gf::from_bytes(&r)));
                let mut sig = [0; $sig];
                s.commit(&mut sig, mu);
                let mut deltas = [[[0; $block]; $l_2]; $t];
                for (rep, d) in deltas.iter_mut().enumerate() {
                    let at = sign::delta_range($w, $l, $n, rep);
                    d.as_flattened_mut().copy_from_slice(&sig[at]);
                }
                let mut h1 = [0; $hash];
                h1.copy_from_slice(&sig[$block..$block + $hash]);
                (h1, deltas)
            }
            fn phase2(sk: &[u8], salt: &Self::Block, roots: &Self::SigSeeds, deltas: &Self::Deltas, h1: &Self::Hash) -> Self::Hash {
                let mut s = Signer::<$w, $bits, $l, $l1, $l2, $t, $n>::new(&$e);
                s.load(sk);
                s.set_seeds(&gf::from_bytes(salt), &roots.map(|r| gf::from_bytes(&r)));
                let mut sig = [0; $sig];
                // only for the sums of the shares of `a`, which do not depend on `mu`
                s.commit(&mut sig, &[]);
                sig[$block..$block + $hash].copy_from_slice(h1);
                for (rep, d) in deltas.iter().enumerate() {
                    let at = sign::delta_range($w, $l, $n, rep);
                    sig[at].copy_from_slice(d.as_flattened());
                }
                s.check(&mut sig);
                let mut h2 = [0; $hash];
                h2.copy_from_slice(&sig[$block + $hash..$block + 2 * $hash]);
                h2
            }
        }
    };
}
for_each_parameter_set!(internals);
