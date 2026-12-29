//! Signing and verification (C: `sign.c`; specification v3.0 algorithms 11 and 12).
//!
//! C keeps the values of all parties of all repetitions. Here the signer computes them from the
//! root seeds twice, once for `h1` and once for `h2`, and a third time for the hidden parties
//! only (2-conversion-design section 3.1). The output is the same.
//!
//! Signature: `salt || h1 || h2`, then for each repetition the sibling seeds, the hidden
//! commitment, the corrections `delta` (`pt`, `y`, `c`) and the hidden share of `alpha`.

use crate::aim3::{Linear, Tape, sbox_values, z_share};
use crate::gf::{Gf, add_assign, from_bytes, mul_add, to_bytes};
use crate::hash::{H1, H2, Hash, Reader, expand_h1, expand_h2, salt_and_roots};
use crate::tree::{Source, for_each_leaf, open_path};
use signature::Error;
use zeroize::{Zeroize, Zeroizing};

/// Bytes of the longest commitment.
const MAX_COMMITMENT: usize = 64;

/// Bytes of `salt || h1 || h2`.
const fn head_len(w: usize) -> usize {
    5 * 8 * w
}

/// Bytes of one repetition in the signature. C: `sizeof(proof_t)`.
const fn proof_len(w: usize, l: usize, n: usize) -> usize {
    8 * w * (n.ilog2() as usize + 2 + (l + 2) + (l + 1))
}

/// Bytes of a signature. C: `CRYPTO_BYTES`.
pub(crate) const fn signature_len(w: usize, l: usize, t: usize, n: usize) -> usize {
    head_len(w) + t * proof_len(w, l, n)
}

/// Offsets of the parts of one repetition: hidden commitment, `delta`, hidden `alpha`. The
/// sibling seeds are at 0.
const fn offsets(w: usize, l: usize, n: usize) -> (usize, usize, usize) {
    let commitment = 8 * w * n.ilog2() as usize;
    let delta = commitment + 16 * w;
    (commitment, delta, delta + 8 * w * (l + 2))
}

/// Where the `delta` of one repetition is in the signature.
#[cfg(feature = "hazmat")]
pub(crate) fn delta_range(w: usize, l: usize, n: usize, rep: usize) -> core::ops::Range<usize> {
    let (_, delta, alpha) = offsets(w, l, n);
    let at = head_len(w) + rep * proof_len(w, l, n);
    at + delta..at + alpha
}

/// One repetition, for reading. C: `proof_t`.
struct Proof<'a> {
    siblings: &'a [u8],
    commitment: &'a [u8],
    delta: &'a [u8],
    alpha: &'a [u8],
}

impl<'a> Proof<'a> {
    fn new<const W: usize>(bytes: &'a [u8], l: usize, n: usize) -> Self {
        let (commitment, delta, alpha) = offsets(W, l, n);
        Self {
            siblings: &bytes[..commitment],
            commitment: &bytes[commitment..delta],
            delta: &bytes[delta..alpha],
            alpha: &bytes[alpha..],
        }
    }
}

/// The corrections of the last party, from the signature. They are public.
fn read_delta<const W: usize, const L: usize, const L1: usize>(bytes: &[u8]) -> Tape<W, L, L1> {
    let mut parts = bytes.chunks_exact(8 * W).map(from_bytes);
    let mut next = || parts.next().unwrap_or([0; W]);
    let mut delta = Tape::ZERO;
    delta.pt = next();
    for y in &mut delta.y {
        *y = next();
    }
    delta.c = next();
    delta
}

/// The challenges of one repetition.
fn next_epsilon<const W: usize, const L1: usize>(stream: &mut Reader<W>) -> [Gf<W>; L1] {
    let mut epsilon = [[0; W]; L1];
    for e in &mut epsilon {
        *e = stream.read_gf();
    }
    epsilon
}

/// Share of `alpha`: `a + x epsilon`. It is published for every party.
fn alpha_share<const W: usize, const L1: usize>(
    a: &[Gf<W>; L1],
    x: &[Gf<W>; L1],
    epsilon: &[Gf<W>; L1],
) -> [Gf<W>; L1] {
    let mut alpha = *a;
    for j in 0..L1 {
        mul_add(&mut alpha[j], &x[j], &epsilon[j]);
    }
    alpha
}

/// `v += sum of z epsilon`, the part of the share of `v` that does not need `alpha`.
fn add_z_part<const W: usize, const L1: usize>(
    v: &mut Gf<W>,
    x: &[Gf<W>; L1],
    epsilon: &[Gf<W>; L1],
    exponents: &[usize; L1],
    last: bool,
) {
    for j in 0..L1 {
        let z = Zeroizing::new(z_share(&x[j], exponents[j], last));
        mul_add(v, &z, &epsilon[j]);
    }
}

/// `v += sum of b alpha`.
fn add_b_part<const W: usize, const L1: usize>(
    v: &mut Gf<W>,
    b: &[Gf<W>; L1],
    alpha: &[Gf<W>; L1],
) {
    for j in 0..L1 {
        mul_add(v, &b[j], &alpha[j]);
    }
}

/// What the signer knows. Everything but `lin`, `ct` and `salt` is secret and wiped on drop.
pub(crate) struct Signer<
    const W: usize,
    const BITS: usize,
    const L: usize,
    const L1: usize,
    const L2: usize,
    const T: usize,
    const N: usize,
> {
    lin: Linear<W, BITS, L1, L2>,
    exponents: &'static [usize; L1],
    ct: Gf<W>,
    salt: Gf<W>,
    pt: Gf<W>,
    /// S-box inputs.
    pub(crate) x: [Gf<W>; L1],
    /// S-box outputs.
    pub(crate) y: [Gf<W>; L1],
    roots: [Gf<W>; T],
    /// For each repetition the sum of all shares of `a`.
    a: [[Gf<W>; L1]; T],
}

impl<
    const W: usize,
    const BITS: usize,
    const L: usize,
    const L1: usize,
    const L2: usize,
    const T: usize,
    const N: usize,
> Drop for Signer<W, BITS, L, L1, L2, T, N>
{
    fn drop(&mut self) {
        self.pt.zeroize();
        self.x.zeroize();
        self.y.zeroize();
        self.roots.zeroize();
        self.a.zeroize();
    }
}

impl<
    const W: usize,
    const BITS: usize,
    const L: usize,
    const L1: usize,
    const L2: usize,
    const T: usize,
    const N: usize,
> Signer<W, BITS, L, L1, L2, T, N>
{
    const PROOF: usize = proof_len(W, L, N);

    /// All zero. To be filled in place by [`Self::load`]; the value is large.
    pub(crate) const fn new(exponents: &'static [usize; L1]) -> Self {
        Self {
            lin: Linear::ZERO,
            exponents,
            ct: [0; W],
            salt: [0; W],
            pt: [0; W],
            x: [[0; W]; L1],
            y: [[0; W]; L1],
            roots: [[0; W]; T],
            a: [[[0; W]; L1]; T],
        }
    }

    /// Linear layer and S-box values from the signing key `pt || iv || ct`.
    pub(crate) fn load(&mut self, sk: &[u8]) {
        let (pt, vk) = sk.split_at(8 * W);
        let (iv, ct) = vk.split_at(8 * W);
        self.lin.generate(iv);
        self.pt = from_bytes(pt);
        self.ct = from_bytes(ct);
        sbox_values(
            &mut self.x,
            &mut self.y,
            &self.lin,
            &self.pt,
            &self.ct,
            self.exponents,
        );
    }

    /// Sets the salt and the root seeds.
    pub(crate) fn seed(&mut self, sk: &[u8], rnd: &[u8], mu: &[u8]) {
        self.salt = salt_and_roots(&mut self.roots, &sk[..8 * W], mu, rnd);
    }

    /// Sets a given salt and root seeds.
    pub(crate) fn set_seeds(&mut self, salt: &Gf<W>, roots: &[Gf<W>; T]) {
        self.salt = *salt;
        self.roots = *roots;
    }

    /// First pass: commitments, corrections and `h1`. Writes the salt, `h1` and the `delta` of
    /// every repetition. C: `run_phase_1`.
    #[inline(never)]
    pub(crate) fn commit(&mut self, sig: &mut [u8], mu: &[u8]) {
        let (head, proofs) = sig.split_at_mut(head_len(W));
        to_bytes(&mut head[..8 * W], &self.salt);
        let mut h1 = Hash::<W>::with_prefix(H1);
        h1.update(mu);
        h1.update(&head[..8 * W]);

        let (_, delta_at, alpha_at) = offsets(W, L, N);
        for (rep, proof) in proofs.chunks_exact_mut(Self::PROOF).enumerate() {
            let mut sum = Zeroizing::new(Tape::<W, L, L1>::ZERO);
            let mut tape = Zeroizing::new(Tape::ZERO);
            let root = Source::Root(&self.roots[rep]);
            for_each_leaf(N, &self.salt, rep, root, |party, seed| {
                let Some(seed) = seed else { return };
                let mut commitment = [0; MAX_COMMITMENT];
                let commitment = &mut commitment[..16 * W];
                tape.expand(commitment, &self.salt, rep, party, seed);
                h1.update(commitment);
                sum.add(&tape);
                tape.zeroize();
            });

            // delta = sum of the shares + the value to be shared, and c = sum of a_j y_j
            self.a[rep] = sum.a;
            let delta = &mut proof[delta_at..alpha_at];
            let mut parts = delta.chunks_exact_mut(8 * W);
            let mut put = |sum: &mut Gf<W>, value: &Gf<W>| {
                add_assign(sum, value);
                if let Some(out) = parts.next() {
                    to_bytes(out, sum);
                }
            };
            put(&mut sum.pt, &self.pt);
            for j in 0..L {
                put(&mut sum.y[j], &self.y[j]);
            }
            let mut c = Zeroizing::new([0; W]);
            for j in 0..L1 {
                mul_add(&mut c, &self.a[rep][j], &self.y[j]);
            }
            put(&mut sum.c, &c);
            h1.update(delta);
        }
        h1.finalize().read(&mut head[8 * W..24 * W]);
    }

    /// Second pass: the multiplication check of all parties and `h2`. Reads `h1` and the
    /// `delta` of every repetition, and writes `h2`. C: `run_phase_2_and_3`.
    ///
    /// The shares of `x` add up to the S-box input, so `alpha` is known before the shares are
    /// computed, and the shares of `b` need not be kept.
    #[inline(never)]
    pub(crate) fn check(&self, sig: &mut [u8]) {
        let (head, proofs) = sig.split_at_mut(head_len(W));
        let h1 = &head[8 * W..24 * W];
        let mut epsilons = expand_h1(h1);
        let mut h2 = Hash::<W>::with_prefix(H2);
        h2.update(h1);
        h2.update_gf(&self.salt);

        let mut v = Zeroizing::new([[0; W]; N]);
        let mut tape = Zeroizing::new(Tape::<W, L, L1>::ZERO);
        let mut x = Zeroizing::new([[0; W]; L1]);
        let mut b = Zeroizing::new([[0; W]; L1]);
        for (rep, proof) in proofs.chunks_exact(Self::PROOF).enumerate() {
            let delta = read_delta(Proof::new::<W>(proof, L, N).delta);
            let epsilon = next_epsilon(&mut epsilons);
            let alpha = alpha_share(&self.a[rep], &self.x, &epsilon);
            let root = Source::Root(&self.roots[rep]);
            for_each_leaf(N, &self.salt, rep, root, |party, seed| {
                let Some(seed) = seed else { return };
                let last = party == N - 1;
                let mut commitment = [0; MAX_COMMITMENT];
                tape.expand(&mut commitment[..16 * W], &self.salt, rep, party, seed);
                if last {
                    tape.add(&delta);
                }
                tape.x_shares(&mut x, &self.lin, last);
                for share in &alpha_share(&tape.a, &x, &epsilon) {
                    h2.update_gf(share);
                }
                tape.b_shares(&mut b, &self.ct, last);
                let v = &mut v[party];
                *v = tape.c;
                add_z_part(v, &x, &epsilon, self.exponents, last);
                add_b_part(v, &b, &alpha);
                tape.zeroize();
                x.zeroize();
                b.zeroize();
            });
            for v in v.iter() {
                h2.update_gf(v);
            }
        }
        h2.finalize().read(&mut head[24 * W..40 * W]);
    }

    /// Opens all parties but one in every repetition. Reads `h1`, `h2` and `delta`. C: phases 4
    /// and 5 of `crypto_sign_signature_internal`.
    ///
    /// The hidden parties come from `h2`, which is public here. The seed and the tape of a
    /// hidden party stay secret: only its commitment and its share of `alpha` are written.
    #[inline(never)]
    pub(crate) fn open(&self, sig: &mut [u8]) {
        let (head, proofs) = sig.split_at_mut(head_len(W));
        let mut epsilons = expand_h1(&head[8 * W..24 * W]);
        let hidden: [u8; T] = expand_h2::<W, T, N>(&head[24 * W..40 * W]);
        let (commitment_at, delta_at, alpha_at) = offsets(W, L, N);

        let mut tape = Zeroizing::new(Tape::<W, L, L1>::ZERO);
        let mut x = Zeroizing::new([[0; W]; L1]);
        for (rep, proof) in proofs.chunks_exact_mut(Self::PROOF).enumerate() {
            let party = usize::from(hidden[rep]);
            let last = party == N - 1;
            let epsilon = next_epsilon(&mut epsilons);
            let siblings = &mut proof[..commitment_at];
            let seed = open_path(siblings, N, &self.salt, rep, &self.roots[rep], party);
            let commitment = &mut proof[commitment_at..delta_at];
            tape.expand(commitment, &self.salt, rep, party, &seed);
            if last {
                tape.add(&read_delta(&proof[delta_at..alpha_at]));
            }
            tape.x_shares(&mut x, &self.lin, last);
            let alpha = alpha_share(&tape.a, &x, &epsilon);
            for (out, share) in proof[alpha_at..].chunks_exact_mut(8 * W).zip(&alpha) {
                to_bytes(out, share);
            }
        }
    }
}

/// Signs `mu` with the randomness `rnd`. The key is not checked.
/// C: `crypto_sign_signature_internal`.
#[inline(never)]
pub(crate) fn sign_mu<
    const W: usize,
    const BITS: usize,
    const L: usize,
    const L1: usize,
    const L2: usize,
    const T: usize,
    const N: usize,
>(
    sig: &mut [u8],
    sk: &[u8],
    rnd: &[u8],
    mu: &[u8],
    exponents: &'static [usize; L1],
) {
    let mut signer = Signer::<W, BITS, L, L1, L2, T, N>::new(exponents);
    signer.load(sk);
    signer.seed(sk, rnd, mu);
    signer.commit(sig, mu);
    signer.check(sig);
    signer.open(sig);
}

/// Verifies a signature of `mu`. All inputs are public. C: `crypto_sign_verify_internal`.
#[inline(never)]
pub(crate) fn verify_mu<
    const W: usize,
    const BITS: usize,
    const L: usize,
    const L1: usize,
    const L2: usize,
    const T: usize,
    const N: usize,
>(
    vk: &[u8],
    mu: &[u8],
    sig: &[u8],
    exponents: &[usize; L1],
) -> Result<(), Error> {
    if sig.len() != signature_len(W, L, T, N) {
        return Err(Error::new());
    }
    let (iv, ct) = vk.split_at(8 * W);
    let mut lin = Linear::<W, BITS, L1, L2>::ZERO;
    lin.generate(iv);
    let ct = from_bytes(ct);

    let (head, proofs) = sig.split_at(head_len(W));
    let (salt_bytes, h1) = (&head[..8 * W], &head[8 * W..24 * W]);
    let salt = from_bytes(salt_bytes);
    let mut epsilons = expand_h1(h1);
    let hidden: [u8; T] = expand_h2::<W, T, N>(&head[24 * W..]);

    let mut h1_again = Hash::<W>::with_prefix(H1);
    h1_again.update(mu);
    h1_again.update(salt_bytes);
    let mut h2_again = Hash::<W>::with_prefix(H2);
    h2_again.update(h1);
    h2_again.update(salt_bytes);

    let mut tape = Tape::<W, L, L1>::ZERO;
    let mut x = [[0; W]; L1];
    let mut b = [[[0; W]; L1]; N];
    let mut v = [[0; W]; N];
    for (rep, proof) in proofs.chunks_exact(proof_len(W, L, N)).enumerate() {
        let proof = Proof::new::<W>(proof, L, N);
        let hidden = usize::from(hidden[rep]);
        let epsilon = next_epsilon(&mut epsilons);
        let mut alpha = [[0; W]; L1];
        let source = Source::Path {
            siblings: proof.siblings,
            hidden,
        };
        for_each_leaf(N, &salt, rep, source, |party, seed| {
            let Some(seed) = seed else {
                h1_again.update(proof.commitment);
                h2_again.update(proof.alpha);
                for (sum, share) in alpha.iter_mut().zip(proof.alpha.chunks_exact(8 * W)) {
                    add_assign(sum, &from_bytes(share));
                }
                return;
            };
            let last = party == N - 1;
            let mut commitment = [0; MAX_COMMITMENT];
            let commitment = &mut commitment[..16 * W];
            tape.expand(commitment, &salt, rep, party, seed);
            h1_again.update(commitment);
            if last {
                tape.add(&read_delta(proof.delta));
            }
            tape.x_shares(&mut x, &lin, last);
            for (sum, share) in alpha.iter_mut().zip(&alpha_share(&tape.a, &x, &epsilon)) {
                add_assign(sum, share);
                h2_again.update_gf(share);
            }
            tape.b_shares(&mut b[party], &ct, last);
            v[party] = tape.c;
            add_z_part(&mut v[party], &x, &epsilon, exponents, last);
        });

        // the shares of v add up to zero, which gives that of the hidden party
        let mut sum = [0; W];
        for party in (0..N).filter(|p| *p != hidden) {
            add_b_part(&mut v[party], &b[party], &alpha);
            add_assign(&mut sum, &v[party]);
        }
        v[hidden] = sum;
        for v in &v {
            h2_again.update_gf(v);
        }
        h1_again.update(proof.delta);
    }

    let mut again = [0; 2 * MAX_COMMITMENT];
    let again = &mut again[..32 * W];
    let (h1_out, h2_out) = again.split_at_mut(16 * W);
    h1_again.finalize().read(h1_out);
    h2_again.finalize().read(h2_out);
    if *again == head[8 * W..] {
        Ok(())
    } else {
        Err(Error::new())
    }
}
