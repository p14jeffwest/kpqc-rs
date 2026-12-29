//! The seed trees (C: `tree.c`), with one pair of seeds per level in memory.
//!
//! The nodes are numbered from 1 (the root): the children of node `i` are `2 i` and `2 i + 1`,
//! and the leaf of party `p` is node `N + p`. The `k`-th ancestor of a leaf is `(N + p) >> k`.
//! Which leaf is hidden is public (it comes from `h2`), the seeds are not.

use crate::gf::{Gf, from_bytes, to_bytes};
use crate::hash::{H4, seed_hash};
use zeroize::{Zeroize, Zeroizing};

/// Depth of the largest tree, `log2(256)`.
const MAX_DEPTH: usize = 8;

/// The two children of a node. C: the loop body of `expand_tree`.
#[inline]
fn children<const W: usize>(
    pair: &mut [Gf<W>; 2],
    salt: &Gf<W>,
    rep: usize,
    node: usize,
    seed: &Gf<W>,
) {
    let mut r = seed_hash(H4, salt, rep, node, seed);
    r.read_secret(&mut pair[0]);
    r.read_secret(&mut pair[1]);
}

/// Where the seeds of a tree come from.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a, const W: usize> {
    /// The root seed: all leaves are known (signer).
    Root(&'a Gf<W>),
    /// All but the leaf `hidden`: the siblings on its way to the root, from the leaf up
    /// (verifier).
    Path { siblings: &'a [u8], hidden: usize },
}

/// Calls `visit(party, seed)` for the `n` leaves from left to right. The seed is `None` for the
/// hidden leaf. C: `expand_tree`, `reconstruct_tree`.
///
/// Hidden nodes are never hashed. C hashes uninitialized bytes for them and does not use the
/// result (AIMER-COMMENT-005).
#[inline(always)]
pub(crate) fn for_each_leaf<const W: usize>(
    n: usize,
    salt: &Gf<W>,
    rep: usize,
    source: Source<'_, W>,
    mut visit: impl FnMut(usize, Option<&Gf<W>>),
) {
    let depth = n.ilog2() as usize;
    // pairs[d - 1]: the two siblings at depth d on the way to the current leaf
    let mut pairs = Zeroizing::new([[[0; W]; 2]; MAX_DEPTH]);
    for party in 0..n {
        let leaf = n + party;
        // With t trailing zeros in `party`, the step from the leaf before moves to the right
        // sibling at depth `depth - t`, which is there already. Only the levels below are new.
        let first = if party == 0 {
            1
        } else {
            depth - party.trailing_zeros() as usize + 1
        };
        for d in first..=depth {
            let parent = leaf >> (depth - d + 1);
            let (above, below) = pairs.split_at_mut(d - 1);
            let pair = &mut below[0];
            match source {
                Source::Path { siblings, hidden } if (n + hidden) >> (depth - d + 1) == parent => {
                    // the parent is hidden: one child is given, the other one is hidden, too
                    let hidden_child = ((n + hidden) >> (depth - d)) & 1;
                    let at = 8 * W * (depth - d);
                    pair[hidden_child] = [0; W];
                    pair[hidden_child ^ 1] = from_bytes(&siblings[at..at + 8 * W]);
                }
                Source::Root(root) if d == 1 => children(pair, salt, rep, parent, root),
                _ => children(pair, salt, rep, parent, &above[d - 2][parent & 1]),
            }
        }
        let is_hidden = matches!(source, Source::Path { hidden, .. } if hidden == party);
        visit(party, (!is_hidden).then_some(&pairs[depth - 1][party & 1]));
    }
}

/// Writes the siblings on the way from the leaf `hidden` to the root (from the leaf up) and
/// gives the seed of that leaf, **which must stay secret**. C: `reveal_all_but`.
///
/// Walks down from the root. At each level the child that is an ancestor of `hidden` is kept,
/// and only the other one is written.
pub(crate) fn open_path<const W: usize>(
    siblings: &mut [u8],
    n: usize,
    salt: &Gf<W>,
    rep: usize,
    root: &Gf<W>,
    hidden: usize,
) -> Zeroizing<Gf<W>> {
    let depth = n.ilog2() as usize;
    let mut seed = Zeroizing::new(*root);
    let mut pair = [[0; W]; 2];
    for d in 1..=depth {
        let node = (n + hidden) >> (depth - d);
        children(&mut pair, salt, rep, node >> 1, &seed);
        let at = 8 * W * (depth - d);
        to_bytes(&mut siblings[at..at + 8 * W], &pair[(node & 1) ^ 1]);
        *seed = pair[node & 1];
    }
    pair.zeroize();
    seed
}
