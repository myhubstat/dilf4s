//! The sparse Poseidon Merkle tree (docs/specs/zk.md §4): fixed depth `d`, positions in `[0, 2^d)`, empty leaves 0,
//! `node = poseidon([left, right])`, siblings root-first. Compatible with metakit and the SP1 shielded-transfer circuit.

use alloc::string::String;
use alloc::vec::Vec;

use ark_ff::AdditiveGroup;
use dilf4s_core::CanonicalError;
use dilf4s_core::codec::{Model, ModelError};
use dilf4s_core::generated::codec_errors::DecodeRefusal;
use dilf4s_core::generated::poseidon::PoseidonMerkleProof as Wire;
use dilf4s_core::value::Value;
use num_bigint::{BigInt, BigUint};

use super::{Fr, compress, fr_from_int, fr_to_int};

/// The deepest tree.
pub const MAX_DEPTH: usize = dilf4s_core::generated::limits::as_usize::POSEIDON_MAX_DEPTH;

/// Why a Poseidon Merkle proof is malformed: generated from `shared/schemas/proofs-errors.cddl`, with the reference's
/// and the TypeScript SDK's kinds and fields. `OccupiedPosition` is a tree's, which this SDK does not build; `Depth`
/// and `DepthMismatch` are the verifiers' refusals of the depth they are given. `Encoding`'s reason is typed: a proof
/// that does not decode, or a field element by its subject.
pub use dilf4s_core::generated::proofs_errors::{
    PoseidonElementSubject, PoseidonEncodingReason, PoseidonMerkleError, PoseidonMerkleErrorKind,
};

/// A proof that does not decode or encode: `Encoding`, keeping the codec's refusal.
fn undecodable(e: ModelError) -> PoseidonMerkleError {
    PoseidonEncodingReason::from(DecodeRefusal::from(e)).into()
}

/// A path of siblings, root-first, with `position < 2^depth` and at most 256 siblings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoseidonMerkleProof {
    position: BigUint,
    siblings: Vec<Fr>,
}

impl PoseidonMerkleProof {
    /// The proof, if `position < 2^siblings.len()` and there are at most 256 siblings.
    pub fn new(position: BigUint, siblings: Vec<Fr>) -> Result<Self, PoseidonMerkleError> {
        let depth = siblings.len();
        let fits = u64::try_from(depth).is_ok_and(|d| position.bits() <= d);
        if depth <= MAX_DEPTH && fits {
            Ok(Self { position, siblings })
        } else {
            Err(PoseidonMerkleError::Position {
                negative: false,
                position_bits: position.bits(),
                depth: u64::try_from(depth).unwrap_or(u64::MAX),
            })
        }
    }

    /// Decodes a `poseidon-merkle-proof` value: the schema's shape and ranges, then `position < 2^depth`. A value
    /// heavier than [`crate::MAX_PROOF_WEIGHT`] is `Encoding`, refused before it is decoded.
    pub fn from_value(value: &Value) -> Result<Self, PoseidonMerkleError> {
        let w =
            Wire::from_value_within(value, crate::MAX_PROOF_WEIGHT).map_err(|f| undecodable(ModelError::Decode(f)))?;
        let siblings = w
            .siblings
            .iter()
            .enumerate()
            // a caller's number by its position and bit length, never its digits (conformance.md section 2)
            .map(|(i, s)| {
                fr_from_int(s).map_err(|error| {
                    let subject = PoseidonElementSubject::Sibling { index: crate::index64(i) };
                    PoseidonEncodingReason::Element { subject, error }.into()
                })
            })
            .collect::<Result<Vec<_>, PoseidonMerkleError>>()?;
        // the schema's `tree-position` is at least 0, so the decoded position is its magnitude
        Self::new(w.position.magnitude().clone(), siblings)
    }

    /// The canonical `poseidon-merkle-proof` value. The type bounds it ([`PoseidonMerkleProof::new`]: a position below
    /// 2^256 and at most [`MAX_DEPTH`] siblings, each a field element, about a thousand of weight in all), so it is built
    /// from its parts with no weight budget, which it could not exceed: its only refusal is the data model's, as
    /// `Encoding` keeping it.
    pub fn to_value(&self) -> Result<Value, PoseidonMerkleError> {
        let canonical = |e: CanonicalError| undecodable(ModelError::Canonical(e));
        let int = |n: BigInt| Value::integer(n).map_err(|e| canonical(e.into()));
        let siblings = self.siblings.iter().map(|s| int(fr_to_int(*s))).collect::<Result<Vec<_>, _>>()?;
        Value::map([
            (String::from("position"), int(BigInt::from(self.position.clone()))?),
            (String::from("siblings"), Value::array(siblings).map_err(canonical)?),
        ])
        .map_err(canonical)
    }

    /// The leaf position.
    pub const fn position(&self) -> &BigUint {
        &self.position
    }

    /// The siblings, root-first.
    pub fn siblings(&self) -> &[Fr] {
        &self.siblings
    }

    /// The depth: the number of siblings.
    pub fn depth(&self) -> usize {
        self.siblings.len()
    }
}

/// The root a leaf and its path fold to: at level `i` (from the leaf), bit `i` of the position chooses whether the
/// path node is the right child.
pub fn compute_root(leaf: Fr, proof: &PoseidonMerkleProof) -> Fr {
    let mut level = 0u64;
    let mut current = leaf;
    for sibling in proof.siblings.iter().rev() {
        current = if proof.position.bit(level) { compress(*sibling, current) } else { compress(current, *sibling) };
        level = level.saturating_add(1);
    }
    current
}

/// Whether `leaf` is at the proof's position of the tree of `depth` with `root`. The depth is the verifier's, never the
/// proof's: a depth outside `1..=MAX_DEPTH` is `Depth`, and a proof with another number of siblings is
/// `DepthMismatch`, both before any hashing (zk.md section 4).
pub fn verify_inclusion(
    leaf: Fr,
    proof: &PoseidonMerkleProof,
    root: Fr,
    depth: usize,
) -> Result<bool, PoseidonMerkleError> {
    check_depth(proof.depth(), depth)?;
    Ok(compute_root(leaf, proof) == root)
}

/// Whether the proof's position is empty (holds 0) in the tree of `depth` with `root`, refused as
/// [`verify_inclusion`] refuses.
pub fn verify_absence(proof: &PoseidonMerkleProof, root: Fr, depth: usize) -> Result<bool, PoseidonMerkleError> {
    verify_inclusion(Fr::ZERO, proof, root, depth)
}

/// The verifier's depth in `1..=MAX_DEPTH`, then a path of `actual` siblings equal to it: the checks
/// [`verify_inclusion`] makes before hashing, for a caller that holds the siblings before building the proof.
pub fn check_depth(actual: usize, depth: usize) -> Result<(), PoseidonMerkleError> {
    if depth == 0 || depth > MAX_DEPTH {
        return Err(PoseidonMerkleError::Depth {
            negative: false,
            depth_bits: u64::from(usize::BITS.saturating_sub(depth.leading_zeros())),
        });
    }
    if actual == depth {
        Ok(())
    } else {
        Err(PoseidonMerkleError::DepthMismatch {
            expected: u64::try_from(depth).unwrap_or(u64::MAX),
            actual: u64::try_from(actual).unwrap_or(u64::MAX),
        })
    }
}

/// The empty subtree hashes `zero_0 = 0`, `zero_{i+1} = poseidon([zero_i, zero_i])`, for levels `0..=depth`.
pub fn zero_hashes(depth: usize) -> Vec<Fr> {
    let mut out = Vec::with_capacity(depth.saturating_add(1));
    let mut z = Fr::ZERO;
    out.push(z);
    for _ in 0..depth {
        z = compress(z, z);
        out.push(z);
    }
    out
}

/// The root of the sparse tree of `depth` holding `entries` (zk.md section 4, "Building"): `(position, leaf)` pairs
/// applied in order as insertions, a later entry for a position replacing an earlier one, and a later 0 emptying it.
/// The depth is checked first, as the verifiers check theirs (`Depth` outside `1..=MAX_DEPTH`), then each position in
/// order (`Position` unless it is below `2^depth`), before anything is hashed.
///
/// Positions are only ever compared, never hashed: one stable sort keeps a position's entries in input order, the last
/// of each run stands, and each level then pairs neighbours in one pass. So `n` entries cost O(n log n) comparisons and
/// O(n · depth) compressions.
pub fn tree_root(depth: usize, entries: impl IntoIterator<Item = (BigUint, Fr)>) -> Result<Fr, PoseidonMerkleError> {
    // the depth's range: `check_depth`'s first check, its second holding trivially
    check_depth(depth, depth)?;
    let bound = u64::try_from(depth).unwrap_or(u64::MAX);
    let mut placed: Vec<(BigUint, Fr)> = Vec::new();
    for (position, leaf) in entries {
        if position.bits() > bound {
            return Err(PoseidonMerkleError::Position {
                negative: false,
                position_bits: position.bits(),
                depth: bound,
            });
        }
        placed.push((position, leaf));
    }
    placed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut level: Vec<(BigUint, Fr)> = Vec::with_capacity(placed.len());
    let mut it = placed.into_iter().peekable();
    while let Some((position, leaf)) = it.next() {
        let latest = it.peek().is_none_or(|(next, _)| *next != position);
        if latest && leaf != Fr::ZERO {
            level.push((position, leaf));
        }
    }
    let zeros = zero_hashes(depth);
    for zero in zeros.iter().take(depth) {
        let mut up: Vec<(BigUint, Fr)> = Vec::with_capacity(level.len());
        let mut it = level.into_iter().peekable();
        while let Some((position, node)) = it.next() {
            let parent = &position >> 1u32;
            if position.bit(0) {
                up.push((parent, compress(*zero, node)));
            } else {
                let sibling = &position + 1u32;
                let right = it.next_if(|(next, _)| *next == sibling).map_or(*zero, |(_, r)| r);
                up.push((parent, compress(node, right)));
            }
        }
        level = up;
    }
    Ok(level.first().map_or_else(|| zeros.last().copied().unwrap_or(Fr::ZERO), |(_, root)| *root))
}
