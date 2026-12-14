//! The dilf4s Merkle tree (docs/specs/merkle.md): RFC 9162 trees under the tagged profile or the RFC 6962 profile,
//! inclusion and consistency verification, and proof decoding.
//!
//! The tagged profile takes leaves as canonical values, committed by `commit(v)`, or as leaf hashes already computed.
//! It never takes raw leaf bytes: only the RFC 6962 profile, for external logs, reads a leaf as its bytes.

// The refusals are the generated wire family by value (`proofs-errors.cddl`), as `versioned`'s are: a decoder's typed
// refusal (`decode-refusal`, a range refusal's sign included) makes `MerkleError` 128 bytes, built only when an input
// is refused; boxing it would change every caller's match for no gain on the accepting path.
#![allow(clippy::result_large_err, reason = "the generated MerkleError is returned by value")]

use alloc::vec::Vec;
use core::marker::PhantomData;

use dilf4s_core::cbor::TooLarge;
use dilf4s_core::codec::{DEFAULT_ENCODING_WEIGHT, Model, ModelError, ToCborError};
use dilf4s_core::generated::codec_errors::DecodeRefusal;
use dilf4s_core::generated::limits::MERKLE_MAX_TREE_INDEX as MAX_TREE_INDEX;
use dilf4s_core::generated::merkle::{MerkleConsistency, MerkleInclusion};
use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;
use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;

use crate::tag::{Tag, hex};

/// The tags of the tagged profile.
pub const LEAF_TAG: &str = "dilf4s/merkle/leaf/v1";
/// The node tag.
pub const NODE_TAG: &str = "dilf4s/merkle/node/v1";
/// The empty-tree tag.
pub const EMPTY_TAG: &str = "dilf4s/merkle/empty/v1";

/// Why a Merkle proof failed: generated from `shared/schemas/proofs-errors.cddl`, with the reference's and the
/// TypeScript SDK's kinds and fields. `InvalidProof` and `RootMismatch` are a well-formed proof that proves something
/// else; the other kinds are malformed input. Each reason is typed: the rule a path breaks ([`MerkleProofReason`]), and
/// what is malformed ([`MerkleEncodingReason`]): a proof's decoding, a digest by its subject, or a head's size.
pub use dilf4s_core::generated::proofs_errors::{
    MerkleDigestSubject, MerkleEncodingReason, MerkleError, MerkleErrorKind, MerkleHead, MerkleProofForm,
    MerkleProofReason,
};

/// Whether a refusal is a verification failure (`false`) rather than malformed input.
const fn is_invalid(e: &MerkleError) -> bool {
    matches!(e, MerkleError::InvalidProof { .. } | MerkleError::RootMismatch { .. })
}

/// A Merkle profile: how leaves, nodes and the empty tree hash (docs/specs/merkle.md §2).
pub trait MerkleHashing<H: Hasher> {
    /// What a leaf is: a canonical value for the tagged profile, raw bytes for RFC 6962.
    type Leaf: ?Sized;
    /// The hash of a leaf: [`TooLarge`] for a canonical value whose commitment is past the encoding ceiling
    /// (`cbor::MAX_ENCODED_BYTES`), never a digest. Raw bytes, already held whole, always hash.
    fn leaf_hash(&self, leaf: &Self::Leaf) -> Result<Digest<H>, TooLarge>;
    /// A leaf's weight as a claim ([`Value::weight`]; raw bytes weigh one more than their length), which a verifier
    /// bounds by [`crate::MAX_PROOF_WEIGHT`] before hashing it.
    fn leaf_weight(&self, leaf: &Self::Leaf) -> u64;
    /// The hash of an interior node.
    fn node_hash(&self, left: &Digest<H>, right: &Digest<H>) -> Digest<H>;
    /// The root of the empty tree.
    fn empty_hash(&self) -> Digest<H>;
}

/// The dilf4s profile: tagged hashes per role, and value leaves committed by `commit(v)`.
pub struct Tagged<H: Hasher> {
    leaf: Tag<H>,
    node: Tag<H>,
    empty: Digest<H>,
}

impl<H: Hasher> Clone for Tagged<H> {
    fn clone(&self) -> Self {
        Self { leaf: self.leaf.clone(), node: self.node.clone(), empty: self.empty.clone() }
    }
}

impl<H: Hasher> Default for Tagged<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Hasher> Tagged<H> {
    /// The profile, with its tag hashes computed.
    pub fn new() -> Self {
        Self { leaf: Tag::new(LEAF_TAG), node: Tag::new(NODE_TAG), empty: Tag::<H>::new(EMPTY_TAG).hash(&[]) }
    }
}

impl<H: Hasher> MerkleHashing<H> for Tagged<H> {
    type Leaf = Value;

    /// `leafHash(commit(v))`: O([`Value::weight`]), which the JLVM prices before calling (jlvm.md section 7).
    fn leaf_hash(&self, leaf: &Value) -> Result<Digest<H>, TooLarge> {
        self.leaf.commitment(leaf)
    }

    fn leaf_weight(&self, leaf: &Value) -> u64 {
        leaf.weight()
    }

    fn node_hash(&self, left: &Digest<H>, right: &Digest<H>) -> Digest<H> {
        self.node.hash(&[left.as_bytes(), right.as_bytes()])
    }

    fn empty_hash(&self) -> Digest<H> {
        self.empty.clone()
    }
}

/// The RFC 6962 profile, for external logs: `H(0x00 || d)`, `H(0x01 || l || r)` and `H("")`, over raw leaf bytes.
pub struct Rfc6962<H: Hasher>(PhantomData<H>);

impl<H: Hasher> Clone for Rfc6962<H> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<H: Hasher> Default for Rfc6962<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Hasher> Rfc6962<H> {
    /// The profile.
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<H: Hasher> MerkleHashing<H> for Rfc6962<H> {
    type Leaf = [u8];

    fn leaf_hash(&self, leaf: &[u8]) -> Result<Digest<H>, TooLarge> {
        Ok(Digest::from_output(H::hash_parts(&[&[0x00], leaf])))
    }

    fn leaf_weight(&self, leaf: &[u8]) -> u64 {
        u64::try_from(leaf.len()).map_or(u64::MAX, |n| n.saturating_add(1))
    }

    fn node_hash(&self, left: &Digest<H>, right: &Digest<H>) -> Digest<H> {
        Digest::from_output(H::hash_parts(&[&[0x01], left.as_bytes(), right.as_bytes()]))
    }

    fn empty_hash(&self) -> Digest<H> {
        Digest::from_output(H::hash_parts(&[]))
    }
}

/// An encoder's refusal: past its weight budget is `TooLarge`, its limit the budget as applied; outside the schema is
/// `Encoding`, as [`undecodable`].
fn unencodable(e: ToCborError) -> MerkleError {
    match e {
        ToCborError::Canonical(e) => undecodable(ModelError::Canonical(e)),
        ToCborError::TooLarge(t) => MerkleError::TooLarge { limit: u64::try_from(t.limit).unwrap_or(u64::MAX) },
    }
}

/// `Ok` if a proof's record with an empty path (`shell`, encoded) and `len` digests of `H` in its path (each a byte
/// string: one node and its bytes) weigh no more than the encoding budget, else the refusal encoding the whole proof
/// would give (`TooLarge`, [`DEFAULT_ENCODING_WEIGHT`]), before any digest is copied for it.
fn path_fits<H: Hasher>(shell: Result<Value, ToCborError>, len: usize) -> Result<(), MerkleError> {
    let digest = u64::try_from(H::OUTPUT_SIZE).unwrap_or(u64::MAX).saturating_add(1);
    let path = u64::try_from(len).unwrap_or(u64::MAX).saturating_mul(digest);
    let weight = shell.map_err(unencodable)?.weight().saturating_add(path);
    if weight > DEFAULT_ENCODING_WEIGHT {
        Err(MerkleError::TooLarge { limit: DEFAULT_ENCODING_WEIGHT })
    } else {
        Ok(())
    }
}

/// A proof that does not decode or encode: `Encoding`, keeping the codec's refusal.
fn undecodable(e: ModelError) -> MerkleError {
    MerkleEncodingReason::from(DecodeRefusal::from(e)).into()
}

/// A digest of `H` from `bytes`, or `Encoding` naming `subject`, with the hash's refusal of its width.
pub fn digest_of<H: Hasher>(bytes: &[u8], subject: MerkleDigestSubject) -> Result<Digest<H>, MerkleError> {
    Digest::<H>::from_slice(bytes).map_err(|error| MerkleEncodingReason::InvalidDigest { subject, error }.into())
}

/// A proof's path: each element a digest of `H`, the first that is not refused by its index.
fn digests<H: Hasher>(path: &[Vec<u8>]) -> Result<Vec<Digest<H>>, MerkleError> {
    path.iter().enumerate().map(|(i, b)| digest_of(b, MerkleDigestSubject::Path { index: crate::index64(i) })).collect()
}

/// An audit path for leaf `index` of a tree of `size` leaves, `index < size`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof<H: Hasher> {
    index: u64,
    size: u64,
    path: Vec<Digest<H>>,
}

impl<H: Hasher> InclusionProof<H> {
    /// The proof, if `index < size <= MERKLE_MAX_TREE_INDEX` (2^63 - 1, the schema's `tree-index`), as in Scala's
    /// `InclusionProof.from` (a `Long`) and TypeScript's `InclusionProof.of`; otherwise `IndexOutOfRange`.
    pub fn new(index: u64, size: u64, path: Vec<Digest<H>>) -> Result<Self, MerkleError> {
        if index < size && size <= MAX_TREE_INDEX {
            Ok(Self { index, size, path })
        } else {
            Err(MerkleError::IndexOutOfRange { index: i128::from(index), size: i128::from(size) })
        }
    }

    /// Decodes a `merkle-inclusion` value: the schema, digest lengths for `H`, and `index < size`. A value heavier than
    /// [`crate::MAX_PROOF_WEIGHT`] is `Encoding`, refused before it is decoded.
    pub fn from_value(value: &Value) -> Result<Self, MerkleError> {
        let w = MerkleInclusion::from_value_within(value, crate::MAX_PROOF_WEIGHT)
            .map_err(|f| undecodable(ModelError::Decode(f)))?;
        Self::new(w.index, w.size, digests(&w.path)?)
    }

    /// The canonical `merkle-inclusion` value.
    pub fn to_value(&self) -> Result<Value, MerkleError> {
        let record = |path| MerkleInclusion { index: self.index, size: self.size, path };
        path_fits::<H>(record(Vec::new()).to_value(), self.path.len())?;
        record(self.path.iter().map(|d| d.as_bytes().to_vec()).collect()).to_value().map_err(unencodable)
    }

    /// The leaf index.
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// The tree size.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The audit path, leaf first.
    pub fn path(&self) -> &[Digest<H>] {
        &self.path
    }
}

/// A consistency path between tree sizes `old_size <= new_size`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsistencyProof<H: Hasher> {
    old_size: u64,
    new_size: u64,
    path: Vec<Digest<H>>,
}

impl<H: Hasher> ConsistencyProof<H> {
    /// The proof, if `old_size <= new_size <= MERKLE_MAX_TREE_INDEX` (2^63 - 1, the schema's `tree-index`). Sizes out
    /// of order or out of range are `InvalidSizes`, as in Scala's `ConsistencyProof.from` (a `Long`), TypeScript's
    /// `ConsistencyProof.of` and the verifier.
    pub fn new(old_size: u64, new_size: u64, path: Vec<Digest<H>>) -> Result<Self, MerkleError> {
        if old_size <= new_size && new_size <= MAX_TREE_INDEX {
            Ok(Self { old_size, new_size, path })
        } else {
            Err(MerkleError::InvalidSizes { old_size: i128::from(old_size), new_size: i128::from(new_size) })
        }
    }

    /// Decodes a `merkle-consistency` value: the schema, digest lengths for `H`, and `old <= new`. A value heavier
    /// than [`crate::MAX_PROOF_WEIGHT`] is `Encoding`, refused before it is decoded.
    pub fn from_value(value: &Value) -> Result<Self, MerkleError> {
        let w = MerkleConsistency::from_value_within(value, crate::MAX_PROOF_WEIGHT)
            .map_err(|f| undecodable(ModelError::Decode(f)))?;
        Self::new(w.old, w.new, digests(&w.path)?)
    }

    /// The canonical `merkle-consistency` value.
    pub fn to_value(&self) -> Result<Value, MerkleError> {
        let record = |path| MerkleConsistency { old: self.old_size, new: self.new_size, path };
        path_fits::<H>(record(Vec::new()).to_value(), self.path.len())?;
        record(self.path.iter().map(|d| d.as_bytes().to_vec()).collect()).to_value().map_err(unencodable)
    }

    /// The old size.
    pub const fn old_size(&self) -> u64 {
        self.old_size
    }

    /// The new size.
    pub const fn new_size(&self) -> u64 {
        self.new_size
    }

    /// The path.
    pub fn path(&self) -> &[Digest<H>] {
        &self.path
    }
}

/// The root over `leaf_hashes`: pair adjacent nodes level by level, promoting an unpaired last node.
pub fn root<H: Hasher, M: MerkleHashing<H>>(profile: &M, leaf_hashes: &[Digest<H>]) -> Digest<H> {
    let mut level: Vec<Digest<H>> = leaf_hashes.to_vec();
    if level.is_empty() {
        return profile.empty_hash();
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .filter_map(|pair| match pair {
                [l, r] => Some(profile.node_hash(l, r)),
                [single] => Some(single.clone()),
                _ => None,
            })
            .collect();
    }
    level.pop().unwrap_or_else(|| profile.empty_hash())
}

/// Right-shifts both until `fn` is odd or zero.
const fn shift_until_odd_or_zero(mut f: u64, mut s: u64) -> (u64, u64) {
    while f.is_multiple_of(2) && f != 0 {
        f /= 2;
        s /= 2;
    }
    (f, s)
}

/// RFC 9162 §2.1.3.2, with the reason when it fails.
pub fn check_inclusion<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    root: &Digest<H>,
    leaf_hash: &Digest<H>,
    proof: &InclusionProof<H>,
) -> Result<(), MerkleError> {
    if proof.index >= proof.size {
        return Err(MerkleError::IndexOutOfRange { index: i128::from(proof.index), size: i128::from(proof.size) });
    }
    let mut f = proof.index;
    let mut s = proof.size.saturating_sub(1);
    let mut r = leaf_hash.clone();
    for p in &proof.path {
        if s == 0 {
            return Err(MerkleProofReason::PathTooLong { proof: MerkleProofForm::Inclusion }.into());
        }
        if f % 2 == 1 || f == s {
            r = profile.node_hash(p, &r);
            (f, s) = shift_until_odd_or_zero(f, s);
        } else {
            r = profile.node_hash(&r, p);
        }
        f /= 2;
        s /= 2;
    }
    if s != 0 {
        return Err(MerkleProofReason::PathTooShort { proof: MerkleProofForm::Inclusion }.into());
    }
    if &r == root { Ok(()) } else { Err(MerkleError::RootMismatch { expected: hex(root), computed: hex(&r) }) }
}

/// RFC 9162 §2.1.3.2 as a verdict: `false` for `InvalidProof` and `RootMismatch`, an error for malformed input.
pub fn verify_inclusion<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    root: &Digest<H>,
    leaf_hash: &Digest<H>,
    proof: &InclusionProof<H>,
) -> Result<bool, MerkleError> {
    verdict(check_inclusion(profile, root, leaf_hash, proof))
}

/// RFC 9162 §2.1.4.2, with the reason when it fails.
pub fn check_consistency<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    old_root: &Digest<H>,
    new_root: &Digest<H>,
    proof: &ConsistencyProof<H>,
) -> Result<(), MerkleError> {
    let (m, n) = (proof.old_size, proof.new_size);
    if m > n {
        return Err(MerkleError::InvalidSizes { old_size: i128::from(m), new_size: i128::from(n) });
    }
    if m == 0 {
        return if proof.path.is_empty() && *old_root == profile.empty_hash() {
            Ok(())
        } else {
            Err(MerkleProofReason::EmptyOldTree.into())
        };
    }
    if m == n {
        return if proof.path.is_empty() && old_root == new_root {
            Ok(())
        } else {
            Err(MerkleProofReason::EqualSizes.into())
        };
    }
    let mut path = proof.path.iter();
    let first = if m.is_power_of_two() { Some(old_root) } else { path.next() };
    let Some(first) = first else {
        return Err(MerkleProofReason::EmptyPath.into());
    };
    // shift while odd
    let (mut f, mut s) = (m.saturating_sub(1), n.saturating_sub(1));
    while f % 2 == 1 {
        f /= 2;
        s /= 2;
    }
    let mut fr = first.clone();
    let mut sr = first.clone();
    for c in path {
        if s == 0 {
            return Err(MerkleProofReason::PathTooLong { proof: MerkleProofForm::Consistency }.into());
        }
        if f % 2 == 1 || f == s {
            (f, s) = shift_until_odd_or_zero(f, s);
            fr = profile.node_hash(c, &fr);
            sr = profile.node_hash(c, &sr);
        } else {
            sr = profile.node_hash(&sr, c);
        }
        f /= 2;
        s /= 2;
    }
    if s != 0 {
        return Err(MerkleProofReason::PathTooShort { proof: MerkleProofForm::Consistency }.into());
    }
    if &fr != old_root {
        return Err(MerkleError::RootMismatch { expected: hex(old_root), computed: hex(&fr) });
    }
    if &sr == new_root {
        Ok(())
    } else {
        Err(MerkleError::RootMismatch { expected: hex(new_root), computed: hex(&sr) })
    }
}

/// RFC 9162 §2.1.4.2 as a verdict: `false` for `InvalidProof` and `RootMismatch`, an error for malformed input.
pub fn verify_consistency<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    old_root: &Digest<H>,
    new_root: &Digest<H>,
    proof: &ConsistencyProof<H>,
) -> Result<bool, MerkleError> {
    verdict(check_consistency(profile, old_root, new_root, proof))
}

fn verdict(r: Result<(), MerkleError>) -> Result<bool, MerkleError> {
    match r {
        Ok(()) => Ok(true),
        Err(e) if is_invalid(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A trusted tree head: a root and the size of the same tree (docs/specs/jlvm.md §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeHead<H: Hasher> {
    /// The root.
    pub root: Digest<H>,
    /// The number of leaves.
    pub size: u64,
}

impl<H: Hasher> TreeHead<H> {
    /// A head from its JLVM form `{"root": bytes, "size": n}`, `head` naming which of a call's heads it is. Checked in
    /// order: its shape (a map of exactly `root`, bytes, and `size`, an integer; `HeadShape` otherwise), its root's
    /// width (`InvalidDigest`, the root as the head's: `Root`, `OldRoot` or `NewRoot`), then its size's range
    /// (`HeadSize`, by the size's sign and bit length).
    pub fn from_value(value: &Value, head: MerkleHead) -> Result<Self, MerkleError> {
        let shape = || MerkleError::from(MerkleEncodingReason::HeadShape { head });
        let Value::Map(m) = value else { return Err(shape()) };
        let (2, Some(Value::Bytes(root)), Some(Value::Int(size))) = (m.len(), m.get("root"), m.get("size")) else {
            return Err(shape());
        };
        let root = digest_of::<H>(root, head_root(head))?;
        let size = tree_size(head, size)?;
        Ok(Self { root, size })
    }
}

/// The subject a head's root is refused as: `merkle_verify`'s head's is the call's root, `merkle_consistency_verify`'s
/// heads' the old and new roots.
pub const fn head_root(head: MerkleHead) -> MerkleDigestSubject {
    match head {
        MerkleHead::Head => MerkleDigestSubject::Root,
        MerkleHead::OldHead => MerkleDigestSubject::OldRoot,
        MerkleHead::NewHead => MerkleDigestSubject::NewRoot,
    }
}

/// A head's size, if it is in the tree-index range (`0..=2^63 - 1`); otherwise `Encoding` naming the head, by the size's
/// sign and the bit length of its magnitude.
pub fn tree_size(head: MerkleHead, size: &BigInt) -> Result<u64, MerkleError> {
    size.to_u64().filter(|n| *n <= MAX_TREE_INDEX).ok_or_else(|| {
        let (negative, bits) = (size.sign() == Sign::Minus, size.magnitude().bits());
        MerkleEncodingReason::HeadSize { head, negative, bits }.into()
    })
}

/// A head's size outside the tree-index range (`0..=2^63 - 1`): `Encoding`, naming the head, by the size's bit length.
fn head_size(head: MerkleHead, size: u64) -> Result<(), MerkleError> {
    tree_size(head, &BigInt::from(size)).map(drop)
}

/// `merkle_verify [head, leaf, proof]`: the leaf (a value for the tagged profile, bytes for RFC 6962) is at the
/// proof's index of the tree `head` names. A proof whose size differs from the head's is `false`; an undecodable proof
/// is an error. A leaf heavier than [`crate::MAX_PROOF_WEIGHT`] is `TooLarge`, before the proof is decoded, so the work
/// is bounded whatever the arguments share.
pub fn merkle_verify<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    head: &TreeHead<H>,
    leaf: &M::Leaf,
    proof: &Value,
) -> Result<bool, MerkleError> {
    // the head first, as every SDK checks it: a size past the tree-index range (2^63 - 1) is malformed
    head_size(MerkleHead::Head, head.size)?;
    if !crate::claims_within([profile.leaf_weight(leaf)]) {
        return Err(MerkleError::TooLarge { limit: crate::MAX_PROOF_WEIGHT });
    }
    let p = InclusionProof::<H>::from_value(proof)?;
    if p.size != head.size {
        return Ok(false);
    }
    // within MAX_PROOF_WEIGHT, a commitment is far within the ceiling (each unit of weight is at most 32 bytes)
    let leaf_hash = profile.leaf_hash(leaf).map_err(|_| MerkleError::TooLarge { limit: crate::MAX_PROOF_WEIGHT })?;
    verify_inclusion(profile, &head.root, &leaf_hash, &p)
}

/// `merkle_consistency_verify [oldHead, newHead, proof]`: the new tree extends the old one. Sizes that differ from
/// the heads' are `false`.
pub fn merkle_consistency_verify<H: Hasher, M: MerkleHashing<H>>(
    profile: &M,
    old: &TreeHead<H>,
    new: &TreeHead<H>,
    proof: &Value,
) -> Result<bool, MerkleError> {
    // the heads first (cheap checks first, conformance.md): a size past the tree-index range (2^63 - 1) is malformed
    head_size(MerkleHead::OldHead, old.size)?;
    head_size(MerkleHead::NewHead, new.size)?;
    let p = ConsistencyProof::<H>::from_value(proof)?;
    if p.old_size != old.size || p.new_size != new.size {
        return Ok(false);
    }
    verify_consistency(profile, &old.root, &new.root, &p)
}

/// A Merkle tree over its leaf hashes, kept as levels of node hashes: the producer of inclusion and consistency proofs
/// (docs/specs/merkle.md section 3). Level 0 holds the leaf hashes, and each level pairs the one below, promoting an
/// unpaired last node (section 1), so node `i` of level `l` is the root of the leaves `[i * 2^l, min((i + 1) * 2^l, n))`.
/// Built in O(n) hashes; each proof reads O(log n) nodes and hashes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree<H: Hasher> {
    levels: Vec<Vec<Digest<H>>>,
    empty: Digest<H>,
}

impl<H: Hasher> MerkleTree<H> {
    /// The tree over `leaf_hashes`, in order, under `profile`. Its size is at most `MERKLE_MAX_TREE_INDEX` (2^63 - 1),
    /// since no allocation holds more elements.
    pub fn new<M: MerkleHashing<H>>(profile: &M, leaf_hashes: Vec<Digest<H>>) -> Self {
        let mut levels = alloc::vec![leaf_hashes];
        while let Some(below) = levels.last().filter(|l| l.len() > 1) {
            let above = below
                .chunks(2)
                .filter_map(|pair| match pair {
                    [l, r] => Some(profile.node_hash(l, r)),
                    [single] => Some(single.clone()),
                    _ => None,
                })
                .collect();
            levels.push(above);
        }
        Self { levels, empty: profile.empty_hash() }
    }

    /// The number of leaves.
    pub fn size(&self) -> u64 {
        self.levels.first().map_or(0, |l| crate::index64(l.len()))
    }

    /// The leaf hashes, in order.
    pub fn leaf_hashes(&self) -> &[Digest<H>] {
        self.levels.first().map_or(&[], Vec::as_slice)
    }

    /// The root: the top level's only node, or the empty tree's hash.
    pub fn root(&self) -> Digest<H> {
        self.levels.last().and_then(|top| top.first()).map_or_else(|| self.empty.clone(), Clone::clone)
    }

    /// The RFC 9162 section 2.1.3.1 audit path of the leaf at `index`: `IndexOutOfRange` unless `index < size`, as the
    /// verifier refuses it.
    pub fn inclusion_proof(&self, index: u64) -> Result<InclusionProof<H>, MerkleError> {
        let size = self.size();
        let at = usize::try_from(index).ok().filter(|_| index < size);
        let Some(at) = at else {
            return Err(MerkleError::IndexOutOfRange { index: i128::from(index), size: i128::from(size) });
        };
        InclusionProof::new(index, size, self.audit_path(0, at))
    }

    /// The RFC 9162 section 2.1.4.1 consistency path from the tree's first `old_size` leaves to all of them: empty for
    /// `old_size` 0 or the whole tree, and `InvalidSizes` for an `old_size` past the tree's, as the verifier refuses it.
    ///
    /// For `0 < m < n` it is the path the verifier (section 2.1.4.2) walks: the node holding leaf `m - 1` at the level
    /// where its index is first even (the leaves `[m - 2^l, m)`, the old tree's last full subtree, left out when it is the
    /// whole old tree, `m` a power of two), then that node's audit path in the new tree. That is RFC 9162's
    /// `SUBPROOF(m, D[n], true)`, read off the stored levels rather than built by recursion.
    pub fn consistency_proof(&self, old_size: u64) -> Result<ConsistencyProof<H>, MerkleError> {
        let size = self.size();
        if old_size > size {
            return Err(MerkleError::InvalidSizes { old_size: i128::from(old_size), new_size: i128::from(size) });
        }
        if old_size == 0 || old_size == size {
            return ConsistencyProof::new(old_size, size, Vec::new());
        }
        let last = old_size.saturating_sub(1);
        let level = last.trailing_ones();
        let index = usize::try_from(last.checked_shr(level).unwrap_or(0)).unwrap_or(usize::MAX);
        let level = usize::try_from(level).unwrap_or(usize::MAX);
        let start = if old_size.is_power_of_two() { None } else { self.node(level, index) };
        let mut path: Vec<Digest<H>> = start.into_iter().cloned().collect();
        path.extend(self.audit_path(level, index));
        ConsistencyProof::new(old_size, size, path)
    }

    /// Node `index` of `level`, if the tree has it.
    fn node(&self, level: usize, index: usize) -> Option<&Digest<H>> {
        self.levels.get(level).and_then(|l| l.get(index))
    }

    /// The siblings of node `index` of `level` up to the root, lowest first: at each level the other node of its pair,
    /// none where the node is promoted unpaired.
    fn audit_path(&self, level: usize, index: usize) -> Vec<Digest<H>> {
        let top = self.levels.len().saturating_sub(1);
        let mut path = Vec::new();
        let mut i = index;
        for l in level..top {
            if let Some(sibling) = self.node(l, i ^ 1) {
                path.push(sibling.clone());
            }
            i /= 2;
        }
        path
    }
}
