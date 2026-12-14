//! `shared/vectors/refusals_v3.json` (docs/specs/conformance.md): every case run as section 6 of the spec defines its
//! check, and its outcome compared with the vector's whole: "accepted", or the refusal, its family holding the
//! family's whole error (the reference's exact refusal, typed reasons and wrapped refusals included).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::too_many_lines,
    reason = "tests fail by panicking, and run with std"
)]
#![allow(
    clippy::result_large_err,
    reason = "helpers return the generated VersionedTrieError by value, as the verifiers do"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeSet;

use num_bigint::BigInt;

use common::{Step, build, bytes, load};
use dilf4s_core::codec::Model;
use dilf4s_core::generated::refusal_vectors::{
    BuiltStep, BuiltValue, MerkleRefusal, PoseidonRefusal, RefusalCase, RefusalCheck, RefusalMode, RefusalOutcome,
    RefusalVectors, TrieRefusal, VtRefusal,
};
use dilf4s_core::generated::versioned_trie as w;
use dilf4s_core::generated::versioned_trie_vectors::{VersionedTrieVectors, VtVersionError};
use dilf4s_core::generated::{merkle_vectors::MerkleVectors, trie_vectors::TrieVectors};
use dilf4s_core::hash::{Digest, Sha256};
use dilf4s_core::value::Value;
use dilf4s_proofs::MAX_PROOF_WEIGHT;
use dilf4s_proofs::merkle::{
    self, ConsistencyProof, InclusionProof, MerkleDigestSubject, MerkleError, MerkleErrorKind, MerkleHead, Tagged,
    TreeHead,
};
use dilf4s_proofs::poseidon::merkle::{PoseidonMerkleError, PoseidonMerkleErrorKind, PoseidonMerkleProof};
use dilf4s_proofs::trie::{self, KeyMode, Lookup, TrieError, TrieErrorKind, TrieHashing, TrieProof, TrieQuery};
use dilf4s_proofs::versioned::{
    MAX_VALUE_BYTES, MAX_VALUE_DEPTH, Replica, StateKey, U64Key, VersionedTrie, VersionedTrieError,
    VersionedTrieErrorKind, VtDigestSubject, VtLimitSubject, VtMalformedReason, check_value,
};

type H = Sha256;
type Vt = VersionedTrie<U64Key, H>;

/// The family a refusal is of: a check's is fixed (conformance.md section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Versioned,
    Merkle,
    Trie,
    Poseidon,
}

/// The family a check refuses as: "vt-" checks the versioned trie's, "merkle-" checks the Merkle tree's, "trie-"
/// checks the trie's, and "poseidon-proof" the Poseidon tree's.
const fn family_of(check: RefusalCheck) -> Family {
    match check {
        RefusalCheck::VtValue
        | RefusalCheck::VtChunk
        | RefusalCheck::VtDelta
        | RefusalCheck::VtProof
        | RefusalCheck::VtState
        | RefusalCheck::VtHistorical
        | RefusalCheck::VtReplica
        | RefusalCheck::VtCommit => Family::Versioned,
        RefusalCheck::MerkleInclusion
        | RefusalCheck::MerkleConsistency
        | RefusalCheck::MerkleVerify
        | RefusalCheck::MerkleConsistencyVerify => Family::Merkle,
        RefusalCheck::TrieLookup
        | RefusalCheck::TrieVerify
        | RefusalCheck::TriePrefixVerify
        | RefusalCheck::TrieRangeVerify => Family::Trie,
        RefusalCheck::PoseidonProof => Family::Poseidon,
    }
}

/// A case's native refusal: its family's typed error.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Refused {
    Merkle(MerkleError),
    Trie(TrieError),
    Poseidon(PoseidonMerkleError),
    Versioned(VersionedTrieError),
}

impl Refused {
    /// The refusal as the vectors record it: its family, holding its whole error.
    fn into_outcome(self) -> RefusalOutcome {
        match self {
            Self::Merkle(merkle) => RefusalOutcome::MerkleRefusal(MerkleRefusal { merkle }),
            Self::Trie(trie) => RefusalOutcome::TrieRefusal(TrieRefusal { trie }),
            Self::Poseidon(poseidon_merkle) => RefusalOutcome::PoseidonRefusal(PoseidonRefusal { poseidon_merkle }),
            Self::Versioned(versioned_trie) => RefusalOutcome::VtRefusal(VtRefusal { versioned_trie }),
        }
    }
}

/// The family of a row's outcome, `None` for "accepted".
const fn outcome_family(outcome: &RefusalOutcome) -> Option<Family> {
    match outcome {
        RefusalOutcome::VtRefusal(_) => Some(Family::Versioned),
        RefusalOutcome::MerkleRefusal(_) => Some(Family::Merkle),
        RefusalOutcome::TrieRefusal(_) => Some(Family::Trie),
        RefusalOutcome::PoseidonRefusal(_) => Some(Family::Poseidon),
        RefusalOutcome::Accepted => None,
    }
}

fn mode_of(m: Option<&RefusalMode>) -> KeyMode {
    match m.expect("a mode") {
        RefusalMode::RefusalFixedMode(m) => KeyMode::fixed(m.fixed),
        RefusalMode::RefusalVariableMode(m) => KeyMode::variable(m.variable),
    }
    .unwrap()
}

fn built(b: &BuiltValue) -> Value {
    let steps: Vec<Step<'_>> = b
        .steps
        .iter()
        .flatten()
        .map(|s| match s {
            BuiltStep::BuiltWrap(w) => Step::Wrap { template: &w.template, times: w.times },
            BuiltStep::BuiltCopies(c) => Step::Copies(c.copies),
        })
        .collect();
    build(&b.leaf, &steps)
}

/// A caller's versioned-trie root, parsed before the proof is decoded: one of the wrong width is the family's
/// `Malformed`, naming the root.
fn vt_root(hex: Option<&String>) -> Result<Digest<H>, VersionedTrieError> {
    Digest::from_slice(&bytes(hex.expect("a root"))).map_err(|error| VersionedTrieError::Malformed {
        reason: VtMalformedReason::InvalidDigest { subject: VtDigestSubject::Root, error },
    })
}

/// A caller's Merkle digest, parsed before the proof is decoded: one of the wrong width is the family's `Encoding`,
/// naming it, as `merkle-verify`'s head is.
/// A trusted head from the caller's root and size, as its JLVM form `{"root": bytes, "size": n}`: its root's width, then
/// its size in the tree-index range, each refused as `Encoding` naming the head (`TreeHead::from_value`).
fn tree_head(root: Option<&String>, size: Option<i128>, head: MerkleHead) -> Result<TreeHead<H>, MerkleError> {
    let size = Value::integer(BigInt::from(size.expect("a size"))).expect("a size within the data model");
    let form = Value::map([("root".into(), Value::bytes(bytes(root.expect("a root")))), ("size".into(), size)])
        .expect("a head's form");
    TreeHead::<H>::from_value(&form, head)
}

fn merkle_digest(hex: Option<&String>, subject: MerkleDigestSubject) -> Result<Digest<H>, MerkleError> {
    merkle::digest_of(&bytes(hex.expect("a digest")), subject)
}

/// `vt-commit`: the weight of the delta it would serve at version 1 (no parent; the head's version key and roots at
/// their widths), checked first, then each value as a commit checks it, as the store refuses before writing.
fn commit(c: &RefusalCase) -> Option<Refused> {
    let upserts: Vec<w::VersionedTrieUpsert> = c
        .batch
        .as_ref()
        .expect("a batch")
        .iter()
        .map(|u| w::VersionedTrieUpsert { k: u.state_key.clone(), v: built(&u.value) })
        .collect();
    let check = |u: &w::VersionedTrieUpsert| check_value(&StateKey::parse(&u.k).unwrap(), &u.v).err();
    // what each value's depth and weight alone refuse, then the delta's weight, then each value's measured length
    let refused = upserts
        .iter()
        .filter(|u| u.v.depth() > MAX_VALUE_DEPTH || u.v.weight() > MAX_VALUE_BYTES)
        .find_map(check)
        .or_else(|| {
            let head = w::VersionedTrieHead { v: 1u64.to_be_bytes().to_vec(), s: vec![0; 32], h: vec![0; 32] };
            let delta = w::VersionedTrieDelta { parent: None, head, upserts: upserts.clone(), removes: vec![] }
                .to_value_within(u64::MAX)
                .unwrap();
            (delta.weight() > MAX_PROOF_WEIGHT)
                .then_some(VersionedTrieError::TooLarge { subject: VtLimitSubject::Delta, limit: MAX_PROOF_WEIGHT })
        })
        .or_else(|| upserts.iter().find_map(check));
    refused.map(Refused::Versioned)
}

/// A case's native result: accepted, with a Boolean check's verdict (`None` for any other check), or its refusal.
type Ran = Result<Option<bool>, Refused>;

/// The case's native result, by its check (conformance.md section 6): the first refusal, or the call's answer.
fn run(vt: &Vt, c: &RefusalCase) -> Ran {
    let input = || built(c.input.as_ref().expect("an input"));
    let state_key = || StateKey::parse(c.state_key.as_deref().expect("a state key")).unwrap();
    let versioned = |r: Result<(), VersionedTrieError>| r.map(|()| None).map_err(Refused::Versioned);
    match c.check {
        RefusalCheck::VtValue => versioned(check_value(&state_key(), &input())),
        RefusalCheck::VtChunk => {
            let chunk =
                c.chunk.as_deref().map_or_else(|| vec![0u8; usize::try_from(c.zeros.expect("zeros")).unwrap()], bytes);
            versioned(vt.decode_chunk(&chunk).map(drop))
        }
        RefusalCheck::VtDelta => versioned(vt.decode_delta(&input()).map(drop)),
        RefusalCheck::VtProof => versioned(vt.decode_proof(&input()).map(drop)),
        // cheap checks first: the caller's root is parsed before the proof is decoded, a wrong width `Malformed`
        RefusalCheck::VtState => versioned(vt_root(c.root.as_ref()).and_then(|root| {
            let p = vt.decode_proof(&input())?;
            vt.verify_state(&root, &p).and_then(|s| s.lookup(&state_key())).map(drop)
        })),
        RefusalCheck::VtHistorical => versioned(vt_root(c.root.as_ref()).and_then(|root| {
            let p = vt.decode_proof(&input())?;
            let at = c.at.expect("at");
            vt.verify_historical_key(&root, &p, &at).and_then(|s| s.lookup(&state_key())).map(drop)
        })),
        RefusalCheck::VtReplica => {
            let mut replica = Replica::empty(vt.clone());
            versioned(
                c.inputs
                    .as_ref()
                    .expect("the deltas")
                    .iter()
                    .try_for_each(|d| vt.decode_delta(&built(d)).and_then(|d| replica.apply_delta(&d))),
            )
        }
        // cheap checks first: the caller's digests are parsed before the proof is decoded, a wrong width `Encoding`
        RefusalCheck::MerkleInclusion => {
            let tagged = Tagged::<H>::new();
            merkle_digest(c.root.as_ref(), MerkleDigestSubject::Root)
                .and_then(|root| Ok((root, merkle_digest(c.leaf_hash.as_ref(), MerkleDigestSubject::LeafHash)?)))
                .and_then(|(root, leaf_hash)| {
                    let p = InclusionProof::<H>::from_value(&input())?;
                    merkle::check_inclusion(&tagged, &root, &leaf_hash, &p)
                })
                .map(|()| None)
                .map_err(Refused::Merkle)
        }
        RefusalCheck::MerkleConsistency => {
            let tagged = Tagged::<H>::new();
            merkle_digest(c.old_root.as_ref(), MerkleDigestSubject::OldRoot)
                .and_then(|old| Ok((old, merkle_digest(c.root.as_ref(), MerkleDigestSubject::NewRoot)?)))
                .and_then(|(old_root, root)| {
                    let p = ConsistencyProof::<H>::from_value(&input())?;
                    merkle::check_consistency(&tagged, &old_root, &root, &p)
                })
                .map(|()| None)
                .map_err(Refused::Merkle)
        }
        RefusalCheck::TrieLookup => {
            let mode = mode_of(c.mode.as_ref());
            let key = bytes(c.key.as_ref().expect("a key"));
            let hashing = TrieHashing::<H>::new();
            let answer = trie::root_of::<H>(&bytes(c.root.as_ref().expect("a root"))).and_then(|root| {
                let p = TrieProof::<H>::from_value(&input())?;
                let verified = p.check(&hashing, mode, &root)?;
                mode.path(&key)?;
                match verified.lookup(&key) {
                    Lookup::NotCovered => Err(TrieError::NotCovered { query: TrieQuery::Key }),
                    Lookup::Present(_) | Lookup::Absent => Ok(()),
                }
            });
            answer.map(|()| None).map_err(Refused::Trie)
        }
        RefusalCheck::PoseidonProof => {
            PoseidonMerkleProof::from_value(&input()).map(|_| None).map_err(Refused::Poseidon)
        }
        RefusalCheck::VtCommit => commit(c).map_or(Ok(None), Err),
        RefusalCheck::MerkleVerify => {
            // the trusted head is read from the caller's root and size (`TreeHead::from_value`), before the claim: a
            // root of the wrong length, or a size outside the tree-index range, is Encoding, naming the head
            let leaf = built(c.claim.as_ref().expect("a leaf"));
            tree_head(c.root.as_ref(), c.size, MerkleHead::Head)
                .and_then(|head| merkle::merkle_verify(&Tagged::<H>::new(), &head, &leaf, &input()))
                .map(Some)
                .map_err(Refused::Merkle)
        }
        RefusalCheck::MerkleConsistencyVerify => {
            // each head whole, in argument order, before the proof is decoded
            tree_head(c.old_root.as_ref(), c.old_size, MerkleHead::OldHead)
                .and_then(|old| Ok((old, tree_head(c.root.as_ref(), c.size, MerkleHead::NewHead)?)))
                .and_then(|(old, new)| merkle::merkle_consistency_verify(&Tagged::<H>::new(), &old, &new, &input()))
                .map(Some)
                .map_err(Refused::Merkle)
        }
        RefusalCheck::TrieRangeVerify => {
            let entries: Vec<(Vec<u8>, Value)> =
                c.entries.as_ref().expect("the entries").iter().map(|e| (bytes(&e.key), built(&e.value))).collect();
            let claimed: Vec<(&[u8], &Value)> = entries.iter().map(|(k, v)| (k.as_slice(), v)).collect();
            let from = bytes(c.from.as_ref().expect("a lower bound"));
            // no `until` is unbounded above
            let until = c.until.as_deref().map(bytes);
            let root = bytes(c.root.as_ref().expect("a root"));
            trie::trie_range_verify(
                &TrieHashing::<H>::new(),
                mode_of(c.mode.as_ref()),
                &root,
                &from,
                until.as_deref(),
                &claimed,
                &input(),
            )
            .map(Some)
            .map_err(Refused::Trie)
        }
        RefusalCheck::TrieVerify => {
            let claim = c.claim.as_ref().map_or(Value::Null, built);
            let key = bytes(c.key.as_ref().expect("a key"));
            let root = bytes(c.root.as_ref().expect("a root"));
            trie::trie_verify(&TrieHashing::<H>::new(), mode_of(c.mode.as_ref()), &root, &key, &claim, &input())
                .map(Some)
                .map_err(Refused::Trie)
        }
        RefusalCheck::TriePrefixVerify => {
            let entries: Vec<(Vec<u8>, Value)> =
                c.entries.as_ref().expect("the entries").iter().map(|e| (bytes(&e.key), built(&e.value))).collect();
            let claimed: Vec<(&[u8], &Value)> = entries.iter().map(|(k, v)| (k.as_slice(), v)).collect();
            let prefix = bytes(c.prefix.as_ref().expect("a prefix"));
            let root = bytes(c.root.as_ref().expect("a root"));
            trie::trie_prefix_verify(
                &TrieHashing::<H>::new(),
                mode_of(c.mode.as_ref()),
                &root,
                &prefix,
                &claimed,
                &input(),
            )
            .map(Some)
            .map_err(Refused::Trie)
        }
    }
}

/// The refused rows, by name: the refusals of `RefusalVectors.scala` (the `expected` and `versioned` results it holds,
/// and the store's, the value checks' and the snapshot reader's refusals it gives).
const REFUSED: [&str; 98] = [
    "value: 2^20 + 1 bytes, measured to the limit (weight 327,681)",
    "value: weight 2^21 - 1, refused by weight alone",
    "value: a saturated weight (70 doublings)",
    "value: 254 levels deep",
    "chunk: 2^22 zero bytes pass the size check and do not decode",
    "chunk: 2^22 + 1 zero bytes, refused by size",
    "chunk: a state chunk with a 257-byte key, refused by the key's size",
    "chunk: a state chunk with a key of an empty segment, refused by the key's pattern",
    "delta: weight 2^24 + 1, refused before decoding",
    "delta: a saturated weight, refused before decoding",
    "delta: a key the schema pattern accepts but the grammar refuses (a 65-byte segment)",
    "delta: a 256-byte key of 128 segments passes the size, and the grammar refuses it",
    "delta: a 257-byte key the pattern accepts, refused by its size",
    "delta: a removed 257-byte key that breaks the pattern at its end: its size first",
    "delta: an empty key, refused by its size",
    "delta: a key of an empty segment, refused by its pattern",
    "proof precedence: head version 2^63, and a trailing top record: the head first",
    "proof precedence: a trailing top record, and an at version 2^63: the top first",
    "proof precedence: an at version 2^63, and a trailing history record: at first",
    "proof precedence: head version 2^63, and a 31-byte state root in the head: v first",
    "delta precedence: a 31-byte parent root, and head version 2^63: the parent first",
    "delta precedence: head version 2^63, and an upserted key the grammar refuses: the head first",
    "delta precedence: head version 2^63, and a 257-byte upserted key: the key's size first, as shape",
    "delta precedence: head version 2^63, and an upserted key of an empty segment: the key's pattern first, as shape",
    "proof precedence: head version 2^63, and a top that is not an array: the shape first",
    "delta precedence: head version 2^63, and upserts that are not an array: the shape first",
    "chunk precedence: a history version 2^63 with a state root that is not bytes: the shape first",
    "chunk precedence: a history version 2^63 with a 31-byte state root: v first",
    "proof: a top trie with a trailing record",
    "proof: an at version no version key decodes (2^63)",
    "proof: a saturated weight, refused before decoding",
    "state: against another root",
    "state: precedence: an at version 2^63, against a 31-byte root: the root first",
    "state: a/2, behind a stub of a proof of a/1",
    "historical: version 3 was never committed",
    "replica: the first delta, then version 1 again",
    "merkle inclusion: against another root",
    "merkle inclusion: a path one digest short",
    "merkle inclusion: precedence: a path one digest short, against another root: the path first",
    "merkle inclusion: precedence: an index not below the size, and a 31-byte path digest: the path first",
    "merkle inclusion: precedence: a path one digest short, against a 31-byte root: the root first",
    "merkle inclusion: precedence: an index not below the size, and a 31-byte leaf hash: the leaf hash first",
    "merkle inclusion: precedence: a proof over the weight cap, against a 33-byte root: the root first",
    "merkle inclusion: a path of 508400 digests, over the weight cap",
    "merkle consistency: a saturated weight",
    "merkle consistency: precedence: a 31-byte old root, and sizes 3 to 1: the old root first",
    "merkle consistency: precedence: a 31-byte old root, and a 33-byte new root: the old root first",
    "merkle consistency: precedence: a 33-byte new root, and a saturated weight: the root first",
    "trie: against another root",
    "trie: key 0x02, behind a stub",
    "trie: a two-byte key in a fixed(1) trie",
    "trie: a saturated weight",
    "trie: precedence: a proof invalid for the mode, against another root: the structure first",
    "trie: precedence: a proof invalid for the mode, against a 31-byte root: the root first",
    "trie: precedence: a saturated weight, against a 33-byte root: the root first",
    "poseidon: position 4 of depth 2",
    "poseidon: position 1 of depth 0",
    "poseidon: precedence: a sibling not below r, and position 4 of depth 2: the siblings first",
    "poseidon: a saturated weight",
    "trie prefix verify: an entry with an empty key and a null value: the null is refused first",
    "merkle verify: a leaf of weight 2^24 + 1, refused before it is hashed",
    "merkle verify: a leaf of saturated weight",
    "merkle verify: a leaf over the cap with a 31-byte root: the head is checked first",
    "merkle verify: a leaf over the cap with a 33-byte root: the head is checked first",
    "trie verify: a value of weight 2^24 + 1, refused before it is hashed",
    "trie verify: precedence: a claim over the cap with a 31-byte root: the root first",
    "trie verify: a 31-byte root, with no claim to refuse first",
    "trie verify: precedence: a claim over the cap with a 33-byte root: the root first",
    "trie verify: a 33-byte root, with no claim to refuse first",
    "trie verify: precedence: a two-byte key in a fixed(1) trie, with a 31-byte root: the root first",
    "trie verify: precedence: a two-byte key in a fixed(1) trie, and a claim over the cap: the key first",
    "trie verify: precedence: a saturated weight, against a 31-byte root: the root first",
    "trie prefix verify: values of 2^23 and 2^23 + 1, each under the cap, together over it",
    "trie prefix verify: precedence: values together over the cap, against a 31-byte root: the root first",
    "trie prefix verify: precedence: an entry with a null value, against a 33-byte root: the root first",
    "merkle verify: precedence: a head size of -1, and a leaf over the cap: the head first",
    "merkle verify: a head size of 2^63",
    "merkle verify: a head size of -2^63",
    "merkle consistency verify: a saturated weight",
    "merkle consistency verify: a new size of -2^64",
    "merkle consistency verify: an old size of -2^63",
    "merkle consistency verify: precedence: an old size of 2^63, and a saturated weight: the head first",
    "merkle consistency verify: precedence: an old size of 2^63, and a 33-byte new root: the old head first",
    "merkle consistency verify: precedence: a 31-byte old root, and an old size of -1: the root first",
    "merkle consistency verify: precedence: a new size of -1, and a saturated weight: the head first",
    "merkle consistency verify: precedence: a 31-byte new root, and a saturated weight: the root first",
    "merkle consistency verify: precedence: a proof from 3 to 1, against heads of 3 and 1: the proof first",
    "trie range verify: [0x00, unbounded), against a proof of key 0x01 whose sibling is a stub",
    "trie range verify: values of 2^23 and 2^23 + 1, each under the cap, together over it",
    "trie range verify: precedence: values together over the cap, and a saturated weight: the claims first",
    "trie range verify: precedence: an entry with a null value, and a saturated weight: the entry first",
    "trie range verify: precedence: a two-byte key in a fixed(1) trie, and values together over the cap: the key first",
    "trie range verify: precedence: an entry with a null value and a two-byte key: the null first",
    "trie range verify: precedence: a first entry's two-byte key, and a second entry's null value: in order",
    "trie range verify: precedence: values together over the cap, against a 31-byte root: the root first",
    "trie range verify: precedence: an entry with a null value, against a 33-byte root: the root first",
    "trie range verify: a saturated weight",
    "commit: a batch whose delta would weigh 2^24 + 1, refused before anything is written",
];

#[test]
fn every_refusal_case_gives_its_whole_outcome() {
    let v: RefusalVectors = load("refusals_v3.json");
    let vt = Vt::new(U64Key::new(8).unwrap()).unwrap();
    assert_eq!(v.cases.len(), 123, "refusal cases");
    let of = |family| v.cases.iter().filter(|c| outcome_family(&c.outcome) == family).count();
    assert_eq!(of(None), 25, "accepted rows");
    assert_eq!(of(Some(Family::Versioned)), 37, "versioned-trie refusals");
    assert_eq!(of(Some(Family::Merkle)), 28, "Merkle refusals");
    assert_eq!(of(Some(Family::Trie)), 29, "trie refusals");
    assert_eq!(of(Some(Family::Poseidon)), 4, "Poseidon refusals");
    let refused: Vec<&str> =
        v.cases.iter().filter(|c| c.outcome != RefusalOutcome::Accepted).map(|c| c.name.as_str()).collect();
    assert_eq!(
        refused.iter().copied().collect::<BTreeSet<_>>(),
        REFUSED.into_iter().collect(),
        "the refused rows, and no other"
    );
    assert_eq!(refused.len(), REFUSED.len(), "no refused row repeats a name");
    assert_eq!(v.cases.iter().filter(|c| c.holds.is_some()).count(), 15, "the accepted rows of the Boolean checks");
    for c in &v.cases {
        let start = std::time::Instant::now();
        let ran = run(&vt, c);
        assert!(start.elapsed().as_secs() < 20, "{}: took {:?}", c.name, start.elapsed());
        let holds = ran.as_ref().ok().copied().flatten();
        assert_eq!(
            ran.map_or_else(Refused::into_outcome, |_| RefusalOutcome::Accepted),
            c.outcome,
            "{}: the row's whole outcome",
            c.name
        );
        assert_eq!(holds, c.holds, "{}: the verdict", c.name);
    }
}

/// The kinds no input reaches through this SDK's verifiers (conformance.md section 6), each with its reason.
const EXEMPT_VT: [VersionedTrieErrorKind; 5] = [
    VersionedTrieErrorKind::Empty,
    VersionedTrieErrorKind::VersionConflict,
    VersionedTrieErrorKind::CommitRewrite,
    VersionedTrieErrorKind::NotRetained,
    VersionedTrieErrorKind::Store,
];
const EXEMPT_TRIE: [TrieErrorKind; 2] = [TrieErrorKind::MissingNode, TrieErrorKind::InvalidNode];
/// `DepthMismatch` is a verifier's, which `poseidon-proof` (a decoding) never reaches: `jlvm_v3.json`'s `pmt_verify`
/// rows pin it.
const EXEMPT_POSEIDON: [PoseidonMerkleErrorKind; 3] =
    [PoseidonMerkleErrorKind::Depth, PoseidonMerkleErrorKind::OccupiedPosition, PoseidonMerkleErrorKind::DepthMismatch];

/// The gate of conformance.md section 6, total over each family's generated kinds (`ALL`): every kind has a row in
/// `refusals_v3.json`, the malformed sections of `merkle_v3.json` and `trie_v3.json`, or `versioned_trie_v3.json`'s
/// version errors, or is exempt; no exempt kind has one; and every row is of its check's family.
#[test]
fn every_kind_of_the_proof_families_has_a_row_or_is_exempt() {
    let v: RefusalVectors = load("refusals_v3.json");
    let m: MerkleVectors = load("merkle_v3.json");
    let t: TrieVectors = load("trie_v3.json");
    let vtv: VersionedTrieVectors = load("versioned_trie_v3.json");
    let (mut vts, mut merkles, mut tries, mut poseidons) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for c in &v.cases {
        let family = outcome_family(&c.outcome);
        assert!(
            family.is_none_or(|f| f == family_of(c.check)),
            "{}: a {} row refuses as its check's family {:?}, not {family:?}",
            c.name,
            c.check,
            family_of(c.check)
        );
        match &c.outcome {
            RefusalOutcome::VtRefusal(r) => {
                vts.push(r.versioned_trie.kind());
                // the refusal a versioned-trie refusal wraps, whole: a trie's is of the trie family
                if let VersionedTrieError::Trie { error } = &r.versioned_trie {
                    tries.push(error.kind());
                }
            }
            RefusalOutcome::MerkleRefusal(r) => merkles.push(r.merkle.kind()),
            RefusalOutcome::TrieRefusal(r) => tries.push(r.trie.kind()),
            RefusalOutcome::PoseidonRefusal(r) => poseidons.push(r.poseidon_merkle.kind()),
            RefusalOutcome::Accepted => {}
        }
    }
    merkles.extend(m.malformed.iter().map(|r| r.error.kind()));
    tries.extend(t.malformed.iter().map(|r| r.error.kind()));
    vts.extend(vtv.version_errors.iter().map(|r| match &r.outcome {
        VtVersionError::VtVersionNotIncreasing(_) => VersionedTrieErrorKind::VersionNotIncreasing,
        VtVersionError::VtUnknownVersion(_) => VersionedTrieErrorKind::UnknownVersion,
        VtVersionError::VtInvalidVersion(_) => VersionedTrieErrorKind::InvalidVersion,
    }));
    for k in VersionedTrieErrorKind::ALL {
        assert_ne!(vts.contains(&k), EXEMPT_VT.contains(&k), "versioned trie {k}: a row exactly when not exempt");
    }
    for k in MerkleErrorKind::ALL {
        assert!(merkles.contains(&k), "Merkle {k} has no row");
    }
    for k in TrieErrorKind::ALL {
        assert_ne!(tries.contains(&k), EXEMPT_TRIE.contains(&k), "trie {k}: a row exactly when not exempt");
    }
    for k in PoseidonMerkleErrorKind::ALL {
        assert_ne!(poseidons.contains(&k), EXEMPT_POSEIDON.contains(&k), "Poseidon {k}: a row exactly when not exempt");
    }
}
