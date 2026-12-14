//! `shared/vectors/versioned_trie_v3.json`: the head KAT, every proof kind, deltas replayed through a replica, the
//! snapshot restored chunk by chunk, state keys; and refusals.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "tests fail by panicking, and run with std"
)]
#![allow(
    clippy::result_large_err,
    reason = "helpers return the generated VersionedTrieError by value, as the verifiers do"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use common::{bytes, load};
use dilf4s_core::cbor;
use dilf4s_core::codec::{DecodeReason, Model, TextPattern, ValueKind};
use dilf4s_core::generated::codec_errors::DecodeRefusal;
use dilf4s_core::generated::limits::as_usize::STATE_KEY_MAX_LENGTH;
use dilf4s_core::generated::trie::TrieRecord;
use dilf4s_core::generated::versioned_trie_vectors::{
    VersionedTrieVectors, VtBudgetOutcome, VtInvalidVersion, VtKind, VtOverBudget, VtProof, VtSchemaOutcome,
    VtStateKeyOutcome, VtStateKeyRefusal, VtUnknownVersion, VtVersionCheck, VtVersionError, VtVersionErrorCase,
    VtVersionKeyOutcome, VtVersionNotIncreasing,
};
use dilf4s_core::hash::{Digest, HashAlgorithm, HashError, Hasher, Sha256};
use dilf4s_core::value::Value;
use dilf4s_core::{Preview, hex};
use dilf4s_proofs::trie::{TrieError, TrieProof};
use dilf4s_proofs::versioned::{
    BytesKey, Head, MAX_CHUNK_BYTES, MAX_CHUNK_ENTRIES, Replica, Snapshot, SnapshotBudget, SnapshotBudgetOutOfRange,
    SnapshotChunk, SnapshotError, SnapshotResource, StateKey, StateKeyError, StateKeyErrorKind, StateNamespace,
    TrustedRoot, U64Key, VersionKey, VersionKeyFormat, VersionRefusal, VersionedTrie, VersionedTrieError,
    VersionedTrieProof, VtDigestSubject, VtLimitSubject, VtMalformedReason, VtProofPart, VtProofQuery, VtRootComponent,
    VtSnapshotPart, VtSnapshotRefusal, version_hex,
};

type H = Sha256;
type Vt = VersionedTrie<U64Key, H>;

/// A state key's outcome as a row records it: "accepted", or the whole refusal (the SDK's error is the schema's
/// generated family).
fn key_outcome<T>(r: Result<T, StateKeyError>) -> VtStateKeyOutcome {
    r.map_or_else(
        |error| VtStateKeyOutcome::VtStateKeyRefusal(VtStateKeyRefusal { error }),
        |_| VtStateKeyOutcome::Accepted,
    )
}

/// The number of refused rows of a state-key section.
fn refused_rows<'a>(outcomes: impl Iterator<Item = &'a VtStateKeyOutcome>) -> usize {
    outcomes.filter(|o| **o != VtStateKeyOutcome::Accepted).count()
}

fn d(text: &str) -> Digest<H> {
    Digest::from_slice(&bytes(text)).unwrap()
}

/// `Malformed`, of the reason.
fn malformed(reason: VtMalformedReason) -> VersionedTrieError {
    VersionedTrieError::Malformed { reason }
}

/// A snapshot's refusal, as the reader gives it.
fn snapshot(refusal: VtSnapshotRefusal) -> SnapshotError {
    SnapshotError::Refused(malformed(VtMalformedReason::Snapshot { refusal }))
}

/// `InvalidVersion`, of the reason.
fn invalid(reason: VersionRefusal) -> VersionedTrieError {
    VersionedTrieError::InvalidVersion { reason }
}

/// A trusted root as a refusal names it.
fn trusted_root(root: &Digest<H>) -> TrustedRoot {
    TrustedRoot::Digest { hex: hex::encode(root.as_bytes()) }
}

/// A recomputed root as a refusal names it.
fn computed_root(root: &Digest<H>) -> String {
    hex::encode(root.as_bytes())
}

/// The default key's largest version, `2^63 - 1`.
const MAX_VERSION: u64 = (1 << 63) - 1;

fn value(text: &str) -> Value {
    cbor::decode(&bytes(text)).unwrap()
}

fn key(s: &str) -> StateKey {
    StateKey::parse(s).unwrap()
}

fn setup() -> (VersionedTrieVectors, Vt) {
    let v: VersionedTrieVectors = load("versioned_trie_v3.json");
    let vt = Vt::new(U64Key::new(u8::try_from(v.width).unwrap()).unwrap()).unwrap();
    (v, vt)
}

fn proof(vt: &Vt, p: &VtProof) -> VersionedTrieProof<u64, H> {
    vt.decode_proof(&value(&p.cbor)).unwrap_or_else(|e| panic!("{}: {e}", p.name))
}

#[test]
fn head_kat() {
    let (v, vt) = setup();
    assert_eq!(vt.hashing().empty(), d(&v.empty_state_root));
    let k = &v.head;
    let head = Head { version: k.version, state_root: d(&k.state_root), history_root: d(&k.history_root) };
    assert_eq!(dilf4s_core::hex::encode(&vt.vkey(&k.version).unwrap()), k.vkey);
    assert_eq!(vt.root(&head).unwrap(), d(&k.root));
    assert_eq!(dilf4s_core::hex::encode(&vt.head_to_wire(&head).unwrap().to_cbor().unwrap()), k.cbor);
    // built from its bounded parts, the head is the generated encoder's value
    assert_eq!(vt.encode_head(&head), Ok(vt.head_to_wire(&head).unwrap().to_value().unwrap()));
    assert_eq!(dilf4s_core::hex::encode(&dilf4s_core::cbor::encode(&vt.encode_head(&head).unwrap()).unwrap()), k.cbor);
    assert_eq!(d(&k.root), d(&v.root));
}

std::thread_local! {
    /// The bytes this thread's [`AnyWidth`] has absorbed, and its outputs have copied and compared, so a test can tell
    /// whether a check hashed, copied or compared a caller's root.
    static TOUCHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn touch(n: usize) {
    TOUCHED.set(TOUCHED.get() + n as u64);
}

/// An [`AnyWidth`] output: bytes of any width, each copy and comparison counted at its whole size, as a caller's
/// output may cost.
#[derive(Debug, Eq)]
struct Wide(Vec<u8>);

impl Clone for Wide {
    fn clone(&self) -> Self {
        touch(self.0.len());
        Self(self.0.clone())
    }
}

impl PartialEq for Wide {
    fn eq(&self, other: &Self) -> bool {
        touch(self.0.len().max(other.0.len()));
        self.0 == other.0
    }
}

impl AsRef<[u8]> for Wide {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// SHA-256 as a caller may wrap it, with an output of any width: its digests' width is not its type's. It counts the
/// bytes it absorbs, and its outputs count the bytes each copy and comparison costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnyWidth {}

impl Hasher for AnyWidth {
    const ALGORITHM: HashAlgorithm = HashAlgorithm::Sha256;
    const OUTPUT_SIZE: usize = 32;
    type Output = Wide;
    type State = <Sha256 as Hasher>::State;

    fn start() -> Self::State {
        Sha256::start()
    }

    fn absorb(state: &mut Self::State, data: &[u8]) {
        touch(data.len());
        Sha256::absorb(state, data);
    }

    fn finish(state: Self::State) -> Wide {
        Wide(Sha256::finish(state).to_vec())
    }

    fn output_from_slice(bytes: &[u8]) -> Option<Wide> {
        (bytes.len() == Self::OUTPUT_SIZE).then(|| Wide(bytes.to_vec()))
    }
}

/// A head is encoded from its bounded parts, so a root of another width than its algorithm's, which a caller's hasher
/// can give, is refused as decoding refuses it: the version's key first, then the state root, then the history root,
/// before either is copied.
#[test]
fn a_head_whose_root_is_not_its_algorithms_width_is_refused_as_decoding_refuses_it() {
    let vt = VersionedTrie::<U64Key, AnyWidth>::new(U64Key::new(1).unwrap()).unwrap();
    let root = Digest::<AnyWidth>::of(b"root");
    let wide = Digest::<AnyWidth>::from_output(Wide(vec![0; 1 << 24]));
    let narrow = Digest::<AnyWidth>::from_output(Wide(vec![0; 31]));
    let malformed = |subject, actual| VersionedTrieError::Malformed {
        reason: VtMalformedReason::InvalidDigest {
            subject,
            error: HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual },
        },
    };
    let head = |version, state_root: &Digest<AnyWidth>, history_root: &Digest<AnyWidth>| Head {
        version,
        state_root: state_root.clone(),
        history_root: history_root.clone(),
    };
    let wide_history = head(1, &root, &wide);
    assert_eq!(vt.encode_head(&wide_history), Err(malformed(VtDigestSubject::HistoryRoot, 1 << 24)));
    assert_eq!(vt.head_to_wire(&wide_history), Err(malformed(VtDigestSubject::HistoryRoot, 1 << 24)));
    assert_eq!(vt.encode_head(&head(1, &narrow, &wide)), Err(malformed(VtDigestSubject::StateRoot, 31)));
    let unkeyed = invalid(VersionRefusal::ValueRange { negative: false, bits: 9, maximum: 255 });
    assert_eq!(vt.encode_head(&head(256, &narrow, &wide)), Err(unkeyed));
    // at the algorithm's width, the generated encoder's value
    let fits = head(1, &root, &root);
    assert_eq!(vt.encode_head(&fits), Ok(vt.head_to_wire(&fits).unwrap().to_value().unwrap()));
}

/// A check of a caller's trusted root.
type Check<'a> = Box<dyn Fn(&Digest<AnyWidth>) -> Result<(), VersionedTrieError> + 'a>;

/// `f`'s result, and the bytes [`AnyWidth`] absorbed, copied and compared while it ran.
fn touching<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = TOUCHED.get();
    let r = f();
    (r, TOUCHED.get() - before)
}

/// Every root a caller gives (a trusted root, a head's, a claimed or answered state root, a snapshot's, a delta's) is
/// measured before it is hashed, compared or copied, as TypeScript measures it: one of another width than its
/// algorithm's, which a caller's hasher can give, is `Malformed` `InvalidDigest` naming it, in the check's order (a
/// head's version key first, then its state root, then its history root; a trusted root before the version asked),
/// except where it is only an answer or a claim the replica recomputes, which it then never matches. A 16 MiB root is
/// never hashed, copied or compared: each refusal touches less than a mebibyte of roots and input.
#[test]
fn a_caller_root_of_another_width_is_refused_before_it_is_hashed_compared_or_copied() {
    let (v, _) = setup();
    let vt = VersionedTrie::<U64Key, AnyWidth>::new(U64Key::new(u8::try_from(v.width).unwrap()).unwrap()).unwrap();
    let digest = |text: &str| Digest::<AnyWidth>::from_slice(&bytes(text)).unwrap();
    let root = digest(&v.root);
    let wide = Digest::<AnyWidth>::from_output(Wide(vec![0; 1 << 24]));
    let narrow = Digest::<AnyWidth>::from_output(Wide(vec![0; 31]));
    let refused = |subject, actual| VersionedTrieError::Malformed {
        reason: VtMalformedReason::InvalidDigest {
            subject,
            error: HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual },
        },
    };
    let small =
        |what: &str, touched: u64| assert!(touched < 1 << 20, "{what}: {touched} bytes hashed, copied or compared");
    let trusted = Head {
        version: v.head.version,
        state_root: digest(&v.head.state_root),
        history_root: digest(&v.head.history_root),
    };
    let unkeyed = MAX_VERSION + 1;
    let no_key = vt.vkey(&unkeyed).unwrap_err();
    let with = |state: &Digest<AnyWidth>, history: &Digest<AnyWidth>| Head {
        version: trusted.version,
        state_root: state.clone(),
        history_root: history.clone(),
    };

    // a head's root: its version's key, then its state root, then its history root
    let both_wide = with(&wide, &wide);
    let (r, n) = touching(|| vt.root(&both_wide));
    assert_eq!(r, Err(refused(VtDigestSubject::StateRoot, 1 << 24)));
    small("root, a wide state root", n);
    assert_eq!(vt.root(&with(&root, &wide)), Err(refused(VtDigestSubject::HistoryRoot, 1 << 24)));
    assert_eq!(vt.root(&with(&narrow, &root)), Err(refused(VtDigestSubject::StateRoot, 31)));
    assert_eq!(vt.root(&Head { version: unkeyed, ..with(&wide, &wide) }), Err(no_key.clone()));
    assert_eq!(vt.root(&trusted), Ok(root.clone()), "at the algorithm's width");

    // every verifier: the trusted root first, before the version asked and the proof
    let of = |kind: VtKind, answered: bool| {
        let p = v
            .proofs
            .iter()
            .find(|p| p.kind == kind && p.answer.as_ref().is_some_and(|a| a.state_root.is_some()) == answered)
            .unwrap();
        (p, vt.decode_proof(&value(&p.cbor)).unwrap())
    };
    let (_, head_proof) = of(VtKind::Head, false);
    let (asked, asked_proof) = of(VtKind::Version, true);
    let (as_of, as_of_proof) = of(VtKind::AsOf, true);
    let (listed, listed_proof) = of(VtKind::Versions, false);
    let wide_root = refused(VtDigestSubject::Root, 1 << 24);
    // each with what it gives at the algorithm's width: a version asked is unkeyed
    let checks: Vec<(&str, Check<'_>, Result<(), VersionedTrieError>)> = vec![
        ("verify_head", Box::new(|r| vt.verify_head(r, &head_proof).map(drop)), Ok(())),
        (
            "verify_state",
            Box::new(|r| vt.verify_state(r, &head_proof).map(drop)),
            Err(malformed(VtMalformedReason::MissingProof { part: VtProofPart::State })),
        ),
        ("verify_version", Box::new(|r| vt.verify_version(r, &asked_proof, &unkeyed).map(drop)), Err(no_key.clone())),
        (
            "verify_historical_key",
            Box::new(|r| vt.verify_historical_key(r, &asked_proof, &unkeyed).map(drop)),
            Err(no_key.clone()),
        ),
        (
            "verify_versions",
            Box::new(|r| vt.verify_versions(r, &listed_proof, &unkeyed, None, &[]).map(drop)),
            Err(no_key.clone()),
        ),
        ("verify_as_of", Box::new(|r| vt.verify_as_of(r, &as_of_proof, &unkeyed).map(drop)), Err(no_key.clone())),
    ];
    for (name, check, sized) in &checks {
        let (r, n) = touching(|| check(&wide));
        assert_eq!(r, Err(wide_root.clone()), "{name}: the trusted root before the version asked");
        small(name, n);
        assert_eq!(check(&narrow), Err(refused(VtDigestSubject::Root, 31)), "{name}");
        assert_eq!(&check(&root), sized, "{name}: at the algorithm's width");
    }

    // a proof's head, bound: its roots measured before the head is hashed
    let mut wide_head = head_proof.clone();
    wide_head.head.history_root = wide.clone();
    let (r, n) = touching(|| vt.verify_head(&root, &wide_head));
    assert_eq!(r.map(drop), Err(refused(VtDigestSubject::HistoryRoot, 1 << 24)));
    small("a bound head's history root", n);
    wide_head.head.version = unkeyed;
    assert_eq!(vt.verify_head(&root, &wide_head).map(drop), Err(no_key.clone()), "its version's key first");

    // a committed version's answered state root: measured before it is hashed or returned
    let at = asked.at.unwrap();
    assert!(vt.verify_version(&root, &asked_proof, &at).unwrap().is_some(), "{}: committed", asked.name);
    let mut wide_answer = asked_proof.clone();
    wide_answer.at.as_mut().unwrap().state_root = Some(wide.clone());
    let (r, n) = touching(|| vt.verify_version(&root, &wide_answer, &at));
    assert_eq!(r, Err(refused(VtDigestSubject::StateRoot, 1 << 24)));
    small("an answered state root", n);
    assert_eq!(
        vt.verify_historical_key(&root, &wide_answer, &at).map(drop),
        Err(refused(VtDigestSubject::StateRoot, 1 << 24))
    );

    // an as-of answer of another width is never the history's
    let target = as_of.at.unwrap();
    assert!(vt.verify_as_of(&root, &as_of_proof, &target).unwrap().is_some(), "{}: answered", as_of.name);
    let mut wide_as_of = as_of_proof.clone();
    wide_as_of.at.as_mut().unwrap().state_root = Some(wide.clone());
    let (r, n) = touching(|| vt.verify_as_of(&root, &wide_as_of, &target));
    let wrong = malformed(VtMalformedReason::WrongAsOfHistory { target: version_hex(&vt.vkey(&target).unwrap()) });
    assert_eq!(r, Err(wrong));
    small("an as-of answer", n);

    // a claimed version's state root, after its version's key and before the proof is bound
    let from = listed.at.unwrap();
    let other = vt.hashing().empty();
    let claims = [(from, root.clone()), (from, wide.clone())];
    let (r, n) = touching(|| vt.verify_versions(&other, &listed_proof, &from, None, &claims));
    assert_eq!(r, Err(refused(VtDigestSubject::StateRoot, 1 << 24)), "a claim before the proof is bound");
    small("a claimed state root", n);
    let claims = [(unkeyed, wide.clone())];
    assert_eq!(
        vt.verify_versions(&other, &listed_proof, &from, None, &claims),
        Err(no_key.clone()),
        "the claim's key first"
    );

    // a snapshot's trusted head, before it is kept or copied
    let wide_trusted = with(&root, &wide);
    let wide_history = refused(VtDigestSubject::HistoryRoot, 1 << 24);
    assert_eq!(vt.snapshot_reader(wide_trusted.clone(), any()).map(drop), Err(wide_history.clone()));
    assert_eq!(
        vt.snapshot_reader(with(&wide, &wide), any()).map(drop),
        Err(refused(VtDigestSubject::StateRoot, 1 << 24))
    );
    let chunks: Vec<SnapshotChunk<u64, AnyWidth>> =
        v.snapshot.chunks.iter().map(|c| vt.decode_chunk(&bytes(c)).unwrap()).collect();
    let snapshot_refusal = |r: Result<Replica<U64Key, AnyWidth>, SnapshotError>| r.map(drop).unwrap_err();
    assert_eq!(
        snapshot_refusal(vt.read_snapshot(wide_trusted.clone(), any(), chunks.clone())),
        SnapshotError::Refused(wide_history.clone())
    );
    let whole_snapshot = Snapshot { head: wide_trusted.clone(), entries: Vec::new(), history: Vec::new() };
    let given = wide_trusted.clone();
    let (r, n) = touching(|| snapshot_refusal(Replica::from_snapshot(&vt, given, any(), &whole_snapshot)));
    assert_eq!(r, SnapshotError::Refused(wide_history.clone()));
    small("a snapshot's trusted head", n);
    // a whole snapshot's chunks, each read borrowed: a history chunk's state root measured before it is copied
    let mut kept = Snapshot { head: trusted.clone(), entries: Vec::new(), history: Vec::new() };
    for c in &chunks {
        match c {
            SnapshotChunk::Head(_) => {}
            SnapshotChunk::State(es) => kept.entries.extend(es.iter().cloned()),
            SnapshotChunk::History(vs) => kept.history.extend(vs.iter().cloned()),
        }
    }
    let rebuilt = Replica::from_snapshot(&vt, trusted.clone(), any(), &kept).map(|r| r.root());
    assert_eq!(rebuilt, Ok(Ok(Some(root.clone()))), "at the algorithm's width");
    kept.history[0].1 = wide.clone();
    let given = trusted.clone();
    let (r, n) = touching(|| snapshot_refusal(Replica::from_snapshot(&vt, given, any(), &kept)));
    assert_eq!(r, SnapshotError::Refused(refused(VtDigestSubject::StateRoot, 1 << 24)));
    small("a whole snapshot's state root", n);

    // the same-head check: the chunk's version key, the trusted one's, then the chunk's roots
    let mut reader = vt.snapshot_reader(trusted.clone(), any()).unwrap();
    assert_eq!(
        reader.feed(SnapshotChunk::Head(wide_trusted.clone())),
        Err(SnapshotError::Refused(wide_history.clone()))
    );
    let unkeyed_head = Head { version: unkeyed, ..wide_trusted.clone() };
    assert_eq!(reader.feed(SnapshotChunk::Head(unkeyed_head)), Err(SnapshotError::Refused(no_key.clone())));
    reader.feed(chunks[0].clone()).unwrap();
    for c in chunks.iter().skip(1).take_while(|c| matches!(c, SnapshotChunk::State(_))) {
        reader.feed(c.clone()).unwrap();
    }
    // a history chunk's state roots, after its count and item total and before any version is encoded
    let history = SnapshotChunk::History(vec![(unkeyed, root.clone()), (1, wide.clone())]);
    let (r, n) = touching(|| reader.feed(history));
    assert_eq!(r, Err(SnapshotError::Refused(refused(VtDigestSubject::StateRoot, 1 << 24))));
    small("a history chunk's state root", n);
    assert_eq!(
        reader.feed(SnapshotChunk::History(Vec::new())),
        Err(snapshot(VtSnapshotRefusal::ChunkSize {
            part: VtSnapshotPart::History,
            actual: 0,
            maximum: MAX_CHUNK_ENTRIES as u64,
        })),
        "its count first"
    );

    // a delta: its parent's roots before its root is computed; a head root of another width matches no recomputed root,
    // named by its width and never hex-encoded
    let mut replica = Replica::empty(vt.clone());
    let first = vt.decode_delta(&value(&v.commits[0].delta)).unwrap();
    let mut wide_state = first.clone();
    wide_state.head.state_root = wide.clone();
    let (r, n) = touching(|| replica.apply_delta(&wide_state));
    let computed = hex::encode(&bytes(&v.commits[0].state_root));
    assert_eq!(
        r,
        Err(VersionedTrieError::RootMismatch {
            component: VtRootComponent::State,
            expected: Some(TrustedRoot::Width { bytes: 1 << 24 }),
            computed: Some(computed),
        })
    );
    small("a delta's state root", n);
    replica.apply_delta(&first).unwrap();
    let mut second = vt.decode_delta(&value(&v.commits[1].delta)).unwrap();
    second.parent.as_mut().unwrap().state_root = wide.clone();
    let (r, n) = touching(|| replica.apply_delta(&second));
    assert_eq!(r, Err(refused(VtDigestSubject::StateRoot, 1 << 24)), "a delta's parent");
    small("a delta's parent", n);
}

#[test]
fn proofs() {
    let (v, vt) = setup();
    let root = d(&v.root);
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    // 2^60 leaves in 60 allocations
    let shared = (0..60).fold(Value::text("a"), |v, _| Value::array(vec![v.clone(), v]).unwrap());
    for p in &v.proofs {
        let pr = proof(&vt, p);
        let claims: Vec<(StateKey, Option<Value>)> =
            p.claims.iter().flatten().map(|c| (key(&c.key), c.value.as_deref().map(value))).collect();
        let answer = p.answer.as_ref().map(|a| a.version.zip(a.state_root.as_deref().map(d)));
        let kind = match p.kind {
            VtKind::State => {
                let state = vt.verify_state(&root, &pr).unwrap();
                for (k, x) in &claims {
                    assert!(state.holds(k, x.as_ref()).unwrap(), "{}: {k}", p.name);
                    // a different claim is false
                    assert!(!state.holds(k, Some(&Value::text("other"))).unwrap(), "{}: {k} other", p.name);
                    // a compact claim with 2^60 leaves is not held, and is never committed (expanded) to say so
                    assert!(!state.holds(k, Some(&shared)).unwrap(), "{}: {k} shared", p.name);
                    // absent equals null: a null claim is a claim of absence
                    assert_eq!(state.holds(k, Some(&Value::Null)).unwrap(), x.is_none(), "{}: {k} null", p.name);
                }
                for l in p.listings.iter().flatten() {
                    let ns = StateNamespace::parse(&l.namespace).unwrap();
                    let expected: Vec<(StateKey, Digest<H>)> =
                        l.entries.iter().map(|e| (key(&e.key), vt.value_hash(&value(&e.value)).unwrap())).collect();
                    assert_eq!(state.namespace(&ns).unwrap(), expected, "{}: {}", p.name, l.namespace);
                }
                // a state proof is not a head proof, nor about a version
                assert_eq!(vt.verify_version(&root, &pr, &1), Err(malformed(VtMalformedReason::MissingVersion)));
                "state"
            }
            VtKind::Historical => {
                let state = vt.verify_historical_key(&root, &pr, &p.at.unwrap()).unwrap();
                for (k, x) in &claims {
                    assert!(state.holds(k, x.as_ref()).unwrap(), "{}: {k}", p.name);
                }
                assert_eq!(
                    vt.verify_state(&root, &pr).map(drop),
                    Err(malformed(VtMalformedReason::HistoricalProofForCurrent))
                );
                "historical"
            }
            VtKind::Version => {
                let at = p.at.unwrap();
                assert_eq!(
                    vt.verify_version(&root, &pr, &at).unwrap(),
                    answer.clone().unwrap().map(|(_, s)| s),
                    "{}",
                    p.name
                );
                let key_hex = |u: u64| version_hex(&vt.vkey(&u).unwrap());
                assert_eq!(
                    vt.verify_version(&root, &pr, &(at + 1)),
                    Err(malformed(VtMalformedReason::VersionMismatch {
                        actual: key_hex(at),
                        expected: key_hex(at + 1)
                    }))
                );
                if answer.unwrap().is_none() {
                    assert_eq!(
                        vt.verify_historical_key(&root, &pr, &at).map(drop),
                        Err(VersionedTrieError::UnknownVersion { version: key_hex(at) })
                    );
                }
                "version"
            }
            VtKind::AsOf => {
                assert_eq!(vt.verify_as_of(&root, &pr, &p.at.unwrap()).unwrap(), answer.unwrap(), "{}", p.name);
                "asOf"
            }
            VtKind::Head => {
                let head = vt.verify_head(&root, &pr).unwrap();
                assert_eq!(vt.root(&head).unwrap(), root);
                "head"
            }
            VtKind::Versions => {
                let versions: Vec<(u64, Digest<H>)> = p
                    .versions
                    .iter()
                    .flatten()
                    .map(|x| (x.version.unwrap(), d(x.state_root.as_deref().unwrap())))
                    .collect();
                let (from, until) = (p.at.unwrap(), p.until);
                assert!(vt.verify_versions(&root, &pr, &from, until.as_ref(), &versions).unwrap(), "{}", p.name);
                assert!(!vt.verify_versions(&root, &pr, &from, until.as_ref(), &versions[1..]).unwrap(), "{}", p.name);
                let mut wrong = versions.clone();
                wrong[0].1 = root.clone();
                assert!(!vt.verify_versions(&root, &pr, &from, until.as_ref(), &wrong).unwrap(), "{}", p.name);
                "versions"
            }
        };
        *counts.entry(kind).or_default() += 1;
        // against another root, every check is a root mismatch
        let other = vt.hashing().empty();
        assert_eq!(
            vt.verify_head(&other, &pr),
            Err(VersionedTrieError::RootMismatch {
                component: VtRootComponent::Root,
                expected: Some(trusted_root(&other)),
                computed: Some(computed_root(&root)),
            }),
            "{}",
            p.name
        );
    }
    eprintln!("versioned trie: {} proofs {counts:?}", v.proofs.len());
    assert!(counts.contains_key("versions"), "the vectors carry versions proofs");
}

#[test]
fn deltas_replay_through_a_replica() {
    let (v, vt) = setup();
    let mut replica = Replica::empty(vt.clone());
    for c in &v.commits {
        let delta = vt.decode_delta(&value(&c.delta)).unwrap();
        assert_eq!(delta.head.version, c.version);
        let upserts: Vec<(String, String)> = delta
            .upserts
            .iter()
            .map(|(k, x)| (k.to_string(), dilf4s_core::hex::encode(&cbor::encode(x).unwrap())))
            .collect();
        let expected: Vec<(String, String)> = c.upserts.iter().map(|e| (e.key.clone(), e.value.clone())).collect();
        assert_eq!(upserts, expected, "version {}", c.version);
        assert_eq!(delta.removes.iter().map(ToString::to_string).collect::<Vec<_>>(), c.removes);
        // a delta out of order is refused, and leaves the replica as it was
        let before = replica.root().unwrap();
        replica.apply_delta(&delta).unwrap_or_else(|e| panic!("version {}: {e}", c.version));
        let head = replica.head().unwrap();
        assert_eq!((&head.state_root, &head.history_root), (&d(&c.state_root), &d(&c.history_root)));
        assert_eq!(replica.root().unwrap(), Some(d(&c.root)));
        let again = replica.apply_delta(&delta).unwrap_err();
        assert_eq!(
            again,
            VersionedTrieError::RootMismatch {
                component: VtRootComponent::Parent,
                expected: Some(trusted_root(&d(&c.root))),
                computed: before.as_ref().map(computed_root),
            },
            "a replayed delta: the replica's root, and the parent the delta claims"
        );
        assert_ne!(before, replica.root().unwrap());
    }
    assert_eq!(replica.root().unwrap(), Some(d(&v.root)));
    eprintln!("versioned trie: {} deltas replayed", v.commits.len());
}

fn kat_head(v: &VersionedTrieVectors) -> Head<u64, H> {
    Head { version: v.head.version, state_root: d(&v.head.state_root), history_root: d(&v.head.history_root) }
}

/// A budget no snapshot here reaches.
fn any() -> SnapshotBudget {
    SnapshotBudget::new(SnapshotBudget::MAX_LIMIT, SnapshotBudget::MAX_LIMIT).unwrap()
}

/// The refusal of a read that must fail (a replica has no `Debug`).
fn refusal(r: Result<Replica<U64Key, H>, SnapshotError>) -> SnapshotError {
    match r {
        Ok(_) => panic!("the snapshot was accepted"),
        Err(e) => e,
    }
}

/// The entries and versions a chunk sequence carries, as a whole snapshot of `trusted`.
fn whole(trusted: &Head<u64, H>, chunks: &[SnapshotChunk<u64, H>]) -> Snapshot<u64, H> {
    let mut snapshot = Snapshot { head: trusted.clone(), entries: Vec::new(), history: Vec::new() };
    for c in chunks {
        match c {
            SnapshotChunk::Head(_) => {}
            SnapshotChunk::State(es) => snapshot.entries.extend(es.iter().cloned()),
            SnapshotChunk::History(vs) => snapshot.history.extend(vs.iter().cloned()),
        }
    }
    snapshot
}

/// A chunk's items and bytes as the reader budget counts them (versioned-trie.md section 7).
fn charge(vt: &Vt, chunk: &SnapshotChunk<u64, H>) -> (u64, u64) {
    match chunk {
        SnapshotChunk::Head(_) => (0, 0),
        SnapshotChunk::State(es) => (
            es.len() as u64,
            es.iter().map(|(k, v)| (k.as_bytes().len() + cbor::encode(v).unwrap().len()) as u64).sum(),
        ),
        SnapshotChunk::History(vs) => {
            (vs.len() as u64, vs.iter().map(|(u, s)| (vt.vkey(u).unwrap().len() + s.as_bytes().len()) as u64).sum())
        }
    }
}

#[test]
fn snapshot_restores_the_root() {
    let (v, vt) = setup();
    let trusted = kat_head(&v);
    let chunks: Vec<SnapshotChunk<u64, H>> =
        v.snapshot.chunks.iter().map(|c| vt.decode_chunk(&bytes(c)).unwrap()).collect();
    assert!(chunks.len() > 3);
    let whole_snapshot = whole(&trusted, &chunks);
    let replica = vt.read_snapshot(trusted.clone(), any(), chunks.clone()).unwrap();
    assert_eq!(replica.root().unwrap(), Some(d(&v.root)));
    let again = Replica::from_snapshot(&vt, trusted.clone(), any(), &whole_snapshot).unwrap();
    assert_eq!(again.root().unwrap(), Some(d(&v.root)));

    // the same state as following every delta
    let mut followed = Replica::empty(vt.clone());
    for c in &v.commits {
        followed.apply_delta(&vt.decode_delta(&value(&c.delta)).unwrap()).unwrap();
    }
    assert_eq!(followed.entries().collect::<Vec<_>>(), replica.entries().collect::<Vec<_>>());
    assert_eq!(
        replica.entries().map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>(),
        whole_snapshot.entries,
        "the replica holds the snapshot's entries, in key order"
    );
    assert!(whole_snapshot.entries.iter().all(|(k, v)| replica.get(k) == Some(v)));

    // refusals: another trusted head, reordered, truncated, a second head, state after history
    let other = Head { version: trusted.version + 1, ..trusted.clone() };
    assert_eq!(refusal(vt.read_snapshot(other, any(), chunks.clone())), snapshot(VtSnapshotRefusal::UntrustedHead));
    let (SnapshotChunk::State(first), SnapshotChunk::State(second)) = (&chunks[1], &chunks[2]) else {
        panic!("the first two chunks after the head are state chunks")
    };
    let mut swapped = chunks.clone();
    swapped.swap(1, 2);
    let show = |k: &StateKey| Preview::of(&hex::encode(k.as_bytes()));
    assert_eq!(
        refusal(vt.read_snapshot(trusted.clone(), any(), swapped)),
        snapshot(VtSnapshotRefusal::KeysOutOfOrder {
            previous: show(&second.last().unwrap().0),
            next: show(&first[0].0),
        }),
        "the second state chunk's last key, then the first's first, each by a preview of its hex"
    );
    let truncated = chunks[..chunks.len() - 1].to_vec();
    assert_eq!(
        refusal(vt.read_snapshot(trusted.clone(), any(), truncated)),
        snapshot(VtSnapshotRefusal::IncompleteHistory)
    );
    let mut extra = chunks.clone();
    extra.push(chunks[0].clone());
    assert_eq!(refusal(vt.read_snapshot(trusted.clone(), any(), extra)), snapshot(VtSnapshotRefusal::RepeatedHead));
    let mut after = chunks.clone();
    after.push(chunks[1].clone());
    assert_eq!(refusal(vt.read_snapshot(trusted.clone(), any(), after)), snapshot(VtSnapshotRefusal::AfterHeadVersion));
    let first_state = chunks.iter().position(|c| matches!(c, SnapshotChunk::State(_))).unwrap();
    let mut late = chunks[..chunks.len() - 1].to_vec();
    late.push(chunks[first_state].clone());
    assert_eq!(refusal(vt.read_snapshot(trusted.clone(), any(), late)), snapshot(VtSnapshotRefusal::StateAfterHistory));
    assert_eq!(
        refusal(vt.read_snapshot(trusted.clone(), any(), chunks[1..].to_vec())),
        snapshot(VtSnapshotRefusal::MissingInitialHead)
    );
    // a null value, an empty chunk
    let mut reader = vt.snapshot_reader(trusted.clone(), any()).unwrap();
    reader.feed(chunks[0].clone()).unwrap();
    assert_eq!(
        reader.feed(SnapshotChunk::State(vec![(key("a"), Value::Null)])),
        Err(snapshot(VtSnapshotRefusal::NullValue { key: Preview::of("a") }))
    );
    assert_eq!(
        reader.feed(SnapshotChunk::State(vec![])),
        Err(snapshot(VtSnapshotRefusal::ChunkSize {
            part: VtSnapshotPart::State,
            actual: 0,
            maximum: MAX_CHUNK_ENTRIES as u64
        }))
    );
    // a self-consistent snapshot of another state does not rebuild the trusted roots, whole or as a stream: the
    // reader ends only in a replica, so no entry of it is ever handed out
    let mut forged = whole_snapshot.clone();
    forged.entries[0].1 = Value::int(12345);
    let forged_state = |e: SnapshotError| match e.into_wire() {
        VersionedTrieError::RootMismatch { component, expected, computed: rebuilt } => {
            assert_eq!(component, VtRootComponent::State, "the state root is rebuilt first");
            assert_eq!(expected, Some(trusted_root(&trusted.state_root)), "the trusted root");
            assert_ne!(rebuilt, Some(computed_root(&trusted.state_root)), "the forged entries rebuild another root");
            rebuilt
        }
        other => panic!("expected a state RootMismatch, got {other:?}"),
    };
    let whole_computed = forged_state(refusal(Replica::from_snapshot(&vt, trusted.clone(), any(), &forged)));
    let mut forged_chunks = chunks.clone();
    if let SnapshotChunk::State(es) = &mut forged_chunks[first_state] {
        es[0].1 = Value::int(12345);
    }
    let mut reader = vt.snapshot_reader(trusted.clone(), any()).unwrap();
    for c in forged_chunks {
        reader.feed(c).unwrap();
    }
    assert_eq!(forged_state(refusal(reader.finish())), whole_computed, "streamed or whole, the same forged root");
    // a chunk over 4 MiB is refused before decoding
    assert_eq!(
        vt.decode_chunk(&vec![0u8; (1 << 22) + 1]),
        Err(VersionedTrieError::TooLarge { subject: VtLimitSubject::SnapshotChunk, limit: MAX_CHUNK_BYTES })
    );
    // bytes that are not canonical CBOR, and a value that is not a chunk, keep the codec's refusal
    assert_eq!(
        vt.decode_chunk(&[0xff]),
        Err(malformed(VtMalformedReason::Value {
            cause: DecodeRefusal::Canonical { cause: cbor::decode(&[0xff]).unwrap_err() },
        }))
    );
    assert_eq!(
        vt.decode_chunk(&[0x01]),
        Err(malformed(VtMalformedReason::Value {
            cause: DecodeRefusal::Decode {
                reason: DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Int },
                path: Vec::new(),
                depth: 0,
            },
        }))
    );
    eprintln!("versioned trie: snapshot of {} chunks restored", chunks.len());
}

#[test]
fn snapshot_budget() {
    let (v, vt) = setup();
    let trusted = kat_head(&v);
    let chunks: Vec<SnapshotChunk<u64, H>> =
        v.snapshot.chunks.iter().map(|c| vt.decode_chunk(&bytes(c)).unwrap()).collect();
    let charges: Vec<(u64, u64)> = chunks.iter().map(|c| charge(&vt, c)).collect();
    let (items, bytes): (u64, u64) = charges.iter().fold((0, 0), |(i, b), (ci, cb)| (i + ci, b + cb));
    let budget = |i, b| SnapshotBudget::new(i, b).unwrap();
    let read = |b| vt.read_snapshot(trusted.clone(), b, chunks.clone());
    let whole_read = |b| Replica::from_snapshot(&vt, trusted.clone(), b, &whole(&trusted, &chunks));

    // exactly at the budget: accepted, whether streamed or whole
    assert_eq!(read(budget(items, bytes)).unwrap().root().unwrap(), Some(d(&v.root)));
    assert_eq!(whole_read(budget(items, bytes)).unwrap().root().unwrap(), Some(d(&v.root)));
    // one past it: refused by the last chunk, with the limit and the total it would reach
    let over_items = SnapshotError::OverBudget { resource: SnapshotResource::Items, limit: items - 1, reached: items };
    assert_eq!(refusal(read(budget(items - 1, bytes))), over_items);
    let over_bytes = SnapshotError::OverBudget { resource: SnapshotResource::Bytes, limit: bytes - 1, reached: bytes };
    assert_eq!(refusal(read(budget(items, bytes - 1))), over_bytes);
    // the last chunk is history, so is the whole read's last; its chunks differ, but its totals are the same
    assert_eq!(refusal(whole_read(budget(items - 1, bytes))), over_items);
    assert_eq!(refusal(whole_read(budget(items, bytes - 1))), over_bytes);
    // in the wire family, over budget is TooLarge of the snapshot's total, with the budget's limit
    assert_eq!(
        refusal(read(budget(items - 1, bytes))).into_wire(),
        VersionedTrieError::TooLarge {
            subject: VtLimitSubject::SnapshotTotal { resource: SnapshotResource::Items },
            limit: items - 1
        }
    );
    assert_eq!(
        refusal(read(budget(items, bytes - 1))).into_wire(),
        VersionedTrieError::TooLarge {
            subject: VtLimitSubject::SnapshotTotal { resource: SnapshotResource::Bytes },
            limit: bytes - 1
        }
    );

    // a budget the state fills exactly: the first history chunk is refused, and the reader keeps what it had
    let first_history = chunks.iter().position(|c| matches!(c, SnapshotChunk::History(_))).unwrap();
    let state_items: u64 = charges[..first_history].iter().map(|c| c.0).sum();
    let mut reader = vt.snapshot_reader(trusted.clone(), budget(state_items, bytes)).unwrap();
    for c in &chunks[..first_history] {
        reader.feed(c.clone()).unwrap();
    }
    assert_eq!(
        reader.feed(chunks[first_history].clone()).unwrap_err(),
        SnapshotError::OverBudget {
            resource: SnapshotResource::Items,
            limit: state_items,
            reached: state_items + charges[first_history].0,
        }
    );
    assert_eq!(
        refusal(reader.finish()),
        snapshot(VtSnapshotRefusal::IncompleteHistory),
        "the refused chunk was not kept"
    );
    // a zero budget refuses the first state chunk, with nothing kept
    assert_eq!(
        refusal(read(budget(0, bytes))),
        SnapshotError::OverBudget { resource: SnapshotResource::Items, limit: 0, reached: charges[1].0 }
    );

    // order within a chunk: the item total before its other rules, and they before the byte total
    let mut reader = vt.snapshot_reader(trusted.clone(), budget(0, 0)).unwrap();
    reader.feed(chunks[0].clone()).unwrap();
    assert_eq!(
        reader.feed(SnapshotChunk::State(vec![(key("a"), Value::Null)])).unwrap_err(),
        SnapshotError::OverBudget { resource: SnapshotResource::Items, limit: 0, reached: 1 }
    );
    let mut reader = vt.snapshot_reader(trusted.clone(), budget(items, 0)).unwrap();
    reader.feed(chunks[0].clone()).unwrap();
    assert_eq!(
        reader.feed(SnapshotChunk::State(vec![(key("a"), Value::Null)])),
        Err(snapshot(VtSnapshotRefusal::NullValue { key: Preview::of("a") }))
    );
    assert_eq!(
        reader.feed(SnapshotChunk::State(vec![(key("a"), Value::int(1))])).unwrap_err(),
        SnapshotError::OverBudget { resource: SnapshotResource::Bytes, limit: 0, reached: 1 + 1 }
    );

    // limits past 2^53 - 1 are refused when the budget is made
    assert_eq!(
        SnapshotBudget::new(SnapshotBudget::MAX_LIMIT + 1, 0),
        Err(SnapshotBudgetOutOfRange { resource: SnapshotResource::Items, requested: SnapshotBudget::MAX_LIMIT + 1 })
    );
    assert_eq!(
        SnapshotBudget::new(0, u64::MAX),
        Err(SnapshotBudgetOutOfRange { resource: SnapshotResource::Bytes, requested: u64::MAX })
    );
    eprintln!("versioned trie: snapshot budget of {items} items and {bytes} bytes");
}

/// The `snapshot.budgets` rows, by exact name, in order.
const BUDGET_ROWS: [&str; 11] = [
    "items and bytes at the snapshot's totals",
    "items one under the snapshot's total",
    "items one over the snapshot's total",
    "bytes one under the snapshot's total",
    "bytes one over the snapshot's total",
    "items and bytes each one under: the items first",
    "a zero budget: the first state chunk's items first",
    "bytes up to the first state chunk: the second is refused",
    "items up to the state: the first history chunk is refused",
    "items up to the first state chunk, and bytes one under: the second state chunk's items",
    "the largest budget, 2^53 - 1 of each",
];

/// Every `snapshot.budgets` row: the reader's outcome on the committed chunks within the row's budget, whole: accepted,
/// or the first refused chunk's index, its refusal in the wire family and the total it would reach.
#[test]
fn snapshot_budget_rows() {
    let (v, vt) = setup();
    let trusted = kat_head(&v);
    let chunks: Vec<SnapshotChunk<u64, H>> =
        v.snapshot.chunks.iter().map(|c| vt.decode_chunk(&bytes(c)).unwrap()).collect();
    assert_eq!(v.snapshot.budgets.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), BUDGET_ROWS, "the rows");
    for row in &v.snapshot.budgets {
        let mut reader =
            vt.snapshot_reader(trusted.clone(), SnapshotBudget::new(row.items, row.bytes).unwrap()).unwrap();
        let refused = chunks.iter().enumerate().find_map(|(i, c)| reader.feed(c.clone()).err().map(|e| (i, e)));
        let outcome = match refused {
            None => match reader.finish() {
                Ok(_) => VtBudgetOutcome::Accepted,
                Err(e) => panic!("{}: the read chunks refused: {e:?}", row.name),
            },
            Some((i, SnapshotError::OverBudget { resource, limit, reached })) => {
                VtBudgetOutcome::VtOverBudget(VtOverBudget {
                    chunk: i as u64,
                    error: SnapshotError::OverBudget { resource, limit, reached }.into_wire(),
                    reached,
                })
            }
            Some((i, other)) => panic!("{}: chunk {i} refused other than by the budget: {other:?}", row.name),
        };
        assert_eq!(outcome, row.outcome, "{}", row.name);
    }
}

/// Every `stateKeys`, `stateKeyBytes` and `namespaces` row: the SDK's outcome is the row's whole, a refusal exactly the
/// reference's.
#[test]
fn state_keys() {
    let (v, _) = setup();
    assert_eq!(
        (v.state_keys.len(), refused_rows(v.state_keys.iter().map(|c| &c.outcome))),
        (34, 26),
        "state keys, refused"
    );
    assert_eq!(
        (v.state_key_bytes.len(), refused_rows(v.state_key_bytes.iter().map(|c| &c.outcome))),
        (8, 6),
        "state key bytes, refused"
    );
    assert_eq!(
        (v.namespaces.len(), refused_rows(v.namespaces.iter().map(|c| &c.outcome))),
        (8, 5),
        "namespaces, refused"
    );
    for c in &v.state_keys {
        assert_eq!(key_outcome(StateKey::parse(&c.key)), c.outcome, "state key {:?}", c.key);
        // the schema's state key: its size in UTF-8 bytes, then its pattern
        let schema = (1..=STATE_KEY_MAX_LENGTH).contains(&c.key.len()) && TextPattern::StateKey.matches(&c.key);
        assert_eq!(schema, c.schema == VtSchemaOutcome::Accepted, "{:?} schema", c.key);
    }
    for c in &v.state_key_bytes {
        assert_eq!(key_outcome(StateKey::from_bytes(&bytes(&c.bytes))), c.outcome, "state key bytes {}", c.bytes);
    }
    for c in &v.namespaces {
        assert_eq!(key_outcome(StateNamespace::parse(&c.namespace)), c.outcome, "namespace {:?}", c.namespace);
    }
    assert!(StateNamespace::parse("fiber").is_ok());
    assert!(StateNamespace::parse(&"x".repeat(255)).is_err());
    assert!(StateNamespace::parse(&["a"; 16].join("/")).is_err());
    assert!(StateNamespace::parse(&["a"; 15].join("/")).is_ok());
    let ns = StateNamespace::parse("fiber").unwrap();
    assert!(ns.contains(&key("fiber/1")) && !ns.contains(&key("fiberx/1")) && !ns.contains(&key("fiber")));
    assert!(StateKey::from_bytes(&[0xff]).is_err());
    eprintln!("versioned trie: {} state keys", v.state_keys.len());
}

/// The coverage gate (conformance.md section 6) for `StateKeyError`: every kind of the schema's `state-key-error-kind`
/// has a row, read from the row's whole refusal. The SDK's error is the schema's generated family, so every SDK kind
/// has a row too.
#[test]
fn every_state_key_error_kind_has_a_row() {
    let (v, _) = setup();
    let outcomes = v
        .state_keys
        .iter()
        .map(|c| &c.outcome)
        .chain(v.state_key_bytes.iter().map(|c| &c.outcome))
        .chain(v.namespaces.iter().map(|c| &c.outcome));
    let pinned: Vec<StateKeyErrorKind> = outcomes
        .filter_map(|o| match o {
            VtStateKeyOutcome::VtStateKeyRefusal(r) => Some(r.error.kind()),
            VtStateKeyOutcome::Accepted => None,
        })
        .collect();
    for kind in StateKeyErrorKind::ALL {
        assert!(pinned.contains(&kind), "no row pins {kind:?}");
    }
}

/// conformance.md section 8: a 1 MiB key or trie key is refused by its length, as a preview or a size.
#[test]
fn a_huge_state_key_is_refused_with_a_bounded_error() {
    let huge = 1usize << 20;
    let text = StateKey::parse(&"a/".repeat(huge / 2)).unwrap_err();
    let bytes = StateKey::from_bytes(&vec![0xff; huge]).unwrap_err();
    let namespace = StateNamespace::parse(&"x".repeat(huge)).unwrap_err();
    for e in [&text, &bytes, &namespace] {
        let rendered = format!("{e}{e:?}");
        assert!(rendered.len() <= 1024, "the refusal renders {} bytes", rendered.len());
        assert!(
            dilf4s_proofs::versioned::input(e).is_none_or(|p| p.head().chars().count() <= 32),
            "a preview of at most 32 code points"
        );
    }
    assert_eq!(text, StateKeyError::TooLong { limit: 256 });
    assert_eq!(bytes, StateKeyError::TooLong { limit: 256 });
    assert_eq!(namespace, StateKeyError::TooLong { limit: 256 });
    assert_eq!(
        StateKey::parse("a/B/c").unwrap_err(),
        StateKeyError::InvalidSegment { key: dilf4s_core::Preview::of("a/B/c"), segment: 1 }
    );
}

#[test]
fn version_keys() {
    let k = U64Key::default();
    assert_eq!(k.encode(&258).unwrap(), vec![0, 0, 0, 0, 0, 0, 1, 2]);
    assert_eq!(k.decode(&[0, 0, 0, 0, 0, 0, 1, 2]).unwrap(), 258);
    assert_eq!(
        k.encode(&u64::MAX),
        Err(invalid(VersionRefusal::ValueRange { negative: false, bits: 64, maximum: MAX_VERSION }))
    );
    assert_eq!(k.decode(&[0xff; 8]), Err(invalid(VersionRefusal::EncodedRange { bits: 64, maximum: MAX_VERSION })));
    assert_eq!(k.decode(&[0; 7]), Err(invalid(VersionRefusal::EncodedWidth { expected: 8, actual: 7 })));
    let two = U64Key::new(2).unwrap();
    assert_eq!(two.encode(&0xffff).unwrap(), vec![0xff, 0xff]);
    assert_eq!(
        two.encode(&0x1_0000),
        Err(invalid(VersionRefusal::ValueRange { negative: false, bits: 17, maximum: 0xffff }))
    );
    let long_width = Err(invalid(VersionRefusal::Width { format: VersionKeyFormat::UnsignedLong, maximum: 8 }));
    assert_eq!(U64Key::new(0), long_width);
    assert_eq!(U64Key::new(9), long_width);
    let b = BytesKey::new(16).unwrap();
    assert_eq!(b.encode(&vec![1; 16]).unwrap(), vec![1; 16]);
    assert_eq!(b.encode(&vec![1; 15]), Err(invalid(VersionRefusal::EncodedWidth { expected: 16, actual: 15 })));
    let bytes_width = Err(invalid(VersionRefusal::Width { format: VersionKeyFormat::Bytes, maximum: 1024 }));
    assert_eq!(BytesKey::new(0), bytes_width);
    assert_eq!(BytesKey::new(1025), bytes_width);
    assert!(VersionedTrie::<BytesKey, H>::new(b).is_ok());
}

fn tamper_top(p: &VersionedTrieProof<u64, H>) -> VersionedTrieProof<u64, H> {
    let mut records = p.top.to_records();
    for r in &mut records {
        if let TrieRecord::TrieLeaf(l) = r {
            l.v[0] ^= 1;
            break;
        }
    }
    VersionedTrieProof { top: TrieProof::from_records(&records).unwrap(), ..p.clone() }
}

#[test]
fn refusals() {
    let (v, vt) = setup();
    let root = d(&v.root);
    let find = |kind: VtKind| v.proofs.iter().find(|p| p.kind == kind).unwrap();
    let state = proof(&vt, find(VtKind::State));
    // a tampered top trie no longer hashes to the root: a trie root mismatch, an error here
    let tampered = tamper_top(&state);
    let tampered_root = tampered.top.compute_root(vt.hashing(), vt.top_mode()).unwrap();
    assert_eq!(
        vt.verify_state(&root, &tampered).map(drop),
        Err(VersionedTrieError::Trie {
            error: TrieError::RootMismatch {
                expected: hex::encode(root.as_bytes()),
                computed: hex::encode(tampered_root.as_bytes()),
            },
        })
    );
    // a head claiming another state root does not bind
    let mut forged = state.clone();
    forged.head.state_root = forged.head.history_root.clone();
    assert_eq!(
        vt.verify_state(&root, &forged).map(drop),
        Err(VersionedTrieError::RootMismatch {
            component: VtRootComponent::Root,
            expected: Some(trusted_root(&root)),
            computed: Some(computed_root(&vt.root(&forged.head).unwrap())),
        })
    );
    // no state part
    let none = VersionedTrieProof { state: None, ..state.clone() };
    assert_eq!(
        vt.verify_state(&root, &none).map(drop),
        Err(malformed(VtMalformedReason::MissingProof { part: VtProofPart::State }))
    );
    // a key the state proof does not reach
    let s = vt.verify_state(&root, &state).unwrap();
    let far = key("zzz/never/proven");
    let uncovered = VersionedTrieError::NotCovered { query: VtProofQuery::Key { key: far.preview() } };
    match s.lookup(&far) {
        Ok(None) => {}
        Err(e) => assert_eq!(e, uncovered),
        other => panic!("{other:?}"),
    }
    // the lookup decides first, so a vast claim on such a key fails the same way, without being committed
    let shared = (0..60).fold(Value::text("a"), |v, _| Value::array(vec![v.clone(), v]).unwrap());
    match (s.lookup(&far), s.holds(&far, Some(&shared))) {
        (Ok(None), Ok(false)) => {}
        (Err(a), Err(b)) => assert_eq!((a, b), (uncovered.clone(), uncovered)),
        other => panic!("{other:?}"),
    }
    // the head proof's history without its tail, against the version check: the as-of proof answers the version
    let head = proof(&vt, find(VtKind::Head));
    assert!(vt.verify_head(&root, &head).is_ok());
    let no_history = VersionedTrieProof { history: None, ..head.clone() };
    assert_eq!(
        vt.verify_head(&root, &no_history),
        Err(malformed(VtMalformedReason::MissingProof { part: VtProofPart::History }))
    );
    // an as-of answer of another version, or after t
    let as_of = v
        .proofs
        .iter()
        .find(|p| p.kind == VtKind::AsOf && p.answer.as_ref().is_some_and(|a| a.version.is_some()))
        .unwrap();
    let mut pr = proof(&vt, as_of);
    let t = as_of.at.unwrap();
    let key_hex = |u: u64| version_hex(&vt.vkey(&u).unwrap());
    pr.at.as_mut().unwrap().version = t + 1;
    assert_eq!(
        vt.verify_as_of(&root, &pr, &t),
        Err(malformed(VtMalformedReason::AnswerAfterTarget { answer: key_hex(t + 1), target: key_hex(t) }))
    );
    pr.at.as_mut().unwrap().version = 1;
    assert_eq!(
        vt.verify_as_of(&root, &pr, &t),
        Err(VersionedTrieError::NotCovered { query: VtProofQuery::HistoryThrough { version: key_hex(t) } }),
        "an earlier answer needs history the proof does not reach"
    );
    // a malformed proof value
    assert_eq!(
        vt.decode_proof(&Value::int(1)).map(drop),
        Err(malformed(VtMalformedReason::Value {
            cause: DecodeRefusal::Decode {
                reason: DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Int },
                path: Vec::new(),
                depth: 0,
            },
        }))
    );
}

/// The default version key stops at `2^63 - 1`: `key` is `int_to_bytes [version, 8]`, and decoding it gives the row's
/// whole outcome: the version, or the reference's refusal (`EncodedRange`, by the key's bit length). Encoding a version
/// past the cap is no row's (the reference holds no such version): this SDK's own refusal of it is exact here,
/// `ValueRange` by the version's sign and bit length, keyed by the row's version.
#[test]
fn version_key_vectors() {
    let (v, _) = setup();
    let k = U64Key::default();
    let past_the_cap = invalid(VersionRefusal::ValueRange { negative: false, bits: 64, maximum: MAX_VERSION });
    let on_encode: BTreeMap<u64, VersionedTrieError> =
        [1 << 63, (1 << 63) + 1, u64::MAX].into_iter().map(|version| (version, past_the_cap.clone())).collect();
    let refused: Vec<u64> =
        v.version_keys.iter().filter(|c| c.outcome != VtVersionKeyOutcome::Accepted).map(|c| c.version).collect();
    assert_eq!(v.version_keys.len(), 9, "version keys");
    assert_eq!(refused, on_encode.keys().copied().collect::<Vec<_>>(), "the refused rows, and no other");
    for c in &v.version_keys {
        let key = bytes(&c.key);
        assert_eq!(key, c.version.to_be_bytes().to_vec(), "version {}: int_to_bytes [v, 8]", c.version);
        let decoded = match k.decode(&key) {
            Ok(version) => {
                assert_eq!(version, c.version, "decode {}: the version", c.version);
                Ok(VtVersionKeyOutcome::Accepted)
            }
            Err(VersionedTrieError::InvalidVersion { reason }) => {
                Ok(VtVersionKeyOutcome::VtInvalidVersion(VtInvalidVersion { reason }))
            }
            Err(other) => Err(other),
        };
        assert_eq!(decoded, Ok(c.outcome.clone()), "decode {}: the row's whole outcome", c.version);
        let encoded = k.encode(&c.version);
        match on_encode.get(&c.version) {
            None => assert_eq!(encoded, Ok(key), "encode {}: the key", c.version),
            Some(refusal) => assert_eq!(encoded, Err(refusal.clone()), "encode {}: past the cap", c.version),
        }
    }
}

/// A compact value whose encoding would be vast is refused by measuring it up to the limit, never by encoding it.
#[test]
fn check_value_refuses_a_shared_expansion_without_expanding_it() {
    use dilf4s_proofs::versioned::{MAX_VALUE_BYTES, check_value};
    let k = key("big");
    let max = usize::try_from(MAX_VALUE_BYTES).unwrap();
    let doubled = |leaf: Value, n: usize| (0..n).fold(leaf, |v, _| Value::array(vec![v.clone(), v]).unwrap());
    let start = std::time::Instant::now();
    // 2^60 leaves in 60 allocations
    let refused = Err(VersionedTrieError::TooLarge {
        subject: VtLimitSubject::StateValue { key: Preview::of("big") },
        limit: MAX_VALUE_BYTES,
    });
    assert_eq!(check_value(&k, &doubled(Value::text("a"), 60)), refused, "the limit, nothing measured");
    // light by weight, over in bytes: each u64::MAX weighs 2 and encodes in 9
    let ints = doubled(Value::int(u64::MAX), 17);
    assert_eq!(check_value(&k, &ints), refused);
    assert!(start.elapsed().as_millis() < 2000, "took {:?}", start.elapsed());
    // the limit itself is exact: a byte string with a 5-byte head
    assert!(check_value(&k, &Value::bytes(vec![0u8; max - 5])).is_ok(), "exactly at the limit");
    assert_eq!(check_value(&k, &Value::bytes(vec![0u8; max - 4])), refused, "one over");
}

/// How the harness gives a `versionErrors` row's "at" to the verifier: the default key decodes it; a bytes key takes it
/// as the version itself, as it is, so a version of another width reaches the verifier.
trait At: VersionKey + Clone {
    fn at(&self, bytes: &[u8]) -> Self::Version;
}

impl At for U64Key {
    fn at(&self, bytes: &[u8]) -> u64 {
        self.decode(bytes).unwrap()
    }
}

impl At for BytesKey {
    fn at(&self, bytes: &[u8]) -> Vec<u8> {
        bytes.to_vec()
    }
}

/// A `versionErrors` case under version key `key`: the refusal its check gives.
fn version_error<K: At>(key: K, c: &VtVersionErrorCase) -> VersionedTrieError {
    let vt = VersionedTrie::<K, H>::new(key).unwrap();
    match c.check {
        VtVersionCheck::Replica => {
            let mut replica = Replica::empty(vt.clone());
            c.deltas
                .as_ref()
                .expect("the deltas")
                .iter()
                .try_for_each(|d| vt.decode_delta(&value(d)).and_then(|d| replica.apply_delta(&d)))
                .unwrap_err()
        }
        VtVersionCheck::Historical => {
            let proof = vt.decode_proof(&value(c.proof.as_ref().unwrap())).unwrap();
            let at = vt.version_key().at(&bytes(c.at.as_ref().unwrap()));
            vt.verify_historical_key(&d(c.root.as_ref().unwrap()), &proof, &at).err().unwrap()
        }
    }
}

/// The key of version `first` of `width` bytes, as the reference builds the rows' versions a < b < c
/// (`VersionedTrieVectors.scala`): its first byte, then `0x30 + i % 0x4f` at each later byte `i`, so a truncated key
/// could not pass for the full one.
fn version_key(first: u8, width: usize) -> Vec<u8> {
    std::iter::once(first).chain((1..width).map(|i| 0x30 + (i % 0x4f) as u8)).collect()
}

/// The reference's refusal of every `versionErrors` row, by its name: the versions a and c committed, b never; at the
/// bytes key's widths, a version one byte short of b refused before the proof is bound.
fn expected_version_errors() -> BTreeMap<String, VersionedTrieError> {
    let mut rows = BTreeMap::new();
    for width in [8, 32, 1024] {
        let key = |first| hex::encode(&version_key(first, width));
        rows.insert(
            format!("replica: version a after c, width {width}"),
            VersionedTrieError::VersionNotIncreasing { head: key(3), next: key(1) },
        );
        rows.insert(
            format!("historical: version b was never committed, width {width}"),
            VersionedTrieError::UnknownVersion { version: key(2) },
        );
        if width != 8 {
            let w = width as u64;
            rows.insert(
                format!("historical precedence: a version one byte short, against another root: the version first, width {width}"),
                invalid(VersionRefusal::EncodedWidth { expected: w, actual: w - 1 }),
            );
        }
    }
    rows
}

/// The versions a refusal names are their keys' full lowercase hex, at the default width and at wide ones up to 1024
/// bytes (conformance.md section 3), and a version of another width is refused before the proof is bound: each case
/// gives exactly the reference's refusal, by its name, and the outcome it records.
#[test]
fn version_errors_name_full_keys() {
    let (v, _) = setup();
    let mut widths: Vec<u64> = v.version_errors.iter().map(|c| c.width).collect();
    widths.dedup();
    assert_eq!(widths, vec![8, 32, 1024]);
    let expected = expected_version_errors();
    assert_eq!(
        v.version_errors.iter().map(|c| c.name.clone()).collect::<std::collections::BTreeSet<_>>(),
        expected.keys().cloned().collect(),
        "every row has its refusal, and no other"
    );
    assert_eq!(v.version_errors.len(), expected.len(), "no row repeats a name");
    for c in &v.version_errors {
        let e = if c.width == 8 {
            version_error(U64Key::default(), c)
        } else {
            version_error(BytesKey::new(u16::try_from(c.width).unwrap()).unwrap(), c)
        };
        assert_eq!(e, expected[&c.name], "{}", c.name);
        let got = match e {
            VersionedTrieError::VersionNotIncreasing { head, next } => {
                VtVersionError::VtVersionNotIncreasing(VtVersionNotIncreasing { head, next })
            }
            VersionedTrieError::UnknownVersion { version } => {
                VtVersionError::VtUnknownVersion(VtUnknownVersion { version })
            }
            VersionedTrieError::InvalidVersion { reason } => {
                VtVersionError::VtInvalidVersion(VtInvalidVersion { reason })
            }
            other => panic!("{}: {other:?}", c.name),
        };
        assert_eq!(got, c.outcome, "{}: the row's outcome", c.name);
        let keys = match &got {
            VtVersionError::VtVersionNotIncreasing(r) => vec![r.head.clone(), r.next.clone()],
            VtVersionError::VtUnknownVersion(r) => vec![r.version.clone()],
            VtVersionError::VtInvalidVersion(_) => vec![],
        };
        assert!(keys.iter().all(|k| k.len() as u64 == 2 * c.width), "{}: keys in full", c.name);
    }
}

/// Cheapest first (conformance.md section 5, stage 1): the versions a caller asks about are its arguments, so a key
/// of another width is refused before the proof is bound, never as the binding's `RootMismatch`: a requested version,
/// either bound of a range, and every claimed version, in that order.
#[test]
fn requested_versions_are_checked_before_the_proof_is_bound() {
    let (v, _) = setup();
    let c = v
        .version_errors
        .iter()
        .find(|c| c.name == "historical: version b was never committed, width 32")
        .expect("the width-32 historical row");
    let vt = VersionedTrie::<BytesKey, H>::new(BytesKey::new(32).unwrap()).unwrap();
    let proof = vt.decode_proof(&value(c.proof.as_ref().unwrap())).unwrap();
    let good = vt.version_key().decode(&bytes(c.at.as_ref().unwrap())).unwrap();
    let short = vec![0x31; 31];
    // a root the proof does not bind to: well-formed versions reach the binding, which refuses it
    let other = vt.hashing().empty();
    let unbound = VersionedTrieError::RootMismatch {
        component: VtRootComponent::Root,
        expected: Some(trusted_root(&other)),
        computed: Some(c.root.clone().unwrap()),
    };
    assert_eq!(vt.verify_version(&other, &proof, &good), Err(unbound.clone()), "a well-formed version");
    assert_eq!(vt.verify_versions(&other, &proof, &good, None, &[]), Err(unbound));
    let refused = Err(invalid(VersionRefusal::EncodedWidth { expected: 32, actual: 31 }));
    assert_eq!(vt.verify_version(&other, &proof, &short).map(drop), refused, "verify_version");
    assert_eq!(vt.verify_historical_key(&other, &proof, &short).map(drop), refused, "historical");
    assert_eq!(vt.verify_as_of(&other, &proof, &short).map(drop), refused, "as of");
    assert_eq!(vt.verify_versions(&other, &proof, &short, None, &[]).map(drop), refused, "from");
    assert_eq!(vt.verify_versions(&other, &proof, &good, Some(&short), &[]).map(drop), refused, "until");
    let claim = [(short.clone(), other.clone())];
    assert_eq!(vt.verify_versions(&other, &proof, &good, None, &claim).map(drop), refused, "a claim");
    let long = [(vec![0x32; 33], other.clone())];
    assert_eq!(
        vt.verify_versions(&other, &proof, &good, Some(&short), &long).map(drop),
        refused,
        "the bounds before the claims"
    );
}

std::thread_local! {
    /// The hashes this thread's [`Counted`] has finished.
    static FINISHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// SHA-256 that counts the hashes it finishes, so a test can tell whether a check hashed anything.
#[derive(Clone, Copy, Debug)]
enum Counted {}

impl Hasher for Counted {
    const ALGORITHM: HashAlgorithm = Sha256::ALGORITHM;
    const OUTPUT_SIZE: usize = Sha256::OUTPUT_SIZE;
    type Output = <Sha256 as Hasher>::Output;
    type State = <Sha256 as Hasher>::State;

    fn start() -> Self::State {
        Sha256::start()
    }

    fn absorb(state: &mut Self::State, data: &[u8]) {
        Sha256::absorb(state, data);
    }

    fn finish(state: Self::State) -> Self::Output {
        FINISHED.set(FINISHED.get() + 1);
        Sha256::finish(state)
    }

    fn output_from_slice(bytes: &[u8]) -> Option<Self::Output> {
        Sha256::output_from_slice(bytes)
    }
}

/// A claimed range's state roots are hashed only once the proof is bound and covers the range: a proof that does not
/// bind, or has no history, costs the same hashing whatever the claims.
#[test]
fn claimed_versions_are_hashed_only_once_the_proof_is_bound() {
    let (v, _) = setup();
    let vt = VersionedTrie::<U64Key, Counted>::new(U64Key::new(u8::try_from(v.width).unwrap()).unwrap()).unwrap();
    let p = v.proofs.iter().find(|p| p.kind == VtKind::Versions).unwrap();
    let proof = vt.decode_proof(&value(&p.cbor)).unwrap();
    let root = Digest::<Counted>::from_slice(&bytes(&v.root)).unwrap();
    let other = vt.hashing().empty();
    let state = vt.decode_proof(&value(&v.proofs.iter().find(|p| p.kind == VtKind::State).unwrap().cbor)).unwrap();
    let claims: Vec<(u64, Digest<Counted>)> = (1..=1000).map(|u| (u, root.clone())).collect();
    let from = p.at.unwrap();
    let hashed = |r: &Digest<Counted>, pr: &VersionedTrieProof<u64, Counted>, cs: &[(u64, Digest<Counted>)]| {
        let before = FINISHED.get();
        let verdict = vt.verify_versions(r, pr, &from, p.until.as_ref(), cs);
        (verdict, FINISHED.get() - before)
    };
    let (unbound, none) = hashed(&other, &proof, &[]);
    let unbound_root = VersionedTrieError::RootMismatch {
        component: VtRootComponent::Root,
        expected: Some(TrustedRoot::Digest { hex: hex::encode(other.as_bytes()) }),
        computed: Some(v.root.clone()),
    };
    assert_eq!(unbound, Err(unbound_root));
    assert_eq!(hashed(&other, &proof, &claims), (unbound, none), "an unbound proof hashes no claim");
    let (no_history, none) = hashed(&root, &state, &[]);
    assert_eq!(no_history, Err(malformed(VtMalformedReason::MissingProof { part: VtProofPart::History })));
    assert_eq!(hashed(&root, &state, &claims), (no_history, none), "a proof without its history hashes no claim");
    // bound and covering, a claim that does not match the listing's first entry stops the hashing there
    let (covered, none) = hashed(&root, &proof, &[]);
    assert_eq!(covered, Ok(false));
    assert_eq!(hashed(&root, &proof, &claims).1, none, "a listing of another length hashes no claim");
}

/// A caller's version key whose encoding ignores its width.
struct Lying(u16, usize);

impl VersionKey for Lying {
    type Version = u64;
    fn width(&self) -> u16 {
        self.0
    }
    fn encode(&self, _: &u64) -> Result<Vec<u8>, VersionedTrieError> {
        Ok(vec![0xab; self.1])
    }
    fn decode(&self, _: &[u8]) -> Result<u64, VersionedTrieError> {
        Ok(0)
    }
}

/// `vkey` checks every key at its width, so a caller's version key never lengthens the key a refusal names.
#[test]
fn a_version_key_of_another_width_is_refused_before_a_refusal_names_it() {
    let lying = VersionedTrie::<Lying, H>::new(Lying(8, 1 << 20)).unwrap();
    assert_eq!(lying.vkey(&1), Err(invalid(VersionRefusal::EncodedWidth { expected: 8, actual: 1 << 20 })));
    assert_eq!(VersionedTrie::<Lying, H>::new(Lying(8, 8)).unwrap().vkey(&1).unwrap(), vec![0xab; 8]);
    let configured = invalid(VersionRefusal::Width { format: VersionKeyFormat::Configured, maximum: 1024 });
    for width in [0, 1025] {
        assert_eq!(
            VersionedTrie::<Lying, H>::new(Lying(width, 8)).map(drop),
            Err(configured.clone()),
            "a configured width of {width}"
        );
    }
}

/// A snapshot's out-of-order versions are named by their full keys: keys differing only in their last byte, at 32 and
/// 1024 bytes, which a truncated rendering could not tell apart.
#[test]
fn snapshot_ordering_names_full_version_keys() {
    for w in [32u16, 1024] {
        let vt = VersionedTrie::<BytesKey, H>::new(BytesKey::new(w).unwrap()).unwrap();
        let (mut a, mut b) = (vec![0u8; usize::from(w)], vec![0u8; usize::from(w)]);
        a[usize::from(w) - 1] = 1;
        b[usize::from(w) - 1] = 2;
        let root = vt.hashing().empty();
        let head = Head { version: b.clone(), state_root: root.clone(), history_root: root.clone() };
        let mut reader = vt.snapshot_reader(head.clone(), any()).unwrap();
        reader.feed(SnapshotChunk::Head(head)).unwrap();
        let e = reader.feed(SnapshotChunk::History(vec![(b.clone(), root.clone()), (a.clone(), root)])).unwrap_err();
        assert_eq!(
            e,
            snapshot(VtSnapshotRefusal::VersionsOutOfOrder { previous: hex::encode(&b), next: hex::encode(&a) }),
            "{w}"
        );
    }
}

/// A byte string as long as the ceiling commits one byte past it: refused from its length as its value would be, its
/// (zeroed, never touched) pages never read or hashed.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_byte_string_as_long_as_the_ceiling_has_no_bytes_hash() {
    let vt = Vt::new(U64Key::new(8).unwrap()).unwrap();
    let ceiling = cbor::TooLarge { limit: cbor::MAX_ENCODED_BYTES };
    let long = vec![0u8; cbor::MAX_ENCODED_BYTES];
    assert_eq!(vt.bytes_hash(&long), Err(ceiling));
}

/// A state key of a million characters (`a`, then 500,000 times `/a`), and of eight million, is refused by its size on
/// a 128 KiB stack: the schema's `state-key` reads its length before its pattern, on encode and on decode, and a delta
/// or snapshot chunk holding one is malformed by that key's size. The pattern itself reads any length in one pass.
#[test]
fn an_over_long_state_key_is_refused_by_its_size_in_constant_stack() {
    use dilf4s_core::codec::{Codec, Matching, ToCborError};
    use dilf4s_core::generated::codec_errors::{PathSegment, SchemaReason};
    use dilf4s_core::generated::versioned_trie::STATE_KEY;
    use dilf4s_core::{CanonicalError, DecodeFailure};

    fn run() {
        let many = format!("a{}", "/a".repeat(500_000));
        let bad_end = format!("{}A", &many[..many.len() - 1]);
        let past = format!("a{}", "/a".repeat(4_000_000));
        assert!(TextPattern::StateKey.matches(&many), "a million characters, well formed");
        assert!(!TextPattern::StateKey.matches(&bad_end), "its last character outside the grammar");
        assert!(!TextPattern::StateKey.matches(&format!("{many}/")), "an empty last segment");
        assert!(TextPattern::StateKey.matches(&past), "eight million characters, well formed");

        let pattern = Matching(TextPattern::StateKey);
        assert_eq!(
            pattern.decode(&Value::text(bad_end.clone())),
            Err(DecodeFailure {
                path: Vec::new(),
                reason: DecodeReason::PatternMismatch {
                    pattern: TextPattern::StateKey.profile(),
                    actual: Preview::of(&bad_end)
                },
            }),
            "the pattern's own codec refuses it whole"
        );

        let max = u32::try_from(STATE_KEY_MAX_LENGTH).unwrap();
        for key in [&many, &bad_end, &past] {
            let actual = u64::try_from(key.len()).unwrap();
            assert_eq!(
                STATE_KEY.encode(key),
                Err(ToCborError::Canonical(CanonicalError::TypeMismatch {
                    reason: SchemaReason::TextLength { actual, lower: 1, upper: Some(max) }
                })),
                "{} characters, encoded",
                key.len()
            );
            assert_eq!(
                STATE_KEY.decode(&Value::text(key.clone())),
                Err(DecodeFailure {
                    path: Vec::new(),
                    reason: DecodeReason::TextLength { actual, lower: 1, upper: Some(max) }
                }),
                "{} characters, decoded",
                key.len()
            );
        }

        let vt = Vt::new(U64Key::new(8).unwrap()).unwrap();
        let by_size = |path: Vec<PathSegment>, key: &str| {
            Err::<(), _>(malformed(VtMalformedReason::Value {
                cause: DecodeRefusal::Decode {
                    reason: DecodeReason::TextLength {
                        actual: u64::try_from(key.len()).unwrap(),
                        lower: 1,
                        upper: Some(max),
                    },
                    depth: u64::try_from(path.len()).unwrap(),
                    path,
                },
            }))
        };
        let k = |name: &str| PathSegment::Key { key: Preview::of(name) };
        let map = |es: Vec<(&str, Value)>| Value::map(es.into_iter().map(|(k, v)| (k.to_string(), v))).unwrap();
        // the key's size is the delta's shape, refused before the head is read
        let head = map(vec![
            ("v", Value::bytes(vec![0, 0, 0, 0, 0, 0, 0, 1])),
            ("s", Value::bytes(vec![0; 32])),
            ("h", Value::bytes(vec![0; 32])),
        ]);
        let upserting = map(vec![
            ("head", head.clone()),
            (
                "upserts",
                Value::array(vec![map(vec![("k", Value::text(bad_end.clone())), ("v", Value::int(1))])]).unwrap(),
            ),
            ("removes", Value::array(Vec::new()).unwrap()),
        ]);
        let removing = map(vec![
            ("head", head),
            ("upserts", Value::array(Vec::new()).unwrap()),
            ("removes", Value::array(vec![Value::text(many.clone())]).unwrap()),
        ]);
        assert_eq!(
            vt.decode_delta(&upserting).map(drop),
            by_size(vec![k("upserts"), PathSegment::Index { index: 0 }, k("k")], &bad_end),
            "a delta upserting it"
        );
        assert_eq!(
            vt.decode_delta(&removing).map(drop),
            by_size(vec![k("removes"), PathSegment::Index { index: 0 }], &many),
            "a delta removing it"
        );
        let chunk = cbor::encode(&map(vec![(
            "state",
            Value::array(vec![map(vec![("k", Value::text(bad_end.clone())), ("v", Value::int(1))])]).unwrap(),
        )]))
        .unwrap();
        assert_eq!(
            vt.decode_chunk(&chunk).map(drop),
            by_size(vec![k("state"), PathSegment::Index { index: 0 }, k("k")], &bad_end),
            "a snapshot state chunk holding it"
        );
    }
    std::thread::Builder::new().stack_size(128 * 1024).spawn(run).unwrap().join().unwrap();
}
