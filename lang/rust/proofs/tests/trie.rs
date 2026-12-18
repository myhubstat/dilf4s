//! `shared/vectors/trie_v3.json` (the prover byte for byte, and the verifiers), the JLVM-shaped verifiers, and
//! malformed, invalid and uncovered proofs.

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
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use common::{bytes, load};
use dilf4s_core::cbor;
use dilf4s_core::codec::{Codec, DecodeReason, Model, ValueKind};
use dilf4s_core::generated::codec_errors::{DecodeRefusal, PathSegment};
use dilf4s_core::generated::trie::{TRIE_PROOF, TrieBranch, TrieChildren, TrieLeaf, TrieRecord, TrieSegment, TrieStub};
use dilf4s_core::generated::trie_vectors::{TrieLookupResult, TrieMode, TrieRangeResult, TrieVectors};
use dilf4s_core::hash::{Digest, DomainTag, HashAlgorithm, HashError, Sha256, TaggedHash};
use dilf4s_core::value::Value;
use dilf4s_proofs::Bits;
use dilf4s_proofs::trie::{
    self, KeyMode, Lookup, Trie, TrieDigestSubject, TrieEncodingReason, TrieError, TrieHashing, TrieKeyMode,
    TrieKeyReason, TrieProof, TrieProofReason, TrieQuery, TrieRecordField, root_from_entries, trie_prefix_verify,
    trie_range_verify, trie_verify,
};

type H = Sha256;

fn d(hex: &str) -> Digest<H> {
    Digest::from_slice(&bytes(hex)).unwrap()
}

/// The value hash of opaque bytes, as the vectors' tries use it (`Trie.putValue`). The library has no such API; core's
/// tagged hash computes it here.
fn raw_value_hash(data: &[u8]) -> Digest<H> {
    TaggedHash::<H>::new(DomainTag::new(trie::VALUE_TAG).unwrap()).hash(data)
}

fn mode_of(m: &TrieMode) -> KeyMode {
    match m {
        TrieMode::TrieFixedMode(f) => KeyMode::fixed(f.fixed).unwrap(),
        TrieMode::TrieVariableMode(v) => KeyMode::variable(v.variable).unwrap(),
    }
}

/// `Encoding`, of the reason.
fn encoding(reason: TrieEncodingReason) -> TrieError {
    TrieError::Encoding { reason }
}

/// `InvalidProof`, of the reason.
fn invalid(reason: TrieProofReason) -> TrieError {
    TrieError::InvalidProof { reason }
}

/// `InvalidKey`, of the reason.
fn invalid_key(reason: TrieKeyReason) -> TrieError {
    TrieError::InvalidKey { reason }
}

/// A SHA-256 digest of `actual` bytes, where 32 are expected.
fn width(actual: u64) -> HashError {
    HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual }
}

/// The digest of a record's field of the wrong width.
fn record_digest(index: u64, field: TrieRecordField, actual: u64) -> TrieError {
    encoding(TrieEncodingReason::InvalidDigest {
        subject: TrieDigestSubject::Record { index, field },
        error: width(actual),
    })
}

/// A proof that does not decode, by the decoder's reason, at `path` from the root (its depth the path's length).
fn undecodable(reason: DecodeReason, path: Vec<PathSegment>) -> TrieError {
    let depth = u64::try_from(path.len()).unwrap();
    encoding(TrieEncodingReason::Value { cause: DecodeRefusal::Decode { reason, path, depth } })
}

/// A path step into the array element `i`.
const fn index(i: u64) -> PathSegment {
    PathSegment::Index { index: i }
}

fn listing(entries: &[dilf4s_core::generated::trie_vectors::TrieListed]) -> Vec<(Vec<u8>, Digest<H>)> {
    entries.iter().map(|e| (bytes(&e.key), d(&e.value_hash))).collect()
}

#[test]
fn tags_match_core() {
    let t = TrieHashing::<H>::new();
    for tag in [trie::VALUE_TAG, trie::LEAF_TAG, trie::BRANCH_TAG, trie::EMPTY_TAG] {
        DomainTag::new(tag).unwrap();
    }
    assert_eq!(t.empty(), TaggedHash::<H>::new(DomainTag::new(trie::EMPTY_TAG).unwrap()).hash(&[]));
    let value_tag = TaggedHash::<H>::new(DomainTag::new(trie::VALUE_TAG).unwrap());
    assert_eq!(t.value_of(&Value::bytes(b"xy".to_vec())).unwrap(), value_tag.hash(b"\x00xy"));
}

#[test]
fn node_hashes_and_empty_root() {
    let v: TrieVectors = load("trie_v3.json");
    let t = TrieHashing::<H>::new();
    assert_eq!(t.empty(), d(&v.empty_root));
    let leaf = &v.node_hashes.leaf;
    let seg = Bits::from_padded(leaf.segment.bits, bytes(&leaf.segment.bytes)).unwrap();
    assert_eq!(t.leaf(&seg, &d(&leaf.value_hash)), d(&leaf.hash));
    let branch = &v.node_hashes.branch;
    let seg = Bits::from_padded(branch.segment.bits, bytes(&branch.segment.bytes)).unwrap();
    assert_eq!(t.branch(&seg, Some(&d(&branch.value_hash)), Some(&d(&branch.left)), None), d(&branch.hash));
}

#[test]
fn fixtures() {
    let v: TrieVectors = load("trie_v3.json");
    let t = TrieHashing::<H>::new();
    let (mut lookups, mut prefixes, mut ranges, mut proved) = (0, 0, 0, 0);
    for f in &v.fixtures {
        let mode = mode_of(&f.mode);
        let root = d(&f.root);
        for e in &f.entries {
            assert_eq!(raw_value_hash(&bytes(&e.value)), d(&e.value_hash), "{}: value hash", f.name);
        }
        let keys: Vec<Vec<u8>> = f.entries.iter().map(|e| bytes(&e.key)).collect();
        let built =
            root_from_entries(&t, mode, keys.iter().zip(&f.entries).map(|(k, e)| (k.as_slice(), d(&e.value_hash))))
                .unwrap();
        assert_eq!(built, root, "{}: root from entries", f.name);
        // the prover, byte for byte: the fixture's trie, and its proof of the fixture's queries
        assert_eq!(produced(&t, mode, f), f.proof.cbor, "{}: the produced proof", f.name);
        proved += 1;

        let value = cbor::decode(&bytes(&f.proof.cbor)).unwrap();
        let proof = TrieProof::<H>::from_value(&value).unwrap();
        assert_eq!(proof.to_value().unwrap(), value, "{}: re-encoding", f.name);
        let verified = proof.verify(&t, mode, &root).unwrap().unwrap_or_else(|| panic!("{}: verifies", f.name));
        for l in &f.proof.lookups {
            let expected = match &l.result {
                TrieLookupResult::TriePresent(p) => Lookup::Present(d(&p.present)),
                TrieLookupResult::Absent => Lookup::Absent,
                TrieLookupResult::NotCovered => Lookup::NotCovered,
            };
            assert_eq!(verified.lookup(&bytes(&l.key)), expected, "{}: lookup {}", f.name, l.key);
            lookups += 1;
        }
        for p in &f.proof.prefix_listings {
            let expected = listing(&p.entries);
            assert_eq!(verified.prefix(&bytes(&p.prefix)), Some(expected.clone()), "{}: prefix {}", f.name, p.prefix);
            // the streamed comparison agrees, and refuses any other claim
            assert_eq!(
                verified.lists_prefix(&bytes(&p.prefix), &expected),
                Some(true),
                "{}: lists {}",
                f.name,
                p.prefix
            );
            let other: Vec<_> = expected.iter().skip(1).cloned().collect();
            assert_eq!(
                verified.lists_prefix(&bytes(&p.prefix), &other),
                Some(expected.is_empty()),
                "{}: lists less {}",
                f.name,
                p.prefix
            );
            prefixes += 1;
        }
        for r in &f.proof.range_listings {
            let until = r.until.as_deref().map(bytes);
            let expected = match &r.result {
                TrieRangeResult::TrieRangeEntries(e) => Some(listing(&e.entries)),
                TrieRangeResult::NotCovered => None,
            };
            assert_eq!(
                verified.range(&bytes(&r.from), until.as_deref()),
                expected,
                "{}: range {} {:?}",
                f.name,
                r.from,
                r.until
            );
            let claimed = expected.clone().unwrap_or_default();
            assert_eq!(
                verified.lists_range(&bytes(&r.from), until.as_deref(), &claimed),
                expected.as_ref().map(|_| true),
                "{}: lists range {} {:?}",
                f.name,
                r.from,
                r.until
            );
            ranges += 1;
        }
        // every range the proof was made for is covered
        for r in &f.proof.ranges {
            let until = r.until.as_deref().map(bytes);
            assert!(
                verified.range(&bytes(&r.from), until.as_deref()).is_some(),
                "{}: range {} covered",
                f.name,
                r.from
            );
        }
        // another root is a root mismatch: None, never an error
        assert!(proof.verify(&t, mode, &t.empty()).unwrap().is_none());
        assert_eq!(
            proof.check(&t, mode, &t.empty()).map(drop),
            Err(TrieError::RootMismatch {
                expected: dilf4s_core::hex::encode(t.empty().as_bytes()),
                computed: f.root.clone()
            })
        );
    }
    assert_eq!((v.fixtures.len(), proved), (8, 8), "fixtures, each proof produced byte for byte");
    assert_eq!((lookups, prefixes, ranges), (29, 2, 21), "lookups, prefix listings and range listings");
    let not_covered = v.fixtures.iter().flat_map(|f| &f.proof.range_listings);
    let not_covered = not_covered.filter(|r| matches!(r.result, TrieRangeResult::NotCovered)).count();
    assert_eq!(not_covered, 7, "range listings not covered");
}

/// The proof the prover makes of `f`'s queries over `f`'s entries, as CBOR hex.
fn produced(t: &TrieHashing<H>, mode: KeyMode, f: &dilf4s_core::generated::trie_vectors::TrieFixture) -> String {
    let keys: Vec<Vec<u8>> = f.entries.iter().map(|e| bytes(&e.key)).collect();
    let trie = Trie::from_entries(t, mode, keys.iter().zip(&f.entries).map(|(k, e)| (k.as_slice(), d(&e.value_hash))))
        .unwrap();
    assert_eq!((trie.root(), trie.mode()), (d(&f.root), mode), "{}: the built trie", f.name);
    let asked: Vec<Vec<u8>> = f.proof.keys.iter().map(|k| bytes(k)).collect();
    let under: Vec<Vec<u8>> = f.proof.prefixes.iter().map(|p| bytes(p)).collect();
    let bounds: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        f.proof.ranges.iter().map(|r| (bytes(&r.from), r.until.as_deref().map(bytes))).collect();
    let proof = trie
        .prove(
            &asked.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            &under.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            &bounds.iter().map(|(f, u)| (f.as_slice(), u.as_deref())).collect::<Vec<_>>(),
        )
        .unwrap();
    dilf4s_core::hex::encode(&cbor::encode(&proof.to_value().unwrap()).unwrap())
}

// ---- a test-side prover: the whole trie as a proof, then stubs where asked

fn split(entries: &[(Bits, Digest<H>)], offset: u64) -> TrieRecordTree {
    if entries.len() == 1 {
        let (k, v) = &entries[0];
        return TrieRecordTree::Leaf(k.slice(offset, k.len()), v.clone());
    }
    let first = &entries[0].0;
    let last = &entries[entries.len() - 1].0;
    let pos = offset + first.common_prefix_from(offset, last, offset);
    let segment = first.slice(offset, pos);
    let (value, rest) = if first.len() == pos { (Some(entries[0].1.clone()), &entries[1..]) } else { (None, entries) };
    let cut = rest.partition_point(|(k, _)| k.get(pos) != Some(true));
    let side = |s: &[(Bits, Digest<H>)]| (!s.is_empty()).then(|| Box::new(split(s, pos + 1)));
    TrieRecordTree::Branch(segment, value, side(&rest[..cut]), side(&rest[cut..]))
}

enum TrieRecordTree {
    Leaf(Bits, Digest<H>),
    Branch(Bits, Option<Digest<H>>, Option<Box<TrieRecordTree>>, Option<Box<TrieRecordTree>>),
}

fn wire(b: &Bits) -> TrieSegment {
    TrieSegment { n: b.len(), b: b.padded_bytes().to_vec() }
}

fn node_hash(t: &TrieHashing<H>, n: &TrieRecordTree) -> Digest<H> {
    match n {
        TrieRecordTree::Leaf(s, v) => t.leaf(s, v),
        TrieRecordTree::Branch(s, v, l, r) => t.branch(
            s,
            v.as_ref(),
            l.as_ref().map(|x| node_hash(t, x)).as_ref(),
            r.as_ref().map(|x| node_hash(t, x)).as_ref(),
        ),
    }
}

/// Pre-order records, replacing by a stub every subtree whose path starts with one of `stubs`.
fn records(t: &TrieHashing<H>, n: &TrieRecordTree, at: &Bits, stubs: &[Bits], out: &mut Vec<TrieRecord>) {
    if stubs.iter().any(|s| at.starts_with(s)) {
        out.push(TrieRecord::TrieStub(TrieStub { h: node_hash(t, n).as_bytes().to_vec() }));
        return;
    }
    match n {
        TrieRecordTree::Leaf(s, v) => out.push(TrieRecord::TrieLeaf(TrieLeaf { s: wire(s), v: v.as_bytes().to_vec() })),
        TrieRecordTree::Branch(s, v, l, r) => {
            let c = match (l, r) {
                (Some(_), Some(_)) => TrieChildren::Both,
                (Some(_), None) => TrieChildren::Left,
                _ => TrieChildren::Right,
            };
            out.push(TrieRecord::TrieBranch(TrieBranch {
                s: wire(s),
                v: v.as_ref().map(|x| x.as_bytes().to_vec()),
                c,
            }));
            let here = at.concat(s);
            if let Some(l) = l {
                records(t, l, &here.with_bit(false), stubs, out);
            }
            if let Some(r) = r {
                records(t, r, &here.with_bit(true), stubs, out);
            }
        }
    }
}

struct Committed {
    mode: KeyMode,
    root: Vec<u8>,
    tree: TrieRecordTree,
    values: BTreeMap<Vec<u8>, Value>,
}

fn committed(mode: KeyMode, kv: &[(&[u8], Value)]) -> Committed {
    let t = TrieHashing::<H>::new();
    let values: BTreeMap<Vec<u8>, Value> = kv.iter().map(|(k, v)| (k.to_vec(), v.clone())).collect();
    let entries: Vec<(Bits, Digest<H>)> =
        values.iter().map(|(k, v)| (Bits::from_bytes(k), t.value_of(v).unwrap())).collect();
    let tree = split(&entries, 0);
    let root = root_from_entries(&t, mode, values.iter().map(|(k, v)| (k.as_slice(), t.value_of(v).unwrap()))).unwrap();
    assert_eq!(root, node_hash(&t, &tree), "builder and test prover agree");
    Committed { mode, root: root.as_bytes().to_vec(), tree, values }
}

impl Committed {
    fn proof(&self, stubs: &[Bits]) -> Value {
        let mut out = Vec::new();
        records(&TrieHashing::new(), &self.tree, &Bits::new(), stubs, &mut out);
        TRIE_PROOF.encode(&out).unwrap()
    }
}

fn sample() -> Committed {
    let mode = KeyMode::variable(4).unwrap();
    committed(
        mode,
        &[
            (b"", Value::int(0)),
            (b"a", Value::bytes(vec![0x61, 0x61])),
            (b"ab", Value::text("a")),
            (b"abc", Value::int(3)),
            (b"b", Value::Bool(false)),
            (b"ba", Value::array(vec![Value::int(1)]).unwrap()),
            (b"\xff\xff", Value::bytes(vec![])),
        ],
    )
}

fn bits(b: &[u8]) -> Bits {
    Bits::from_bytes(b)
}

#[test]
fn jlvm_trie_verify() {
    let c = sample();
    let t = TrieHashing::<H>::new();
    let full = c.proof(&[]);
    for (k, v) in &c.values {
        assert!(trie_verify(&t, c.mode, &c.root, k, v, &full).unwrap(), "{k:?}");
        // a null claims absence, so a present key with a null claim is false
        assert!(!trie_verify(&t, c.mode, &c.root, k, &Value::Null, &full).unwrap());
    }
    // bytes 0x6161 never verify the text "a"
    assert!(!trie_verify(&t, c.mode, &c.root, b"a", &Value::text("a"), &full).unwrap());
    // absent keys
    assert!(trie_verify(&t, c.mode, &c.root, b"abd", &Value::Null, &full).unwrap());
    assert!(!trie_verify(&t, c.mode, &c.root, b"abd", &Value::int(3), &full).unwrap());
    // another root: false
    let other = vec![0u8; 32];
    assert!(!trie_verify(&t, c.mode, &other, b"a", &Value::bytes(vec![0x61, 0x61]), &full).unwrap());
    // a key too long for the mode, a root of the wrong length, an undecodable proof: errors
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"abcde", &Value::Null, &full),
        Err(invalid_key(TrieKeyReason::VariableLength { max_bytes: 4, actual: 5 }))
    );
    assert_eq!(
        trie_verify(&t, c.mode, &c.root[1..], b"a", &Value::Null, &full),
        Err(encoding(TrieEncodingReason::InvalidDigest { subject: TrieDigestSubject::Root, error: width(31) }))
    );
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"a", &Value::Null, &Value::int(1)),
        Err(undecodable(
            DecodeReason::ExpectedType { expected: vec![ValueKind::Array], actual: ValueKind::Int },
            vec![]
        ))
    );
    // a stub on the key's path: not covered, an error; elsewhere: still answers
    let stubbed = c.proof(&[bits(b"ab")]);
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"abc", &Value::int(3), &stubbed),
        Err(TrieError::NotCovered { query: TrieQuery::Key })
    );
    assert!(trie_verify(&t, c.mode, &c.root, b"ba", &Value::array(vec![Value::int(1)]).unwrap(), &stubbed).unwrap());
    // the wrong mode: fixed keys of another length, or a structure the mode forbids
    let fixed = KeyMode::fixed(2).unwrap();
    assert_eq!(
        trie_verify(&t, fixed, &c.root, b"a", &Value::Null, &full),
        Err(invalid_key(TrieKeyReason::FixedLength { bytes: 2, actual: 1 }))
    );
    // the root branch holds the empty key's value, which a fixed mode never holds
    assert_eq!(
        trie_verify(&t, fixed, &c.root, b"ab", &Value::Null, &full),
        Err(invalid(TrieProofReason::BranchValue { bit: 0, mode: TrieKeyMode::Fixed { bytes: 2 } }))
    );
    // the branch at "ab" (bit 16) has a child, "abc", past variable(2)'s 16 bits
    let narrow = KeyMode::variable(2).unwrap();
    assert_eq!(
        trie_verify(&t, narrow, &c.root, b"ab", &Value::Null, &full),
        Err(invalid(TrieProofReason::BranchDepth { bit: 16, mode: TrieKeyMode::Variable { max_bytes: 2 } }))
    );
}

/// The proof's weight is its decoding's first step, after the caller's key or claims and their weight, which still
/// refuse first: `check_proof_weight` gives the refusal `TrieProof::from_value` and every verifier give, and a proof of
/// the limit's weight goes on to be decoded.
#[test]
fn an_overweight_proof_is_refused_after_the_claims_before_it_is_decoded() {
    let c = sample();
    let t = TrieHashing::<H>::new();
    let limit = dilf4s_proofs::MAX_PROOF_WEIGHT;
    let pad = usize::try_from(limit).unwrap();
    // bytes weigh one more than their length
    let (heavy, at_limit) = (Value::bytes(vec![0; pad]), Value::bytes(vec![0; pad - 1]));
    let over = Err(undecodable(DecodeReason::OverWeight { limit }, vec![]));
    let not_records = Err(undecodable(
        DecodeReason::ExpectedType { expected: vec![ValueKind::Array], actual: ValueKind::Bytes },
        vec![],
    ));
    assert_eq!(trie::check_proof_weight(&heavy), over, "over the limit");
    assert_eq!(TrieProof::<H>::from_value(&heavy).map(|_| ()), over, "as decoding refuses it");
    assert_eq!(trie::check_proof_weight(&at_limit), Ok(()), "at the limit");
    assert_eq!(TrieProof::<H>::from_value(&at_limit).map(|_| ()), not_records, "then decoded");
    let one = Value::int(1);
    assert_eq!(trie_verify(&t, c.mode, &c.root, b"a", &one, &heavy), over.clone().map(|()| false), "a lookup");
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"abcde", &one, &heavy),
        Err(invalid_key(TrieKeyReason::VariableLength { max_bytes: 4, actual: 5 })),
        "the key before the proof"
    );
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"a", &heavy, &heavy),
        Err(TrieError::TooLarge { limit }),
        "the claim's weight before the proof's"
    );
    let checked: [(&[u8], &Value); 1] = [(b"a", &one)];
    let null_first: [(&[u8], &Value); 2] = [(b"a", &Value::Null), (b"abcde", &one)];
    let claims_over: [(&[u8], &Value); 1] = [(b"a", &heavy)];
    for (name, entries, refusal) in [
        ("listed", &checked[..], over.clone().map(|()| false)),
        ("a null claim before the proof", &null_first[..], Err(encoding(TrieEncodingReason::NullEntryValue))),
        ("the claims' weight before the proof's", &claims_over[..], Err(TrieError::TooLarge { limit })),
    ] {
        assert_eq!(trie_prefix_verify(&t, c.mode, &c.root, b"a", entries, &heavy), refusal, "prefix: {name}");
        assert_eq!(trie_range_verify(&t, c.mode, &c.root, b"a", None, entries, &heavy), refusal, "range: {name}");
    }
}

#[test]
fn jlvm_listings() {
    let c = sample();
    let t = TrieHashing::<H>::new();
    let full = c.proof(&[]);
    let under = |p: &[u8]| -> Vec<(Vec<u8>, Value)> {
        c.values.iter().filter(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let refs = |es: &[(Vec<u8>, Value)]| -> Vec<(Vec<u8>, Value)> { es.to_vec() };
    for p in [&b""[..], b"a", b"ab", b"b", b"c", b"\xff"] {
        let es = refs(&under(p));
        let claim: Vec<(&[u8], &Value)> = es.iter().map(|(k, v)| (k.as_slice(), v)).collect();
        assert!(trie_prefix_verify(&t, c.mode, &c.root, p, &claim, &full).unwrap(), "prefix {p:?}");
        if !claim.is_empty() {
            assert!(!trie_prefix_verify(&t, c.mode, &c.root, p, &claim[1..], &full).unwrap(), "incomplete {p:?}");
            let mut reversed = claim.clone();
            reversed.reverse();
            if reversed.len() > 1 {
                assert!(!trie_prefix_verify(&t, c.mode, &c.root, p, &reversed, &full).unwrap(), "order {p:?}");
            }
        }
    }
    // ranges, bounds need not be keys; a prefix sorts before its extensions
    let range = |from: &[u8], until: Option<&[u8]>| -> Vec<(Vec<u8>, Value)> {
        c.values
            .iter()
            .filter(|(k, _)| k.as_slice() >= from && until.is_none_or(|u| k.as_slice() < u))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    for (from, until) in
        [(&b""[..], None), (b"a", Some(&b"b"[..])), (b"ab", Some(b"ab\x00")), (b"b\x00", None), (b"z", Some(b"a"))]
    {
        let es = range(from, until);
        let claim: Vec<(&[u8], &Value)> = es.iter().map(|(k, v)| (k.as_slice(), v)).collect();
        assert!(
            trie_range_verify(&t, c.mode, &c.root, from, until, &claim, &full).unwrap(),
            "range {from:?} {until:?}"
        );
    }
    // a stub inside the queried prefix or range is not covered; outside it, it does not matter
    let stubbed = c.proof(&[bits(b"ab")]);
    let es = under(b"a");
    let claim: Vec<(&[u8], &Value)> = es.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    assert_eq!(
        trie_prefix_verify(&t, c.mode, &c.root, b"a", &claim, &stubbed),
        Err(TrieError::NotCovered { query: TrieQuery::Prefix })
    );
    assert_eq!(
        trie_range_verify(&t, c.mode, &c.root, b"a", Some(b"b"), &claim, &stubbed),
        Err(TrieError::NotCovered { query: TrieQuery::Range })
    );
    let es = under(b"b");
    let claim: Vec<(&[u8], &Value)> = es.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    assert!(trie_prefix_verify(&t, c.mode, &c.root, b"b", &claim, &stubbed).unwrap());
    assert!(trie_range_verify(&t, c.mode, &c.root, b"b", Some(b"c"), &claim, &stubbed).unwrap());
    // a null value in a claim, or a key invalid for the mode, is malformed
    let null = Value::Null;
    assert_eq!(
        trie_prefix_verify(&t, c.mode, &c.root, b"b", &[(b"b", &null)], &full),
        Err(encoding(TrieEncodingReason::NullEntryValue))
    );
    let x = Value::int(1);
    assert_eq!(
        trie_prefix_verify(&t, c.mode, &c.root, b"b", &[(b"bbbbbb", &x)], &full),
        Err(invalid_key(TrieKeyReason::VariableLength { max_bytes: 4, actual: 6 }))
    );
}

fn records_of(v: &Value) -> Vec<TrieRecord> {
    TRIE_PROOF.decode(v).unwrap()
}

fn decode(rs: &[TrieRecord]) -> Result<TrieProof<H>, TrieError> {
    TrieProof::<H>::from_records(rs)
}

#[test]
fn malformed_records() {
    let c = sample();
    let full = records_of(&c.proof(&[]));
    assert!(decode(&full).is_ok());
    assert!(decode(&[]).unwrap().is_empty());
    // trailing records, missing children
    let mut trailing = full.clone();
    trailing.push(full[full.len() - 1].clone());
    assert_eq!(decode(&trailing), Err(encoding(TrieEncodingReason::TrailingRecords)));
    assert_eq!(decode(&full[..full.len() - 1]), Err(encoding(TrieEncodingReason::UnfinishedBranches)));
    // a branch whose mask breaks the invariant: one child, no value
    let bad_mask = full
        .iter()
        .map(|r| match r {
            TrieRecord::TrieBranch(b) if b.c == TrieChildren::Both => {
                TrieRecord::TrieBranch(TrieBranch { c: TrieChildren::Left, v: None, ..b.clone() })
            }
            other => other.clone(),
        })
        .collect::<Vec<_>>();
    assert_eq!(decode(&bad_mask), Err(encoding(TrieEncodingReason::BranchChildren)));
    // segments: len(b) != ceil(n/8), checked first, then non-zero padding
    let leaf = |n: u64, b: Vec<u8>| vec![TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n, b }, v: vec![0; 32] })];
    assert!(decode(&leaf(3, vec![0b1110_0000])).is_ok());
    assert_eq!(decode(&leaf(3, vec![0b1110_0001])), Err(encoding(TrieEncodingReason::SegmentPadding)));
    let length = |bits, bytes| Err(encoding(TrieEncodingReason::SegmentLength { bits, bytes }));
    assert_eq!(decode(&leaf(3, vec![0b1110_0000, 0])), length(3, 2));
    assert_eq!(decode(&leaf(3, vec![0b1110_0001, 1])), length(3, 2), "the length before the padding");
    assert_eq!(decode(&leaf(9, vec![0xff])), length(9, 1));
    assert_eq!(decode(&leaf(0, vec![0])), length(0, 1));
    // digests of the wrong length, by the record's pre-order index and field
    assert_eq!(
        decode(&[TrieRecord::TrieStub(TrieStub { h: vec![0; 31] })]),
        Err(record_digest(0, TrieRecordField::StubHash, 31))
    );
    let mut short_leaf = full.clone();
    let last = short_leaf.len() - 1;
    let TrieRecord::TrieLeaf(l) = &mut short_leaf[last] else { panic!("the last record is a leaf") };
    l.v.push(0);
    assert_eq!(decode(&short_leaf), Err(record_digest(last as u64, TrieRecordField::LeafValue, 33)));
    let mut short_value = full.clone();
    let TrieRecord::TrieBranch(b) = &mut short_value[0] else { panic!("the first record is the root branch") };
    b.v.as_mut().unwrap().pop();
    assert_eq!(decode(&short_value), Err(record_digest(0, TrieRecordField::BranchValue, 31)));
    // a record matching none of the shapes, and a non-array
    let odd =
        Value::array(vec![Value::map([("h".into(), Value::bytes(vec![0; 32])), ("s".into(), Value::int(1))]).unwrap()])
            .unwrap();
    assert_eq!(
        TrieProof::<H>::from_value(&odd),
        Err(undecodable(DecodeReason::NoMapAlternative { keys: 2 }, vec![index(0)]))
    );
    assert_eq!(
        TrieProof::<H>::from_value(&Value::int(0)),
        Err(undecodable(
            DecodeReason::ExpectedType { expected: vec![ValueKind::Array], actual: ValueKind::Int },
            vec![]
        ))
    );
}

#[test]
fn structural_checks() {
    let t = TrieHashing::<H>::new();
    let fixed2 = KeyMode::fixed(2).unwrap();
    let v = vec![0u8; 32];
    let leaf = |n: u64| {
        TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n, b: vec![0; n.div_ceil(8) as usize] }, v: v.clone() })
    };
    let root = t.empty();
    // a fixed-mode leaf must end exactly at the key length
    let fixed_end = |bit| Err(invalid(TrieProofReason::LeafEnd { bit, mode: TrieKeyMode::Fixed { bytes: 2 } }));
    for (n, refused) in [(16, Ok(())), (15, fixed_end(15)), (8, fixed_end(8))] {
        let p = decode(&[leaf(n)]).unwrap();
        assert_eq!(p.verify(&t, fixed2, &root).map(drop), refused, "fixed leaf of {n} bits");
    }
    // a variable-mode leaf ends on a byte boundary within the limit
    let var1 = KeyMode::variable(1).unwrap();
    let variable_end =
        |bit| Err(invalid(TrieProofReason::LeafEnd { bit, mode: TrieKeyMode::Variable { max_bytes: 1 } }));
    for (n, refused) in [(0, Ok(())), (8, Ok(())), (4, variable_end(4)), (16, variable_end(16))] {
        let p = decode(&[leaf(n)]).unwrap();
        assert_eq!(p.verify(&t, var1, &root).map(drop), refused, "variable leaf of {n} bits");
    }
    // branch values only in variable mode, on byte boundaries
    let branch = |n: u64, value: bool| {
        TrieRecord::TrieBranch(TrieBranch {
            s: TrieSegment { n, b: vec![0; n.div_ceil(8) as usize] },
            v: value.then(|| v.clone()),
            c: if value { TrieChildren::Left } else { TrieChildren::Both },
        })
    };
    let p = decode(&[branch(8, true), leaf(7)]).unwrap();
    assert_eq!(
        p.verify(&t, fixed2, &root).map(drop),
        Err(invalid(TrieProofReason::BranchValue { bit: 8, mode: TrieKeyMode::Fixed { bytes: 2 } }))
    );
    assert!(p.verify(&t, KeyMode::variable(2).unwrap(), &root).unwrap().is_none());
    let p = decode(&[branch(7, true), leaf(0)]).unwrap();
    assert_eq!(
        p.verify(&t, KeyMode::variable(2).unwrap(), &root).map(drop),
        Err(invalid(TrieProofReason::BranchValue { bit: 7, mode: TrieKeyMode::Variable { max_bytes: 2 } }))
    );
    // a branch whose children would pass the key length
    let p = decode(&[branch(16, false), leaf(0), leaf(0)]).unwrap();
    assert_eq!(
        p.verify(&t, fixed2, &root).map(drop),
        Err(invalid(TrieProofReason::BranchDepth { bit: 16, mode: TrieKeyMode::Fixed { bytes: 2 } }))
    );
    // a valid two-leaf fixed proof, recomputed
    let p = decode(&[branch(3, false), leaf(12), leaf(12)]).unwrap();
    let r = p.compute_root(&t, fixed2).unwrap();
    assert!(p.verify(&t, fixed2, &r).unwrap().is_some());
}

#[test]
fn tampered_vector_proofs_are_root_mismatches() {
    let v: TrieVectors = load("trie_v3.json");
    let t = TrieHashing::<H>::new();
    for f in &v.fixtures {
        let mode = mode_of(&f.mode);
        let root = d(&f.root);
        let rs = records_of(&cbor::decode(&bytes(&f.proof.cbor)).unwrap());
        for i in 0..rs.len() {
            let mut tampered = rs.clone();
            match &mut tampered[i] {
                TrieRecord::TrieStub(s) => s.h[0] ^= 1,
                TrieRecord::TrieLeaf(l) => l.v[0] ^= 1,
                TrieRecord::TrieBranch(b) => match &mut b.v {
                    Some(x) => x[0] ^= 1,
                    None => continue,
                },
            }
            let p = decode(&tampered).unwrap();
            assert!(p.verify(&t, mode, &root).unwrap().is_none(), "{}: record {i}", f.name);
        }
    }
}

#[test]
fn modes() {
    let fixed_width = Err(invalid_key(TrieKeyReason::FixedWidth { maximum: 1024 }));
    let variable_width = Err(invalid_key(TrieKeyReason::VariableWidth { maximum: 65535 }));
    assert_eq!(KeyMode::fixed(0), fixed_width);
    assert_eq!(KeyMode::fixed(1025), fixed_width);
    assert!(KeyMode::fixed(1024).is_ok());
    assert!(KeyMode::variable(65535).is_ok());
    assert_eq!(KeyMode::variable(65536), variable_width);
    let m = |k: &str, n: i64| Value::map([(k.into(), Value::int(n))]).unwrap();
    assert_eq!(KeyMode::from_value(&m("fixed", 8)).unwrap(), KeyMode::fixed(8).unwrap());
    assert_eq!(KeyMode::from_value(&m("variable", 256)).unwrap(), KeyMode::variable(256).unwrap());
    assert_eq!(KeyMode::from_value(&m("fixed", 0)), fixed_width);
    assert_eq!(KeyMode::from_value(&m("fixed", -1)), fixed_width, "an integer out of range is the mode's width");
    assert_eq!(KeyMode::from_value(&m("variable", -1)), variable_width);
    assert_eq!(KeyMode::from_value(&m("variable", 65536)), variable_width);
    let shape = Err(encoding(TrieEncodingReason::ModeShape));
    assert_eq!(KeyMode::from_value(&m("other", 1)), shape);
    assert_eq!(KeyMode::from_value(&Value::int(1)), shape);
    assert_eq!(KeyMode::from_value(&Value::map([("fixed".into(), Value::text("1"))]).unwrap()), shape);
    assert_eq!(
        KeyMode::from_value(
            &Value::map([("fixed".into(), Value::int(1)), ("variable".into(), Value::int(1))]).unwrap()
        ),
        shape
    );
    let _ = TrieRecord::to_value(&TrieRecord::TrieStub(TrieStub { h: vec![] }));
}

#[test]
fn deep_proofs_do_not_recurse() {
    // a variable-mode chain 30000 levels deep: each branch holds a value and one child
    let depth = 30_000u64;
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::variable(65535).unwrap();
    let v = vec![1u8; 32];
    let mut rs = Vec::new();
    for i in 0..depth {
        let n = if i == 0 { 0 } else { 7 };
        rs.push(TrieRecord::TrieBranch(TrieBranch {
            s: TrieSegment { n, b: vec![0; n.div_ceil(8) as usize] },
            v: Some(v.clone()),
            c: TrieChildren::Left,
        }));
    }
    rs.push(TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n: 7, b: vec![0] }, v: v.clone() }));
    let p = decode(&rs).unwrap();
    let root = p.compute_root(&t, mode).unwrap();
    let verified = p.verify(&t, mode, &root).unwrap().unwrap();
    let key = vec![0u8; depth as usize];
    assert_eq!(verified.lookup(&key), Lookup::Present(Digest::from_slice(&v).unwrap()));
    assert_eq!(verified.prefix(&[]).unwrap().len(), depth as usize + 1);
    assert_eq!(verified.range(&[], None).unwrap().len(), depth as usize + 1);
    drop(p);
}

/// A record whose segment count the schema refuses (past `2^63 - 1`) has no canonical value: `from_records` refuses it
/// exactly as encoding the record refuses it (the generated codec's refusal), before the segment's length or padding is
/// read. The largest count the schema takes goes on to those checks.
#[test]
fn a_segment_count_past_the_schema_is_refused_as_its_encoding() {
    let max = i64::MAX.unsigned_abs();
    let leaf = |n: u64| TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n, b: vec![] }, v: vec![0; 32] });
    let branch =
        |n: u64| TrieRecord::TrieBranch(TrieBranch { s: TrieSegment { n, b: vec![] }, v: None, c: TrieChildren::Both });
    assert_eq!(decode(&[leaf(max)]), Err(encoding(TrieEncodingReason::SegmentLength { bits: max, bytes: 0 })));
    for past in [leaf(max + 1), branch(max + 1), leaf(u64::MAX)] {
        let cause = canonical(past.to_value().expect_err("the generated codec refuses the count"));
        let refused = Err(encoding(TrieEncodingReason::Value { cause: DecodeRefusal::Canonical { cause } }));
        assert_eq!(decode(core::slice::from_ref(&past)), refused, "{past:?}: the count, before the length");
    }
    assert_eq!(
        decode(&[branch(max), leaf(0), leaf(0)]),
        Err(encoding(TrieEncodingReason::SegmentLength { bits: max, bytes: 0 })),
        "a branch of the largest count goes on to its length"
    );
    // the records' schema whole before any record's meaning, as decoding: a later record's count past the schema
    // answers before an earlier record's segment of the wrong length (or a trailing record)
    let past = leaf(max + 1);
    let cause = canonical(past.to_value().expect_err("the generated codec refuses the count"));
    let refused = Err(encoding(TrieEncodingReason::Value { cause: DecodeRefusal::Canonical { cause } }));
    assert_eq!(decode(&[leaf(1), past.clone()]), refused, "the later count before the earlier length");
    assert_eq!(decode(&[leaf(0), leaf(0), past]), refused, "the later count before the trailing record");
}

/// The `malformed` rows, by name, in order.
const MALFORMED: [&str; 18] = [
    "branch-one-child-no-value",
    "branch-one-child-no-value-fixed",
    "branch-no-children",
    "branch-children-minus-1",
    "branch-children-4",
    "branch-children-minus-4",
    "non-zero-padding",
    "segment-length-mismatch",
    "short-digest",
    "trailing-record",
    "unfinished-branch",
    "fixed-leaf-too-short",
    "fixed-leaf-too-long",
    "fixed-branch-value",
    "fixed-branch-too-deep",
    "variable-leaf-unaligned",
    "variable-leaf-too-long",
    "variable-branch-value-unaligned",
];

/// Every `malformed` row: decoding refuses the mode-free rules as `Encoding` (the branch invariant among them), and
/// verification against the root the records hash to refuses the mode's rules as `InvalidProof`. Each row's refusal
/// is exactly the one the row records whole, the reference's (`TrieVectors.scala`).
#[test]
fn malformed_vectors() {
    let v: TrieVectors = load("trie_v3.json");
    let t = TrieHashing::<H>::new();
    assert_eq!(
        v.malformed.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        MALFORMED,
        "the malformed rows, and no other"
    );
    for c in &v.malformed {
        let refused = TrieProof::<H>::from_value(&cbor::decode(&bytes(&c.cbor)).unwrap())
            .and_then(|p| p.verify(&t, mode_of(&c.mode), &d(&c.root)).map(|_| ()));
        assert_eq!(refused, Err(c.error.clone()), "{}: the row's whole refusal", c.name);
    }
}

#[test]
fn listings_of_many_keys_behind_a_long_prefix_are_not_expanded() {
    // a branch with a 60,000-byte segment over a complete subtree of 4,096 leaves: every key is 60,002 bytes, so
    // listing them would build 246 MB from a proof of about 60 KB plus 8,191 records. Comparing a claim streams the
    // walk over one shared path buffer, and the range bounds are compared incrementally
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::variable(65535).unwrap();
    let v = vec![1u8; 32];
    let prefix_bits = 60_000u64 * 8;
    let depth = 12u32;
    // pre-order: a node at depth d < depth is a branch with both children, at depth `depth` a leaf
    let records: Vec<TrieRecord> = (0..(1u32 << (depth + 1)) - 1)
        .scan(Vec::<u32>::new(), |stack, _| {
            // the depth of the next node in pre-order, from the depths of the right children still pending
            let d = stack.pop().unwrap_or(0);
            if d < depth {
                stack.push(d + 1);
                stack.push(d + 1);
            }
            Some(d)
        })
        .map(|d| {
            let n = if d == 0 {
                prefix_bits
            } else if d == depth {
                4
            } else {
                0
            };
            let s = TrieSegment { n, b: vec![0xa5; n.div_ceil(8) as usize] };
            if d == depth {
                TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n: 4, b: vec![0xa0] }, v: v.clone() })
            } else {
                TrieRecord::TrieBranch(TrieBranch { s, v: None, c: TrieChildren::Both })
            }
        })
        .collect();
    let p = decode(&records).unwrap();
    let root = p.compute_root(&t, mode).unwrap();
    let verified = p.verify(&t, mode, &root).unwrap().unwrap();
    let start = std::time::Instant::now();
    assert_eq!(verified.lists_prefix(&[], &Vec::new()), Some(false));
    assert_eq!(verified.lists_range(&[], None, &Vec::new()), Some(false));
    assert_eq!(verified.lists_range(&[0xa5; 100], Some(&[0xa6]), &Vec::new()), Some(false));
    assert_eq!(verified.lists_range(&[0xa6], None, &Vec::new()), Some(true));
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

/// No producer emits a proof every verifier refuses. Every proof is built from records or a value, each bounded by
/// `MAX_PROOF_WEIGHT`, so the heaviest weighs the limit and encodes; one byte more is refused when it is built
/// (`Encoding`), before `to_value`'s `TooLarge` could apply. A one-leaf proof weighs `46` and its segment's bytes.
#[test]
fn a_proof_over_max_proof_weight_is_never_emitted() {
    let leaf = |bytes: usize| {
        let segment = TrieSegment { n: u64::try_from(bytes * 8).unwrap(), b: vec![0; bytes] };
        TrieProof::<H>::from_records(&[TrieRecord::TrieLeaf(TrieLeaf { s: segment, v: vec![0; 32] })])
    };
    let limit = dilf4s_proofs::MAX_PROOF_WEIGHT;
    let heaviest = usize::try_from(limit - 46).unwrap();
    assert_eq!(leaf(heaviest).unwrap().to_value().map(|v| v.weight()), Ok(limit));
    assert_eq!(leaf(heaviest + 1), Err(undecodable(DecodeReason::OverWeight { limit }, vec![])));
    assert!(leaf(1024).unwrap().to_value().is_ok_and(|v| v.weight() <= limit));
}

/// Records with one field `pad` bytes long, and the refusal they get at exactly the limit, from that padded field.
type Padded = (Box<dyn Fn(usize) -> Vec<TrieRecord>>, Box<dyn Fn(usize) -> TrieError>);

/// Records whose value would weigh over `MAX_PROOF_WEIGHT` are refused by `from_records` as `from_value` refuses their
/// value: `Encoding`, the decoder's over-weight failure (parity.md GAP-22, closed). At exactly the limit both go on to
/// the same checks and give the same, exact refusal. Each shape pads one field so its value weighs the limit, then one
/// more: a stub's digest, a leaf's value, the segment bytes of a branch with a value and one child and of a branch with
/// two children and no value, and a valid proof's trailing stub.
#[test]
fn records_over_the_proof_weight_are_refused_as_their_value_is() {
    let limit = dilf4s_proofs::MAX_PROOF_WEIGHT;
    let over = Err(undecodable(DecodeReason::OverWeight { limit }, vec![]));
    let segment = |n: u64, b: Vec<u8>| TrieSegment { n, b };
    let wrong_digest = |field| move |pad: usize| record_digest(0, field, pad as u64);
    let wrong_segment = |pad: usize| encoding(TrieEncodingReason::SegmentLength { bits: 8, bytes: pad as u64 });
    let shapes: [(&str, Padded); 5] = [
        (
            "stub",
            (
                Box::new(|pad| vec![TrieRecord::TrieStub(TrieStub { h: vec![7; pad] })]),
                Box::new(wrong_digest(TrieRecordField::StubHash)),
            ),
        ),
        (
            "leaf",
            (
                Box::new(move |pad| vec![TrieRecord::TrieLeaf(TrieLeaf { s: segment(0, vec![]), v: vec![1; pad] })]),
                Box::new(wrong_digest(TrieRecordField::LeafValue)),
            ),
        ),
        (
            "branch with a value",
            (
                Box::new(move |pad| {
                    vec![
                        TrieRecord::TrieBranch(TrieBranch {
                            s: segment(8, vec![0; pad]),
                            v: Some(vec![2; 32]),
                            c: TrieChildren::Left,
                        }),
                        TrieRecord::TrieStub(TrieStub { h: vec![3; 32] }),
                    ]
                }),
                Box::new(wrong_segment),
            ),
        ),
        (
            "branch with two children",
            (
                Box::new(move |pad| {
                    vec![
                        TrieRecord::TrieBranch(TrieBranch {
                            s: segment(8, vec![0; pad]),
                            v: None,
                            c: TrieChildren::Both,
                        }),
                        TrieRecord::TrieStub(TrieStub { h: vec![3; 32] }),
                        TrieRecord::TrieStub(TrieStub { h: vec![6; 32] }),
                    ]
                }),
                Box::new(wrong_segment),
            ),
        ),
        (
            "trailing",
            (
                Box::new(|pad| {
                    vec![
                        TrieRecord::TrieStub(TrieStub { h: vec![4; 32] }),
                        TrieRecord::TrieStub(TrieStub { h: vec![5; pad] }),
                    ]
                }),
                Box::new(|_| encoding(TrieEncodingReason::TrailingRecords)),
            ),
        ),
    ];
    for (shape, (records, at_limit)) in &shapes {
        let base = TRIE_PROOF.encode(&records(0)).unwrap().weight();
        let pad = usize::try_from(limit - base).unwrap();
        let (at, past) = (records(pad), records(pad + 1));
        // the encoder's default budget is the proof weight: it builds the records at the limit and refuses one past it
        // before building more, so a value past it is built within a larger budget
        let at_value = TRIE_PROOF.encode(&at).unwrap();
        assert_eq!(
            TRIE_PROOF.encode(&past),
            Err(dilf4s_core::codec::ToCborError::TooLarge(dilf4s_core::cbor::TooLarge {
                limit: usize::try_from(limit).unwrap()
            })),
            "{shape} past the limit, encoded"
        );
        let past_value = TRIE_PROOF.encode_within(&past, limit + 1).unwrap();
        assert_eq!((at_value.weight(), past_value.weight()), (limit, limit + 1), "{shape}");
        assert_eq!(decode(&at), Err(at_limit(pad)), "{shape} at the limit");
        assert_eq!(TrieProof::<H>::from_value(&at_value), Err(at_limit(pad)), "{shape} at the limit, as a value");
        assert_eq!(decode(&past), over, "{shape} past the limit");
        assert_eq!(TrieProof::<H>::from_value(&past_value), over, "{shape} past the limit, as a value");
    }
}

/// Cheap checks first (conformance.md, decoding order): each caller argument's own shape, in parameter order, before
/// the proof is decoded or anything is hashed. A root of the wrong width is `Encoding` naming the root, with the
/// hash's expected and actual widths, ahead of a key the mode refuses, a claim over the cap, or a proof that does not
/// decode or is invalid for the mode.
#[test]
fn caller_arguments_are_checked_before_the_proof() {
    let c = sample();
    let t = TrieHashing::<H>::new();
    let full = c.proof(&[]);
    let short = &c.root[..31];
    // the root's typed width refusal, naming the root
    let root_refusal =
        encoding(TrieEncodingReason::InvalidDigest { subject: TrieDigestSubject::Root, error: width(31) });
    let heavy = Value::bytes(vec![0u8; usize::try_from(dilf4s_proofs::MAX_PROOF_WEIGHT).unwrap()]);
    assert!(heavy.weight() > dilf4s_proofs::MAX_PROOF_WEIGHT);
    assert_eq!(trie::root_of::<H>(short), Err(root_refusal.clone()), "the root parsed alone");
    assert_eq!(trie_verify(&t, c.mode, short, b"a", &heavy, &full), Err(root_refusal.clone()), "root before claim");
    assert_eq!(
        trie_verify(&t, c.mode, short, b"abcde", &Value::Null, &full),
        Err(root_refusal.clone()),
        "root before key"
    );
    assert_eq!(
        trie_verify(&t, c.mode, short, b"a", &Value::Null, &Value::int(1)),
        Err(root_refusal.clone()),
        "root before the proof's decoding"
    );
    // a fixed(2) mode the sample's proof is invalid for: the root first
    let fixed = KeyMode::fixed(2).unwrap();
    assert_eq!(
        trie_verify(&t, fixed, short, b"ab", &Value::Null, &full),
        Err(root_refusal.clone()),
        "root before structure"
    );
    // then the key, then the claim
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"abcde", &heavy, &full),
        Err(invalid_key(TrieKeyReason::VariableLength { max_bytes: 4, actual: 5 })),
        "key before claim"
    );
    assert_eq!(
        trie_verify(&t, c.mode, &c.root, b"a", &heavy, &Value::int(1)),
        Err(TrieError::TooLarge { limit: dilf4s_proofs::MAX_PROOF_WEIGHT }),
        "claim before the proof's decoding"
    );
    // listings: the root before the entries
    let null_entry: [(&[u8], &Value); 1] = [(b"a", &Value::Null)];
    let heavy_entry: [(&[u8], &Value); 1] = [(b"a", &heavy)];
    assert_eq!(
        trie_prefix_verify(&t, c.mode, short, b"", &null_entry, &full),
        Err(root_refusal.clone()),
        "prefix: null"
    );
    assert_eq!(
        trie_prefix_verify(&t, c.mode, short, b"", &heavy_entry, &full),
        Err(root_refusal.clone()),
        "prefix: weight"
    );
    assert_eq!(
        trie_range_verify(&t, c.mode, short, b"", None, &null_entry, &full),
        Err(root_refusal.clone()),
        "range: null"
    );
    assert_eq!(
        trie_range_verify(&t, c.mode, short, b"", None, &heavy_entry, &full),
        Err(root_refusal),
        "range: weight"
    );
}

/// A branch record is checked in its fields' order, as every SDK checks it: its segment, its value's digest, then the
/// branch invariant (two children, or one and a value).
#[test]
fn a_branch_record_is_checked_in_its_fields_order() {
    let digest = Digest::<H>::from_slice(&[7; 32]).unwrap().as_bytes().to_vec();
    let short = vec![7; 31];
    let leaf = TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n: 0, b: vec![] }, v: digest.clone() });
    // one child and no value breaks the invariant; a 31-byte value is no digest; one bit in two bytes is no segment
    let branch = |n: u64, b: Vec<u8>, v: Option<Vec<u8>>| {
        TrieRecord::TrieBranch(TrieBranch { s: TrieSegment { n, b }, v, c: TrieChildren::Left })
    };
    let refused = |records: &[TrieRecord]| TrieProof::<H>::from_records(records).map(drop).unwrap_err();
    assert_eq!(
        refused(&[branch(1, vec![0, 0], Some(short.clone())), leaf.clone()]),
        TrieError::from(TrieEncodingReason::SegmentLength { bits: 1, bytes: 2 }),
        "the segment first"
    );
    assert_eq!(
        refused(&[branch(0, vec![], Some(short)), leaf.clone()]),
        TrieError::from(TrieEncodingReason::InvalidDigest {
            subject: TrieDigestSubject::Record { index: 0, field: TrieRecordField::BranchValue },
            error: HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual: 31 },
        }),
        "then the value's digest"
    );
    assert_eq!(
        refused(&[branch(0, vec![], None), leaf]),
        TrieError::from(TrieEncodingReason::BranchChildren),
        "then the invariant"
    );
}

/// An encoder's refusal of a value outside its schema, which is never past the budget here.
fn canonical(e: dilf4s_core::codec::ToCborError) -> dilf4s_core::CanonicalError {
    match e {
        dilf4s_core::codec::ToCborError::Canonical(e) => e,
        other @ dilf4s_core::codec::ToCborError::TooLarge(_) => panic!("within the default budget: {other}"),
    }
}

// ---- the prover

fn prove(trie: &Trie<H>, keys: &[&[u8]], prefixes: &[&[u8]], ranges: &[(&[u8], Option<&[u8]>)]) -> Vec<TrieRecord> {
    records_of(&trie.prove(keys, prefixes, ranges).unwrap().to_value().unwrap())
}

fn stub(h: &Digest<H>) -> TrieRecord {
    TrieRecord::TrieStub(TrieStub { h: h.as_bytes().to_vec() })
}

/// The prover checks each key against the mode first, in order, as `Trie.prove` does, and its entries as the root
/// builder does; the empty trie's proof is empty whatever it is asked, and a trie asked nothing, or a range that meets
/// none of it, is proved by its root alone.
#[test]
fn the_prover_checks_keys_first_and_proves_only_what_it_is_asked() {
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::fixed(2).unwrap();
    let length = |actual| invalid_key(TrieKeyReason::FixedLength { bytes: 2, actual });
    let entries = |ks: &[&'static [u8]]| ks.iter().map(|k| (*k, raw_value_hash(k))).collect::<Vec<_>>();
    assert_eq!(Trie::from_entries(&t, mode, entries(&[b"ab", b"c", b"def"])).map(drop), Err(length(1)));
    let trie = Trie::from_entries(&t, mode, entries(&[b"ab", b"cd", b"ab"])).unwrap();
    assert_eq!(trie.root(), root_from_entries(&t, mode, entries(&[b"cd", b"ab"])).unwrap());
    assert_eq!(trie.prove(&[b"ab", b"x", b"xyz"], &[], &[]).map(drop), Err(length(1)), "the first refused key");
    // prefixes and bounds are bit strings of any length
    assert!(trie.prove(&[], &[b"xyz"], &[(b"xyz", Some(b""))]).is_ok());

    let empty = Trie::<H>::from_entries(&t, mode, entries(&[])).unwrap();
    assert!(empty.is_empty() && !trie.is_empty());
    assert_eq!(empty.root(), t.empty());
    assert_eq!(prove(&empty, &[b"ab"], &[b""], &[(b"", None)]), vec![], "the empty trie's proof");
    assert_eq!(empty.prove(&[b"a"], &[], &[]).map(drop), Err(length(1)), "keys are checked in an empty trie too");

    assert_eq!(prove(&trie, &[], &[], &[]), vec![stub(&trie.root())], "nothing asked");
    assert_eq!(prove(&trie, &[], &[], &[(b"a", Some(b""))]), vec![stub(&trie.root())], "a range below every key");
}

/// A single-key proof has every sibling of the key's path as a stub (trie.md section 4), even a sibling whose subtree
/// is identical to an expanded node's, and so has its hash: positions are expanded, not hashes.
#[test]
fn a_sibling_identical_to_an_expanded_node_stays_a_stub() {
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::fixed(2).unwrap();
    let h = raw_value_hash(b"same");
    let trie = Trie::from_entries(&t, mode, [(&b"\x00\x00"[..], h.clone()), (&b"\x80\x00"[..], h.clone())]).unwrap();
    let records = prove(&trie, &[b"\x00\x00"], &[], &[]);
    let zeros = Bits::from_bytes(&[0, 0]).slice(1, 16);
    let leaf = t.leaf(&zeros, &h);
    assert_eq!(
        records,
        vec![
            TrieRecord::TrieBranch(TrieBranch { s: TrieSegment { n: 0, b: vec![] }, v: None, c: TrieChildren::Both }),
            TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n: 15, b: vec![0, 0] }, v: h.as_bytes().to_vec() }),
            stub(&leaf),
        ]
    );
    let proof = trie.prove(&[b"\x00\x00"], &[], &[]).unwrap();
    let verified = proof.verify(&t, mode, &trie.root()).unwrap().unwrap();
    assert_eq!(verified.lookup(b"\x00\x00"), Lookup::Present(h));
    assert_eq!(verified.lookup(b"\x80\x00"), Lookup::NotCovered);
}

/// The proof of the empty prefix is the whole trie, as the test-side prover writes it.
#[test]
fn the_whole_trie_is_the_proof_of_the_empty_prefix() {
    let c = sample();
    let t = TrieHashing::<H>::new();
    let trie =
        Trie::from_entries(&t, c.mode, c.values.iter().map(|(k, v)| (k.as_slice(), t.value_of(v).unwrap()))).unwrap();
    assert_eq!(trie.root().as_bytes(), c.root.as_slice());
    assert_eq!(trie.prove(&[], &[b""], &[]).unwrap().to_value().unwrap(), c.proof(&[]));
    assert_eq!(trie.prove(&[], &[], &[(b"", None)]).unwrap().to_value().unwrap(), c.proof(&[]));
}

/// A deterministic pseudo-random source for the property test.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }

    fn bytes(&mut self, max_len: u64) -> Vec<u8> {
        const ALPHABET: [u8; 4] = [0x00, 0x61, 0x62, 0xff];
        (0..self.next(max_len + 1)).map(|_| ALPHABET[self.next(4) as usize]).collect()
    }
}

/// Every proof the prover makes verifies against the trie's root and answers what it was asked exactly as the entries
/// do: each key present with its value hash or absent, each prefix's and range's complete listing.
#[test]
fn every_produced_proof_answers_its_queries() {
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::variable(3).unwrap();
    let mut rng = Lcg(7);
    let (mut looked_up, mut listed_prefixes, mut listed_ranges) = (0usize, 0usize, 0usize);
    for round in 0..60 {
        let count = rng.next(24);
        let entries: BTreeMap<Vec<u8>, Digest<H>> =
            (0..count).map(|i| (rng.bytes(3), raw_value_hash(&[u8::try_from(i).unwrap(), round]))).collect();
        let trie = Trie::from_entries(&t, mode, entries.iter().map(|(k, v)| (k.as_slice(), v.clone()))).unwrap();
        assert_eq!(trie.root(), root_from_sorted_entries(&t, mode, &entries));
        let keys: Vec<Vec<u8>> = (0..rng.next(3)).map(|_| rng.bytes(3)).collect();
        let prefixes: Vec<Vec<u8>> = (0..rng.next(2)).map(|_| rng.bytes(2)).collect();
        let ranges: Vec<(Vec<u8>, Option<Vec<u8>>)> =
            (0..rng.next(2)).map(|_| (rng.bytes(2), (rng.next(3) > 0).then(|| rng.bytes(3)))).collect();
        let proof = trie
            .prove(
                &keys.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                &prefixes.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                &ranges.iter().map(|(f, u)| (f.as_slice(), u.as_deref())).collect::<Vec<_>>(),
            )
            .unwrap();
        let verified = proof.verify(&t, mode, &trie.root()).unwrap().unwrap_or_else(|| panic!("round {round}"));
        for k in &keys {
            let expected = entries.get(k).map_or(Lookup::Absent, |v| Lookup::Present(v.clone()));
            assert_eq!(verified.lookup(k), expected, "round {round}: key {k:?}");
            looked_up += 1;
        }
        let listed = |keep: &dyn Fn(&[u8]) -> bool| -> Vec<(Vec<u8>, Digest<H>)> {
            entries.iter().filter(|(k, _)| keep(k)).map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for p in &prefixes {
            assert_eq!(verified.prefix(p), Some(listed(&|k| k.starts_with(p))), "round {round}: prefix {p:?}");
            listed_prefixes += 1;
        }
        for (from, until) in &ranges {
            let expected = listed(&|k| k >= from.as_slice() && until.as_ref().is_none_or(|u| k < u.as_slice()));
            assert_eq!(verified.range(from, until.as_deref()), Some(expected), "round {round}: {from:?}..{until:?}");
            listed_ranges += 1;
        }
    }
    // the seed's queries, exactly: lookups, prefix listings and range listings
    assert_eq!((looked_up, listed_prefixes, listed_ranges), (59, 30, 24));
}

fn root_from_sorted_entries(t: &TrieHashing<H>, mode: KeyMode, entries: &BTreeMap<Vec<u8>, Digest<H>>) -> Digest<H> {
    trie::root_from_sorted(t, mode, entries).unwrap()
}

/// No proof the prover makes weighs over `MAX_PROOF_WEIGHT`: proving one is `TooLarge`. A trie of 16,000 keys of 1,024
/// bytes is listed in more (each leaf weighs over 1,060), and one key's proof of it is light.
#[test]
fn the_prover_refuses_a_proof_over_max_proof_weight() {
    let t = TrieHashing::<H>::new();
    let mode = KeyMode::fixed(1024).unwrap();
    let keys: Vec<Vec<u8>> = (0u16..16_000)
        .map(|i| {
            let mut k = vec![0u8; 1024];
            k[..2].copy_from_slice(&i.to_be_bytes());
            k
        })
        .collect();
    let value = raw_value_hash(b"v");
    let trie = Trie::from_entries(&t, mode, keys.iter().map(|k| (k.as_slice(), value.clone()))).unwrap();
    let limit = dilf4s_proofs::MAX_PROOF_WEIGHT;
    assert_eq!(trie.prove(&[], &[b""], &[]).map(drop), Err(TrieError::TooLarge { limit }));
    assert_eq!(trie.prove(&[], &[], &[(b"", None)]).map(drop), Err(TrieError::TooLarge { limit }));
    let one = trie.prove(&[&keys[7]], &[], &[]).unwrap();
    assert!(one.to_value().unwrap().weight() < 40_000, "a key's proof");
}
