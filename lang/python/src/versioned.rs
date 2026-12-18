//! `dilf4s.proofs`' versioned tries (dilf4s-proofs `versioned`, docs/specs/versioned-trie.md): state keys and
//! namespaces, heads, deltas, snapshot chunks, the proof verifiers and replicas.
//!
//! The Rust types are generic over the version key and the hash; here both are chosen at run time. Each configuration
//! is one Rust `VersionedTrie<K, H>` behind a trait object ([`Vt`]), whose methods take and give plain bytes, values
//! and versions ([`Ver`]: an `int` for an unsigned-long key, `bytes` for a bytes key), so the generic code is written
//! once and the dispatch happens when the trie is made. A version of the other key's type is a `TypeMismatch`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use dilf4s_core::Value;
use dilf4s_core::cbor::TooLarge;
use dilf4s_core::error::{EncodeError, HostType};
use dilf4s_core::hash::{Digest, HashAlgorithm, HashError, Hasher};
use dilf4s_proofs::versioned::{
    BytesKey, Delta, Head, Replica, SnapshotBudget, SnapshotChunk, SnapshotError, SnapshotReader, SnapshotResource,
    StateKey, StateKeyError, StateNamespace, U64Key, VersionKey, VersionRefusal, VersionedTrie, VersionedTrieError,
    VersionedTrieProof, VtDigestSubject, VtMalformedReason, check_value,
};
use pyo3::prelude::*;

use crate::boundary::{
    At, Fail, Fault, Module, Reads, at, bytes, bytes_len, call, instance, items, items_lazily, name, py_bool, py_bytes,
    py_none, py_str, py_tuple, py_u64, tuple_of, u64_arg, value,
};
use crate::core_api::as_algorithm;
use crate::errors::Refusal;
use crate::proofs::with_hasher;
use crate::value::py_value;

/// A version, as Python holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ver {
    Int(u64),
    Bytes(Arc<[u8]>),
}

/// A version a caller asks about, read at the boundary by its type alone: the version, or what the version key refuses
/// it by, measured without converting or copying it, so the refusal comes in its turn (conformance.md section 5, stage
/// 1: after the arguments before it).
#[derive(Clone, Debug)]
enum Asked {
    Ver(Ver),
    /// An `int` no `u64` holds: its sign and its magnitude's bit length.
    Wide {
        negative: bool,
        bits: u64,
    },
    /// Bytes of another width than the key's: their length.
    Width {
        actual: u64,
    },
}

/// A head with its parts as bytes.
#[derive(Clone)]
struct HeadN {
    version: Ver,
    state_root: Vec<u8>,
    history_root: Vec<u8>,
}

/// A failure at the type-erased boundary: the family's refusal, a snapshot over the reader's budget (the family's
/// refusal and the total reached, which it does not carry), or a version of the other key's type, which no call gives
/// (each reads its versions as its trie's key's: [`PyVersionedTrie::ver`]). The family's refusal is boxed: it is
/// large, and every step of a call returns this.
enum VtFail {
    Vt(Box<VersionedTrieError>),
    OverBudget { resource: SnapshotResource, limit: u64, reached: u64 },
    ForeignVersion,
}

impl From<VersionedTrieError> for VtFail {
    fn from(e: VersionedTrieError) -> Self {
        Self::Vt(Box::new(e))
    }
}

/// Over the reader's budget keeps the resource, the limit and the total reached; any other refusal is the family's.
impl From<SnapshotError> for VtFail {
    fn from(e: SnapshotError) -> Self {
        match e {
            SnapshotError::OverBudget { resource, limit, reached } => Self::OverBudget { resource, limit, reached },
            SnapshotError::Refused(e) => Self::from(e),
        }
    }
}

impl From<StateKeyError> for VtFail {
    fn from(e: StateKeyError) -> Self {
        Self::from(VersionedTrieError::from(e))
    }
}

type R<T> = Result<T, VtFail>;

fn fail<'py>(py: Python<'py>) -> impl Fn(VtFail) -> Fail<'py> {
    move |e| match e {
        VtFail::Vt(v) => v.refuse(py),
        VtFail::OverBudget { resource, limit, reached } => over_budget(py, resource, limit, reached),
        VtFail::ForeignVersion => Fail::Internal(Fault::ForeignVersion),
    }
}

/// A snapshot over the reader's budget, as `SnapshotBudgetExceeded`: the family's `TooLarge` of the snapshot's total of
/// `resource` with the budget's `limit`, and the total `reached`.
fn over_budget(py: Python<'_>, resource: SnapshotResource, limit: u64, reached: u64) -> Fail<'_> {
    let wire = SnapshotError::OverBudget { resource, limit, reached }.into_wire();
    let error = match wire.py(py) {
        Ok(e) => e,
        Err(f) => return Fail::Internal(f),
    };
    let fields = py_u64(py, reached).map(|r| [("error", error), ("reached", r)]);
    match fields.and_then(|fs| instance(py, Module::ProofTypes, "SnapshotBudgetExceeded", &fs)) {
        Ok(e) => Fail::Refused(e),
        Err(e) => Fail::from(e),
    }
}

/// A version key's versions in and out of [`Ver`].
trait Versions: VersionKey + Clone + Send + Sync + 'static
where
    Self::Version: Send + Sync,
{
    fn to_ver(v: &Self::Version) -> Ver;
    fn from_ver(v: &Ver) -> R<Self::Version>;
    /// Whether `v` is of this key's kind, refused as [`Versions::from_ver`] refuses it, without making it.
    fn kind_of(v: &Ver) -> R<()>;
    /// The refusal of an `int` version no `u64` holds, by its sign and its magnitude's bit length.
    fn wide(&self, negative: bool, bits: u64) -> VtFail;
    /// The refusal of bytes of another width than the key's, by their length.
    fn other_width(&self, actual: u64) -> VtFail;
}

impl Versions for U64Key {
    fn wide(&self, negative: bool, bits: u64) -> VtFail {
        VtFail::from(VersionedTrieError::from(VersionRefusal::ValueRange { negative, bits, maximum: self.max() }))
    }

    // no call gives the unsigned-long key bytes: each reads its versions as its key's
    fn other_width(&self, _: u64) -> VtFail {
        VtFail::ForeignVersion
    }

    fn to_ver(v: &u64) -> Ver {
        Ver::Int(*v)
    }

    fn from_ver(v: &Ver) -> R<u64> {
        match v {
            Ver::Int(n) => Ok(*n),
            Ver::Bytes(_) => Err(VtFail::ForeignVersion),
        }
    }

    fn kind_of(v: &Ver) -> R<()> {
        Self::from_ver(v).map(drop)
    }
}

impl Versions for BytesKey {
    // no call gives the bytes key an int: each reads its versions as its key's
    fn wide(&self, _: bool, _: u64) -> VtFail {
        VtFail::ForeignVersion
    }

    fn other_width(&self, actual: u64) -> VtFail {
        VtFail::from(VersionedTrieError::from(VersionRefusal::EncodedWidth {
            expected: u64::from(self.width()),
            actual,
        }))
    }

    fn to_ver(v: &Vec<u8>) -> Ver {
        Ver::Bytes(Arc::from(v.as_slice()))
    }

    fn from_ver(v: &Ver) -> R<Vec<u8>> {
        match v {
            Ver::Bytes(b) => Ok(b.to_vec()),
            Ver::Int(_) => Err(VtFail::ForeignVersion),
        }
    }
    fn kind_of(v: &Ver) -> R<()> {
        match v {
            Ver::Bytes(_) => Ok(()),
            Ver::Int(_) => Err(VtFail::ForeignVersion),
        }
    }
}

/// A caller's digest of `H`, or `Malformed` naming it (`subject`), with the hash's refusal of its width.
fn digest<H: Hasher>(b: &[u8], subject: VtDigestSubject) -> R<Digest<H>> {
    Digest::<H>::from_slice(b)
        .map_err(|error| VtFail::from(VersionedTrieError::from(VtMalformedReason::InvalidDigest { subject, error })))
}

/// A caller's trusted root: a digest of `H`, or `Malformed` naming the root, parsed before the proof is decoded.
fn root_digest<H: Hasher>(b: &[u8]) -> R<Digest<H>> {
    digest::<H>(b, VtDigestSubject::Root)
}

fn state_key(text: &str) -> R<StateKey> {
    Ok(StateKey::parse(text)?)
}

/// What a checked state proof shows; each answer re-checks the proof (it was checked when made, so it holds).
trait State: Send + Sync {
    fn lookup(&self, key: &str) -> R<Option<Vec<u8>>>;
    fn holds(&self, key: &str, value: Option<&Value>) -> R<bool>;
    fn namespace(&self, ns: &str) -> R<Vec<(String, Vec<u8>)>>;
    fn range(&self, from: &str, until: Option<&str>) -> R<Vec<(String, Vec<u8>)>>;
}

/// A replica, behind the boundary.
trait Copy_: Send + Sync {
    fn head(&self) -> Option<HeadN>;
    fn root(&self) -> R<Option<Vec<u8>>>;
    fn get(&self, key: &str) -> R<Option<Value>>;
    fn entries(&self) -> Vec<(String, Value)>;
    fn len(&self) -> usize;
    fn apply(&self, delta: &Value) -> R<Box<dyn Copy_>>;
}

/// A delta, with its parts as Python reads them.
struct DeltaN {
    parent: Option<HeadN>,
    head: HeadN,
    upserts: Vec<(String, Value)>,
    removes: Vec<String>,
}

/// A snapshot chunk, with its parts as Python reads them.
enum ChunkN {
    Head(HeadN),
    State(Vec<(String, Value)>),
    History(Vec<(Ver, Vec<u8>)>),
}

/// A versioned trie's configuration, behind the boundary.
trait Vt: Send + Sync {
    fn algorithm(&self) -> HashAlgorithm;
    fn empty_state_root(&self) -> Vec<u8>;
    fn vkey(&self, v: &Asked) -> R<Vec<u8>>;
    /// A caller's trusted root of the hash's width (`Malformed` naming the root otherwise).
    fn check_root(&self, root: &[u8]) -> R<()>;
    /// A caller's version: its kind, then its key (`InvalidVersion` at the key's width or range).
    fn check_version(&self, v: &Asked) -> R<()>;
    /// A caller's version as Python holds it, unless the key refuses it without encoding it (an `int` no `u64`
    /// holds, bytes of another width).
    fn version(&self, v: &Asked) -> R<Ver>;
    /// A claimed state root's width, `actual` bytes, before the root is read.
    fn check_state_root(&self, actual: usize) -> R<()>;
    fn value_hash(&self, v: &Value) -> Result<Vec<u8>, TooLarge>;
    fn bytes_hash(&self, b: &[u8]) -> Result<Vec<u8>, TooLarge>;
    fn decode_head(&self, v: &Value) -> R<HeadN>;
    fn encode_head(&self, h: &HeadN) -> R<Value>;
    fn root(&self, h: &HeadN) -> R<Vec<u8>>;
    fn decode_delta(&self, v: &Value) -> R<DeltaN>;
    fn decode_chunk(&self, b: &[u8]) -> R<ChunkN>;
    fn decode_proof(&self, v: &Value) -> R<HeadN>;
    fn verify_head(&self, root: &[u8], proof: &Value) -> R<HeadN>;
    fn verify_state(&self, root: &[u8], proof: &Value, at: Option<&Asked>) -> R<Box<dyn State>>;
    fn verify_version(&self, root: &[u8], proof: &Value, u: &Asked) -> R<Option<Vec<u8>>>;
    fn verify_versions(
        &self,
        root: &[u8],
        proof: &Value,
        from: &Asked,
        until: Option<&Asked>,
        claimed: &[(Ver, &[u8])],
    ) -> R<bool>;
    fn verify_as_of(&self, root: &[u8], proof: &Value, t: &Asked) -> R<Option<(Ver, Vec<u8>)>>;
    fn empty_replica(&self) -> Box<dyn Copy_>;
    fn restore(&self, trusted: &HeadN, budget: SnapshotBudget) -> R<Box<dyn Restoring + '_>>;
}

/// A snapshot read chunk by chunk: each chunk's bytes are decoded and checked before the next is read, and the
/// entries are kept only by the reader, which ends in a replica whose roots it has rebuilt.
trait Restoring: Send {
    /// Refuses a chunk of `len` bytes over the wire limit, before it is read.
    fn admit(&self, len: usize) -> R<()>;
    fn feed(&mut self, chunk: &[u8]) -> R<()>;
    fn finish(self: Box<Self>) -> R<Box<dyn Copy_>>;
}

struct Reading<'a, K: Versions, H: Hasher>
where
    K::Version: Send + Sync,
{
    vt: &'a VersionedTrie<K, H>,
    reader: SnapshotReader<'a, K, H>,
}

impl<K: Versions, H: Hasher + Send + Sync + 'static> Restoring for Reading<'_, K, H>
where
    K::Version: Send + Sync,
    H::Output: Send + Sync,
{
    fn admit(&self, len: usize) -> R<()> {
        Ok(self.vt.check_chunk_len(len)?)
    }

    fn feed(&mut self, chunk: &[u8]) -> R<()> {
        Ok(self.reader.feed(self.vt.decode_chunk(chunk)?)?)
    }

    fn finish(self: Box<Self>) -> R<Box<dyn Copy_>> {
        Ok(Box::new(Kept(self.reader.finish()?)))
    }
}

struct Typed<K: Versions, H: Hasher>(VersionedTrie<K, H>)
where
    K::Version: Send + Sync;

impl<K: Versions, H: Hasher> Typed<K, H>
where
    K::Version: Send + Sync,
{
    /// A caller's version: its kind, then its key, refused as the key refuses it (an `int` no `u64` holds by its
    /// sign and bit length, bytes of another width by their length).
    fn asked(&self, a: &Asked) -> R<K::Version> {
        let v = K::from_ver(&self.held(a)?)?;
        self.0.vkey(&v)?;
        Ok(v)
    }

    /// A caller's version as Python holds it, unless the key refuses it without encoding it.
    fn held(&self, a: &Asked) -> R<Ver> {
        match a {
            Asked::Ver(v) => Ok(v.clone()),
            Asked::Wide { negative, bits } => Err(self.0.version_key().wide(*negative, *bits)),
            Asked::Width { actual } => Err(self.0.version_key().other_width(*actual)),
        }
    }
}

fn head_n<K: Versions, H: Hasher>(h: &Head<K::Version, H>) -> HeadN
where
    K::Version: Send + Sync,
{
    HeadN {
        version: K::to_ver(&h.version),
        state_root: h.state_root.as_bytes().to_vec(),
        history_root: h.history_root.as_bytes().to_vec(),
    }
}

fn head_t<K: Versions, H: Hasher>(h: &HeadN) -> R<Head<K::Version, H>>
where
    K::Version: Send + Sync,
{
    Ok(Head {
        version: K::from_ver(&h.version)?,
        state_root: digest(&h.state_root, VtDigestSubject::StateRoot)?,
        history_root: digest(&h.history_root, VtDigestSubject::HistoryRoot)?,
    })
}

fn listed<H: Hasher>(es: Vec<(StateKey, Digest<H>)>) -> Vec<(String, Vec<u8>)> {
    es.into_iter().map(|(k, h)| (String::from(k.as_str()), h.as_bytes().to_vec())).collect()
}

/// A state proof and the configuration that checked it.
struct CheckedState<K: Versions, H: Hasher>
where
    K::Version: Send + Sync,
{
    vt: VersionedTrie<K, H>,
    root: Digest<H>,
    proof: VersionedTrieProof<K::Version, H>,
    at: Option<K::Version>,
}

impl<K: Versions, H: Hasher + Send + Sync + 'static> CheckedState<K, H>
where
    K::Version: Send + Sync,
    H::Output: Send + Sync,
{
    fn with<T>(&self, f: impl FnOnce(&dilf4s_proofs::versioned::VerifiedState<'_, H>) -> R<T>) -> R<T> {
        let s = match &self.at {
            None => self.vt.verify_state(&self.root, &self.proof)?,
            Some(u) => self.vt.verify_historical_key(&self.root, &self.proof, u)?,
        };
        f(&s)
    }
}

impl<K: Versions, H: Hasher + Send + Sync + 'static> State for CheckedState<K, H>
where
    K::Version: Send + Sync,
    H::Output: Send + Sync,
{
    fn lookup(&self, key: &str) -> R<Option<Vec<u8>>> {
        let k = state_key(key)?;
        self.with(|s| Ok(s.lookup(&k)?.map(|h| h.as_bytes().to_vec())))
    }

    fn holds(&self, key: &str, value: Option<&Value>) -> R<bool> {
        let k = state_key(key)?;
        self.with(|s| Ok(s.holds(&k, value)?))
    }

    fn namespace(&self, ns: &str) -> R<Vec<(String, Vec<u8>)>> {
        let n = StateNamespace::parse(ns)?;
        self.with(|s| Ok(listed(s.namespace(&n)?)))
    }

    fn range(&self, from: &str, until: Option<&str>) -> R<Vec<(String, Vec<u8>)>> {
        let f = state_key(from)?;
        let u = until.map(state_key).transpose()?;
        self.with(|s| Ok(listed(s.range(&f, u.as_ref())?)))
    }
}

struct Kept<K: Versions, H: Hasher>(Replica<K, H>)
where
    K::Version: Send + Sync;

impl<K: Versions, H: Hasher + Send + Sync + 'static> Copy_ for Kept<K, H>
where
    K::Version: Send + Sync,
    H::Output: Send + Sync,
{
    fn head(&self) -> Option<HeadN> {
        self.0.head().map(head_n::<K, H>)
    }

    fn root(&self) -> R<Option<Vec<u8>>> {
        Ok(self.0.root()?.map(|d| d.as_bytes().to_vec()))
    }

    fn get(&self, key: &str) -> R<Option<Value>> {
        Ok(self.0.get(&state_key(key)?).cloned())
    }

    fn entries(&self) -> Vec<(String, Value)> {
        self.0.entries().map(|(k, v)| (String::from(k.as_str()), v.clone())).collect()
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn apply(&self, delta: &Value) -> R<Box<dyn Copy_>> {
        let d = self.0.versioned_trie().decode_delta(delta)?;
        // the replica Python holds never changes: the delta applies to a copy, which shares the rest
        let mut next = self.0.clone();
        next.apply_delta(&d)?;
        Ok(Box::new(Self(next)))
    }
}

impl<K: Versions, H: Hasher + Send + Sync + 'static> Vt for Typed<K, H>
where
    K::Version: Send + Sync,
    H::Output: Send + Sync,
{
    fn algorithm(&self) -> HashAlgorithm {
        H::ALGORITHM
    }

    fn empty_state_root(&self) -> Vec<u8> {
        self.0.hashing().empty().as_bytes().to_vec()
    }

    fn vkey(&self, v: &Asked) -> R<Vec<u8>> {
        Ok(self.0.vkey(&self.asked(v)?)?)
    }

    fn check_root(&self, root: &[u8]) -> R<()> {
        root_digest::<H>(root).map(drop)
    }

    fn check_version(&self, v: &Asked) -> R<()> {
        self.asked(v).map(drop)
    }

    fn version(&self, v: &Asked) -> R<Ver> {
        self.held(v)
    }

    fn check_state_root(&self, actual: usize) -> R<()> {
        if actual == H::OUTPUT_SIZE {
            return Ok(());
        }
        let error = HashError::InvalidLength {
            algorithm: H::ALGORITHM,
            expected: u64::try_from(H::OUTPUT_SIZE).unwrap_or(u64::MAX),
            actual: u64::try_from(actual).unwrap_or(u64::MAX),
        };
        let reason = VtMalformedReason::InvalidDigest { subject: VtDigestSubject::StateRoot, error };
        Err(VtFail::from(VersionedTrieError::from(reason)))
    }

    fn value_hash(&self, v: &Value) -> Result<Vec<u8>, TooLarge> {
        self.0.value_hash(v).map(|d| d.as_bytes().to_vec())
    }

    fn bytes_hash(&self, b: &[u8]) -> Result<Vec<u8>, TooLarge> {
        self.0.bytes_hash(b).map(|d| d.as_bytes().to_vec())
    }

    fn decode_head(&self, v: &Value) -> R<HeadN> {
        Ok(head_n::<K, H>(&self.0.decode_head(v)?))
    }

    fn encode_head(&self, h: &HeadN) -> R<Value> {
        Ok(self.0.encode_head(&head_t::<K, H>(h)?)?)
    }

    fn root(&self, h: &HeadN) -> R<Vec<u8>> {
        Ok(self.0.root(&head_t::<K, H>(h)?)?.as_bytes().to_vec())
    }

    fn decode_delta(&self, v: &Value) -> R<DeltaN> {
        let d: Delta<K::Version, H> = self.0.decode_delta(v)?;
        Ok(DeltaN {
            parent: d.parent.as_ref().map(head_n::<K, H>),
            head: head_n::<K, H>(&d.head),
            upserts: d.upserts.into_iter().map(|(k, v)| (String::from(k.as_str()), v)).collect(),
            removes: d.removes.iter().map(|k| String::from(k.as_str())).collect(),
        })
    }

    fn decode_chunk(&self, b: &[u8]) -> R<ChunkN> {
        Ok(match self.0.decode_chunk(b)? {
            SnapshotChunk::Head(h) => ChunkN::Head(head_n::<K, H>(&h)),
            SnapshotChunk::State(es) => {
                ChunkN::State(es.into_iter().map(|(k, v)| (String::from(k.as_str()), v)).collect())
            }
            SnapshotChunk::History(vs) => {
                ChunkN::History(vs.iter().map(|(u, s)| (K::to_ver(u), s.as_bytes().to_vec())).collect())
            }
        })
    }

    fn decode_proof(&self, v: &Value) -> R<HeadN> {
        Ok(head_n::<K, H>(&self.0.decode_proof(v)?.head))
    }

    fn verify_head(&self, root: &[u8], proof: &Value) -> R<HeadN> {
        // cheap checks first: the caller's root, then the proof
        let r = root_digest::<H>(root)?;
        let p = self.0.decode_proof(proof)?;
        Ok(head_n::<K, H>(&self.0.verify_head(&r, &p)?))
    }

    fn verify_state(&self, root: &[u8], proof: &Value, at: Option<&Asked>) -> R<Box<dyn State>> {
        // cheap checks first: the caller's root and version (its kind, then its key), then the proof
        let r = root_digest::<H>(root)?;
        let u = at.map(|u| self.asked(u)).transpose()?;
        let p = self.0.decode_proof(proof)?;
        // checked now, so a refusal is the call's; the answers re-check it
        match &u {
            None => self.0.verify_state(&r, &p).map(drop)?,
            Some(u) => self.0.verify_historical_key(&r, &p, u).map(drop)?,
        }
        Ok(Box::new(CheckedState { vt: self.0.clone(), root: r, proof: p, at: u }))
    }

    fn verify_version(&self, root: &[u8], proof: &Value, u: &Asked) -> R<Option<Vec<u8>>> {
        // cheap checks first: the caller's root and version (its kind, then its key), then the proof
        let (r, u) = (root_digest::<H>(root)?, self.asked(u)?);
        let p = self.0.decode_proof(proof)?;
        let found = self.0.verify_version(&r, &p, &u)?;
        Ok(found.map(|d| d.as_bytes().to_vec()))
    }

    fn verify_versions(
        &self,
        root: &[u8],
        proof: &Value,
        from: &Asked,
        until: Option<&Asked>,
        claimed: &[(Ver, &[u8])],
    ) -> R<bool> {
        // cheap checks first (conformance.md section 5, stage 1): the caller's root, the bounds (each its kind, then
        // its key), then each claim in order, before the proof is decoded or bound
        let r = root_digest::<H>(root)?;
        let (f, u) = (self.asked(from)?, until.map(|u| self.asked(u)).transpose()?);
        // each claim: its version's kind, then its key, then its state root's width. Each distinct version (a shared
        // one met again is the same version) has its key checked once, owned only while it is checked, so a claim
        // refused there costs no copy of the others; only claims that all pass are owned together
        let (mut ints, mut shared) = (alloc::collections::BTreeSet::new(), alloc::collections::BTreeSet::new());
        let roots = claimed
            .iter()
            .map(|(v, s)| {
                K::kind_of(v)?;
                let fresh = match v {
                    Ver::Int(n) => ints.insert(*n),
                    Ver::Bytes(b) => shared.insert(Arc::as_ptr(b).cast::<u8>().addr()),
                };
                if fresh {
                    self.0.vkey(&K::from_ver(v)?)?;
                }
                digest::<H>(s, VtDigestSubject::StateRoot)
            })
            .collect::<R<Vec<_>>>()?;
        let p = self.0.decode_proof(proof)?;
        let cs = claimed.iter().zip(roots).map(|((v, _), s)| Ok((K::from_ver(v)?, s))).collect::<R<Vec<_>>>()?;
        Ok(self.0.verify_versions(&r, &p, &f, u.as_ref(), &cs)?)
    }

    fn verify_as_of(&self, root: &[u8], proof: &Value, t: &Asked) -> R<Option<(Ver, Vec<u8>)>> {
        // cheap checks first: the caller's root and version (its kind, then its key), then the proof
        let (r, t) = (root_digest::<H>(root)?, self.asked(t)?);
        let p = self.0.decode_proof(proof)?;
        let found = self.0.verify_as_of(&r, &p, &t)?;
        Ok(found.map(|(v, s)| (K::to_ver(&v), s.as_bytes().to_vec())))
    }

    fn empty_replica(&self) -> Box<dyn Copy_> {
        Box::new(Kept(Replica::empty(self.0.clone())))
    }

    fn restore(&self, trusted: &HeadN, budget: SnapshotBudget) -> R<Box<dyn Restoring + '_>> {
        let head = head_t::<K, H>(trusted)?;
        Ok(Box::new(Reading { vt: &self.0, reader: self.0.snapshot_reader(head, budget)? }))
    }
}

// ------------------------------------------------------------------------------------------------ Python

#[derive(Clone, Copy)]
enum KeyKind {
    UnsignedLong(U64Key),
    Bytes(BytesKey),
}

/// How a version becomes a history-trie key: `unsigned_long(w)` (an `int`, `w` bytes big-endian, `1..8`) or
/// `bytes(w)` (versions that are `w`-byte keys already, `1..1024`).
#[pyclass(frozen, module = "dilf4s._native", name = "VersionKey")]
pub(crate) struct PyVersionKey(KeyKind);

#[pymethods]
impl PyVersionKey {
    /// Non-negative integers in `width` bytes (8 unless given), the largest `2**(8 * width) - 1`, capped at `2**63 - 1`.
    #[staticmethod]
    #[pyo3(signature = (width = None))]
    fn unsigned_long(py: Python<'_>, width: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        call(py, || {
            let w = width.filter(|w| !w.is_none()).map_or(Ok(8), |w| u64_arg(w, at(0)))?;
            let w = u8::try_from(w).unwrap_or(u8::MAX);
            let key = U64Key::new(w).map_err(|e| e.refuse(py))?;
            Ok(Bound::new(py, Self(KeyKind::UnsignedLong(key)))?.into_any())
        })
    }

    /// Versions that are `width`-byte keys.
    #[staticmethod]
    fn bytes(width: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = width.py();
        call(py, || {
            let w = u16::try_from(u64_arg(width, at(0))?).unwrap_or(u16::MAX);
            let key = BytesKey::new(w).map_err(|e| e.refuse(py))?;
            Ok(Bound::new(py, Self(KeyKind::Bytes(key)))?.into_any())
        })
    }

    /// `unsignedLong` or `bytes`.
    #[getter]
    const fn kind(&self) -> &'static str {
        match self.0 {
            KeyKind::UnsignedLong(_) => "unsignedLong",
            KeyKind::Bytes(_) => "bytes",
        }
    }

    /// The width in bytes.
    #[getter]
    fn width(&self) -> u16 {
        match self.0 {
            KeyKind::UnsignedLong(k) => k.width(),
            KeyKind::Bytes(k) => k.width(),
        }
    }
}

/// A versioned trie's configuration: the version key and the hash.
#[pyclass(frozen, module = "dilf4s._native", name = "VersionedTrie")]
pub(crate) struct PyVersionedTrie {
    vt: Arc<dyn Vt>,
    kind: KeyKind,
}

/// A state proof checked against a trusted root (`verify_state`, `verify_historical_key`).
#[pyclass(frozen, module = "dilf4s._native", name = "VerifiedState")]
pub(crate) struct PyVerifiedState(Box<dyn State>);

/// A replica: a versioned trie's whole state and history, kept in memory and following deltas. Frozen: applying a
/// delta gives a new replica, which shares what the delta does not change.
#[pyclass(frozen, module = "dilf4s._native", name = "Replica")]
pub(crate) struct PyReplica(Box<dyn Copy_>);

fn vt_of<'a, 'py>(obj: &'a Bound<'py, PyAny>, place: At) -> Result<&'a PyVersionedTrie, Fail<'py>> {
    obj.cast::<PyVersionedTrie>().map(Bound::get).map_err(|_| place.refused(HostType::VersionedTrie))
}

impl PyVersionedTrie {
    /// A version argument (at `place`) of this trie's key type, read by its type alone (else a `TypeMismatch`: an `int`
    /// for the unsigned-long key, bytes for the bytes key): an `int` no `u64` holds is kept as its sign and bit length,
    /// and bytes are measured before they are copied, those of another width never copied, so the key refuses either
    /// in its turn.
    fn ver_arg<'py>(&self, obj: &Bound<'py, PyAny>, place: At) -> Result<Asked, Fail<'py>> {
        match self.kind {
            KeyKind::UnsignedLong(_) => Ok(match crate::proofs::u64_or_extent(obj, place)? {
                Ok(n) => Asked::Ver(Ver::Int(n)),
                Err((negative, bits)) => Asked::Wide { negative, bits },
            }),
            KeyKind::Bytes(k) => {
                let actual = bytes_len(obj, place)?;
                if actual == usize::from(k.width()) {
                    Ok(Asked::Ver(Ver::Bytes(Arc::from(bytes(obj, place)?.as_ref()))))
                } else {
                    Ok(Asked::Width { actual: u64::try_from(actual).unwrap_or(u64::MAX) })
                }
            }
        }
    }

    /// Whether a version argument (at `place`) is of this trie's key type (else a `TypeMismatch`), without reading it.
    fn ver_kind<'py>(&self, obj: &Bound<'py, PyAny>, place: At) -> Result<(), Fail<'py>> {
        match self.kind {
            KeyKind::UnsignedLong(_) if crate::boundary::is_int(obj) => Ok(()),
            KeyKind::UnsignedLong(_) => Err(place.refused(HostType::Integer)),
            KeyKind::Bytes(_) => bytes_len(obj, place).map(drop),
        }
    }

    /// A version argument (at `place`) that is the first thing its call checks (a head's version): an `int` no `u64`
    /// holds, or bytes of another width, are refused here; the key checks the rest when it encodes the version.
    fn ver<'py>(&self, obj: &Bound<'py, PyAny>, place: At) -> Result<Ver, Fail<'py>> {
        let py = obj.py();
        self.vt.version(&self.ver_arg(obj, place)?).map_err(fail(py))
    }

    /// Whether a `VersionedHead` argument is one, as [`Self::head_arg`] refuses one that is not (`versionedHead`, the
    /// whole argument), without reading its version's value or copying its roots: for a call that checks every
    /// argument's type before any argument's value.
    fn head_kind<'py>(&self, obj: &Bound<'py, PyAny>, place: At) -> Result<(), Fail<'py>> {
        let py = obj.py();
        let class = crate::boundary::class(py, Module::ProofTypes, "VersionedHead")?;
        if !obj.get_type().is(&class) {
            return Err(place.refused(HostType::VersionedHead));
        }
        let head = |f: Fail<'py>| f.refused_as(place, HostType::VersionedHead);
        self.ver_kind(&obj.getattr("version")?, place).map_err(head)?;
        bytes_len(&obj.getattr("state_root")?, place).map_err(head)?;
        bytes_len(&obj.getattr("history_root")?, place).map_err(head)?;
        Ok(())
    }

    /// A `VersionedHead` argument, exactly that class (its fields are read by their slots): one whose version is not
    /// of this trie's key type, or whose roots are not bytes, is not one (`versionedHead`, the whole argument).
    fn head_arg<'py>(&self, obj: &Bound<'py, PyAny>, place: At) -> Result<HeadN, Fail<'py>> {
        let py = obj.py();
        let class = crate::boundary::class(py, Module::ProofTypes, "VersionedHead")?;
        if !obj.get_type().is(&class) {
            return Err(place.refused(HostType::VersionedHead));
        }
        let head = |f: Fail<'py>| f.refused_as(place, HostType::VersionedHead);
        Ok(HeadN {
            version: self.ver(&obj.getattr("version")?, place).map_err(head)?,
            state_root: bytes(&obj.getattr("state_root")?, place).map_err(head)?.into_owned(),
            history_root: bytes(&obj.getattr("history_root")?, place).map_err(head)?.into_owned(),
        })
    }
}

fn py_ver<'py>(py: Python<'py>, v: &Ver) -> PyResult<Bound<'py, PyAny>> {
    match v {
        Ver::Int(n) => py_u64(py, *n),
        Ver::Bytes(b) => Ok(py_bytes(py, b)),
    }
}

fn py_head<'py>(py: Python<'py>, h: &HeadN) -> PyResult<Bound<'py, PyAny>> {
    instance(
        py,
        Module::ProofTypes,
        "VersionedHead",
        &[
            ("version", py_ver(py, &h.version)?),
            ("state_root", py_bytes(py, &h.state_root)),
            ("history_root", py_bytes(py, &h.history_root)),
        ],
    )
}

fn py_entries<'py>(py: Python<'py>, es: &[(String, Value)]) -> PyResult<Bound<'py, PyAny>> {
    let pairs = es
        .iter()
        .map(|(k, v)| py_tuple(py, vec![py_str(py, k), py_value(py, v.clone())?]))
        .collect::<PyResult<Vec<_>>>()?;
    py_tuple(py, pairs)
}

fn py_listing<'py>(py: Python<'py>, es: &[(String, Vec<u8>)]) -> PyResult<Bound<'py, PyAny>> {
    let pairs =
        es.iter().map(|(k, h)| py_tuple(py, vec![py_str(py, k), py_bytes(py, h)])).collect::<PyResult<Vec<_>>>()?;
    py_tuple(py, pairs)
}

fn make(kind: KeyKind, alg: HashAlgorithm) -> R<Arc<dyn Vt>> {
    Ok(match kind {
        KeyKind::UnsignedLong(k) => {
            with_hasher!(alg, H => { let vt: Arc<dyn Vt> = Arc::new(Typed(VersionedTrie::<U64Key, H>::new(k)?)); vt })
        }
        KeyKind::Bytes(k) => {
            with_hasher!(alg, H => { let vt: Arc<dyn Vt> = Arc::new(Typed(VersionedTrie::<BytesKey, H>::new(k)?)); vt })
        }
    })
}

#[pymethods]
impl PyVersionedTrie {
    /// The configuration for a version key, over SHA-256 unless a hash is named.
    #[staticmethod]
    #[pyo3(signature = (version_key, algorithm = None))]
    fn of(version_key: &Bound<'_, PyAny>, algorithm: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = version_key.py();
        call(py, || {
            let kind = version_key
                .cast::<PyVersionKey>()
                .map(|k| k.get().0)
                .map_err(|_| at(0).refused(HostType::VersionKey))?;
            let alg =
                algorithm.filter(|a| !a.is_none()).map_or(Ok(HashAlgorithm::Sha256), |a| as_algorithm(a, at(1)))?;
            let vt = make(kind, alg).map_err(fail(py))?;
            Ok(Bound::new(py, Self { vt, kind })?.into_any())
        })
    }

    /// The hash algorithm.
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.vt.algorithm().name()
    }

    /// The version key.
    #[getter]
    fn version_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        Bound::new(py, PyVersionKey(self.kind)).map(Bound::into_any)
    }

    /// The root of an empty state trie.
    #[getter]
    fn empty_state_root<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        py_bytes(py, &self.vt.empty_state_root())
    }

    /// `vkey(v)`: a version's history-trie key.
    fn vkey(&self, version: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = version.py();
        call(py, || Ok(py_bytes(py, &self.vt.vkey(&self.ver_arg(version, at(0))?).map_err(fail(py))?)))
    }

    /// The hash a trie commits for a value: `valueHash(commit(v))`.
    fn value_hash(&self, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = value.py();
        call(py, || {
            let v = crate::boundary::value(value, at(0))?;
            let h = py.detach(|| self.vt.value_hash(&v));
            Ok(py_bytes(py, &h.map_err(|e| EncodeError::from(e).refuse(py))?))
        })
    }

    /// The hash a trie commits for a byte string (top slots and history entries).
    fn bytes_hash(&self, b: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = b.py();
        call(py, || {
            // past the ceiling from the argument's own length, before its bytes are copied or hashed
            let ceiling = dilf4s_core::cbor::MAX_ENCODED_BYTES;
            if bytes_len(b, at(0))? >= ceiling {
                return Err(EncodeError::from(TooLarge { limit: ceiling }).refuse(py));
            }
            let b = bytes(b, at(0))?;
            let h = py.detach(|| self.vt.bytes_hash(&b));
            Ok(py_bytes(py, &h.map_err(|e| EncodeError::from(e).refuse(py))?))
        })
    }

    /// A value every wire format can carry under `key`: at most `MAX_VALUE_DEPTH` deep and `MAX_VALUE_BYTES` long.
    #[allow(clippy::unused_self, reason = "a check of every configuration alike, kept beside the others it precedes")]
    fn check_value(&self, key: &Bound<'_, PyAny>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let k = state_key(&name(key, HostType::StateKey, at(0))?).map_err(fail(py))?;
            let v = crate::boundary::value(value, at(1))?;
            py.detach(|| check_value(&k, &v).map_err(VtFail::from)).map_err(fail(py))?;
            Ok(py_none(py))
        })
    }

    /// A head from its wire record (a value).
    fn decode_head(&self, form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || Ok(py_head(py, &self.vt.decode_head(&value(form, at(0))?).map_err(fail(py))?)?))
    }

    /// A head's wire record.
    fn encode_head(&self, head: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = head.py();
        call(py, || Ok(py_value(py, self.vt.encode_head(&self.head_arg(head, at(0))?).map_err(fail(py))?)?))
    }

    /// The commitment root of a head: its top trie's root.
    fn root(&self, head: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = head.py();
        call(py, || Ok(py_bytes(py, &self.vt.root(&self.head_arg(head, at(0))?).map_err(fail(py))?)))
    }

    /// A delta from its canonical form: the parent head (none for the first commit), the new head, the upserts and the
    /// removes.
    fn decode_delta(&self, form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || {
            let d = self.vt.decode_delta(&value(form, at(0))?).map_err(fail(py))?;
            let parent = d.parent.as_ref().map_or_else(|| Ok(py_none(py)), |h| py_head(py, h))?;
            let removes = py_tuple(py, d.removes.iter().map(|k| py_str(py, k)).collect())?;
            Ok(instance(
                py,
                Module::ProofTypes,
                "Delta",
                &[
                    ("parent", parent),
                    ("head", py_head(py, &d.head)?),
                    ("upserts", py_entries(py, &d.upserts)?),
                    ("removes", removes),
                ],
            )?)
        })
    }

    /// A snapshot chunk from its CBOR: `HeadChunk`, `StateChunk` or `HistoryChunk`.
    fn decode_chunk(&self, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = data.py();
        call(py, || {
            let c = self.vt.decode_chunk(&bytes(data, at(0))?).map_err(fail(py))?;
            Ok(match c {
                ChunkN::Head(h) => instance(py, Module::ProofTypes, "HeadChunk", &[("head", py_head(py, &h)?)])?,
                ChunkN::State(es) => {
                    instance(py, Module::ProofTypes, "StateChunk", &[("entries", py_entries(py, &es)?)])?
                }
                ChunkN::History(vs) => {
                    let pairs = vs
                        .iter()
                        .map(|(v, s)| py_tuple(py, vec![py_ver(py, v)?, py_bytes(py, s)]))
                        .collect::<PyResult<Vec<_>>>()?;
                    instance(py, Module::ProofTypes, "HistoryChunk", &[("versions", py_tuple(py, pairs)?)])?
                }
            })
        })
    }

    /// Decodes a proof (its canonical form), giving the head it claims; a proof heavier than `MAX_PROOF_WEIGHT` is
    /// `Malformed` before it is decoded.
    fn decode_proof(&self, form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || {
            let v = value(form, at(0))?;
            Ok(py_head(py, &py.detach(|| self.vt.decode_proof(&v)).map_err(fail(py))?)?)
        })
    }

    /// Rule 7: the head the proof binds to `root`, with the head invariant.
    fn verify_head(&self, root: &Bound<'_, PyAny>, proof: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            let (r, p) = (bytes(root, at(0))?, value(proof, at(1))?);
            Ok(py_head(py, &py.detach(|| self.vt.verify_head(&r, &p)).map_err(fail(py))?)?)
        })
    }

    /// Rule 2: a proof about the current state, checked against the head's state root.
    fn verify_state(&self, root: &Bound<'_, PyAny>, proof: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            let (r, p) = (bytes(root, at(0))?, value(proof, at(1))?);
            let s = py.detach(|| self.vt.verify_state(&r, &p, None)).map_err(fail(py))?;
            Ok(Bound::new(py, PyVerifiedState(s))?.into_any())
        })
    }

    /// Rule 4: a proof about the state at version `at`.
    fn verify_historical_key(
        &self,
        root: &Bound<'_, PyAny>,
        proof: &Bound<'_, PyAny>,
        at: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            // the version argument is named `at`, as the spec names it
            let arg = crate::boundary::at;
            let (r, p, u) = (bytes(root, arg(0))?, value(proof, arg(1))?, self.ver_arg(at, arg(2))?);
            let s = py.detach(|| self.vt.verify_state(&r, &p, Some(&u))).map_err(fail(py))?;
            Ok(Bound::new(py, PyVerifiedState(s))?.into_any())
        })
    }

    /// Rule 3: version `at`'s state root if the history committed it, `None` if it provably never did.
    fn verify_version(
        &self,
        root: &Bound<'_, PyAny>,
        proof: &Bound<'_, PyAny>,
        at: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            // the version argument is named `at`, as the spec names it
            let arg = crate::boundary::at;
            let (r, p, u) = (bytes(root, arg(0))?, value(proof, arg(1))?, self.ver_arg(at, arg(2))?);
            let found = py.detach(|| self.vt.verify_version(&r, &p, &u)).map_err(fail(py))?;
            Ok(found.map_or_else(|| py_none(py), |s| py_bytes(py, &s)))
        })
    }

    /// Rule 5: `claimed` (`(version, state_root)` pairs) is exactly the committed versions in `[start, until)`.
    #[pyo3(signature = (root, proof, start, until, claimed))]
    fn verify_versions(
        &self,
        root: &Bound<'_, PyAny>,
        proof: &Bound<'_, PyAny>,
        start: &Bound<'_, PyAny>,
        until: &Bound<'_, PyAny>,
        claimed: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            // every argument's type first, the claims' included, none of their bytes read
            let (r, p, f) = (bytes(root, at(0))?, value(proof, at(1))?, self.ver_arg(start, at(2))?);
            let u = if until.is_none() { None } else { Some(self.ver_arg(until, at(3))?) };
            // a claim that is not a (version, state root) pair of this trie's version type and bytes is refused by its
            // place among them (`versionRoot`)
            let pairs = items(claimed, at(4))?
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let claim = at(4).element(i);
                    let [v, s] = tuple_of::<2>(c, HostType::VersionRoot, claim)?;
                    let not_claim = |f| Fail::refused_as(f, claim, HostType::VersionRoot);
                    self.ver_kind(&v, claim).map_err(not_claim)?;
                    bytes_len(&s, claim).map_err(not_claim)?;
                    Ok((v, s))
                })
                .collect::<Result<Vec<_>, Fail<'_>>>()?;
            // then in order (conformance.md section 5, stage 1): the root's width, the bounds' keys, and each claim's
            // version key then its state root's width, a root read only once its claim has passed. A version met again
            // (the same object) is checked and copied once, however many claims name it
            let refused = fail(py);
            self.vt.check_root(&r).map_err(&refused)?;
            self.vt.check_version(&f).map_err(&refused)?;
            u.as_ref().map(|u| self.vt.check_version(u)).transpose().map_err(&refused)?;
            let mut seen: alloc::collections::BTreeMap<usize, Ver> = alloc::collections::BTreeMap::new();
            let mut reads = Reads::default();
            let mut held = Vec::with_capacity(pairs.len());
            for (i, (v, s)) in pairs.iter().enumerate() {
                let claim = at(4).element(i);
                let not_claim = |f| Fail::refused_as(f, claim, HostType::VersionRoot);
                let addr = v.as_ptr().addr();
                let ver = if let Some(ver) = seen.get(&addr) {
                    ver.clone()
                } else {
                    let asked = self.ver_arg(v, claim).map_err(not_claim)?;
                    self.vt.check_version(&asked).map_err(&refused)?;
                    let ver = self.vt.version(&asked).map_err(&refused)?;
                    seen.insert(addr, ver.clone());
                    ver
                };
                self.vt.check_state_root(bytes_len(s, claim).map_err(not_claim)?).map_err(&refused)?;
                held.push((ver, reads.read(s, claim).map_err(not_claim)?));
            }
            let cs: Vec<(Ver, &[u8])> = held.iter().map(|(v, s)| (v.clone(), reads.get(s))).collect();
            let verdict = py.detach(|| self.vt.verify_versions(&r, &p, &f, u.as_ref(), &cs)).map_err(fail(py))?;
            Ok(py_bool(py, verdict))
        })
    }

    /// Rule 6: the latest committed version at or before `at`, with its state root, or `None`.
    fn verify_as_of(
        &self,
        root: &Bound<'_, PyAny>,
        proof: &Bound<'_, PyAny>,
        at: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = root.py();
        call(py, || {
            // the version argument is named `at`, as the spec names it
            let arg = crate::boundary::at;
            let (r, p, t) = (bytes(root, arg(0))?, value(proof, arg(1))?, self.ver_arg(at, arg(2))?);
            match py.detach(|| self.vt.verify_as_of(&r, &p, &t)).map_err(fail(py))? {
                None => Ok(py_none(py)),
                Some((v, s)) => Ok(py_tuple(py, vec![py_ver(py, &v)?, py_bytes(py, &s)])?),
            }
        })
    }
}

fn key_text<'py>(obj: &Bound<'py, PyAny>, expected: HostType, place: At) -> Result<String, Fail<'py>> {
    Ok(name(obj, expected, place)?.into_owned())
}

#[pymethods]
impl PyVerifiedState {
    /// The key's value hash, or `None` if it is proven absent; `NotCovered` if the proof does not reach it.
    fn lookup(&self, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let k = key_text(key, HostType::StateKey, at(0))?;
            let found = py.detach(|| self.0.lookup(&k)).map_err(fail(py))?;
            Ok(found.map_or_else(|| py_none(py), |h| py_bytes(py, &h)))
        })
    }

    /// Whether the key holds the value (`None`, or a null value: is absent).
    #[pyo3(signature = (key, claimed = None))]
    fn holds(&self, key: &Bound<'_, PyAny>, claimed: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let k = key_text(key, HostType::StateKey, at(0))?;
            let v = claimed.filter(|c| !c.is_none()).map(|c| value(c, at(1))).transpose()?;
            Ok(py_bool(py, py.detach(|| self.0.holds(&k, v.as_ref())).map_err(fail(py))?))
        })
    }

    /// Every `(key, valueHash)` under a namespace, in key order.
    fn namespace(&self, ns: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = ns.py();
        call(py, || {
            let n = key_text(ns, HostType::StateNamespace, at(0))?;
            Ok(py_listing(py, &py.detach(|| self.0.namespace(&n)).map_err(fail(py))?)?)
        })
    }

    /// Every `(key, valueHash)` in `[start, until)` (`until` `None` is unbounded), in key order.
    #[pyo3(signature = (start, until = None))]
    fn range(&self, start: &Bound<'_, PyAny>, until: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = start.py();
        call(py, || {
            let f = key_text(start, HostType::StateKey, at(0))?;
            let u = until.filter(|u| !u.is_none()).map(|u| key_text(u, HostType::StateKey, at(1))).transpose()?;
            Ok(py_listing(py, &py.detach(|| self.0.range(&f, u.as_deref())).map_err(fail(py))?)?)
        })
    }
}

/// A reader budget from two ints (the arguments at `items_at` and `bytes_at`), each from 0 to 2**53 - 1
/// (versioned-trie.md section 7): anything else is a `TypeMismatch` (`safeSize`).
fn budget_arg<'py>(
    max_items: &Bound<'py, PyAny>,
    items_at: At,
    max_bytes: &Bound<'py, PyAny>,
    bytes_at: At,
) -> Result<SnapshotBudget, Fail<'py>> {
    let out_of_range = |r: SnapshotResource| match r {
        SnapshotResource::Items => items_at.refused(HostType::SafeSize),
        SnapshotResource::Bytes => bytes_at.refused(HostType::SafeSize),
    };
    // each limit whole, the items' before the bytes' is read, so the first argument outside its type is refused
    let safe = |obj: &Bound<'py, PyAny>, place: At| match u64_arg(obj, place) {
        Ok(n) if n <= SnapshotBudget::MAX_LIMIT => Ok(n),
        Ok(_) => Err(place.refused(HostType::SafeSize)),
        Err(f) => Err(f.refused_as(place, HostType::SafeSize)),
    };
    let items = safe(max_items, items_at)?;
    let bytes = safe(max_bytes, bytes_at)?;
    SnapshotBudget::new(items, bytes).map_err(|e| out_of_range(e.resource))
}

#[pymethods]
impl PyReplica {
    /// An empty replica, before the first commit.
    #[staticmethod]
    fn empty(vt: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = vt.py();
        call(py, || Ok(Bound::new(py, Self(vt_of(vt, at(0))?.vt.empty_replica()))?.into_any()))
    }

    /// A replica restored from snapshot chunks (their CBOR, in order: a list, a tuple, or an iterator such as a
    /// generator streaming them), every check of the snapshot reader against `trusted` within a budget of `max_items`
    /// items and `max_bytes` bytes (a chunk over it is refused as `SnapshotBudgetExceeded`, with the total it would
    /// reach), and both roots rebuilt. Each chunk is read, decoded and checked before the next is
    /// taken; none is kept but by the reader, and none is taken after a refusal. An exception an iterator raises is
    /// raised from this call unchanged, never a refusal, except `StopIteration` (or a subclass): the iterator protocol
    /// reads it as the end of the chunks, and a snapshot not complete by then is refused.
    #[staticmethod]
    fn restore(
        vt: &Bound<'_, PyAny>,
        trusted: &Bound<'_, PyAny>,
        chunks: &Bound<'_, PyAny>,
        max_items: &Bound<'_, PyAny>,
        max_bytes: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = vt.py();
        call(py, || {
            // every argument's host type, in argument order, then the head's version, before any chunk is taken
            let t = vt_of(vt, at(0))?;
            t.head_kind(trusted, at(1))?;
            let objs = items_lazily(chunks, at(2))?;
            let budget = budget_arg(max_items, at(3), max_bytes, at(4))?;
            let head = t.head_arg(trusted, at(1))?;
            let mut reader = t.vt.restore(&head, budget).map_err(fail(py))?;
            for (i, c) in objs.enumerate() {
                let c = c?;
                // measured before it is copied, and a fresh read each: a chunk's copy, if it needs one, is dropped
                // once it is fed; no item after a refused one is reached
                reader.admit(bytes_len(&c, at(2).element(i))?).map_err(fail(py))?;
                let mut reads = Reads::default();
                let chunk = reads.read(&c, at(2).element(i))?;
                let b = reads.get(&chunk);
                py.detach(|| reader.feed(b)).map_err(fail(py))?;
            }
            let r = py.detach(|| reader.finish()).map_err(fail(py))?;
            Ok(Bound::new(py, Self(r))?.into_any())
        })
    }

    /// The head, if anything was committed.
    #[getter]
    fn head<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.0.head().map_or_else(|| Ok(py_none(py)), |h| py_head(py, &h))
    }

    /// The commitment root of the head, if anything was committed.
    fn root(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(self.0.root().map_err(fail(py))?.map_or_else(|| py_none(py), |r| py_bytes(py, &r))))
    }

    /// The value at `key`, if present.
    fn get(&self, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let found = self.0.get(&key_text(key, HostType::StateKey, at(0))?).map_err(fail(py))?;
            Ok(found.map_or_else(|| Ok(py_none(py)), |v| py_value(py, v))?)
        })
    }

    /// Every entry, in key order.
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py_entries(py, &self.0.entries())
    }

    fn __len__(&self) -> usize {
        self.0.len()
    }

    /// The replica after a delta (its canonical form): every check of versioned-trie.md section 7, both roots
    /// recomputed. This replica is unchanged.
    fn apply_delta(&self, delta: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = delta.py();
        call(py, || {
            let d = value(delta, at(0))?;
            let next = py.detach(|| self.0.apply(&d)).map_err(fail(py))?;
            Ok(Bound::new(py, Self(next))?.into_any())
        })
    }
}

/// A state key (versioned-trie.md section 2), checked: its text.
#[pyfunction]
fn state_key_parse(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let k = StateKey::parse(&name(text, HostType::Text, at(0))?).map_err(|e| e.refuse(py))?;
        Ok(py_str(py, k.as_str()))
    })
}

/// A state key from its trie key (UTF-8 bytes): too long, then not UTF-8, then the grammar.
#[pyfunction]
fn state_key_from_bytes(data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = data.py();
    call(py, || {
        let k = StateKey::from_bytes(&bytes(data, at(0))?).map_err(|e| e.refuse(py))?;
        Ok(py_str(py, k.as_str()))
    })
}

/// A state namespace, checked: a key that leaves room for one more segment.
#[pyfunction]
fn state_namespace_parse(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let n = StateNamespace::parse(&name(text, HostType::Text, at(0))?).map_err(|e| e.refuse(py))?;
        Ok(py_str(py, n.as_str()))
    })
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyVersionKey>()?;
    m.add_class::<PyVersionedTrie>()?;
    m.add_class::<PyVerifiedState>()?;
    m.add_class::<PyReplica>()?;
    m.add_function(wrap_pyfunction!(state_key_parse, m)?)?;
    m.add_function(wrap_pyfunction!(state_key_from_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(state_namespace_parse, m)?)?;
    m.add("VERSIONED_MAX_VALUE_BYTES", dilf4s_proofs::versioned::MAX_VALUE_BYTES)?;
    m.add("VERSIONED_MAX_VALUE_DEPTH", dilf4s_proofs::versioned::MAX_VALUE_DEPTH)?;
    m.add("VERSIONED_MAX_CHUNK_ENTRIES", dilf4s_proofs::versioned::MAX_CHUNK_ENTRIES)?;
    m.add("VERSIONED_MAX_CHUNK_BYTES", dilf4s_proofs::versioned::MAX_CHUNK_BYTES)?;
    Ok(())
}
