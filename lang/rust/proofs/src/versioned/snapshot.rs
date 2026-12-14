//! Snapshots (docs/specs/versioned-trie.md §7): chunks decoded from canonical CBOR, and a reader that checks them one
//! by one against a head the caller already trusts, within the caller's budget, and ends in a replica whose roots it
//! has rebuilt: no entry is observable before both roots match the trusted head.

use alloc::vec::Vec;

use dilf4s_core::Preview;
use dilf4s_core::cbor;
use dilf4s_core::codec::{Model, ModelError};
use dilf4s_core::generated::versioned_trie as w;
use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;

use super::{
    Head, MAX_CHUNK_BYTES, MAX_CHUNK_ENTRIES, MAX_VALUE_BYTES, Replica, StateKey, VersionKey, VersionedTrie,
    VersionedTrieError, VtDigestSubject, VtLimitSubject, VtMalformedReason, VtSnapshotPart, VtSnapshotRefusal,
    check_value, sized_head, sized_root, undecodable, version_hex,
};

/// One chunk of a snapshot stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotChunk<V, H: Hasher> {
    /// The head, first.
    Head(Head<V, H>),
    /// Current entries, in strictly increasing key order across all state chunks.
    State(Vec<(StateKey, Value)>),
    /// Committed versions with their state roots, strictly increasing, ending with the head version.
    History(Vec<(V, Digest<H>)>),
}

/// A whole versioned trie as a snapshot carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot<V, H: Hasher> {
    /// The head.
    pub head: Head<V, H>,
    /// Every current entry, in key order.
    pub entries: Vec<(StateKey, Value)>,
    /// Every committed version with its state root, in order.
    pub history: Vec<(V, Digest<H>)>,
}

/// What a snapshot budget limits: `Items`, state entries plus history entries; or `Bytes`, each state entry's key and
/// canonical CBOR value, plus each history entry's version key and state root. Generated from
/// `shared/schemas/proofs-errors.cddl` (`vt-snapshot-resource`), as the family's `SnapshotTotal` names it.
pub use dilf4s_core::generated::proofs_errors::VtSnapshotResource as SnapshotResource;

/// A resource as a diagnostic names it.
const fn what(resource: SnapshotResource) -> &'static str {
    match resource {
        SnapshotResource::Items => "a snapshot's items",
        SnapshotResource::Bytes => "a snapshot's bytes",
    }
}

/// A receiver's budget for one snapshot (docs/specs/versioned-trie.md §7): totals over the state and the history
/// together, each limit from 0 to [`SnapshotBudget::MAX_LIMIT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotBudget {
    items: u64,
    bytes: u64,
}

/// A budget limit over [`SnapshotBudget::MAX_LIMIT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotBudgetOutOfRange {
    /// Which limit.
    pub resource: SnapshotResource,
    /// The limit asked for.
    pub requested: u64,
}

impl SnapshotBudget {
    /// The largest limit: 2^53 − 1, which every implementation holds exactly.
    pub const MAX_LIMIT: u64 = (1 << 53) - 1;

    /// A budget of at most `items` items and `bytes` bytes.
    pub const fn new(items: u64, bytes: u64) -> Result<Self, SnapshotBudgetOutOfRange> {
        if items > Self::MAX_LIMIT {
            Err(SnapshotBudgetOutOfRange { resource: SnapshotResource::Items, requested: items })
        } else if bytes > Self::MAX_LIMIT {
            Err(SnapshotBudgetOutOfRange { resource: SnapshotResource::Bytes, requested: bytes })
        } else {
            Ok(Self { items, bytes })
        }
    }

    /// The item limit.
    pub const fn items(&self) -> u64 {
        self.items
    }

    /// The byte limit.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// A snapshot refused while it is read: over the reader's budget, or by a rule of the versioned trie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// A chunk would take a total over its limit; nothing in it was kept.
    OverBudget {
        /// Which total.
        resource: SnapshotResource,
        /// The budget's limit.
        limit: u64,
        /// The total the chunk would reach.
        reached: u64,
    },
    /// A rule of the snapshot, or a root the entries do not rebuild.
    Refused(VersionedTrieError),
}

impl From<VersionedTrieError> for SnapshotError {
    fn from(e: VersionedTrieError) -> Self {
        Self::Refused(e)
    }
}

impl SnapshotError {
    /// The refusal in the shared family: over budget is `TooLarge` of the snapshot's total of the resource, with the
    /// budget's limit (the total reached is this error's own).
    pub fn into_wire(self) -> VersionedTrieError {
        match self {
            Self::OverBudget { resource, limit, .. } => {
                VersionedTrieError::TooLarge { subject: VtLimitSubject::SnapshotTotal { resource }, limit }
            }
            Self::Refused(e) => e,
        }
    }
}

impl core::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OverBudget { resource, limit, reached } => {
                write!(f, "{} would reach {reached}, over the budget's {limit}", what(*resource))
            }
            Self::Refused(e) => write!(f, "{e}"),
        }
    }
}

/// A chunk's charge against the budget, refused when it would take the total over the limit.
fn charge(resource: SnapshotResource, total: u64, amount: u64, limit: u64) -> Result<u64, SnapshotError> {
    match total.checked_add(amount) {
        Some(reached) if reached <= limit => Ok(reached),
        reached => Err(SnapshotError::OverBudget { resource, limit, reached: reached.unwrap_or(u64::MAX) }),
    }
}

/// A length as a budget amount (lengths here are far below `u64::MAX`).
fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Head,
    State,
    History,
    Done,
}

/// Checks a snapshot chunk by chunk against a trusted head within a budget, refusing it at the first chunk that
/// breaks a rule or would pass the budget. A refused chunk leaves the reader unchanged. The roots, which need every
/// entry, are checked by [`SnapshotReader::finish`], which alone gives the entries, as a replica.
pub struct SnapshotReader<'a, K: VersionKey, H: Hasher> {
    vt: &'a VersionedTrie<K, H>,
    trusted: Head<K::Version, H>,
    budget: SnapshotBudget,
    items: u64,
    bytes: u64,
    stage: Stage,
    last_key: Option<Vec<u8>>,
    last_version: Option<Vec<u8>>,
    entries: Vec<(StateKey, Value)>,
    history: Vec<(K::Version, Digest<H>)>,
}

fn refuse<T>(refusal: VtSnapshotRefusal) -> Result<T, SnapshotError> {
    Err(SnapshotError::Refused(VtMalformedReason::Snapshot { refusal }.into()))
}

fn sized(n: usize, part: VtSnapshotPart) -> Result<(), SnapshotError> {
    if (1..=MAX_CHUNK_ENTRIES).contains(&n) {
        Ok(())
    } else {
        refuse(VtSnapshotRefusal::ChunkSize { part, actual: len64(n), maximum: len64(MAX_CHUNK_ENTRIES) })
    }
}

/// State keys out of order: the keys before and after, each by a preview of its hex.
fn keys_out_of_order(previous: &[u8], next: &[u8]) -> VtSnapshotRefusal {
    let show = |k: &[u8]| Preview::of(&dilf4s_core::hex::encode(k));
    VtSnapshotRefusal::KeysOutOfOrder { previous: show(previous), next: show(next) }
}

/// Versions out of order: the versions before and after, each by its key's full hex ([`version_hex`], bounded by the
/// width).
fn versions_out_of_order(previous: &[u8], next: &[u8]) -> VtSnapshotRefusal {
    VtSnapshotRefusal::VersionsOutOfOrder { previous: version_hex(previous), next: version_hex(next) }
}

/// Keys in strictly increasing order, the first that does not follow the one before it refused as `refusal` names
/// the pair.
fn increasing(
    previous: Option<&Vec<u8>>,
    keys: &[Vec<u8>],
    refusal: fn(&[u8], &[u8]) -> VtSnapshotRefusal,
) -> Result<(), SnapshotError> {
    let mut last = previous;
    for k in keys {
        if let Some(a) = last
            && a >= k
        {
            return refuse(refusal(a, k));
        }
        last = Some(k);
    }
    Ok(())
}

impl<K: VersionKey, H: Hasher> VersionedTrie<K, H> {
    /// Refuses a snapshot chunk of `len` bytes over `MAX_CHUNK_BYTES`, as [`Self::decode_chunk`] does, so a caller
    /// can refuse it before reading or copying it.
    pub fn check_chunk_len(&self, len: usize) -> Result<(), VersionedTrieError> {
        if u64::try_from(len).is_ok_and(|n| n <= MAX_CHUNK_BYTES) {
            Ok(())
        } else {
            Err(VersionedTrieError::TooLarge { subject: VtLimitSubject::SnapshotChunk, limit: MAX_CHUNK_BYTES })
        }
    }

    /// A snapshot chunk from canonical CBOR, refused by size before it is decoded. Order is the reader's to check.
    pub fn decode_chunk(&self, bytes: &[u8]) -> Result<SnapshotChunk<K::Version, H>, VersionedTrieError> {
        self.check_chunk_len(bytes.len())?;
        let value = cbor::decode(bytes).map_err(|e| undecodable(ModelError::Canonical(e)))?;
        Ok(match w::VersionedTrieSnapshotChunk::from_value(&value).map_err(|f| undecodable(ModelError::Decode(f)))? {
            w::VersionedTrieSnapshotChunk::VersionedTrieSnapshotHead(h) => {
                SnapshotChunk::Head(self.head_from_wire(&h.head)?)
            }
            w::VersionedTrieSnapshotChunk::VersionedTrieSnapshotState(s) => {
                SnapshotChunk::State(s.state.into_iter().map(|u| Ok((StateKey::parse(&u.k)?, u.v))).collect::<Result<
                    _,
                    VersionedTrieError,
                >>(
                )?)
            }
            w::VersionedTrieSnapshotChunk::VersionedTrieSnapshotHistory(h) => SnapshotChunk::History(
                h.history.iter().map(|x| Ok((self.key.decode(&x.v)?, super::wire::digest(&x.s)?))).collect::<Result<
                    _,
                    VersionedTrieError,
                >>(
                )?,
            ),
        })
    }

    /// A reader of a snapshot of `trusted`, within `budget`. The reader keeps the trusted head only with roots of the
    /// algorithm's width: one of another width is `Malformed` `InvalidDigest`.
    pub fn snapshot_reader(
        &self,
        trusted: Head<K::Version, H>,
        budget: SnapshotBudget,
    ) -> Result<SnapshotReader<'_, K, H>, VersionedTrieError> {
        sized_head(&trusted)?;
        Ok(SnapshotReader {
            vt: self,
            trusted,
            budget,
            items: 0,
            bytes: 0,
            stage: Stage::Head,
            last_key: None,
            last_version: None,
            entries: Vec::new(),
            history: Vec::new(),
        })
    }

    /// Reads a whole chunk sequence against a trusted head, taking each chunk only once the one before it is checked:
    /// every check of [`SnapshotReader`], then completeness and both roots.
    pub fn read_snapshot(
        &self,
        trusted: Head<K::Version, H>,
        budget: SnapshotBudget,
        chunks: impl IntoIterator<Item = SnapshotChunk<K::Version, H>>,
    ) -> Result<Replica<K, H>, SnapshotError>
    where
        K: Clone,
    {
        let mut reader = self.snapshot_reader(trusted, budget)?;
        for c in chunks {
            reader.feed(c)?;
        }
        reader.finish()
    }
}

/// A state or history chunk as the reader checks it, borrowed: it is moved or copied into the reader only once it
/// passes.
enum Part<'c, V, H: Hasher> {
    State(&'c [(StateKey, Value)]),
    History(&'c [(V, Digest<H>)]),
}

/// What a chunk that passed changes in the reader: its totals, its stage, and the last key or version it read.
struct Checked {
    items: u64,
    bytes: u64,
    stage: Stage,
    last_key: Option<Vec<u8>>,
    last_version: Option<Vec<u8>>,
}

impl<K: VersionKey, H: Hasher> SnapshotReader<'_, K, H> {
    /// Checks and takes the next chunk: its item count, the item total, its other rules, then the byte total. A head
    /// is the trusted one when their versions' keys and their roots are the same: its version's key, the trusted
    /// version's key, then its roots' widths are checked first; a history chunk's state roots' widths are checked
    /// after its item total, before any version is encoded.
    pub fn feed(&mut self, chunk: SnapshotChunk<K::Version, H>) -> Result<(), SnapshotError> {
        match chunk {
            SnapshotChunk::Head(head) => self.feed_head(&head),
            SnapshotChunk::State(es) => {
                self.take(self.check(Part::State(&es))?);
                self.entries.extend(es);
                Ok(())
            }
            SnapshotChunk::History(vs) => {
                self.take(self.check(Part::History(&vs))?);
                self.history.extend(vs);
                Ok(())
            }
        }
    }

    /// As [`Self::feed`] takes a state chunk, for one a caller keeps: copied only once it passes.
    pub(super) fn feed_entries(&mut self, es: &[(StateKey, Value)]) -> Result<(), SnapshotError> {
        self.take(self.check(Part::State(es))?);
        self.entries.extend_from_slice(es);
        Ok(())
    }

    /// As [`Self::feed`] takes a history chunk, for one a caller keeps: copied only once it passes, so none of its
    /// state roots is copied before each is measured.
    pub(super) fn feed_history(&mut self, vs: &[(K::Version, Digest<H>)]) -> Result<(), SnapshotError> {
        self.take(self.check(Part::History(vs))?);
        self.history.extend_from_slice(vs);
        Ok(())
    }

    fn feed_head(&mut self, head: &Head<K::Version, H>) -> Result<(), SnapshotError> {
        if self.stage != Stage::Head {
            return refuse(VtSnapshotRefusal::RepeatedHead);
        }
        let k = self.vt.vkey(&head.version)?;
        let trusted = self.vt.vkey(&self.trusted.version)?;
        let (s, h) = sized_head(head)?;
        if k == trusted && s == self.trusted.state_root.as_bytes() && h == self.trusted.history_root.as_bytes() {
            self.stage = Stage::State;
            Ok(())
        } else {
            refuse(VtSnapshotRefusal::UntrustedHead)
        }
    }

    fn take(&mut self, checked: Checked) {
        self.items = checked.items;
        self.bytes = checked.bytes;
        self.stage = checked.stage;
        if let Some(k) = checked.last_key {
            self.last_key = Some(k);
        }
        if let Some(v) = checked.last_version {
            self.last_version = Some(v);
        }
    }

    /// The rules of a chunk after the head, in the reader's stage, without taking it.
    fn check(&self, part: Part<'_, K::Version, H>) -> Result<Checked, SnapshotError> {
        match (self.stage, part) {
            (Stage::Head, _) => refuse(VtSnapshotRefusal::MissingInitialHead),
            (Stage::State, Part::State(es)) => self.check_state(es),
            (Stage::Done, _) => refuse(VtSnapshotRefusal::AfterHeadVersion),
            (Stage::History, Part::State(_)) => refuse(VtSnapshotRefusal::StateAfterHistory),
            (_, Part::History(vs)) => self.check_history(vs),
        }
    }

    fn check_state(&self, es: &[(StateKey, Value)]) -> Result<Checked, SnapshotError> {
        sized(es.len(), VtSnapshotPart::State)?;
        let items = charge(SnapshotResource::Items, self.items, len64(es.len()), self.budget.items)?;
        let max = usize::try_from(MAX_VALUE_BYTES).unwrap_or(usize::MAX);
        let mut amount = 0u64;
        for (k, v) in es {
            if *v == Value::Null {
                return refuse(VtSnapshotRefusal::NullValue { key: k.preview() });
            }
            check_value(k, v)?;
            // within MAX_VALUE_BYTES, which check_value has just shown
            let len = cbor::encoded_len_within(v, max).map_or(u64::MAX, len64);
            amount = amount.saturating_add(len64(k.as_bytes().len())).saturating_add(len);
        }
        let keys: Vec<Vec<u8>> = es.iter().map(|(k, _)| k.as_bytes().to_vec()).collect();
        increasing(self.last_key.as_ref(), &keys, keys_out_of_order)?;
        let bytes = charge(SnapshotResource::Bytes, self.bytes, amount, self.budget.bytes)?;
        Ok(Checked { items, bytes, stage: self.stage, last_key: keys.last().cloned(), last_version: None })
    }

    fn check_history(&self, vs: &[(K::Version, Digest<H>)]) -> Result<Checked, SnapshotError> {
        sized(vs.len(), VtSnapshotPart::History)?;
        let items = charge(SnapshotResource::Items, self.items, len64(vs.len()), self.budget.items)?;
        // every state root of the algorithm's width, as decoding gives them, before any version is encoded
        for (_, s) in vs {
            sized_root(VtDigestSubject::StateRoot, s)?;
        }
        let keys = vs.iter().map(|(u, _)| self.vt.vkey(u)).collect::<Result<Vec<_>, _>>()?;
        let hk = self.vt.vkey(&self.trusted.version)?;
        increasing(self.last_version.as_ref(), &keys, versions_out_of_order)?;
        let mut amount = 0u64;
        for (k, (_, s)) in keys.iter().zip(vs) {
            if *k > hk {
                return refuse(VtSnapshotRefusal::VersionAfterHead { version: version_hex(k) });
            }
            if *k == hk && *s != self.trusted.state_root {
                return refuse(VtSnapshotRefusal::WrongHeadStateRoot);
            }
            amount = amount.saturating_add(len64(k.len())).saturating_add(len64(s.as_bytes().len()));
        }
        let bytes = charge(SnapshotResource::Bytes, self.bytes, amount, self.budget.bytes)?;
        let last = keys.last().cloned();
        let stage = if last.as_ref() == Some(&hk) { Stage::Done } else { Stage::History };
        Ok(Checked { items, bytes, stage, last_key: None, last_version: last })
    }

    /// The replica, once the history has reached the head version and the entries and versions rebuild the trusted
    /// state root and history root.
    pub fn finish(self) -> Result<Replica<K, H>, SnapshotError>
    where
        K: Clone,
    {
        if self.stage == Stage::Done {
            Ok(Replica::rebuild(self.vt.clone(), self.trusted, self.entries, &self.history)?)
        } else {
            refuse(VtSnapshotRefusal::IncompleteHistory)
        }
    }
}
