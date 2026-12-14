//! A replica (docs/specs/versioned-trie.md §7): kept in memory, started empty or from a snapshot checked against a
//! trusted head, and following deltas, recomputing both roots itself.
//!
//! The state and the history are each one persistent trie that holds the entries and caches every node's hash, so a
//! delta re-hashes only the paths of the keys it changes: O(changed keys × key length), whatever the state's size. No
//! key a peer sends is ever hashed into a table: keys are walked bit by bit, or compared.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;

use super::snapshot::{Snapshot, SnapshotBudget, SnapshotChunk, SnapshotError};
use super::trie_map::TrieMap;
use super::wire::Delta;
use super::{
    Head, MAX_CHUNK_ENTRIES, StateKey, VersionKey, VersionedTrie, VersionedTrieError, VtMalformedReason,
    VtRootComponent, check_value, mismatch, sized_head, trusted, version_hex,
};

/// A replica of a versioned trie.
pub struct Replica<K: VersionKey, H: Hasher> {
    vt: VersionedTrie<K, H>,
    head: Option<Head<K::Version, H>>,
    state: TrieMap<(StateKey, Value), H>,
    history: TrieMap<(), H>,
}

impl<K: VersionKey, H: Hasher> Replica<K, H> {
    /// An empty replica, before the first commit.
    pub const fn empty(vt: VersionedTrie<K, H>) -> Self {
        let state = TrieMap::empty(vt.state_mode());
        let history = TrieMap::empty(vt.history_mode());
        Self { vt, head: None, state, history }
    }

    /// A replica of `snapshot`, which must pass every check of the snapshot reader against `trusted` within `budget`
    /// and rebuild its state root and history root. The snapshot's own head is only a claim. Each chunk is read
    /// borrowed and copied only once it passes, so a snapshot over the budget, or a state root of another width, is
    /// refused before it is copied.
    pub fn from_snapshot(
        vt: &VersionedTrie<K, H>,
        trusted: Head<K::Version, H>,
        budget: SnapshotBudget,
        snapshot: &Snapshot<K::Version, H>,
    ) -> Result<Self, SnapshotError>
    where
        K: Clone,
    {
        // the trusted head's roots measured before it is copied into the head chunk
        sized_head(&trusted)?;
        let mut reader = vt.snapshot_reader(trusted.clone(), budget)?;
        reader.feed(SnapshotChunk::Head(trusted))?;
        for c in snapshot.entries.chunks(MAX_CHUNK_ENTRIES) {
            reader.feed_entries(c)?;
        }
        for c in snapshot.history.chunks(MAX_CHUNK_ENTRIES) {
            reader.feed_history(c)?;
        }
        reader.finish()
    }

    /// The replica of entries and versions the snapshot reader has checked (keys and versions strictly increase,
    /// which the builder requires), once they rebuild `trusted`'s state root and history root.
    pub(super) fn rebuild(
        vt: VersionedTrie<K, H>,
        trusted: Head<K::Version, H>,
        entries: Vec<(StateKey, Value)>,
        history: &[(K::Version, Digest<H>)],
    ) -> Result<Self, VersionedTrieError> {
        let entries = entries
            .into_iter()
            .map(|(k, v)| {
                let hash = vt.state_value_hash(&k, &v)?;
                Ok((k.as_bytes().to_vec(), (k, v), hash))
            })
            .collect::<Result<Vec<_>, VersionedTrieError>>()?;
        let state = TrieMap::from_sorted(vt.hashing(), vt.state_mode(), entries)?;
        let state_root = state.root(vt.hashing());
        if state_root != trusted.state_root {
            return Err(mismatch(VtRootComponent::State, &trusted.state_root, &state_root));
        }
        let mut versions = Vec::with_capacity(history.len());
        for (u, s) in history {
            versions.push((vt.vkey(u)?, (), vt.slot_hash(s.as_bytes())));
        }
        let history = TrieMap::from_sorted(vt.hashing(), vt.history_mode(), versions)?;
        let history_root = history.root(vt.hashing());
        if history_root != trusted.history_root {
            return Err(mismatch(VtRootComponent::History, &trusted.history_root, &history_root));
        }
        Ok(Self { vt, head: Some(trusted), state, history })
    }

    /// The head, if anything was committed.
    pub const fn head(&self) -> Option<&Head<K::Version, H>> {
        self.head.as_ref()
    }

    /// The commitment root of the head.
    pub fn root(&self) -> Result<Option<Digest<H>>, VersionedTrieError> {
        self.head.as_ref().map(|h| self.vt.root(h)).transpose()
    }

    /// The current value of `key`, if any: one walk down its path.
    pub fn get(&self, key: &StateKey) -> Option<&Value> {
        self.state.get(key.as_bytes()).map(|(_, v)| v)
    }

    /// Every current entry, in key order.
    pub fn entries(&self) -> impl Iterator<Item = (&StateKey, &Value)> {
        self.state.iter().map(|(k, v)| (k, v))
    }

    /// The number of current entries.
    pub const fn len(&self) -> usize {
        self.state.len()
    }

    /// Whether the state is empty.
    pub const fn is_empty(&self) -> bool {
        self.state.len() == 0
    }

    /// The configuration.
    pub const fn versioned_trie(&self) -> &VersionedTrie<K, H> {
        &self.vt
    }

    /// Applies `delta` if it chains from the head, its version is greater, no key is both written and removed (or
    /// written twice), every value is within the limits, and the head it recomputes is the delta's head. A refused
    /// delta leaves the replica unchanged.
    pub fn apply_delta(&mut self, delta: &Delta<K::Version, H>) -> Result<(), VersionedTrieError> {
        let parent = self.root()?;
        let claimed = delta.parent.as_ref().map(|h| self.vt.root(h)).transpose()?;
        if parent != claimed {
            return Err(VersionedTrieError::RootMismatch {
                component: VtRootComponent::Parent,
                expected: parent.as_ref().map(trusted),
                computed: claimed.as_ref().map(crate::tag::hex),
            });
        }
        let nk = self.vt.vkey(&delta.head.version)?;
        if let Some(h) = &self.head {
            let hk = self.vt.vkey(&h.version)?;
            if nk <= hk {
                return Err(VersionedTrieError::VersionNotIncreasing {
                    head: version_hex(&hk),
                    next: version_hex(&nk),
                });
            }
        }
        let written: BTreeSet<&StateKey> = delta.upserts.iter().map(|(k, _)| k).collect();
        if delta.removes.iter().any(|k| written.contains(k)) {
            return Err(VtMalformedReason::WriteRemoveOverlap.into());
        }
        if written.len() != delta.upserts.len() {
            return Err(VtMalformedReason::DuplicateWrite.into());
        }
        for (k, v) in &delta.upserts {
            if *v == Value::Null {
                return Err(VtMalformedReason::NullUpsert { key: k.preview() }.into());
            }
            check_value(k, v)?;
        }
        // new tries sharing every untouched subtree with the current ones, which stay as they are until both roots match
        let hashing = self.vt.hashing();
        let mut state = self.state.clone();
        for k in &delta.removes {
            state = state.remove(hashing, k.as_bytes())?;
        }
        for (k, v) in &delta.upserts {
            state = state.insert(hashing, k.as_bytes(), (k.clone(), v.clone()), self.vt.state_value_hash(k, v)?)?;
        }
        // the claimed roots measured before they are compared: one of another width matches no root
        let state_root = state.root(hashing);
        if !matches(&delta.head.state_root, &state_root) {
            return Err(mismatch(VtRootComponent::State, &delta.head.state_root, &state_root));
        }
        let history = self.history.insert(hashing, &nk, (), self.vt.slot_hash(state_root.as_bytes()))?;
        let history_root = history.root(hashing);
        if !matches(&delta.head.history_root, &history_root) {
            return Err(mismatch(VtRootComponent::History, &delta.head.history_root, &history_root));
        }
        self.state = state;
        self.history = history;
        self.head = Some(delta.head.clone());
        Ok(())
    }
}

/// Whether a delta's claimed root is the one the replica computed, as bytes: measured first, so one of another width
/// than its algorithm's, which a caller's hasher can give, is never compared.
fn matches<H: Hasher>(claimed: &Digest<H>, computed: &Digest<H>) -> bool {
    claimed.as_bytes().len() == H::ALGORITHM.output_size() && claimed.as_bytes() == computed.as_bytes()
}

/// A copy that shares every node with the original: both tries are persistent, so a clone costs O(1) besides the
/// configuration and the head, and a delta applied to it re-hashes only the paths it changes.
impl<K: VersionKey + Clone, H: Hasher> Clone for Replica<K, H> {
    fn clone(&self) -> Self {
        Self { vt: self.vt.clone(), head: self.head.clone(), state: self.state.clone(), history: self.history.clone() }
    }
}
