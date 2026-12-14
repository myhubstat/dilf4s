//! Proofs and deltas, decoded from their canonical values (`shared/schemas/versioned-trie.cddl`).

use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::codec::{Model, ModelError};
use dilf4s_core::generated::versioned_trie as w;
use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;

use super::{
    Head, StateKey, VersionKey, VersionedTrie, VersionedTrieError, VtDigestSubject, VtMalformedReason, undecodable,
};
use crate::trie::TrieProof;

/// A version `u` asked about, and its state root if it was committed (`None` claims it was not).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct At<V, H: Hasher> {
    /// The version.
    pub version: V,
    /// Its state root, if committed.
    pub state_root: Option<Digest<H>>,
}

/// A proof against one commitment root (docs/specs/versioned-trie.md §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedTrieProof<V, H: Hasher> {
    /// The head the top trie binds to the root.
    pub head: Head<V, H>,
    /// The whole top trie.
    pub top: TrieProof<H>,
    /// The version asked about, if any.
    pub at: Option<At<V, H>>,
    /// A proof over the head's history root.
    pub history: Option<TrieProof<H>>,
    /// A proof over the state root of `at`, or of the head.
    pub state: Option<TrieProof<H>>,
}

/// One version's change: the head before it (none for the first commit), the head after it, and the writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta<V, H: Hasher> {
    /// The parent head.
    pub parent: Option<Head<V, H>>,
    /// The new head.
    pub head: Head<V, H>,
    /// Keys written, with their values.
    pub upserts: Vec<(StateKey, Value)>,
    /// Keys removed.
    pub removes: Vec<StateKey>,
}

/// A digest inside a decoded record: one of the wrong width is `Malformed` (`Encoded`).
pub(super) fn digest<H: Hasher>(bytes: &[u8]) -> Result<Digest<H>, VersionedTrieError> {
    Digest::<H>::from_slice(bytes)
        .map_err(|error| VtMalformedReason::InvalidDigest { subject: VtDigestSubject::Encoded, error }.into())
}

impl<K: VersionKey, H: Hasher> VersionedTrie<K, H> {
    /// A head from its wire record.
    pub fn head_from_wire(&self, wire: &w::VersionedTrieHead) -> Result<Head<K::Version, H>, VersionedTrieError> {
        Ok(Head { version: self.key.decode(&wire.v)?, state_root: digest(&wire.s)?, history_root: digest(&wire.h)? })
    }

    /// A head from its canonical `versioned-trie-head` value: a value of another shape is `Malformed`, keeping the
    /// codec's refusal.
    pub fn decode_head(&self, value: &Value) -> Result<Head<K::Version, H>, VersionedTrieError> {
        let wire = w::VersionedTrieHead::from_value(value).map_err(|f| undecodable(ModelError::Decode(f)))?;
        self.head_from_wire(&wire)
    }

    /// A head's canonical `versioned-trie-head` value. Its wire record bounds its parts (a version key at most
    /// [`crate::trie::MAX_FIXED_BYTES`] long, and two roots of `H`'s algorithm's width), so it is built from them with
    /// no weight budget, which it could not exceed: its only refusals are the wire record's and the data model's, the
    /// latter as `Malformed` keeping it.
    pub fn encode_head(&self, head: &Head<K::Version, H>) -> Result<Value, VersionedTrieError> {
        let w::VersionedTrieHead { v, s, h } = self.head_to_wire(head)?;
        Value::map([("v", v), ("s", s), ("h", h)].map(|(k, b)| (String::from(k), Value::bytes(b))))
            .map_err(|e| undecodable(ModelError::Canonical(e)))
    }

    /// A head's wire record: the version's key, then both roots measured (a caller's [`Hasher`] may give an output of
    /// another width), a root of another width than its algorithm's `Malformed` as decoding refuses it, before
    /// either is copied.
    pub fn head_to_wire(&self, head: &Head<K::Version, H>) -> Result<w::VersionedTrieHead, VersionedTrieError> {
        let v = self.vkey(&head.version)?;
        let (s, h) = super::sized_head(head)?;
        Ok(w::VersionedTrieHead { v, s: s.to_vec(), h: h.to_vec() })
    }

    /// Decodes a `versioned-trie-proof` value. A value heavier than [`crate::MAX_PROOF_WEIGHT`] is `Malformed`,
    /// refused before it is decoded.
    pub fn decode_proof(&self, value: &Value) -> Result<VersionedTrieProof<K::Version, H>, VersionedTrieError> {
        let p = w::VersionedTrieProof::from_value_within(value, crate::MAX_PROOF_WEIGHT)
            .map_err(|f| undecodable(ModelError::Decode(f)))?;
        // the parts in the reference's order (versioned-trie.md section 5): head, top, at, history, state
        let head = self.head_from_wire(&p.head)?;
        let top = TrieProof::from_records(&p.top)?;
        let at = match &p.at {
            None => None,
            Some(a) => {
                Some(At { version: self.key.decode(&a.v)?, state_root: a.s.as_deref().map(digest).transpose()? })
            }
        };
        let history = p.history.as_deref().map(TrieProof::from_records).transpose()?;
        let state = p.state.as_deref().map(TrieProof::from_records).transpose()?;
        Ok(VersionedTrieProof { head, top, at, history, state })
    }

    /// Decodes a `versioned-trie-delta` value. A value heavier than [`crate::MAX_PROOF_WEIGHT`] is `Malformed`,
    /// refused before it is decoded: a delta's values are its own, so the whole delta is bounded.
    pub fn decode_delta(&self, value: &Value) -> Result<Delta<K::Version, H>, VersionedTrieError> {
        let d = w::VersionedTrieDelta::from_value_within(value, crate::MAX_PROOF_WEIGHT)
            .map_err(|f| undecodable(ModelError::Decode(f)))?;
        Ok(Delta {
            parent: d.parent.as_ref().map(|h| self.head_from_wire(h)).transpose()?,
            head: self.head_from_wire(&d.head)?,
            upserts: d
                .upserts
                .into_iter()
                .map(|u| Ok((StateKey::parse(&u.k)?, u.v)))
                .collect::<Result<_, VersionedTrieError>>()?,
            removes: d
                .removes
                .iter()
                .map(|k| StateKey::parse(k).map_err(VersionedTrieError::from))
                .collect::<Result<_, _>>()?,
        })
    }
}
