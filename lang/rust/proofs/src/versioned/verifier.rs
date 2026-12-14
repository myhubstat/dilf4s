//! Verification against a trusted root (docs/specs/versioned-trie.md §6). Every check is the one a JLVM program makes
//! with the trie operations, and the verifier supplies every key: no proof can redirect a query. "Not covered" is an
//! error, never a negative answer; so is a trie root mismatch here.

use alloc::vec::Vec;

use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;

use super::wire::{At, VersionedTrieProof};
use super::{
    HISTORY_SLOT, Head, STATE_SLOT, StateKey, StateNamespace, VERSION_SLOT, Version, VersionKey, VersionedTrie,
    VersionedTrieError, VtDigestSubject, VtMalformedReason, VtProofPart, VtProofQuery, VtRootComponent, VtTopSlot,
    check_value, mismatch, sized_head, sized_root, version_hex,
};
use crate::trie::{KeyMode, Lookup, TrieHashing, TrieProof, VerifiedProof};

/// A state proof checked against its state root: what it shows about keys, namespaces and ranges.
pub struct VerifiedState<'a, H: Hasher> {
    proof: VerifiedProof<'a, H>,
    hashing: &'a TrieHashing<H>,
}

impl<H: Hasher> core::fmt::Debug for VerifiedState<'_, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedState").finish_non_exhaustive()
    }
}

fn not_covered(query: VtProofQuery) -> VersionedTrieError {
    VersionedTrieError::NotCovered { query }
}

fn malformed(reason: VtMalformedReason) -> VersionedTrieError {
    VersionedTrieError::Malformed { reason }
}

/// A caller's trusted root, of its algorithm's width (`Malformed` `InvalidDigest`, naming the root, otherwise): checked
/// before anything else a rule reads, so one of another width is never compared, hashed or hex-encoded whole
/// (conformance.md sections 5 and 8).
fn trusted_root<H: Hasher>(root: &Digest<H>) -> Result<(), VersionedTrieError> {
    sized_root(VtDigestSubject::Root, root).map(drop)
}

fn keyed<H: Hasher>(listing: Vec<(Vec<u8>, Digest<H>)>) -> Result<Vec<(StateKey, Digest<H>)>, VersionedTrieError> {
    listing.into_iter().map(|(k, h)| Ok((StateKey::from_bytes(&k)?, h))).collect()
}

impl<H: Hasher> VerifiedState<'_, H> {
    /// The key's value hash, or `None` if it is proven absent.
    pub fn lookup(&self, key: &StateKey) -> Result<Option<Digest<H>>, VersionedTrieError> {
        match self.proof.lookup(key.as_bytes()) {
            Lookup::Present(h) => Ok(Some(h)),
            Lookup::Absent => Ok(None),
            Lookup::NotCovered => Err(not_covered(VtProofQuery::Key { key: key.preview() })),
        }
    }

    /// Whether the key holds `value` (`None`, or a null value: is absent), as `trie_verify` decides it. Absent equals
    /// null in the data model, and a null value is never stored.
    ///
    /// The lookup comes first, so its errors are the reference's, and a claimed value is committed only against a
    /// present key. A value [`check_value`] refuses is never stored (versioned-trie.md section 4: it is refused at
    /// commit), so it is not held: `false`, without committing it. That bounds the work by [`MAX_VALUE_BYTES`] however
    /// much the claim shares.
    ///
    /// [`MAX_VALUE_BYTES`]: super::MAX_VALUE_BYTES
    pub fn holds(&self, key: &StateKey, value: Option<&Value>) -> Result<bool, VersionedTrieError> {
        let stored = self.lookup(key)?;
        let claimed = value.filter(|v| !matches!(v, Value::Null));
        Ok(match (stored, claimed) {
            (None, None) => true,
            (None, Some(_)) | (Some(_), None) => false,
            (Some(h), Some(v)) => check_value(key, v).is_ok() && self.hashing.value_of(v).is_ok_and(|d| d == h),
        })
    }

    /// Every entry under the namespace, complete, in key order.
    pub fn namespace(&self, ns: &StateNamespace) -> Result<Vec<(StateKey, Digest<H>)>, VersionedTrieError> {
        keyed(
            self.proof
                .prefix(&ns.prefix())
                .ok_or_else(|| not_covered(VtProofQuery::Namespace { namespace: ns.preview() }))?,
        )
    }

    /// Every entry in `[from, until)`, complete, in key order.
    pub fn range(
        &self,
        from: &StateKey,
        until: Option<&StateKey>,
    ) -> Result<Vec<(StateKey, Digest<H>)>, VersionedTrieError> {
        let listing = self.proof.range(from.as_bytes(), until.map(StateKey::as_bytes));
        keyed(listing.ok_or_else(|| {
            not_covered(VtProofQuery::StateRange { from: from.preview(), until: until.map(StateKey::preview) })
        })?)
    }
}

impl<K: VersionKey, H: Hasher> VersionedTrie<K, H> {
    fn checked<'a>(
        &self,
        mode: KeyMode,
        root: &Digest<H>,
        part: VtProofPart,
        proof: Option<&'a TrieProof<H>>,
    ) -> Result<VerifiedProof<'a, H>, VersionedTrieError> {
        let p = proof.ok_or_else(|| malformed(VtMalformedReason::MissingProof { part }))?;
        Ok(p.check(&self.hashing, mode, root)?)
    }

    /// Rule 1: the head's top trie hashes to `root`, and the proof's top trie verifies with every slot present and
    /// holding the head's values. The head's version's key, then its roots' widths, are checked before anything is
    /// hashed ([`Self::root`]); `root` is the caller's, of its algorithm's width ([`trusted_root`]).
    fn bind<'p>(
        &self,
        root: &Digest<H>,
        proof: &'p VersionedTrieProof<K::Version, H>,
    ) -> Result<&'p Head<K::Version, H>, VersionedTrieError> {
        let claimed = self.root(&proof.head)?;
        if &claimed != root {
            return Err(mismatch(VtRootComponent::Root, root, &claimed));
        }
        let top = self.checked(self.top, root, VtProofPart::Top, Some(&proof.top))?;
        let vkey = self.vkey(&proof.head.version)?;
        let (state, history) = sized_head(&proof.head)?;
        let slots = [
            (VERSION_SLOT, VtTopSlot::Version, vkey.as_slice()),
            (STATE_SLOT, VtTopSlot::StateRoot, state),
            (HISTORY_SLOT, VtTopSlot::HistoryRoot, history),
        ];
        for (key, slot, value) in slots {
            match top.lookup(&[key]) {
                Lookup::Present(h) if h == self.slot_hash(value) => {}
                Lookup::NotCovered => return Err(not_covered(VtProofQuery::TopSlot { slot })),
                _ => return Err(malformed(VtMalformedReason::WrongTopSlot { slot })),
            }
        }
        Ok(&proof.head)
    }

    fn history<'p>(
        &self,
        head: &Head<K::Version, H>,
        proof: &'p VersionedTrieProof<K::Version, H>,
    ) -> Result<VerifiedProof<'p, H>, VersionedTrieError> {
        self.checked(self.history, &head.history_root, VtProofPart::History, proof.history.as_ref())
    }

    /// The proof's version, if its key is `uk`, the key of the version asked (checked before the proof was bound).
    fn asked<'p>(
        &self,
        proof: &'p VersionedTrieProof<K::Version, H>,
        uk: &[u8],
    ) -> Result<&'p At<K::Version, H>, VersionedTrieError> {
        let at = proof.at.as_ref().ok_or_else(|| malformed(VtMalformedReason::MissingVersion))?;
        let a = self.vkey(&at.version)?;
        if a == uk {
            Ok(at)
        } else {
            Err(malformed(VtMalformedReason::VersionMismatch { actual: version_hex(&a), expected: version_hex(uk) }))
        }
    }

    /// The state root of the version whose key is `vkey` (the caller's, checked before the proof was bound) per the
    /// history trie: `Some` if committed, `None` if proven never committed.
    fn version_root(
        &self,
        head: &Head<K::Version, H>,
        proof: &VersionedTrieProof<K::Version, H>,
        vkey: &[u8],
    ) -> Result<Option<Digest<H>>, VersionedTrieError> {
        let at = self.asked(proof, vkey)?;
        let hist = self.history(head, proof)?;
        let version = || version_hex(vkey);
        match (hist.lookup(vkey), &at.state_root) {
            (Lookup::Present(h), Some(s)) => {
                // only a state root of the algorithm's width is hashed, and returned: a committed root has that width
                if h == self.slot_hash(sized_root(VtDigestSubject::StateRoot, s)?) {
                    Ok(Some(s.clone()))
                } else {
                    Err(malformed(VtMalformedReason::WrongHistoricalStateRoot { version: version() }))
                }
            }
            (Lookup::Absent, None) => Ok(None),
            (Lookup::NotCovered, _) => Err(not_covered(VtProofQuery::Version { version: version() })),
            (Lookup::Present(_), None) => {
                Err(malformed(VtMalformedReason::CommittedVersionClaimedAbsent { version: version() }))
            }
            (Lookup::Absent, Some(_)) => {
                Err(malformed(VtMalformedReason::AbsentVersionClaimedPresent { version: version() }))
            }
        }
    }

    /// Rule 7: the head bound to `root`, with the head invariant: the history trie holds the head version with the
    /// head's state root, and nothing after it.
    pub fn verify_head(
        &self,
        root: &Digest<H>,
        proof: &VersionedTrieProof<K::Version, H>,
    ) -> Result<Head<K::Version, H>, VersionedTrieError> {
        trusted_root(root)?;
        let head = self.bind(root, proof)?;
        let hist = self.history(head, proof)?;
        let vkey = self.vkey(&head.version)?;
        let tail = hist.range(&vkey, None).ok_or_else(|| not_covered(VtProofQuery::HistoryFromHead))?;
        if tail == [(vkey, self.slot_hash(head.state_root.as_bytes()))] {
            Ok(head.clone())
        } else {
            Err(malformed(VtMalformedReason::InvalidHeadHistory))
        }
    }

    /// Rule 2: a proof about the current state, its state part checked against the head's state root.
    pub fn verify_state<'p>(
        &'p self,
        root: &Digest<H>,
        proof: &'p VersionedTrieProof<K::Version, H>,
    ) -> Result<VerifiedState<'p, H>, VersionedTrieError> {
        trusted_root(root)?;
        let head = self.bind(root, proof)?;
        if proof.at.is_some() {
            return Err(malformed(VtMalformedReason::HistoricalProofForCurrent));
        }
        let state = self.checked(self.state, &head.state_root, VtProofPart::State, proof.state.as_ref())?;
        Ok(VerifiedState { proof: state, hashing: &self.hashing })
    }

    /// Rule 3: whether version `u` was committed by the head: its state root, or `None` if it provably never was.
    /// The version is the caller's argument, so its key is checked before the proof is bound (conformance.md section
    /// 5, stage 1).
    pub fn verify_version(
        &self,
        root: &Digest<H>,
        proof: &VersionedTrieProof<K::Version, H>,
        u: &K::Version,
    ) -> Result<Option<Digest<H>>, VersionedTrieError> {
        trusted_root(root)?;
        let uk = self.vkey(u)?;
        let head = self.bind(root, proof)?;
        self.version_root(head, proof, &uk)
    }

    /// Rule 4: the state of a past version `u`: the history gives its state root, which the state part is checked
    /// against. A version never committed is `UnknownVersion`. The version's key is checked before the proof is bound.
    pub fn verify_historical_key<'p>(
        &'p self,
        root: &Digest<H>,
        proof: &'p VersionedTrieProof<K::Version, H>,
        u: &K::Version,
    ) -> Result<VerifiedState<'p, H>, VersionedTrieError> {
        trusted_root(root)?;
        let uk = self.vkey(u)?;
        let head = self.bind(root, proof)?;
        let s = self
            .version_root(head, proof, &uk)?
            .ok_or(VersionedTrieError::UnknownVersion { version: version_hex(&uk) })?;
        let p = proof
            .state
            .as_ref()
            .ok_or_else(|| malformed(VtMalformedReason::MissingProof { part: VtProofPart::State }))?;
        let state = p.check(&self.hashing, self.state, &s)?;
        Ok(VerifiedState { proof: state, hashing: &self.hashing })
    }

    /// Rule 6: whether `claimed` is exactly the committed versions in `[from, until)` with their state roots, in
    /// order (no `until` is unbounded). The trusted root's width, the bounds' keys, and each claim's version key and
    /// then its root's width (`Malformed` `InvalidDigest`, a state root) are checked, in that order, before the proof is
    /// bound; a claimed root is hashed only once the proof is bound and covers the range, and only while the claims
    /// still match the listing.
    pub fn verify_versions(
        &self,
        root: &Digest<H>,
        proof: &VersionedTrieProof<K::Version, H>,
        from: &K::Version,
        until: Option<&K::Version>,
        claimed: &[(K::Version, Digest<H>)],
    ) -> Result<bool, VersionedTrieError> {
        trusted_root(root)?;
        let fk = self.vkey(from)?;
        let uk = until.map(|u| self.vkey(u)).transpose()?;
        let keys = claimed
            .iter()
            .map(|(v, s)| {
                let k = self.vkey(v)?;
                sized_root(VtDigestSubject::StateRoot, s).map(|s| (k, s))
            })
            .collect::<Result<Vec<_>, VersionedTrieError>>()?;
        let head = self.bind(root, proof)?;
        let hist = self.history(head, proof)?;
        let listing = hist.range(&fk, uk.as_deref()).ok_or_else(|| {
            not_covered(VtProofQuery::Versions { from: version_hex(&fk), until: uk.as_deref().map(version_hex) })
        })?;
        Ok(listing.len() == claimed.len()
            && listing.iter().zip(&keys).all(|((lk, lh), (ck, s))| lk == ck && *lh == self.slot_hash(s)))
    }

    /// Rule 5: the latest committed version `p <= t` and its state root, or `None` if every committed version is
    /// after `t`. The history range `[vkey(p), vkey(t) || 0x00)` must list exactly `p`. The trusted root's width and
    /// the target's key are checked before the proof is bound. An answer whose state root is not of the algorithm's
    /// width is never the history's (`WrongAsOfHistory`): it is neither hashed nor copied.
    pub fn verify_as_of(
        &self,
        root: &Digest<H>,
        proof: &VersionedTrieProof<K::Version, H>,
        t: &K::Version,
    ) -> Result<Option<Version<K::Version, H>>, VersionedTrieError> {
        trusted_root(root)?;
        let tkey = self.vkey(t)?;
        let head = self.bind(root, proof)?;
        let hist = self.history(head, proof)?;
        let mut bound = tkey.clone();
        bound.push(0x00);
        let found = match &proof.at {
            None => None,
            Some(at) => {
                let pkey = self.vkey(&at.version)?;
                let s = at.state_root.as_ref().ok_or_else(|| malformed(VtMalformedReason::MissingAsOfStateRoot))?;
                if pkey > tkey {
                    return Err(malformed(VtMalformedReason::AnswerAfterTarget {
                        answer: version_hex(&pkey),
                        target: version_hex(&tkey),
                    }));
                }
                Some((pkey, s, &at.version))
            }
        };
        let from = found.as_ref().map(|(k, _, _)| k.clone()).unwrap_or_default();
        let listing = hist
            .range(&from, Some(&bound))
            .ok_or_else(|| not_covered(VtProofQuery::HistoryThrough { version: version_hex(&tkey) }))?;
        let not_the_answer = || malformed(VtMalformedReason::WrongAsOfHistory { target: version_hex(&tkey) });
        let expected = match &found {
            None => Vec::new(),
            Some((k, s, _)) => {
                let s = sized_root(VtDigestSubject::StateRoot, s).map_err(|_| not_the_answer())?;
                Vec::from([(k.clone(), self.slot_hash(s))])
            }
        };
        if listing != expected {
            return Err(not_the_answer());
        }
        Ok(found.map(|(_, s, p)| (p.clone(), s.clone())))
    }
}
