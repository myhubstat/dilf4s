//! The JLVM's trie operations (docs/specs/jlvm.md §6): `trie_verify`, `trie_prefix_verify` and `trie_range_verify`.
//!
//! A proof of another trie (a root mismatch) or of other contents is `false`. Malformed input (a root of the wrong
//! length, an undecodable proof, a key invalid for the mode, a structurally invalid proof) is an error, and so is a
//! proof that does not reach the query (`TrieError::NotCovered`): it establishes neither answer.
//!
//! Cheap checks first (docs/specs/conformance.md, decoding order): each caller argument's own shape, in parameter
//! order, before the proof is decoded or anything is hashed. The root's width comes first (`Encoding`, naming the
//! root), then the key or the claimed entries (`InvalidKey`, `Encoding` for a null value), then the claimed values'
//! weight together (`TooLarge`, bounded by [`crate::MAX_PROOF_WEIGHT`]); then the proof's decoding, its weight
//! ([`super::check_proof_weight`], `Encoding`) first; then its structure and root. So the work is bounded whatever the
//! arguments share (docs/specs/conformance.md section 5), and no key is copied before the proof has decoded.

use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;

use crate::Bits;

use super::{
    KeyMode, Listing, Lookup, TrieDigestSubject, TrieEncodingReason, TrieError, TrieHashing, TrieProof, TrieQuery,
    VerifiedProof,
};

/// A caller's trusted root: a digest of `H`, or `Encoding` naming the root with the hash's expected and actual widths.
/// Every trie verifier parses it first, before any other argument and before the proof is decoded.
pub fn root_of<H: Hasher>(bytes: &[u8]) -> Result<Digest<H>, TrieError> {
    Digest::<H>::from_slice(bytes)
        .map_err(|error| TrieEncodingReason::InvalidDigest { subject: TrieDigestSubject::Root, error }.into())
}

/// The claims' weight, checked before any is hashed.
fn within(values: impl IntoIterator<Item = u64>) -> Result<(), TrieError> {
    if crate::claims_within(values) { Ok(()) } else { Err(TrieError::TooLarge { limit: crate::MAX_PROOF_WEIGHT }) }
}

/// One claimed entry's own check, by its key's length: its value non-null (`Encoding` `NullEntryValue`), then the key's
/// length against the mode (`InvalidKey`).
fn check_claim(mode: KeyMode, key_len: usize, value: &Value) -> Result<(), TrieError> {
    // the entry's shape (a value) before its key, as Scala and TypeScript check them
    if *value == Value::Null {
        return Err(TrieEncodingReason::NullEntryValue.into());
    }
    mode.check_len(key_len)
}

/// `trie_verify`'s own checks of its key and claim, by the key's length: the key against the mode (`InvalidKey`), then
/// the claim's weight (`TooLarge`; a `Value::Null` claim, absence, weighs nothing). A binding runs it on a measured key
/// before it copies the key.
pub fn check_measured_key(mode: KeyMode, key_len: usize, value: &Value) -> Result<(), TrieError> {
    mode.check_len(key_len)?;
    within((*value != Value::Null).then(|| value.weight()))
}

/// Claimed entries checked by their keys' lengths: each by its value, then its key's length, in order; then the values
/// together within [`crate::MAX_PROOF_WEIGHT`] (`TooLarge`). A binding runs it on measured keys before it copies any.
pub fn check_measured_claims<'v, I>(mode: KeyMode, claims: I) -> Result<(), TrieError>
where
    I: IntoIterator<Item = (usize, &'v Value)>,
    I::IntoIter: Clone,
{
    let claims = claims.into_iter();
    for (key_len, value) in claims.clone() {
        check_claim(mode, key_len, value)?;
    }
    within(claims.map(|(_, v)| v.weight()))
}

/// Claimed entries checked ([`check_measured_claims`]). None is hashed: [`listing_of`] commits them once the proof has
/// verified.
fn check_claims(mode: KeyMode, entries: &[(&[u8], &Value)]) -> Result<(), TrieError> {
    check_measured_claims(mode, entries.iter().map(|(k, v)| (k.len(), *v)))
}

/// Checked entries as a listing, each value committed by `commit(v)`: after the proof's weight and structure have passed
/// (cheap checks first). The values are within [`crate::MAX_PROOF_WEIGHT`] together ([`check_claims`]), so each
/// commitment is far within the encoding ceiling; its refusal is that bound's.
fn listing_of<H: Hasher>(hashing: &TrieHashing<H>, entries: &[(&[u8], &Value)]) -> Result<Listing<H>, TrieError> {
    entries
        .iter()
        .map(|(k, v)| hashing.value_of(v).map(|h| (k.to_vec(), h)))
        .collect::<Result<_, _>>()
        .map_err(|_| TrieError::TooLarge { limit: crate::MAX_PROOF_WEIGHT })
}

/// A listing's verdict, or `NotCovered` naming the query it was asked.
fn listing(matched: Option<bool>, query: TrieQuery) -> Result<bool, TrieError> {
    matched.ok_or(TrieError::NotCovered { query })
}

/// `trie_verify [mode, root, key, value, proof]`: `key` holds `value` (committed by `commit(v)`); a `Value::Null`
/// value claims absence.
pub fn trie_verify<H: Hasher>(
    hashing: &TrieHashing<H>,
    mode: KeyMode,
    root_bytes: &[u8],
    key: &[u8],
    value: &Value,
    proof: &Value,
) -> Result<bool, TrieError> {
    let r = root_of::<H>(root_bytes)?;
    check_measured_key(mode, key.len(), value)?;
    let p = TrieProof::<H>::from_value(proof)?;
    // the key's length passed above, and the proof has decoded: its bits are its path
    let path = Bits::from_bytes(key);
    let Some(v) = p.verify(hashing, mode, &r)? else { return Ok(false) };
    match v.lookup_bits(&path) {
        Lookup::Present(h) => Ok(*value != Value::Null
            && hashing.value_of(value).map_err(|_| TrieError::TooLarge { limit: crate::MAX_PROOF_WEIGHT })? == h),
        Lookup::Absent => Ok(*value == Value::Null),
        Lookup::NotCovered => Err(TrieError::NotCovered { query: TrieQuery::Key }),
    }
}

/// A listing's claims checked against its decoded proof, before the proof's structure and root are checked and before
/// the query is read: the steps [`trie_prefix_verify`] and [`trie_range_verify`] take first, in their order (the root's
/// width, each claim, the claims' weight, then the proof's decoding). A binding reads (copies) the prefix or bounds
/// only once [`ListingClaims::verified`] has verified the proof, under the mode the claims were checked in.
pub struct ListingClaims<'e, H: Hasher> {
    mode: KeyMode,
    root: Digest<H>,
    proof: TrieProof<H>,
    entries: &'e [(&'e [u8], &'e Value)],
}

impl<'e, H: Hasher> ListingClaims<'e, H> {
    /// The root's width, the claims ([`check_measured_claims`] on their keys), then the proof's decoding.
    pub fn check(
        mode: KeyMode,
        root_bytes: &[u8],
        entries: &'e [(&'e [u8], &'e Value)],
        proof: &Value,
    ) -> Result<Self, TrieError> {
        let root = root_of::<H>(root_bytes)?;
        check_claims(mode, entries)?;
        let proof = TrieProof::<H>::from_value(proof)?;
        Ok(Self { mode, root, proof, entries })
    }

    /// The proof's structure and root checked under the claims' mode, then the claims committed by `commit(v)`: `None`
    /// for a proof of another trie (`false`, whatever the query). The listing holds the proof and the commitments, and
    /// borrows nothing of the caller's.
    pub fn verified(self, hashing: &TrieHashing<H>) -> Result<Option<VerifiedListing<H>>, TrieError> {
        if self.proof.verify(hashing, self.mode, &self.root)?.is_none() {
            return Ok(None);
        }
        let claimed = listing_of(hashing, self.entries)?;
        Ok(Some(VerifiedListing { proof: self.proof, claimed }))
    }
}

/// Checked claims against a verified proof: whether they are exactly its entries under a prefix or in a range.
pub struct VerifiedListing<H: Hasher> {
    proof: TrieProof<H>,
    claimed: Listing<H>,
}

impl<H: Hasher> VerifiedListing<H> {
    /// Whether the claims, in key order, are exactly the entries under `prefix`; `NotCovered` if a stub lies inside it.
    pub fn prefix(&self, prefix: &[u8]) -> Result<bool, TrieError> {
        listing(VerifiedProof::checked(&self.proof).lists_prefix(prefix, &self.claimed), TrieQuery::Prefix)
    }

    /// Whether the claims, in key order, are exactly the entries in `[from, until)`; `NotCovered` if a stub lies inside.
    pub fn range(&self, from: &[u8], until: Option<&[u8]>) -> Result<bool, TrieError> {
        listing(VerifiedProof::checked(&self.proof).lists_range(from, until, &self.claimed), TrieQuery::Range)
    }
}

/// `trie_prefix_verify [mode, root, prefix, entries, proof]`: `entries` (in key order) are exactly the trie's entries
/// under `prefix`.
pub fn trie_prefix_verify<H: Hasher>(
    hashing: &TrieHashing<H>,
    mode: KeyMode,
    root_bytes: &[u8],
    prefix: &[u8],
    entries: &[(&[u8], &Value)],
    proof: &Value,
) -> Result<bool, TrieError> {
    let claims = ListingClaims::<H>::check(mode, root_bytes, entries, proof)?;
    claims.verified(hashing)?.map_or(Ok(false), |v| v.prefix(prefix))
}

/// `trie_range_verify [mode, root, from, until, entries, proof]`: `entries` (in key order) are exactly the trie's
/// entries in `[from, until)`; no `until` is unbounded.
pub fn trie_range_verify<H: Hasher>(
    hashing: &TrieHashing<H>,
    mode: KeyMode,
    root_bytes: &[u8],
    from: &[u8],
    until: Option<&[u8]>,
    entries: &[(&[u8], &Value)],
    proof: &Value,
) -> Result<bool, TrieError> {
    let claims = ListingClaims::<H>::check(mode, root_bytes, entries, proof)?;
    claims.verified(hashing)?.map_or(Ok(false), |v| v.range(from, until))
}
