//! The binary Patricia Merkle trie (docs/specs/trie.md): key modes, node hashing, proofs (partial tries) and their
//! verification, a root builder, a prover, and the JLVM-shaped verifiers.

use alloc::vec::Vec;
use core::fmt;

use dilf4s_core::codec::ModelError;
use dilf4s_core::generated::codec_errors::DecodeRefusal;
use dilf4s_core::hash::{Digest, Hasher};
use dilf4s_core::value::Value;
use num_traits::ToPrimitive;

use crate::bits::Bits;
use crate::tag::Tag;

mod build;
mod jlvm;
mod proof;
mod prove;

pub use build::{root_from_entries, root_from_sorted};
pub use jlvm::{
    ListingClaims, VerifiedListing, check_measured_claims, check_measured_key, root_of, trie_prefix_verify,
    trie_range_verify, trie_verify,
};
pub use proof::{Listing, TrieProof, VerifiedProof, check_proof_weight};
pub use prove::Trie;

/// The value tag.
pub const VALUE_TAG: &str = "dilf4s/trie/value/v1";
/// The leaf tag.
pub const LEAF_TAG: &str = "dilf4s/trie/leaf/v1";
/// The branch tag.
pub const BRANCH_TAG: &str = "dilf4s/trie/branch/v1";
/// The empty-trie tag.
pub const EMPTY_TAG: &str = "dilf4s/trie/empty/v1";

/// Why a trie operation failed: generated from `shared/schemas/proofs-errors.cddl`, with the reference's and the
/// TypeScript SDK's kinds and fields. `RootMismatch` is a well-formed proof of another trie; `NotCovered` a proof that
/// does not reach the query; `MissingNode` is a store's (no SDK has one), and `InvalidNode` a store's or this SDK's own
/// inconsistent state, which no input reaches; the rest are malformed input. Each reason is typed: a key's or mode's
/// limit ([`TrieKeyReason`]), the mode rule a partial trie breaks ([`TrieProofReason`]), what does not decode
/// ([`TrieEncodingReason`]), and the query a proof does not reach ([`TrieQuery`]).
pub use dilf4s_core::generated::proofs_errors::{
    TrieDigestSubject, TrieEncodingReason, TrieError, TrieErrorKind, TrieKeyMode, TrieKeyReason, TrieNodeReason,
    TrieProofReason, TrieQuery, TrieRecordField,
};

/// A proof that does not decode or encode: `Encoding`, keeping the codec's refusal.
pub(crate) fn undecodable(e: ModelError) -> TrieError {
    TrieEncodingReason::from(DecodeRefusal::from(e)).into()
}

/// The longest fixed key, in bytes.
pub const MAX_FIXED_BYTES: u16 = dilf4s_core::generated::limits::as_u16::TRIE_MAX_FIXED_KEY_BYTES;
/// The largest variable-mode key limit, in bytes.
pub const MAX_VARIABLE_BYTES: u16 = dilf4s_core::generated::limits::as_u16::TRIE_MAX_VARIABLE_KEY_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Mode {
    Fixed(u16),
    Variable(u16),
}

/// How keys are validated (docs/specs/trie.md §1): `fixed(n)` for exactly `n` bytes, `1 <= n <= 1024`, or
/// `variable(max)` for `0..=max` bytes, `max <= 65535`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyMode(Mode);

impl KeyMode {
    /// `fixed(n)`: a length outside `1..=`[`MAX_FIXED_BYTES`] is `InvalidKey` (`FixedWidth`).
    pub fn fixed(bytes: u64) -> Result<Self, TrieError> {
        match u16::try_from(bytes) {
            Ok(n) if (1..=MAX_FIXED_BYTES).contains(&n) => Ok(Self(Mode::Fixed(n))),
            _ => Err(Self::fixed_width()),
        }
    }

    /// `variable(max)`: a limit past [`MAX_VARIABLE_BYTES`] is `InvalidKey` (`VariableWidth`).
    pub fn variable(max_bytes: u64) -> Result<Self, TrieError> {
        u16::try_from(max_bytes).map(|n| Self(Mode::Variable(n))).map_err(|_| Self::variable_width())
    }

    fn fixed_width() -> TrieError {
        TrieKeyReason::FixedWidth { maximum: u64::from(MAX_FIXED_BYTES) }.into()
    }

    fn variable_width() -> TrieError {
        TrieKeyReason::VariableWidth { maximum: u64::from(MAX_VARIABLE_BYTES) }.into()
    }

    /// A mode from its JLVM form, `{"fixed": n}` or `{"variable": max}`: another shape is `Encoding` (`ModeShape`), an
    /// integer out of range the mode's `InvalidKey`.
    pub fn from_value(value: &Value) -> Result<Self, TrieError> {
        let shape = || TrieError::from(TrieEncodingReason::ModeShape);
        let Value::Map(m) = value else { return Err(shape()) };
        let only = if m.len() == 1 { m.entries().next() } else { None };
        match only {
            Some((k, Value::Int(n))) if k == "fixed" => {
                n.to_u64().map_or_else(|| Err(Self::fixed_width()), Self::fixed)
            }
            Some((k, Value::Int(n))) if k == "variable" => {
                n.to_u64().map_or_else(|| Err(Self::variable_width()), Self::variable)
            }
            _ => Err(shape()),
        }
    }

    /// `Some(n)` for `fixed(n)`.
    pub const fn fixed_bytes(self) -> Option<u16> {
        match self.0 {
            Mode::Fixed(n) => Some(n),
            Mode::Variable(_) => None,
        }
    }

    /// `Some(max)` for `variable(max)`.
    pub const fn variable_max(self) -> Option<u16> {
        match self.0 {
            Mode::Variable(n) => Some(n),
            Mode::Fixed(_) => None,
        }
    }

    /// The longest key, in bits.
    pub fn max_bits(self) -> u64 {
        match self.0 {
            Mode::Fixed(n) | Mode::Variable(n) => u64::from(n).saturating_mul(8),
        }
    }

    /// Whether branches may hold values (variable mode).
    pub const fn allows_branch_values(self) -> bool {
        matches!(self.0, Mode::Variable(_))
    }

    /// Checks a key's length against the mode: `InvalidKey`, with the mode's bound and the key's length.
    pub fn check_key(self, key: &[u8]) -> Result<(), TrieError> {
        self.check_len(key.len())
    }

    /// [`check_key`](Self::check_key) by the key's length alone: a binding measures a caller's buffer and checks it
    /// here before it copies the key.
    pub fn check_len(self, len: usize) -> Result<(), TrieError> {
        let actual = crate::index64(len);
        match self.0 {
            Mode::Fixed(n) if actual != u64::from(n) => {
                Err(TrieKeyReason::FixedLength { bytes: u64::from(n), actual }.into())
            }
            Mode::Variable(n) if actual > u64::from(n) => {
                Err(TrieKeyReason::VariableLength { max_bytes: u64::from(n), actual }.into())
            }
            _ => Ok(()),
        }
    }

    /// A key's path (its bits, MSB first), if the key is valid in this mode.
    pub fn path(self, key: &[u8]) -> Result<Bits, TrieError> {
        self.check_key(key).map(|()| Bits::from_bytes(key))
    }
}

/// The mode as a refusal names it.
impl From<KeyMode> for TrieKeyMode {
    fn from(mode: KeyMode) -> Self {
        match mode.0 {
            Mode::Fixed(n) => Self::Fixed { bytes: u64::from(n) },
            Mode::Variable(n) => Self::Variable { max_bytes: u64::from(n) },
        }
    }
}

impl fmt::Display for KeyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Mode::Fixed(n) => write!(f, "fixed({n})"),
            Mode::Variable(n) => write!(f, "variable({n})"),
        }
    }
}

/// What a verified proof says about one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<H: Hasher> {
    /// The key holds this value hash.
    Present(Digest<H>),
    /// The key is absent.
    Absent,
    /// The proof does not reach the key: neither presence nor absence is established.
    NotCovered,
}

// ---- canonical CBOR of node commitments, written directly (docs/specs/trie.md §3)

const MAJOR_UINT: u8 = 0x00;
const MAJOR_BYTES: u8 = 0x40;
const MAJOR_MAP: u8 = 0xa0;

/// A CBOR head in its shortest form.
fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    if let Ok(small) = u8::try_from(n) {
        if small < 24 {
            out.push(major | small);
        } else {
            out.push(major | 0x18);
            out.push(small);
        }
    } else if let Ok(v) = u16::try_from(n) {
        out.push(major | 0x19);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(n) {
        out.push(major | 0x1a);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(major | 0x1b);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn bytes_item(out: &mut Vec<u8>, b: &[u8]) {
    head(out, MAJOR_BYTES, u64::try_from(b.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(b);
}

/// `"x"` as a one-character text key.
fn key(out: &mut Vec<u8>, k: u8) {
    out.push(0x61);
    out.push(k);
}

/// `{"b": bytes, "n": bits}`.
fn segment_item(out: &mut Vec<u8>, segment: &Bits) {
    head(out, MAJOR_MAP, 2);
    key(out, b'b');
    bytes_item(out, segment.padded_bytes());
    key(out, b'n');
    head(out, MAJOR_UINT, segment.len());
}

/// The canonical encoding of a node commitment `{"l"?, "r"?, "s", "v"?}` (keys in canonical order).
pub(crate) fn node_cbor(segment: &Bits, value: Option<&[u8]>, left: Option<&[u8]>, right: Option<&[u8]>) -> Vec<u8> {
    let count = 1u64
        .saturating_add(u64::from(value.is_some()))
        .saturating_add(u64::from(left.is_some()))
        .saturating_add(u64::from(right.is_some()));
    let mut out = Vec::with_capacity(segment.padded_bytes().len().saturating_add(128));
    head(&mut out, MAJOR_MAP, count);
    if let Some(l) = left {
        key(&mut out, b'l');
        bytes_item(&mut out, l);
    }
    if let Some(r) = right {
        key(&mut out, b'r');
        bytes_item(&mut out, r);
    }
    key(&mut out, b's');
    segment_item(&mut out, segment);
    if let Some(v) = value {
        key(&mut out, b'v');
        bytes_item(&mut out, v);
    }
    out
}

/// The trie's hash functions (docs/specs/trie.md §3) over `H`, with the tag hashes computed once.
pub struct TrieHashing<H: Hasher> {
    value: Tag<H>,
    leaf: Tag<H>,
    branch: Tag<H>,
    empty: Digest<H>,
}

impl<H: Hasher> Clone for TrieHashing<H> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            leaf: self.leaf.clone(),
            branch: self.branch.clone(),
            empty: self.empty.clone(),
        }
    }
}

impl<H: Hasher> Default for TrieHashing<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Hasher> TrieHashing<H> {
    /// The hash functions.
    pub fn new() -> Self {
        Self {
            value: Tag::new(VALUE_TAG),
            leaf: Tag::new(LEAF_TAG),
            branch: Tag::new(BRANCH_TAG),
            empty: Tag::<H>::new(EMPTY_TAG).hash(&[]),
        }
    }

    /// The root of the empty trie.
    pub fn empty(&self) -> Digest<H> {
        self.empty.clone()
    }

    /// `valueHash(0x00 || b)`, the commitment of a byte string `b`, streamed: the caller has checked its length.
    /// Crate-private: the public API commits values by `commit(v)` (`value_of`).
    pub(crate) fn committed_bytes(&self, bytes: &[u8]) -> Digest<H> {
        self.value.hash(&[&[dilf4s_core::commitment::BYTES_TAG], bytes])
    }

    /// `valueHash(commit(v))`: the hash a trie commits for a canonical value, as a JLVM program claims it.
    /// O([`Value::weight`]), which the JLVM prices before calling (jlvm.md section 7).
    /// A commitment past the encoding ceiling is [`TooLarge`](dilf4s_core::cbor::TooLarge), never a digest.
    pub fn value_of(&self, value: &Value) -> Result<Digest<H>, dilf4s_core::cbor::TooLarge> {
        self.value.commitment(value)
    }

    /// A leaf's hash.
    pub fn leaf(&self, segment: &Bits, value: &Digest<H>) -> Digest<H> {
        self.leaf.hash(&[&node_cbor(segment, Some(value.as_bytes()), None, None)])
    }

    /// A branch's hash; absent fields are omitted. The caller keeps the branch invariant.
    pub fn branch(
        &self,
        segment: &Bits,
        value: Option<&Digest<H>>,
        left: Option<&Digest<H>>,
        right: Option<&Digest<H>>,
    ) -> Digest<H> {
        let cbor =
            node_cbor(segment, value.map(Digest::as_bytes), left.map(Digest::as_bytes), right.map(Digest::as_bytes));
        self.branch.hash(&[&cbor])
    }
}

/// The branch invariant: two children, or one child and a value.
pub(crate) const fn valid_branch(has_value: bool, children: u8) -> bool {
    children == 2 || (children == 1 && has_value)
}
