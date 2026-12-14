//! The bytes a value commits to as a Merkle leaf or a trie value (docs/specs/merkle.md section 2).

use alloc::vec::Vec;

use crate::cbor::{self, Sink, TooLarge};
use crate::hash::{Hasher, Hashing};
use crate::value::Value;

/// The commitment tag of a byte string.
pub const BYTES_TAG: u8 = 0x00;
/// The commitment tag of any other value.
pub const CBOR_TAG: u8 = 0x01;

/// `0x00 || b` for a byte string `b`, `0x01 || cbor(v)` for any other value. The tag keeps the mapping injective:
/// the bytes `0x6161` and the text `"a"` (whose CBOR is `0x6161`) commit apart. [`value_commitment_within`] at
/// [`cbor::MAX_ENCODED_BYTES`], as [`cbor::encode`]: a commitment longer is [`TooLarge`].
///
/// To hash a commitment, stream it with [`value_commitment_into`] instead.
pub fn value_commitment(value: &Value) -> Result<Vec<u8>, TooLarge> {
    value_commitment_within(value, cbor::MAX_ENCODED_BYTES)
}

/// [`value_commitment`], if it is at most `max_bytes` long, the tag included (a limit past the ceiling is the ceiling),
/// with the bounds of [`cbor::encode_within`]: the tag byte and then a byte string's raw bytes or any other value's
/// encoding count against the limit, so a byte string commits within one byte more than its length, and any other value
/// within one more than its encoding's. O(min(weight, `max_bytes`)), refused at once when the weight is over, and the
/// buffer never holds more than the limit.
///
/// A commitment whose length the weight does not settle is measured before it is built, then built at that length, so a
/// refused value never allocates.
pub fn value_commitment_within(value: &Value, max_bytes: usize) -> Result<Vec<u8>, TooLarge> {
    let max = cbor::applied(max_bytes);
    let mut out = Vec::new();
    if !cbor::bounded_by_weight(value, 1, max) {
        out.reserve_exact(budgeted(value, max, None)?);
    }
    budgeted(value, max, Some(&mut out))?;
    Ok(out)
}

/// Streams [`value_commitment`]'s bytes into `hashing`, without building them, if they are at most
/// [`cbor::MAX_ENCODED_BYTES`] long; past the ceiling, [`TooLarge`] before the hash absorbs a byte ([`committable`],
/// then [`Committable::stream_into`]). O([`Value::weight`]) time, and no memory proportional to the commitment (see
/// [`cbor::encode_into`]).
pub fn value_commitment_into<H: Hasher>(hashing: &mut Hashing<H>, value: &Value) -> Result<(), TooLarge> {
    committable(value)?.stream_into(hashing);
    Ok(())
}

/// A value whose commitment is at most [`cbor::MAX_ENCODED_BYTES`] long, checked by [`committable`], so streaming it
/// cannot be refused: a caller that absorbs bytes of its own first (a tag, a name) checks before absorbing them.
#[derive(Clone, Copy, Debug)]
pub struct Committable<'a>(&'a Value);

/// `value`, if its commitment is within the ceiling: from the weight alone when it is over the ceiling or far within
/// it, and otherwise measured (O(min(weight, ceiling)), no allocation). Past it, [`TooLarge`] with the ceiling.
pub fn committable(value: &Value) -> Result<Committable<'_>, TooLarge> {
    let max = cbor::MAX_ENCODED_BYTES;
    if !cbor::bounded_by_weight(value, 1, max) {
        budgeted(value, max, None)?;
    }
    Ok(Committable(value))
}

impl Committable<'_> {
    /// Streams the commitment into `hashing`.
    pub fn stream_into<H: Hasher>(self, hashing: &mut Hashing<H>) {
        cbor::stream(hashing, |s| write_commitment(s, self.0));
    }
}

/// The commitment's length, if it is at most `max` (a limit already applied), written into `out` when given: refused at
/// once when the shortest it could be is over `max` (a byte string's length and its tag, or any other value's weight and
/// its tag: no encoding is shorter than its weight).
fn budgeted(value: &Value, max: usize, out: Option<&mut Vec<u8>>) -> Result<usize, TooLarge> {
    let floor = match value {
        Value::Bytes(b) => u64::try_from(b.len()).unwrap_or(u64::MAX).saturating_add(1),
        other => other.weight().saturating_add(1),
    };
    cbor::budgeted(floor, max, out, |sink| write_commitment(sink, value))
}

/// The one writer of a commitment, into a buffer, a budget or a hash.
fn write_commitment<S: Sink>(out: &mut S, value: &Value) -> Result<(), S::Error> {
    match value {
        Value::Bytes(b) => {
            out.put(&[BYTES_TAG])?;
            out.put(b)
        }
        other => {
            out.put(&[CBOR_TAG])?;
            cbor::write_value(out, other)
        }
    }
}
