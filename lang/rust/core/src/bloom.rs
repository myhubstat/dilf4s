//! The dilf4s Bloom filter (docs/specs/bloom.md): `m` bits, a power of two in `64..=2^24`, and `k` hashes in `1..=32`.
//!
//! An item is hashed once, `d = taggedHash_SHA-256("dilf4s/bloom/v1", item)`; its indices are `(h1 + i * h2) mod m`
//! for `i` in `0..k`, `h1` the first 8 bytes of `d` and `h2` the next 8 with the lowest bit set, both big-endian. A
//! typed value is hashed as its canonical encoding, streamed; one whose encoding is past [`cbor::MAX_ENCODED_BYTES`] is
//! [`TooLarge`], settled before the hash absorbs a byte, as every SDK refuses it. Bits are numbered MSB-first. A filter's canonical value is
//! `{"m": bits, "k": hashes, "b": bits as m / 8 bytes}` (`shared/schemas/bloom.cddl`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::cbor::{self, TooLarge};
use crate::error::CanonicalError;
use crate::hash::{Digest, Hasher, Hashing, Sha256};
use crate::value::Value;

/// Why filter parameters, a combination of filters or a filter's encoding is refused: generated from
/// `shared/schemas/bloom-errors.cddl`.
pub use crate::generated::bloom_errors::{BloomError, BloomErrorKind};

use crate::generated::limits::as_u32::{BLOOM_MAX_BITS, BLOOM_MAX_HASHES, BLOOM_MIN_BITS};

/// The domain tag every item is hashed under.
pub const TAG: &str = "dilf4s/bloom/v1";

// every target this crate builds for (the SP1 guest's included) has a `usize` of at least 32 bits
const _: () = assert!(usize::BITS >= 32, "a Bloom filter's sizes are u32s, read as usizes");

/// `n` as a `usize`, which holds every `u32` (asserted above): a filter's byte length, a byte's position, a count.
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "usize has at least 32 bits, asserted above"
)]
const fn widen(n: u32) -> usize {
    n as usize
}

/// A filter's size in bits and its number of hashes, both checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BloomParams {
    bits: u32,
    hashes: u32,
}

impl BloomParams {
    /// 2048 bits and 4 hashes: the ledger filter, the default.
    pub const LEDGER: Self = Self { bits: 2048, hashes: 4 };

    /// The parameters `bits` and `hashes`: `InvalidBits` for a size that is not a power of two from
    /// [`BLOOM_MIN_BITS`] to [`BLOOM_MAX_BITS`], then `InvalidHashes` for a count outside `1..=`[`BLOOM_MAX_HASHES`].
    pub const fn new(bits: i32, hashes: i32) -> Result<Self, BloomError> {
        // a negative argument reads as at least 2^31, past both maxima
        let (m, k) = (bits.cast_unsigned(), hashes.cast_unsigned());
        if m < BLOOM_MIN_BITS || m > BLOOM_MAX_BITS || !m.is_power_of_two() {
            return Err(BloomError::InvalidBits { actual: bits, minimum: BLOOM_MIN_BITS, maximum: BLOOM_MAX_BITS });
        }
        if k < 1 || k > BLOOM_MAX_HASHES {
            return Err(BloomError::InvalidHashes { actual: hashes, maximum: BLOOM_MAX_HASHES });
        }
        Ok(Self { bits: m, hashes: k })
    }

    /// The size in bits, `m`.
    pub const fn bits(self) -> u32 {
        self.bits
    }

    /// The number of hashes, `k`.
    pub const fn hashes(self) -> u32 {
        self.hashes
    }

    /// The length of the filter's bytes, `m / 8`.
    pub const fn byte_len(self) -> u32 {
        self.bits >> 3
    }

    /// The `k` indices of the item whose tagged hash is `digest`, for `i = 0..k` in order.
    pub fn indices(self, digest: &Digest<Sha256>) -> Indices {
        // `m` divides `2^32`, so only the low 32 bits of `h1` and `h2` (the last 4 of each one's 8 bytes) decide an index
        let [_, _, _, _, a4, a5, a6, a7, _, _, _, _, b4, b5, b6, b7, ..] = *digest.output();
        Indices {
            next: u32::from_be_bytes([a4, a5, a6, a7]),
            step: u32::from_be_bytes([b4, b5, b6, b7]) | 1,
            mask: self.bits.wrapping_sub(1),
            remaining: self.hashes,
        }
    }

    /// The positions of an item's bits, each a byte's position and the bit within it: each index is below `m`, and
    /// every filter of these parameters holds `m / 8` bytes (`new`, `from_value` and `combine` are its only
    /// constructors, each sizing it so), so each position is in bounds.
    fn positions(self, digest: &Digest<Sha256>) -> impl Iterator<Item = (usize, u8)> {
        let mut indices = self.indices(digest);
        core::iter::from_fn(move || indices.next_index()).map(locate)
    }
}

/// An item's indices in a filter ([`BloomParams::indices`]). `m` is a power of two dividing `2^32`, so
/// `(h1 + i * h2) mod m` is the low bits of the running sum of `h1`'s and `h2`'s low 32 bits: wrapping at `2^32` leaves
/// them as they are.
#[derive(Clone, Debug)]
pub struct Indices {
    next: u32,
    step: u32,
    mask: u32,
    remaining: u32,
}

impl Indices {
    /// The next index, below `m`.
    fn next_index(&mut self) -> Option<u32> {
        self.remaining = self.remaining.checked_sub(1)?;
        let index = self.next & self.mask;
        self.next = self.next.wrapping_add(self.step);
        Some(index)
    }
}

impl Iterator for Indices {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        self.next_index().map(u64::from)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = widen(self.remaining);
        (n, Some(n))
    }
}

impl ExactSizeIterator for Indices {}

/// `H(tag) || H(tag)` absorbed: the tagged hash of [`TAG`], as [`crate::hash::TaggedHash::start`] begins it.
fn tagged() -> Hashing<Sha256> {
    let t = Sha256::hash_parts(&[TAG.as_bytes()]);
    let mut h = Hashing::new();
    h.update(&t);
    h.update(&t);
    h
}

/// `taggedHash_SHA-256(TAG, item)`: the digest an item's indices come from.
pub fn item_digest(item: &[u8]) -> Digest<Sha256> {
    let mut h = tagged();
    h.update(item);
    h.finish()
}

/// The digest of a typed value: [`item_digest`] of its canonical encoding, streamed into the hash, never built; past the
/// encoding ceiling, [`TooLarge`] with it, before the tag or any of the value is hashed.
pub fn value_digest(value: &Value) -> Result<Digest<Sha256>, TooLarge> {
    cbor::fits(value, cbor::MAX_ENCODED_BYTES)?;
    let mut h = tagged();
    cbor::stream_value(&mut h, value);
    Ok(h.finish())
}

/// The byte holding bit `index` (MSB-first) and the bit's mask within it.
fn locate(index: u32) -> (usize, u8) {
    (widen(index >> 3), 0x80_u8 >> (index & 7))
}

/// A Bloom filter over byte strings and canonical values: [`BloomFilter::contains`] never answers `false` for what was
/// inserted, and answers `true` for what was not at roughly `(1 - e^(-k n / m))^k` after `n` insertions.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BloomFilter {
    params: BloomParams,
    bits: Vec<u8>,
}

impl BloomFilter {
    /// The empty filter of `params`.
    pub fn new(params: BloomParams) -> Self {
        Self { params, bits: vec![0; widen(params.byte_len())] }
    }

    /// The filter's parameters.
    pub const fn params(&self) -> BloomParams {
        self.params
    }

    /// The filter's bits, MSB-first, as `m / 8` bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// The number of bits set.
    pub fn set_bits(&self) -> u64 {
        self.bits.iter().map(|b| u64::from(b.count_ones())).sum()
    }

    /// Whether no bit is set.
    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&b| b == 0)
    }

    fn set(&mut self, digest: &Digest<Sha256>) {
        for (byte, bit) in self.params.positions(digest) {
            // in bounds (`positions`): `get_mut` is the checked access the lints require, never `None` here
            if let Some(b) = self.bits.get_mut(byte) {
                *b |= bit;
            }
        }
    }

    fn has(&self, digest: &Digest<Sha256>) -> bool {
        // in bounds (`positions`), as `set`
        self.params.positions(digest).all(|(byte, bit)| self.bits.get(byte).is_some_and(|b| b & bit != 0))
    }

    /// Inserts the byte string `item`.
    pub fn insert(&mut self, item: &[u8]) {
        self.set(&item_digest(item));
    }

    /// Inserts a typed value, by its canonical encoding ([`value_digest`]: past the ceiling, [`TooLarge`], the filter
    /// unchanged).
    pub fn insert_value(&mut self, value: &Value) -> Result<(), TooLarge> {
        self.set(&value_digest(value)?);
        Ok(())
    }

    /// Whether the filter may hold the byte string `item`: `false` is definitely absent.
    pub fn contains(&self, item: &[u8]) -> bool {
        self.has(&item_digest(item))
    }

    /// Whether the filter may hold a typed value: `false` is definitely absent ([`value_digest`]: past the ceiling,
    /// [`TooLarge`]).
    pub fn contains_value(&self, value: &Value) -> Result<bool, TooLarge> {
        Ok(self.has(&value_digest(value)?))
    }

    /// The filter of both filters' items (bitwise OR), or `Mismatch` for filters of different parameters.
    pub fn union(&self, other: &Self) -> Result<Self, BloomError> {
        self.combine(other, |a, b| a | b)
    }

    /// The bitwise AND, or `Mismatch` for filters of different parameters: it accepts every item both filters hold and
    /// only what both accept, but may accept more than the filter built from the items both hold.
    pub fn intersect(&self, other: &Self) -> Result<Self, BloomError> {
        self.combine(other, |a, b| a & b)
    }

    fn combine(&self, other: &Self, op: impl Fn(u8, u8) -> u8) -> Result<Self, BloomError> {
        if self.params != other.params {
            return Err(BloomError::Mismatch {
                left_bits: self.params.bits,
                left_hashes: self.params.hashes,
                right_bits: other.params.bits,
                right_hashes: other.params.hashes,
            });
        }
        let bits = self.bits.iter().zip(&other.bits).map(|(&a, &b)| op(a, b)).collect();
        Ok(Self { params: self.params, bits })
    }

    /// The filter's canonical value, `{"m": bits, "k": hashes, "b": bytes}`, built as every canonical map is (three
    /// distinct keys of scalars, which no map limit refuses).
    pub fn to_value(&self) -> Result<Value, CanonicalError> {
        Value::map([
            (String::from("m"), Value::int(self.params.bits)),
            (String::from("k"), Value::int(self.params.hashes)),
            (String::from("b"), Value::bytes(self.bits.as_slice())),
        ])
    }

    /// A filter from its canonical value, refused in this order: `InvalidShape` for anything but a map of exactly `m`,
    /// `k` and `b`; `InvalidFields` for an `m` or `k` that is not an integer within 32 bits, or a `b` that is not bytes;
    /// the parameters' refusal ([`BloomParams::new`]); then `ByteLength` for a `b` that is not `m / 8` bytes.
    pub fn from_value(value: &Value) -> Result<Self, BloomError> {
        // the entry count is O(1), so a map of any other size is refused before a key is looked up
        let Value::Map(map) = value else { return Err(BloomError::InvalidShape) };
        if map.len() != 3 {
            return Err(BloomError::InvalidShape);
        }
        let (Some(m), Some(k), Some(b)) = (map.get("m"), map.get("k"), map.get("b")) else {
            return Err(BloomError::InvalidShape);
        };
        let int32 = |v: &Value| v.as_int().and_then(|n| i32::try_from(n).ok());
        let (Some(m), Some(k), Some(b)) = (int32(m), int32(k), b.as_bytes()) else {
            return Err(BloomError::InvalidFields);
        };
        let params = BloomParams::new(m, k)?;
        if widen(params.byte_len()) != b.len() {
            return Err(BloomError::ByteLength {
                expected: params.byte_len(),
                actual: u64::try_from(b.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(Self { params, bits: b.to_vec() })
    }
}

impl fmt::Debug for BloomFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BloomFilter")
            .field("bits", &self.params.bits)
            .field("hashes", &self.params.hashes)
            .field("set", &self.set_bits())
            .finish()
    }
}
