//! Typed errors of the canonical data model, its CBOR and JSON forms, and typed decoding. `CanonicalError`, a decode
//! failure's [`DecodeReason`] and their parts are generated from `shared/schemas/codec-errors.cddl`.

use alloc::vec::Vec;
use core::fmt;

use num_bigint::BigInt;

use crate::preview::Preview;

pub use crate::generated::codec_errors::{
    BuildError, BuildErrorKind, CanonicalError, CanonicalErrorKind, CodecMisuse, DecodeReason, DecodeReasonKind,
    DecodeRefusal, DecodeRefusalKind, EncodeError, EncodeErrorKind, HostType, IntegerBound, IntegerBoundKind,
    JsonDecoderPath, JsonDecoderPathKind, JsonDecoderReason, JsonDecoderReasonKind, JsonKind, JsonSyntaxReason,
    NonCanonicalReason, NotJson, NumberBound, NumberBoundKind, NumberError, NumberErrorKind, PathSegment,
    PathSegmentKind, PreviewRefusal, ProfilePattern, RenderError, RenderErrorKind, SchemaReason, SchemaReasonKind,
    UnsupportedItem, UnsupportedItemKind, ValueKind,
};

/// A size or offset as an error holds it: `usize` is at most 64 bits on every supported target.
pub(crate) fn size(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A byte limit as applied, or a schema's size bound, as an error holds it: each is at most the codec ceiling
/// ([`crate::cbor::MAX_ENCODED_BYTES`], 2^31 - 9), which `u32` holds, so none is clamped (conformance.md section 4).
pub(crate) fn ceilinged(n: usize) -> u32 {
    u32::try_from(n.min(crate::cbor::MAX_ENCODED_BYTES)).unwrap_or(u32::MAX)
}

/// The widest end of a range a refusal holds exactly (conformance.md section 8).
const MAX_EXACT_BITS: u64 = 128;

/// An end of a range as a refusal holds it: exactly within [`MAX_EXACT_BITS`] of two's complement (`-2^128..2^128 - 1`),
/// one past that by its sign and magnitude's bit length ([`crate::value::magnitude_bits`]).
pub(crate) fn bound(end: BigInt) -> IntegerBound {
    if crate::value::bit_length(&end) <= MAX_EXACT_BITS {
        IntegerBound::Exact { value: end }
    } else {
        IntegerBound::Wide { negative: end.sign() == num_bigint::Sign::Minus, bits: crate::value::magnitude_bits(&end) }
    }
}

/// A refused integer as a message names it: by its sign and magnitude's bit length, never its digits.
struct Integer(bool, u64);

impl fmt::Display for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(negative, bits) = *self;
        write!(f, "{} integer of {bits} bits", if negative { "a negative" } else { "an" })
    }
}

/// Why a canonical value is not the expected type, and where: `path` runs from the root, each step a map key or an
/// array index ([`PathSegment`]), so a key `"[3]"` and the index 3 are told apart. A key may be the caller's, so it is
/// held as a [`Preview`]; `reason` holds caller input only through one (docs/specs/conformance.md section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeFailure {
    /// The map keys and array indices from the root to the failing value.
    pub path: Vec<PathSegment>,
    /// What is wrong there.
    pub reason: DecodeReason,
}

impl DecodeFailure {
    /// A failure at the value itself.
    pub const fn new(reason: DecodeReason) -> Self {
        Self { path: Vec::new(), reason }
    }

    /// This failure, one level further down: `segment` is prepended to the path.
    #[must_use]
    pub fn at(mut self, segment: PathSegment) -> Self {
        self.path.insert(0, segment);
        self
    }

    /// This failure under the map key `key`, previewed.
    #[must_use]
    pub fn at_key(self, key: &str) -> Self {
        self.at(PathSegment::Key { key: Preview::of(key) })
    }

    /// This failure under the array index `index`.
    #[must_use]
    pub fn at_index(self, index: usize) -> Self {
        self.at(PathSegment::Index { index: size(index) })
    }

    /// This failure's wire form (`decode-refusal`'s `Decode`): its reason, its path's first
    /// [`MAX_WIRE_PATH`](crate::codec::MAX_WIRE_PATH) segments and the whole path's depth.
    pub fn wire(&self) -> DecodeRefusal {
        DecodeRefusal::Decode {
            reason: self.reason.clone(),
            path: self.path.iter().take(crate::codec::MAX_WIRE_PATH).cloned().collect(),
            depth: size(self.path.len()),
        }
    }
}

impl From<DecodeFailure> for DecodeRefusal {
    /// [`DecodeFailure::wire`], moving the reason and the path's first segments.
    fn from(failure: DecodeFailure) -> Self {
        let depth = size(failure.path.len());
        let path = failure.path.into_iter().take(crate::codec::MAX_WIRE_PATH).collect();
        DecodeRefusal::Decode { reason: failure.reason, path, depth }
    }
}

impl fmt::Display for DecodeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str("<root>")?;
        }
        self.path.iter().enumerate().try_for_each(|(i, p)| {
            if i > 0 {
                f.write_str(".")?;
            }
            match p {
                PathSegment::Key { key } => write!(f, "{}", key.short()),
                PathSegment::Index { index } => write!(f, "[{index}]"),
            }
        })?;
        f.write_str(": ")?;
        message(&self.reason, f)
    }
}

impl core::error::Error for DecodeFailure {}

/// A value kind as a message names it.
const fn kind_name(kind: ValueKind) -> &'static str {
    match kind {
        ValueKind::Null => "null",
        ValueKind::Bool => "bool",
        ValueKind::Int => "int",
        ValueKind::Rational => "rational",
        ValueKind::Text => "text",
        ValueKind::Bytes => "bytes",
        ValueKind::Array => "array",
        ValueKind::Map => "map",
    }
}

/// A range's end as a message names it: its digits (a schema constant), or a wider one by its sign and bit length.
struct End<'a>(Option<&'a IntegerBound>);

impl fmt::Display for End<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => Ok(()),
            Some(IntegerBound::Exact { value }) => write!(f, "{value}"),
            Some(IntegerBound::Wide { negative, bits }) => {
                write!(f, "{}<{bits}-bit integer>", if *negative { "-" } else { "" })
            }
        }
    }
}

/// A size's upper end as a message names it, or nothing when unbounded.
struct Upper(Option<u32>);

impl fmt::Display for Upper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.map_or(Ok(()), |u| write!(f, "{u}"))
    }
}

/// A decode reason's message: presentation only, rendered from the typed reason and never read back.
fn message(reason: &DecodeReason, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match reason {
        DecodeReason::ExpectedType { expected, actual } => {
            f.write_str("expected ")?;
            expected.iter().enumerate().try_for_each(|(i, k)| {
                if i > 0 {
                    f.write_str(" or ")?;
                }
                f.write_str(kind_name(*k))
            })?;
            write!(f, ", got {}", kind_name(*actual))
        }
        DecodeReason::IntegerRange { negative, bits, lower, upper } => {
            write!(f, "{} outside {}..{}", Integer(*negative, *bits), End(lower.as_ref()), End(upper.as_ref()))
        }
        DecodeReason::ByteLength { actual, lower, upper } if *upper == Some(*lower) => {
            write!(f, "byte string of {actual} bytes, expected {lower}")
        }
        DecodeReason::ByteLength { actual, lower, upper } => {
            write!(f, "byte string of {actual} bytes, expected {lower}..{}", Upper(*upper))
        }
        DecodeReason::TextLength { actual, lower, upper } => {
            write!(f, "text of {actual} UTF-8 bytes, expected {lower}..{}", Upper(*upper))
        }
        DecodeReason::ArrayLength { actual, lower, upper } => {
            write!(f, "array of {actual} elements, expected {lower}..{}", Upper(*upper))
        }
        DecodeReason::MissingKey { key } => write!(f, "missing required key {:?}", key.head()),
        DecodeReason::UnknownKeys { count, first } => {
            write!(f, "{count} unknown {}, the first {first}", if *count == 1 { "key" } else { "keys" })
        }
        DecodeReason::IntegerLiteral { expected, negative, actual_bits } => {
            write!(f, "expected {}, got {}", End(Some(expected)), Integer(*negative, *actual_bits))
        }
        DecodeReason::TextLiteral { expected, actual } => write!(f, "expected {:?}, got {actual}", expected.head()),
        DecodeReason::PatternMismatch { pattern, actual } => write!(f, "{actual} does not match {}", pattern.wire()),
        DecodeReason::UnknownTextAlternative { actual } => write!(f, "{actual} is not an alternative"),
        DecodeReason::NoMapAlternative { keys } => write!(f, "no alternative fits a map of {keys} keys"),
        DecodeReason::UnknownEnumInteger { enum_name, negative, actual_bits } => {
            write!(f, "{} is not a {}", Integer(*negative, *actual_bits), enum_name.short())
        }
        DecodeReason::InvalidPreview { refusal } => write!(f, "not a preview: {refusal}"),
        DecodeReason::OverWeight { limit } => write!(f, "the value weighs over {limit}"),
        DecodeReason::Canonical { cause } => write!(f, "{cause}"),
        DecodeReason::Misuse { misuse } => write!(f, "the codec misused: {misuse}"),
    }
}
