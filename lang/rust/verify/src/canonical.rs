//! The canonical data model's codecs (`dilf4s-core`, docs/specs/canonical-encoding.md): the strict CBOR decoder, the
//! JSON parser and the JSON renderer.

use dilf4s_core::cbor::{self, TooLarge};
use dilf4s_core::json::{self, RenderError};
use dilf4s_core::{MAX_DEPTH, Value};

use crate::{Broken, holds};

/// A rendering limit as a refusal holds it: as applied, at most the rendering ceiling (conformance.md section 4).
fn wide(n: usize) -> u32 {
    u32::try_from(n.min(json::MAX_RENDER_BYTES)).unwrap_or(u32::MAX)
}

/// No value's JSON is longer than this many bytes per byte of its canonical encoding: per node, a byte string has no
/// JSON, a text renders at most 6 bytes per byte (an escape) and its quotes, a number's decimal at most about 8 per byte
/// of its encoding (a denominator of `b` bits writes up to `b` places), and a node's punctuation (brackets, a comma, a
/// key's quotes and colon, `false`) at most 6 more for its head's byte. The evidence, independent of the renderer, that
/// a rendering refused at the rendering ceiling can pass it: an encoding of at most `MAX_RENDER_BYTES / 16` bytes
/// renders within it.
const RENDER_PER_ENCODED: usize = 16;

/// Whether `value`'s rendering may pass the rendering ceiling, by its encoding's length ([`RENDER_PER_ENCODED`]).
fn may_pass_render_ceiling(value: &Value) -> bool {
    cbor::encoded_len_within(value, json::MAX_RENDER_BYTES / RENDER_PER_ENCODED).is_err()
}

// Values are compared by their canonical encodings, which are their identity (canonical-encoding.md section 2), and
// cost a model checker far less than `Value`'s own equality (`tests/` checks the two agree).

/// Whether `value` weighs at most `len`.
fn weighs_at_most(value: &Value, len: usize) -> bool {
    usize::try_from(value.weight()).is_ok_and(|w| w <= len)
}

/// `cbor::decode(bytes)`. When it decodes a value:
/// - the value's canonical encoding is `bytes`: one encoding per value, and no other accepted (section 2);
/// - it weighs at most `bytes.len()`, the bound `encode_within` refuses by before it encodes anything;
/// - `encode_within` and `encoded_len_within` within `bytes.len()` give the encoding and its length, and within a byte
///   less refuse with that limit.
///
/// Input longer than the encoding ceiling may decode, but its value's encoding is past the ceiling, so encoding it is
/// refused there (conformance.md section 4): that is the property for such input.
pub fn cbor_decode(bytes: &[u8]) -> Result<(), Broken> {
    let Ok(value) = cbor::decode(bytes) else { return Ok(()) };
    let len = bytes.len();
    holds(weighs_at_most(&value, len), Broken::CborWeight)?;
    if len > cbor::MAX_ENCODED_BYTES {
        return holds(cbor::encode(&value) == Err(TooLarge { limit: cbor::MAX_ENCODED_BYTES }), Broken::CborWithin);
    }
    holds(cbor::encode(&value).is_ok_and(|e| e == bytes), Broken::CborRoundTrip)?;
    holds(cbor::encoded_len_within(&value, len) == Ok(len), Broken::CborWithin)?;
    holds(cbor::encode_within(&value, len).as_deref() == Ok(bytes), Broken::CborWithin)?;
    // every encoding is at least a byte long
    let short = len.checked_sub(1).ok_or(Broken::CborWithin)?;
    holds(cbor::encoded_len_within(&value, short) == Err(TooLarge { limit: short }), Broken::CborWithin)
}

/// `cbor::decode_with_limit(bytes, max_depth)` succeeds exactly when `cbor::decode(bytes)` does with a value at most
/// `max_depth` deep (the limit never exceeds [`MAX_DEPTH`]), and then with the same value: the one `bytes` encode, or,
/// for input longer than the encoding ceiling, whose value has no encoding, the value `cbor::decode` gives.
pub fn cbor_depth_limit(bytes: &[u8], max_depth: usize) -> Result<(), Broken> {
    let limited = cbor::decode_with_limit(bytes, max_depth);
    let full = cbor::decode(bytes);
    let within = full.as_ref().is_ok_and(|v| v.depth() <= max_depth.min(MAX_DEPTH));
    holds(limited.is_ok() == within, Broken::CborDepthLimit)?;
    let (Ok(v), Ok(f)) = (limited, full) else { return Ok(()) };
    // the unlimited encoder refuses only at the ceiling, and says so
    let same = match cbor::encode(&v) {
        Ok(e) => e == bytes,
        Err(TooLarge { limit }) => limit == cbor::MAX_ENCODED_BYTES && bytes.len() > cbor::MAX_ENCODED_BYTES && v == f,
    };
    holds(same, Broken::CborDepthLimit)
}

/// `json::parse_with_max_scale(text, max_scale)`. When it parses a value:
/// - the value renders, and its rendering parses back to it under the same scale bound (so rendering is canonical:
///   rendering that value again gives the same text);
/// - the rendering is at least as long as the value's weight, the bound `render_within` refuses by before it writes,
///   and within a byte less it is refused with that limit.
///
/// A value whose rendering is past the rendering ceiling is refused there, never rendered (conformance.md section 4):
/// that is the property for such a value, which only a value whose encoding is long enough can have
/// ([`RENDER_PER_ENCODED`]).
pub fn json_parse(text: &str, max_scale: u32) -> Result<(), Broken> {
    let Ok(value) = json::parse_with_max_scale(text, max_scale) else { return Ok(()) };
    let rendered = match json::render_within(&value, usize::MAX) {
        Ok(r) => r,
        Err(RenderError::TooLarge { limit }) => {
            return holds(limit == wide(usize::MAX) && may_pass_render_ceiling(&value), Broken::JsonRoundTrip);
        }
        Err(RenderError::Canonical { .. }) => return Err(Broken::JsonRoundTrip),
    };
    let reparsed = json::parse_with_max_scale(&rendered, max_scale).map_err(|_| Broken::JsonRoundTrip)?;
    // compared by their encodings, or, past the encoding ceiling, where neither has one (each refused at the ceiling,
    // as the unlimited encoder refuses), as values
    let at_ceiling = |limit: usize| limit == cbor::MAX_ENCODED_BYTES;
    let same = match (cbor::encode(&reparsed), cbor::encode(&value)) {
        (Ok(r), Ok(v)) => r == v,
        (Err(TooLarge { limit: r }), Err(TooLarge { limit: v })) => at_ceiling(r) && at_ceiling(v) && reparsed == value,
        (Ok(_), Err(TooLarge { .. })) | (Err(TooLarge { .. }), Ok(_)) => false,
    };
    holds(same, Broken::JsonRoundTrip)?;
    holds(weighs_at_most(&value, rendered.len()), Broken::JsonWithin)?;
    // every rendering is at least a byte long
    let short = rendered.len().checked_sub(1).ok_or(Broken::JsonWithin)?;
    holds(json::render_within(&value, short) == Err(RenderError::TooLarge { limit: wide(short) }), Broken::JsonWithin)
}

/// `json::render_within(value, max)` of the value `bytes` decode to (any canonical value, bytes and rationals with no
/// terminating decimal included). The limit only ever refuses: a rendering within it is the unlimited rendering; a
/// `TooLarge` carries `max`, and is given only when the unlimited rendering is longer or itself refused (the limit can
/// be met before the part JSON cannot represent, and an unlimited rendering past the rendering ceiling is refused there);
/// any other refusal is the unlimited one's. And an unlimited rendering parses back to the value (the one `bytes`
/// encode).
pub fn json_render(bytes: &[u8], max: usize) -> Result<(), Broken> {
    let Ok(value) = cbor::decode(bytes) else { return Ok(()) };
    let full = json::render_within(&value, usize::MAX);
    let within = json::render_within(&value, max);
    let agrees = match (&within, &full) {
        (Ok(w), Ok(f)) => w == f && w.len() <= max,
        (Err(RenderError::TooLarge { limit }), Ok(f)) => *limit == wide(max) && f.len() > max,
        (Err(RenderError::TooLarge { limit }), Err(RenderError::Canonical { .. })) => *limit == wide(max),
        (Err(RenderError::TooLarge { limit }), Err(RenderError::TooLarge { limit: ceiling })) => {
            *limit == wide(max) && *ceiling == wide(usize::MAX) && may_pass_render_ceiling(&value)
        }
        (Err(RenderError::Canonical { cause: w }), Err(RenderError::Canonical { cause: f })) => w == f,
        _ => false,
    };
    holds(agrees, Broken::JsonBudget)?;
    match full {
        Ok(f) => {
            holds(json::parse(&f).is_ok_and(|v| cbor::encode(&v).is_ok_and(|e| e == bytes)), Broken::JsonRoundTrip)
        }
        Err(_) => Ok(()),
    }
}
