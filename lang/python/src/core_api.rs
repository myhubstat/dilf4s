//! `dilf4s.core`: canonical CBOR, the JSON mapping, hashing, value commitments and previews (dilf4s-core).

use alloc::vec::Vec;

use dilf4s_core::built::{BuildError, Step, build};
use dilf4s_core::commitment::value_commitment;
use dilf4s_core::error::{EncodeError, HostType};
use dilf4s_core::hash::{DomainTag, HashAlgorithm, HashError};
use dilf4s_core::json::RenderError;
use dilf4s_core::{CanonicalError, Preview, Value, cbor, json};
use pyo3::prelude::*;

use crate::boundary::{
    Answer, At, Fail, Reads, at, byte_limit_arg, bytes, bytes_len, call, items, items_within, json_text, name,
    py_bytes, py_str, py_tuple, py_u64, text, text_kind, u32_arg, u64_arg, usize_arg, value as as_value,
};
use crate::errors::{Refusal, preview};
use crate::value::py_value;

/// A value heavier than this is encoded with the GIL released.
const DETACH_WEIGHT: u64 = 1 << 16;

/// The most times a `built-value` wrap step runs: one past the nesting limit (see `build_value`).
const WRAP_BOUND: u64 = dilf4s_core::generated::limits::CANONICAL_MAX_DEPTH.saturating_add(1);

/// The canonical CBOR of a value: O(its weight), which may be far more than its memory (shared parts).
#[pyfunction]
fn cbor_encode(value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let v = encoded_value(value, at(0))?;
        let encoded = if v.weight() > DETACH_WEIGHT { py.detach(|| cbor::encode(&v)) } else { cbor::encode(&v) };
        Ok(py_bytes(py, &encoded.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// A limit in bytes, any int ([`byte_limit_arg`]): a negative one is 0, and one past `usize` is past every encoding.
/// Rust applies it at most the encoding ceiling (`2^31 - 9`; the rendering ceiling, `2^29 - 24`, for JSON), as every
/// SDK does, and its refusal names the limit as applied.
fn limit<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<usize, Fail<'py>> {
    byte_limit_arg(obj, place)
}

/// A value to encode, hash or commit at `place`: one not of its type is the `encode` family's `TypeMismatch`, as an
/// encoding past its limit is that family's `TooLarge`, with or without a caller's limit.
fn encoded_value<'py>(value: &Bound<'py, PyAny>, place: At) -> Result<Value, Fail<'py>> {
    let py = value.py();
    as_value(value, place).map_err(|f| f.mismatch_as(py, |reason| EncodeError::TypeMismatch { reason }))
}

/// The arguments of an encoding within a limit: the value, and the limit as Rust takes it. One not of its type is the
/// `encode` family's `TypeMismatch`, as an encoding past the limit is its `TooLarge`.
fn within<'py>(value: &Bound<'py, PyAny>, max_bytes: &Bound<'py, PyAny>) -> Result<(Value, usize), Fail<'py>> {
    let py = value.py();
    let read = || Ok((as_value(value, at(0))?, limit(max_bytes, at(1))?));
    read().map_err(|f: Fail<'py>| f.mismatch_as(py, |reason| EncodeError::TypeMismatch { reason }))
}

/// The canonical CBOR of a value if it is at most `max_bytes` long, else `TooLarge`: O(min(weight, `max_bytes`)).
#[pyfunction]
fn cbor_encode_within(value: &Bound<'_, PyAny>, max_bytes: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let (v, max) = within(value, max_bytes)?;
        let encoded = py.detach(|| cbor::encode_within(&v, max));
        Ok(py_bytes(py, &encoded.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// The length of a value's canonical CBOR if it is at most `max_bytes`, counted without encoding it.
#[pyfunction]
fn cbor_encoded_length_within(value: &Bound<'_, PyAny>, max_bytes: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let (v, max) = within(value, max_bytes)?;
        let n = py.detach(|| cbor::encoded_len_within(&v, max));
        let n = n.map_err(|e| EncodeError::from(e).refuse(py))?;
        Ok(py_u64(py, u64::try_from(n).unwrap_or(u64::MAX))?)
    })
}

/// The value of canonical CBOR (strict: anything else is refused).
#[pyfunction]
fn cbor_decode(data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = data.py();
    call(py, || {
        let b = bytes(data, at(0))?;
        Ok(py_value(py, cbor::decode(&b).map_err(|e| e.refuse(py))?)?)
    })
}

/// [`cbor_decode`] with a nesting limit below the data model's.
#[pyfunction]
fn cbor_decode_with_limit(data: &Bound<'_, PyAny>, max_depth: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = data.py();
    call(py, || {
        let b = bytes(data, at(0))?;
        let depth = usize_arg(max_depth, at(1))?;
        Ok(py_value(py, cbor::decode_with_limit(&b, depth).map_err(|e| e.refuse(py))?)?)
    })
}

/// The value of canonical JSON text (RFC 8259, strict: no duplicate names, bounded numbers).
#[pyfunction]
fn json_parse(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let t = json_text(text, at(0))?;
        Ok(py_value(py, json::parse(&t).map_err(|e| e.refuse(py))?)?)
    })
}

/// [`json_parse`] with a scale bound of the caller's.
#[pyfunction]
fn json_parse_with_max_scale(text: &Bound<'_, PyAny>, max_scale: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let t = json_text(text, at(0))?;
        let scale = u32_arg(max_scale, at(1))?;
        Ok(py_value(py, json::parse_with_max_scale(&t, scale).map_err(|e| e.refuse(py))?)?)
    })
}

/// A value's compact JSON, members in code-point order, if it is at most `max_bytes` long, refused as the `render`
/// family: `TooLarge` past it (the limit as applied), and `Canonical` of `NotJsonRepresentable` for bytes, a
/// non-terminating rational or an over-long number, or of the `TypeMismatch` of an argument not of its type.
#[pyfunction]
fn json_render(value: &Bound<'_, PyAny>, max_bytes: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let read = || Ok((as_value(value, at(0))?, limit(max_bytes, at(1))?));
        let (v, max) = read().map_err(|f: Fail<'_>| {
            f.mismatch_as(py, |reason| RenderError::Canonical { cause: CanonicalError::TypeMismatch { reason } })
        })?;
        match py.detach(|| json::render_within(&v, max)) {
            Ok(s) => Ok(py_str(py, &s)),
            Err(e) => Err(e.refuse(py)),
        }
    })
}

/// A value's commitment: `0x00 || b` for a byte string `b`, `0x01 || cbor(v)` for any other value.
#[pyfunction]
#[pyo3(name = "value_commitment")]
fn value_commitment_of(value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let v = encoded_value(value, at(0))?;
        let c = if v.weight() > DETACH_WEIGHT { py.detach(|| value_commitment(&v)) } else { value_commitment(&v) };
        Ok(py_bytes(py, &c.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// A value's commitment if it is at most `max_bytes` long, its tag included, else `TooLarge`: O(min(weight,
/// `max_bytes`)).
#[pyfunction]
fn value_commitment_within(value: &Bound<'_, PyAny>, max_bytes: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let (v, max) = within(value, max_bytes)?;
        let c = py.detach(|| dilf4s_core::commitment::value_commitment_within(&v, max));
        Ok(py_bytes(py, &c.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// A hash algorithm by its name (`SHA-256`, `SHA-512`, `SHA3-256`, `SHA3-512`, `Keccak-256`, `BLAKE2b-256`,
/// `BLAKE2b-512`), read as `expected` (a call that parses a name reads text; one that hashes, an algorithm's name):
/// `UnknownAlgorithm` for any other text.
fn algorithm_as<'py>(obj: &Bound<'py, PyAny>, expected: HostType, place: At) -> Result<HashAlgorithm, Fail<'py>> {
    let py = obj.py();
    let n = name(obj, expected, place)?;
    HashAlgorithm::from_name(&n).map_err(|e| e.refuse(py))
}

/// A hash algorithm argument at `place`, as [`algorithm_as`] reads one: for a call whose only argument it is, or whose
/// last; a call with arguments after it reads it as an [`AlgorithmName`].
pub(crate) fn as_algorithm<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<HashAlgorithm, Fail<'py>> {
    algorithm_as(obj, HostType::HashAlgorithm, place)
}

/// A hash algorithm argument checked by its host type alone (`hashAlgorithm`, a `str`), unread: its name is read and
/// resolved only once the call has checked every argument's type (`conformance.md` section 5: an SDK's host types
/// before stage 1, where a mode such as an algorithm is read), `UnknownAlgorithm` for a name that names none.
pub(crate) struct AlgorithmName<'a, 'py>(&'a Bound<'py, PyAny>, At);

impl<'a, 'py> AlgorithmName<'a, 'py> {
    pub(crate) fn read(obj: &'a Bound<'py, PyAny>, place: At) -> Result<Self, Fail<'py>> {
        text_kind(obj, HostType::HashAlgorithm, place).map(|()| Self(obj, place))
    }

    pub(crate) fn resolve(&self) -> Result<HashAlgorithm, Fail<'py>> {
        as_algorithm(self.0, self.1)
    }
}

/// A domain tag read as `expected`, as [`algorithm_as`] reads an algorithm: a call with arguments after it checks its
/// type ([`text_kind`]) with theirs, and reads it once every argument's type is checked.
fn tag_as<'py>(obj: &Bound<'py, PyAny>, expected: HostType, place: At) -> Result<DomainTag, Fail<'py>> {
    let py = obj.py();
    DomainTag::new(&name(obj, expected, place)?).map_err(|e| e.refuse(py))
}

/// The algorithm's name, if it names one.
#[pyfunction]
fn hash_algorithm(name: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = name.py();
    call(py, || Ok(py_str(py, algorithm_as(name, HostType::Text, at(0))?.name())))
}

/// The tag, if it is a domain tag (`^[a-z0-9]+(/[a-z0-9][a-z0-9._-]*)*/v[0-9]+$`).
#[pyfunction]
fn domain_tag(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || Ok(py_str(py, tag_as(text, HostType::Text, at(0))?.as_str())))
}

/// An algorithm's output size, block size and expansion limit, in bytes.
#[pyfunction]
fn hash_sizes(name: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = name.py();
    call(py, || {
        let a = as_algorithm(name, at(0))?;
        let sizes = [a.output_size(), a.block_size(), a.expansion_limit()];
        let parts =
            sizes.iter().map(|n| py_u64(py, u64::try_from(*n).unwrap_or(u64::MAX))).collect::<PyResult<Vec<_>>>()?;
        Ok(py_tuple(py, parts)?)
    })
}

/// The hash of `data`.
#[pyfunction]
fn digest(algorithm: &Bound<'_, PyAny>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = data.py();
    call(py, || {
        // every argument's type before the algorithm's name is resolved, and measured before it is copied
        let n = AlgorithmName::read(algorithm, at(0))?;
        bytes_len(data, at(1))?;
        let a = n.resolve()?;
        let d = bytes(data, at(1))?;
        Ok(py_bytes(py, &a.digest(&d)))
    })
}

/// The hash of the concatenation of `parts` (a list or tuple of bytes).
#[pyfunction]
fn hash_parts(algorithm: &Bound<'_, PyAny>, parts: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = parts.py();
    call(py, || {
        let n = AlgorithmName::read(algorithm, at(0))?;
        let objs = items(parts, at(1))?;
        for (i, o) in objs.iter().enumerate() {
            bytes_len(o, at(1).element(i))?;
        }
        let a = n.resolve()?;
        // read once each: a shared buffer once in all
        let mut reads = Reads::default();
        let held =
            objs.iter().enumerate().map(|(i, o)| reads.read(o, at(1).element(i))).collect::<Result<Vec<_>, _>>()?;
        let slices: Vec<&[u8]> = held.iter().map(|h| reads.get(h)).collect();
        Ok(py_bytes(py, &a.hash_parts(&slices)))
    })
}

/// `taggedHash(tag, message)`: `H(H(tag) || H(tag) || message)`.
#[pyfunction]
fn tagged_hash(
    algorithm: &Bound<'_, PyAny>,
    tag: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = message.py();
    call(py, || {
        let n = AlgorithmName::read(algorithm, at(0))?;
        text_kind(tag, HostType::DomainTag, at(1))?;
        bytes_len(message, at(2))?;
        let (a, t) = (n.resolve()?, tag_as(tag, HostType::DomainTag, at(1))?);
        let m = bytes(message, at(2))?;
        Ok(py_bytes(py, &a.tagged_hash(&t, &m)))
    })
}

/// The content hash of a value: `taggedHash(tag, cbor(value))`, streamed (O(weight) time, no encoding held).
#[pyfunction]
fn content_hash(algorithm: &Bound<'_, PyAny>, tag: &Bound<'_, PyAny>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        let n = AlgorithmName::read(algorithm, at(0))?;
        text_kind(tag, HostType::DomainTag, at(1))?;
        let v = encoded_value(value, at(2))?;
        let (a, t) = (n.resolve()?, tag_as(tag, HostType::DomainTag, at(1))?);
        let h = if v.weight() > DETACH_WEIGHT { py.detach(|| a.content_hash(&t, &v)) } else { a.content_hash(&t, &v) };
        Ok(py_bytes(py, &h.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// The content hash of a value if its encoding is at most `max_bytes` long, else `TooLarge`, before the hash absorbs a
/// byte: O(min(weight, `max_bytes`)) to settle, then O(weight) to hash.
#[pyfunction]
fn content_hash_within(
    algorithm: &Bound<'_, PyAny>,
    tag: &Bound<'_, PyAny>,
    value: &Bound<'_, PyAny>,
    max_bytes: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = value.py();
    call(py, || {
        // every argument's type in argument order, then the algorithm's name and the tag, as content_hash reads them;
        // the value or the limit not of its type is the `encode` family's `TypeMismatch`, as for an encoding within a
        // limit
        let n = AlgorithmName::read(algorithm, at(0))?;
        text_kind(tag, HostType::DomainTag, at(1))?;
        let v = encoded_value(value, at(2))?;
        let max =
            limit(max_bytes, at(3)).map_err(|f| f.mismatch_as(py, |reason| EncodeError::TypeMismatch { reason }))?;
        let (a, t) = (n.resolve()?, tag_as(tag, HostType::DomainTag, at(1))?);
        let h = py.detach(|| a.content_hash_within(&t, &v, max));
        Ok(py_bytes(py, &h.map_err(|e| EncodeError::from(e).refuse(py))?))
    })
}

/// RFC 9380 `expand_message_xmd` of the concatenation of `message` (a list or tuple of bytes) under `dst`.
#[pyfunction]
fn expand_message_xmd(
    algorithm: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    dst: &Bound<'_, PyAny>,
    length: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = dst.py();
    call(py, || {
        let named = AlgorithmName::read(algorithm, at(0))?;
        let objs = items(message, at(1))?;
        for (i, o) in objs.iter().enumerate() {
            bytes_len(o, at(1).element(i))?;
        }
        bytes_len(dst, at(2))?;
        // a length past usize is past every limit, so it is refused as such
        let n = usize::try_from(u64_arg(length, at(3))?).unwrap_or(usize::MAX);
        let a = named.resolve()?;
        let mut reads = Reads::default();
        let held =
            objs.iter().enumerate().map(|(i, o)| reads.read(o, at(1).element(i))).collect::<Result<Vec<_>, _>>()?;
        let d = bytes(dst, at(2))?;
        let slices: Vec<&[u8]> = held.iter().map(|h| reads.get(h)).collect();
        Ok(py_bytes(py, &a.expand_message_xmd(&slices, &d, n).map_err(|e: HashError| e.refuse(py))?))
    })
}

/// A digest's bytes from its hex (an optional `0x`, then exactly twice the output size in hex digits).
#[pyfunction]
fn digest_from_hex(algorithm: &Bound<'_, PyAny>, text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let n = AlgorithmName::read(algorithm, at(0))?;
        let t = name(text, HostType::Text, at(1))?;
        Ok(py_bytes(py, &n.resolve()?.digest_from_hex(&t).map_err(|e| e.refuse(py))?))
    })
}

/// Text as an error holds it: its first 32 code points and its UTF-8 length (a surrogate counting 3, as U+FFFD).
#[pyfunction]
#[pyo3(name = "preview")]
fn preview_of(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || Ok(preview(py, &Preview::of(&name(text, HostType::Text, at(0))?))?))
}

/// The kind of a `built-value` recipe step, by its label (the first item of its tuple).
#[derive(Clone, Copy)]
enum StepKind {
    /// `("wrap", template, times)`.
    Wrap,
    /// `("copies", n)`.
    Copies,
}

impl StepKind {
    /// The kind a label names, if it names one.
    fn of(label: &str) -> Option<Self> {
        match label {
            "wrap" => Some(Self::Wrap),
            "copies" => Some(Self::Copies),
            _ => None,
        }
    }
}

/// A `built-value` recipe of the vector schemas: the leaf (canonical CBOR), then each step, a tuple `("wrap",
/// template, times)` (every text `"$"` in the template's value replaced by the value so far, `times` times over) or
/// `("copies", n)` (an array of `n` of it). Every occurrence is the one shared value. Refused as the `build` family: a
/// leaf or template that is not canonical, a value past a canonical limit, or an argument not of its type (each its
/// `Canonical`), or more copies than `MAX_COPIES` (2^24, `TooManyCopies`), refused before any is made.
#[pyfunction]
fn build_value(leaf: &Bound<'_, PyAny>, steps: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = leaf.py();
    let body = || -> Answer<'_> {
        let leaf = bytes(leaf, at(0))?;
        let parts = items(steps, at(1))?;
        // each step: its template (a wrap's) and count, by its place among the steps
        let mut templates: Vec<(At, Option<&Bound<'_, PyAny>>, u64)> = Vec::new();
        // a step is two or three items: one holding more is refused by its count, unread
        let read: Vec<(At, Vec<Bound<'_, PyAny>>)> = parts
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let place = at(1).element(i);
                let held = items_within(s, place, 3).map_err(|f| f.refused_as(place, HostType::BuildStep))?;
                Ok((place, held.unwrap_or_default()))
            })
            .collect::<Result<_, Fail<'_>>>()?;
        for (place, recipe) in &read {
            let place = *place;
            let not_step = |f| Fail::refused_as(f, place, HostType::BuildStep);
            // the label, as text no surrogate's repair can make it (a str holding one is no label), read only once
            // the step's count (O(1)) says which label it must be: a step of another count is refused unread
            let named = |label| Ok::<_, Fail<'_>>(text(label, HostType::BuildStep, place)?.and_then(StepKind::of));
            match recipe.as_slice() {
                [label, t, n] if matches!(named(label)?, Some(StepKind::Wrap)) => {
                    // a template holding "$" in an array or map nests the value one level deeper each time, so
                    // past MAX_DEPTH + 1 times it is refused as too deep; any other template gives the same value
                    // from its first time on: the same result as the count asked for, in bounded work
                    let times = u64_arg(n, place).map_err(not_step)?.min(WRAP_BOUND);
                    bytes_len(t, place).map_err(not_step)?;
                    templates.push((place, Some(t), times));
                }
                [label, n] if matches!(named(label)?, Some(StepKind::Copies)) => {
                    // Rust refuses more copies than MAX_COPIES before it allocates their array
                    let copies = u64_arg(n, place).map_err(not_step)?;
                    templates.push((place, None, copies));
                }
                _ => return Err(place.refused(HostType::BuildStep)),
            }
        }
        // every step checked, the templates are read once each (a shared buffer once in all), each one measured as
        // bytes above, so none is refused here
        let mut reads = Reads::default();
        let held = templates
            .iter()
            .map(|(place, t, n)| {
                let template = t.map(|t| reads.read(t, *place)).transpose();
                Ok((template.map_err(|f| f.refused_as(*place, HostType::BuildStep))?, *n))
            })
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let steps: Vec<Step<'_>> = held
            .iter()
            .map(|(t, n)| match t {
                Some(t) => Step::Wrap { template: reads.get(t), times: *n },
                None => Step::Copies(*n),
            })
            .collect();
        let v = py.detach(|| build(&leaf, &steps)).map_err(|e| e.refuse(py))?;
        Ok(py_value(py, v)?)
    };
    call(py, || {
        body().map_err(|f| {
            f.mismatch_as(py, |reason| BuildError::Canonical { cause: CanonicalError::TypeMismatch { reason } })
        })
    })
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(cbor_encode, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_encode_within, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_encoded_length_within, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_decode, m)?)?;
    m.add_function(wrap_pyfunction!(cbor_decode_with_limit, m)?)?;
    m.add_function(wrap_pyfunction!(json_parse, m)?)?;
    m.add_function(wrap_pyfunction!(json_parse_with_max_scale, m)?)?;
    m.add_function(wrap_pyfunction!(json_render, m)?)?;
    m.add_function(wrap_pyfunction!(value_commitment_of, m)?)?;
    m.add_function(wrap_pyfunction!(value_commitment_within, m)?)?;
    m.add_function(wrap_pyfunction!(content_hash_within, m)?)?;
    m.add_function(wrap_pyfunction!(hash_algorithm, m)?)?;
    m.add_function(wrap_pyfunction!(domain_tag, m)?)?;
    m.add_function(wrap_pyfunction!(hash_sizes, m)?)?;
    m.add_function(wrap_pyfunction!(digest, m)?)?;
    m.add_function(wrap_pyfunction!(hash_parts, m)?)?;
    m.add_function(wrap_pyfunction!(tagged_hash, m)?)?;
    m.add_function(wrap_pyfunction!(content_hash, m)?)?;
    m.add_function(wrap_pyfunction!(expand_message_xmd, m)?)?;
    m.add_function(wrap_pyfunction!(digest_from_hex, m)?)?;
    m.add_function(wrap_pyfunction!(preview_of, m)?)?;
    m.add_function(wrap_pyfunction!(build_value, m)?)?;
    m.add("MAX_DEPTH", dilf4s_core::MAX_DEPTH)?;
    m.add("MAX_INTEGER_BITS", dilf4s_core::MAX_INTEGER_BITS)?;
    m.add("MAX_RATIONAL_BITS", dilf4s_core::MAX_RATIONAL_BITS)?;
    m.add("MAX_WEIGHT", dilf4s_core::MAX_WEIGHT)?;
    m.add("HASH_ALGORITHMS", pyo3::types::PyTuple::new(m.py(), HashAlgorithm::ALL.map(HashAlgorithm::name))?)?;
    Ok(())
}
