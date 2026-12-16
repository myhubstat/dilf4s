//! `dilf4s.Value`: a canonical value, the Rust SDK's own (immutable, its parts shared), behind a frozen class.
//!
//! Returning one is O(1) whatever its weight, so a JLVM result built with shared parts reaches Python unexpanded;
//! its accessors read one level at a time. [`Value.of`](PyValue::of) builds one from Python data and
//! [`Value.to_python`](PyValue::to_python) expands one into Python data, the latter within a weight the caller gives.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::hash::{Hash as _, Hasher as _};

use dilf4s_core::error::{DecodeReason, DecodeRefusal, HostType, NumberError, SchemaReason};
use dilf4s_core::value::{MAX_DEPTH, Map, MapShape, Rational, Text};
use dilf4s_core::{CanonicalError, MAX_INTEGER_BITS, MAX_RATIONAL_BITS, Value};
use pyo3::prelude::*;
use pyo3::pyclass::CompareOp;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict, PyInt, PyList, PyMemoryView, PyString, PyTuple, PyType};

use crate::boundary::{
    At, Fail, at, bigint, bytes, call, entries, items, py_bool, py_bytes, py_int, py_none, py_str, py_tuple, text,
    u64_arg,
};
use crate::errors::Refusal;

static FRACTION: PyOnceLock<Py<PyType>> = PyOnceLock::new();

fn fraction_type(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    FRACTION.import(py, "fractions", "Fraction")
}

/// A canonical value.
#[pyclass(frozen, module = "dilf4s._native", name = "Value")]
pub(crate) struct PyValue(pub(crate) Value);

/// A value as a Python object.
pub(crate) fn py_value(py: Python<'_>, v: Value) -> PyResult<Bound<'_, PyAny>> {
    Bound::new(py, PyValue(v)).map(Bound::into_any)
}

fn refuse<'py>(py: Python<'py>, e: &CanonicalError) -> Fail<'py> {
    e.refuse(py)
}

/// `UnpairedSurrogate`: text with a surrogate code point, which no canonical text holds.
fn surrogate(py: Python<'_>) -> Fail<'_> {
    refuse(py, &CanonicalError::UnpairedSurrogate)
}

/// An integer within the data model, refused as every producer refuses a wider one; anything but an `int` is a
/// `TypeMismatch` at `at`.
fn integer<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<Value, Fail<'py>> {
    let py = obj.py();
    let too_wide = || refuse(py, &CanonicalError::IntegerTooWide { limit: MAX_INTEGER_BITS });
    // Python's bit length is Java's or one more (-2^k), so one more bit is allocated, never one fewer accepted
    let n = bigint(obj, at, MAX_INTEGER_BITS.saturating_add(1))?.ok_or_else(too_wide)?;
    Value::integer(n).map_err(|_| too_wide())
}

/// The number of a `fractions.Fraction` (its class's own, never a subclass), whose parts are `int`s in lowest terms with
/// a denominator from 1: an integer, or a rational refused only as too wide. Its parts are read as [`of`] reads a part.
fn fraction<'py>(obj: &Bound<'py, PyAny>, level: usize) -> Result<Value, Fail<'py>> {
    let py = obj.py();
    let numerator = obj.getattr("numerator")?;
    let denominator = obj.getattr("denominator")?;
    if denominator.extract::<i64>().is_ok_and(|d| d == 1) {
        return integer(&numerator, at(0)).map_err(|f| part(f, level.saturating_add(1)));
    }
    let too_wide = || refuse(py, &CanonicalError::RationalTooWide { limit: MAX_RATIONAL_BITS });
    let cap = MAX_RATIONAL_BITS.saturating_add(1);
    let read = |x: &Bound<'py, PyAny>| bigint(x, at(0), cap).map_err(|f| part(f, level.saturating_add(1)));
    let n = read(&numerator)?.ok_or_else(too_wide)?;
    let d = read(&denominator)?.ok_or_else(too_wide)?;
    Rational::new(n, d).map(Value::Rational).ok_or_else(too_wide)
}

/// An `int` of any width (every one is within `u64::MAX` bits), else a `TypeMismatch` (`integer`, at `place`).
fn whole<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<dilf4s_core::BigInt, Fail<'py>> {
    bigint(obj, place, u64::MAX)?.ok_or_else(|| place.refused(HostType::Integer))
}

/// A refusal of a node of [`of`]'s Python data, `level` deep: the argument itself (at 0, `ArgumentType`), or a part of
/// it not of the host type the conversion takes (`ValueType`).
fn part(f: Fail<'_>, level: usize) -> Fail<'_> {
    match f {
        Fail::Mismatch(SchemaReason::ArgumentType { expected, .. }) if level > 0 => {
            Fail::Mismatch(SchemaReason::ValueType { expected })
        }
        other => other,
    }
}

/// The address of a Python object: a key for the memo of what is already converted, while the input holds it.
fn address(obj: &Bound<'_, PyAny>) -> usize {
    obj.as_ptr().addr()
}

/// What a container of the Python data becomes once its parts are read: an array, or a map of these keys.
enum Shape {
    Array,
    Map(Vec<Text>),
}

/// A container of the Python data being read: its parts still to read (the next last), and the values of those read.
struct Open<'py> {
    key: usize,
    level: usize,
    shape: Shape,
    parts: Vec<Bound<'py, PyAny>>,
    values: Vec<Value>,
}

/// What reading a node gives: its value, or a container whose parts are to be read.
enum Read<'py> {
    Value(Value),
    Open(Open<'py>),
}

/// What reading Python data keeps: each node converted (by its address), each map key read, and the containers open.
struct Reading<'py> {
    fraction: Bound<'py, PyType>,
    memo: BTreeMap<usize, Value>,
    keys: BTreeMap<usize, Text>,
    open: alloc::collections::BTreeSet<usize>,
}

impl<'py> Reading<'py> {
    fn deep(py: Python<'py>) -> Fail<'py> {
        refuse(py, &CanonicalError::DepthExceeded { limit: u64::try_from(MAX_DEPTH).unwrap_or(u64::MAX) })
    }

    /// A leaf, converted once (a large one met again is shared, its text or bytes copied once in all).
    fn leaf(&mut self, key: usize, v: Value) -> Read<'py> {
        self.memo.insert(key, v.clone());
        Read::Value(v)
    }

    /// The node `obj`, `level` deep: a value, or a container opened.
    fn enter(&mut self, obj: &Bound<'py, PyAny>, level: usize) -> Result<Read<'py>, Fail<'py>> {
        let py = obj.py();
        let key = address(obj);
        if let Some(v) = self.memo.get(&key) {
            return Ok(Read::Value(v.clone()));
        }
        if self.open.contains(&key) {
            return Err(Self::deep(py));
        }
        if let Ok(v) = obj.cast::<PyValue>() {
            return Ok(Read::Value(v.get().0.clone()));
        }
        if obj.is_none() {
            return Ok(Read::Value(Value::Null));
        }
        if let Ok(b) = obj.cast::<PyBool>() {
            return Ok(Read::Value(Value::Bool(b.is_true())));
        }
        let reading = |f| part(f, level);
        if obj.is_instance_of::<PyInt>() {
            let v = integer(obj, at(0)).map_err(reading)?;
            return Ok(self.leaf(key, v));
        }
        if obj.get_type().is(&self.fraction) {
            let v = fraction(obj, level)?;
            return Ok(self.leaf(key, v));
        }
        if obj.is_instance_of::<PyString>() {
            let t = text(obj, HostType::Text, at(0)).map_err(reading)?.ok_or_else(|| surrogate(py))?;
            return Ok(self.leaf(key, Value::text(t)));
        }
        if obj.is_instance_of::<PyBytes>()
            || obj.is_instance_of::<PyByteArray>()
            || obj.is_instance_of::<PyMemoryView>()
        {
            let b = bytes(obj, at(0)).map_err(reading)?.into_owned();
            return Ok(self.leaf(key, Value::bytes(b)));
        }
        let (shape, mut parts) = if obj.is_instance_of::<PyList>() || obj.is_instance_of::<PyTuple>() {
            if level >= MAX_DEPTH {
                return Err(Self::deep(py));
            }
            (Shape::Array, items(obj, at(0)).map_err(reading)?)
        } else if obj.is_instance_of::<PyDict>() {
            if level >= MAX_DEPTH {
                return Err(Self::deep(py));
            }
            let pairs = entries(obj, HostType::Map, at(0)).map_err(reading)?;
            let mut keys = Vec::with_capacity(pairs.len());
            let mut values = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                let k_at = address(&k);
                let key = if let Some(t) = self.keys.get(&k_at) {
                    t.clone()
                } else {
                    // a key is a part of the value, which is text: one that is not a str is refused as a part
                    let name = text(&k, HostType::Text, at(0)).map_err(|f| part(f, level.saturating_add(1)))?;
                    let t = Text::from(name.ok_or_else(|| surrogate(py))?);
                    self.keys.insert(k_at, t.clone());
                    t
                };
                keys.push(key);
                values.push(v);
            }
            (Shape::Map(keys), values)
        } else {
            return Err(part(at(0).refused(HostType::Value), level));
        };
        parts.reverse();
        self.open.insert(key);
        let values = Vec::with_capacity(parts.len());
        Ok(Read::Open(Open { key, level, shape, parts, values }))
    }

    /// A container whose parts are all read, as its value: converted once, and closed.
    fn close(&mut self, py: Python<'py>, o: Open<'py>) -> Result<Value, Fail<'py>> {
        let v = match o.shape {
            Shape::Array => Value::array(o.values).map_err(|e| refuse(py, &e))?,
            Shape::Map(names) => {
                // a map of shared keys, none copied (a Python dict has no repeated key)
                let shape = MapShape::new(names).map_err(|e| refuse(py, &e))?;
                shape.map(&o.values).map(Value::Map).map_err(|e| refuse(py, &e))?
            }
        };
        self.open.remove(&o.key);
        self.memo.insert(o.key, v.clone());
        Ok(v)
    }
}

/// Python data as a value, with an explicit stack of open containers (never recursive), the outermost held apart. A
/// node met again is converted once and shared, so the work is the input's size in objects, not its expansion; a
/// container met inside itself is a cycle, which no value has, refused as `DepthExceeded`, as is nesting past
/// `MAX_DEPTH`. A node that is none of the types a value is read from is a `TypeMismatch`: the argument
/// (`ArgumentType`), or a part of it (`ValueType`).
fn of<'py>(root: &Bound<'py, PyAny>) -> Result<Value, Fail<'py>> {
    let py = root.py();
    let mut reading = Reading {
        fraction: fraction_type(py)?.clone(),
        memo: BTreeMap::new(),
        keys: BTreeMap::new(),
        open: alloc::collections::BTreeSet::new(),
    };
    let mut outermost = match reading.enter(root, 0)? {
        Read::Value(v) => return Ok(v),
        Read::Open(o) => o,
    };
    let mut inner: Vec<Open<'py>> = Vec::new();
    loop {
        let top = inner.last_mut().unwrap_or(&mut outermost);
        if let Some(next) = top.parts.pop() {
            let level = top.level.saturating_add(1);
            match reading.enter(&next, level)? {
                Read::Value(v) => inner.last_mut().unwrap_or(&mut outermost).values.push(v),
                Read::Open(o) => inner.push(o),
            }
        } else if let Some(o) = inner.pop() {
            let v = reading.close(py, o)?;
            inner.last_mut().unwrap_or(&mut outermost).values.push(v);
        } else {
            return reading.close(py, outermost);
        }
    }
}

/// A rational as a `fractions.Fraction`.
fn py_fraction<'py>(py: Python<'py>, r: &Rational) -> PyResult<Bound<'py, PyAny>> {
    fraction_type(py)?.call1((py_int(py, r.numerator())?, py_int(py, r.denominator())?))
}

/// A container made for a value, its parts still to place in it.
enum Fill<'py, 'v> {
    List(Bound<'py, PyList>, &'v [Value]),
    Dict(Bound<'py, PyDict>, &'v Map),
}

/// A value as Python data: a scalar complete, or an empty container with the parts to fill it with.
fn made<'py, 'v>(py: Python<'py>, v: &'v Value) -> PyResult<(Bound<'py, PyAny>, Option<Fill<'py, 'v>>)> {
    Ok(match v {
        Value::Null => (py_none(py), None),
        Value::Bool(b) => (py_bool(py, *b), None),
        Value::Int(n) => (py_int(py, n.as_bigint())?, None),
        Value::Rational(r) => (py_fraction(py, r)?, None),
        Value::Text(t) => (py_str(py, t), None),
        Value::Bytes(b) => (py_bytes(py, b), None),
        Value::Array(a) => {
            let l = PyList::empty(py);
            (l.clone().into_any(), Some(Fill::List(l, a.items())))
        }
        Value::Map(m) => {
            let d = PyDict::new(py);
            (d.clone().into_any(), Some(Fill::Dict(d, m)))
        }
    })
}

/// A value as Python data, with an explicit stack: arrays as lists, maps as dicts in canonical key order. Each
/// container is made first and holds its parts in order as each is made, so the outermost is the answer.
pub(crate) fn to_python<'py>(py: Python<'py>, root: &Value) -> PyResult<Bound<'py, PyAny>> {
    let (top, fill) = made(py, root)?;
    let mut todo: Vec<Fill<'py, '_>> = fill.into_iter().collect();
    while let Some(container) = todo.pop() {
        match container {
            Fill::List(l, parts) => {
                for v in parts {
                    let (x, more) = made(py, v)?;
                    l.append(x)?;
                    todo.extend(more);
                }
            }
            Fill::Dict(d, m) => {
                for (k, v) in m.entries() {
                    let (x, more) = made(py, v)?;
                    d.set_item(k.as_str(), x)?;
                    todo.extend(more);
                }
            }
        }
    }
    Ok(top)
}

#[pymethods]
impl PyValue {
    /// `null`.
    #[staticmethod]
    fn null(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
        py_value(py, Value::Null)
    }

    /// `false` or `true`.
    #[staticmethod]
    fn bool(b: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = b.py();
        call(py, || {
            let b = b.cast::<PyBool>().map_err(|_| at(0).refused(HostType::Boolean))?;
            Ok(py_value(py, Value::Bool(b.is_true()))?)
        })
    }

    /// An integer, refused as `IntegerTooWide` past `MAX_INTEGER_BITS` (Java's `bitLength`).
    #[staticmethod]
    fn int(n: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = n.py();
        call(py, || Ok(py_value(py, integer(n, at(0))?)?))
    }

    /// The number `numerator / denominator`, reduced: an integer when it is one, else a rational; refused (the
    /// `number` family) when either is too wide once reduced, for a zero denominator, or for a part that is no `int`.
    #[staticmethod]
    fn number(numerator: &Bound<'_, PyAny>, denominator: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = numerator.py();
        call(py, || {
            let given = whole(numerator, at(0)).and_then(|n| Ok((n, whole(denominator, at(1))?)));
            let (n, d) = given.map_err(|f| f.mismatch_as(py, |reason| NumberError::TypeMismatch { reason }))?;
            Ok(py_value(py, Value::number(&n, &d).map_err(|e| e.refuse(py))?)?)
        })
    }

    /// Text; a surrogate code point is `UnpairedSurrogate`.
    #[staticmethod]
    fn text(s: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = s.py();
        call(py, || Ok(py_value(py, Value::text(text(s, HostType::Text, at(0))?.ok_or_else(|| surrogate(py))?))?))
    }

    /// A byte string, copied once from a `bytearray` or `memoryview`.
    #[staticmethod]
    fn bytes(b: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = b.py();
        call(py, || Ok(py_value(py, Value::bytes(bytes(b, at(0))?.into_owned()))?))
    }

    /// An array of values (a list or tuple of `Value`), within the depth limit.
    #[staticmethod]
    fn array(values: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = values.py();
        call(py, || {
            let parts = items(values, at(0))?
                .iter()
                .enumerate()
                .map(|(i, v)| crate::boundary::value(v, at(0).element(i)))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(py_value(py, Value::array(parts).map_err(|e| refuse(py, &e))?)?)
        })
    }

    /// A map of a `dict` of str keys to `Value`s; null values are dropped, and excess depth is `DepthExceeded`.
    #[staticmethod]
    fn map(fields: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = fields.py();
        call(py, || {
            let mut named = Vec::new();
            // a dict of other keys or values is not the dict of str keys to values the call takes
            for (k, v) in entries(fields, HostType::Map, at(0))? {
                let key = text(&k, HostType::Map, at(0))?;
                let v = crate::boundary::value(&v, at(0)).map_err(|f| f.refused_as(at(0), HostType::Map))?;
                named.push((String::from(key.ok_or_else(|| surrogate(py))?), v));
            }
            Ok(py_value(py, Value::map(named).map_err(|e| refuse(py, &e))?)?)
        })
    }

    /// A value of Python data: `None`, `bool`, `int`, `fractions.Fraction`, `str`, `bytes`-like, `list` and `tuple`
    /// (arrays), `dict` with `str` keys (maps; `None` values dropped), and `Value`. A container that occurs more than
    /// once is converted once and shared; a cycle is `DepthExceeded`.
    #[staticmethod]
    fn of(obj: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = obj.py();
        call(py, || Ok(py_value(py, of(obj)?)?))
    }

    /// The kind: `null`, `bool`, `int`, `rational`, `text`, `bytes`, `array` or `map`.
    #[getter]
    fn kind(&self) -> &'static str {
        self.0.kind()
    }

    /// The nesting depth: 0 for a scalar, one more than the deepest element for an array or map.
    #[getter]
    fn depth(&self) -> usize {
        self.0.depth()
    }

    /// The weight: the logical size, counting a shared part every time it occurs (`canonical-encoding.md`).
    #[getter]
    fn weight(&self) -> u64 {
        self.0.weight()
    }

    /// The node count: the weight without its payload (`jlvm.md` §2), cached beside the weight and saturating as it does.
    #[getter]
    fn nodes(&self) -> u64 {
        self.0.nodes()
    }

    /// The boolean, if this is one.
    fn as_bool(&self) -> Option<bool> {
        if let Value::Bool(b) = self.0 { Some(b) } else { None }
    }

    /// The integer, if this is one.
    fn as_int<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.0.as_int().map(|n| py_int(py, n)).transpose()
    }

    /// The rational (never an integer), if this is one, as a `fractions.Fraction`.
    fn as_rational<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        if let Value::Rational(r) = &self.0 { py_fraction(py, r).map(Some) } else { Ok(None) }
    }

    /// The text, if this is text.
    fn as_text(&self) -> Option<&str> {
        self.0.as_str()
    }

    /// The bytes, if this is a byte string.
    fn as_bytes<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyAny>> {
        self.0.as_bytes().map(|b| py_bytes(py, b))
    }

    /// The elements, if this is an array.
    fn as_array<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        let Value::Array(a) = &self.0 else {
            return Ok(None);
        };
        let parts = a.items().iter().map(|v| py_value(py, v.clone())).collect::<PyResult<Vec<_>>>()?;
        py_tuple(py, parts).map(Some)
    }

    /// The entries in canonical key order, if this is a map, as a new `dict`.
    fn as_map<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        let Value::Map(m) = &self.0 else {
            return Ok(None);
        };
        let d = PyDict::new(py);
        for (k, v) in m.entries() {
            d.set_item(k.as_str(), py_value(py, v.clone())?)?;
        }
        Ok(Some(d.into_any()))
    }

    /// The value at `key`, if this is a map holding it. A key that is not a `str` finds nothing.
    fn get<'py>(&self, py: Python<'py>, key: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
        let Value::Map(m) = &self.0 else {
            return Ok(None);
        };
        let Ok(Some(k)) = text(key, HostType::Text, at(0)) else {
            return Ok(None);
        };
        m.get(k).map(|v| py_value(py, v.clone())).transpose()
    }

    /// The value as Python data (arrays as lists, maps as dicts, rationals as `Fraction`s), if it weighs at most
    /// `max_weight`: a heavier one is refused as a decoder refuses it (`decode_refusal.Decode`, its reason `OverWeight`
    /// with the limit, at the root), in O(1) before anything is built; a limit that is no `int` from 0 to 2**64 - 1
    /// is that family's `Canonical` of the `TypeMismatch`.
    fn to_python(&self, max_weight: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = max_weight.py();
        call(py, || {
            let limit = u64_arg(max_weight, at(0)).map_err(|f| {
                f.mismatch_as(py, |reason| DecodeRefusal::Canonical { cause: CanonicalError::TypeMismatch { reason } })
            })?;
            if self.0.weight() > limit {
                let over =
                    DecodeRefusal::Decode { reason: DecodeReason::OverWeight { limit }, path: Vec::new(), depth: 0 };
                return Err(over.refuse(py));
            }
            Ok(to_python(py, &self.0)?)
        })
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, self.0 == o.get().0).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, self.0 != o.get().0).unbind(),
            _ => py.NotImplemented(),
        }
    }

    /// O(1): the kind, weight and depth, which equal values share, and a scalar's first bytes.
    fn __hash__(&self) -> u64 {
        let mut h = Fnv(0xcbf2_9ce4_8422_2325);
        self.0.kind().hash(&mut h);
        self.0.weight().hash(&mut h);
        self.0.depth().hash(&mut h);
        match &self.0 {
            Value::Bool(b) => b.hash(&mut h),
            Value::Text(t) => t.as_bytes().iter().take(64).for_each(|b| b.hash(&mut h)),
            Value::Bytes(b) => b.iter().take(64).for_each(|x| x.hash(&mut h)),
            Value::Int(n) => n.as_bigint().to_signed_bytes_le().iter().take(64).for_each(|b| b.hash(&mut h)),
            _ => {}
        }
        h.finish() >> 1
    }

    fn __repr__(&self) -> String {
        alloc::format!("Value({:?})", self.0)
    }
}

/// FNV-1a: a fixed hash, so a value's hash is the same in every process.
struct Fnv(u64);

impl core::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

/// `Value` and its parts, for the module.
pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyValue>()
}
