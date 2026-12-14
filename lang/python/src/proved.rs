//! A proved call's statement and its check (docs/specs/zk-jlvm.md sections 2 and 3) for `dilf4s.jlvm`: the Rust SDK's
//! `dilf4s_jlvm::proved`, its statement and refusals as the dataclasses of `dilf4s._proved_types`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use dilf4s_core::cbor::{self, TooLarge};
use dilf4s_core::codec::ToCborError;

use dilf4s_core::error::{DecodeRefusal, EncodeError, HostType};
use dilf4s_core::generated::zk_jlvm::{ZkJlvmCause, ZkJlvmError, ZkJlvmOutcome, ZkJlvmStatement};
use dilf4s_core::{CanonicalError, Preview, Value};
use dilf4s_jlvm::proved::{self, Call, CheckRefusal, Mismatch, NoStatement, Undecodable};
use dilf4s_jlvm::{GasLimit, GasSchedule, Program, VERSION};
use pyo3::prelude::*;
use pyo3::types::{PyInt, PyString};

use crate::boundary::{
    Answer, At, Fail, Fault, HostName, Module, at, bytes, bytes_len, call, distinct_names, first_not_text, instance,
    is_int, py_bool, py_bytes, py_none, py_u64,
};
use crate::errors::{Refusal, preview};
use crate::jlvm::{bindings_held, bindings_type, jlvm, program_arg};
use crate::value::PyValue;

/// A schema text (a kind, a site) as its wire text: the generated `Display` of a choice of texts writes each
/// alternative's text as the schema writes it, so this cannot fail.
fn wire<'py, M: core::fmt::Display>(py: Python<'py>, m: &M) -> Bound<'py, PyAny> {
    PyString::new(py, &alloc::string::ToString::to_string(m)).into_any()
}

fn proved<'py>(py: Python<'py>, name: &str, fields: &[(&str, Bound<'py, PyAny>)]) -> Result<Bound<'py, PyAny>, Fault> {
    Ok(instance(py, Module::ProvedTypes, name, fields)?)
}

fn too_large(py: Python<'_>, e: TooLarge) -> Result<Bound<'_, PyAny>, Fault> {
    EncodeError::from(e).py(py)
}

fn cause<'py>(py: Python<'py>, c: &ZkJlvmCause) -> Result<Bound<'py, PyAny>, Fault> {
    match c {
        ZkJlvmCause::ZkJlvmSigningCause(x) => proved(py, "SigningCause", &[("signing", wire(py, &x.signing))]),
        ZkJlvmCause::ZkJlvmSigmaCause(x) => proved(py, "SigmaCause", &[("sigma", wire(py, &x.sigma))]),
        ZkJlvmCause::ZkJlvmZkCause(x) => proved(py, "ZkCause", &[("zk", wire(py, &x.zk))]),
        ZkJlvmCause::ZkJlvmGroth16Cause(x) => proved(py, "Groth16Cause", &[("groth16", wire(py, &x.groth16))]),
        ZkJlvmCause::ZkJlvmVrfCause(x) => proved(py, "VrfCause", &[("vrf", wire(py, &x.vrf))]),
        ZkJlvmCause::ZkJlvmHashCause(x) => proved(py, "HashCause", &[("hash", wire(py, &x.hash))]),
        ZkJlvmCause::ZkJlvmMerkleCause(x) => proved(py, "MerkleCause", &[("merkle", wire(py, &x.merkle))]),
        ZkJlvmCause::ZkJlvmTrieCause(x) => proved(py, "TrieCause", &[("trie", wire(py, &x.trie))]),
        ZkJlvmCause::ZkJlvmPoseidonCause(x) => proved(py, "PoseidonCause", &[("poseidon", wire(py, &x.poseidon))]),
        ZkJlvmCause::ZkJlvmPoseidonMerkleCause(x) => {
            proved(py, "PoseidonMerkleCause", &[("poseidon_merkle", wire(py, &x.poseidon_merkle))])
        }
    }
}

fn failed<'py>(py: Python<'py>, e: &ZkJlvmError) -> Result<Bound<'py, PyAny>, Fault> {
    let op = e.op.as_ref().map_or_else(|| py_none(py), |s| wire(py, s));
    let c = e.cause.as_ref().map(|c| cause(py, c)).transpose()?.unwrap_or_else(|| py_none(py));
    proved(py, "Failed", &[("error", wire(py, &e.error)), ("op", op), ("cause", c)])
}

fn outcome<'py>(py: Python<'py>, o: &ZkJlvmOutcome) -> Result<Bound<'py, PyAny>, Fault> {
    match o {
        ZkJlvmOutcome::ZkJlvmResult(r) => proved(py, "Returned", &[("result", py_bytes(py, &r.result))]),
        ZkJlvmOutcome::ZkJlvmError(e) => failed(py, e),
    }
}

fn statement<'py>(py: Python<'py>, s: &ZkJlvmStatement) -> Result<Bound<'py, PyAny>, Fault> {
    proved(
        py,
        "Statement",
        &[
            ("language", py_u64(py, s.language)?),
            ("schedule", py_u64(py, s.schedule)?),
            ("program", py_bytes(py, &s.program)),
            ("input", py_bytes(py, &s.input)),
            ("bindings", py_bytes(py, &s.bindings)),
            ("gas_limit", py_u64(py, s.gas_limit)?),
            ("gas_used", py_u64(py, s.gas_used)?),
            ("outcome", outcome(py, &s.outcome)?),
        ],
    )
}

fn no_statement<'py>(py: Python<'py>, e: &NoStatement) -> Result<Bound<'py, PyAny>, Fault> {
    match e {
        NoStatement::Program(cause) => proved(py, "ProgramUnencodable", &[("cause", cause.py(py)?)]),
        NoStatement::Input(cause) => proved(py, "InputTooLarge", &[("cause", too_large(py, *cause)?)]),
        NoStatement::BindingName { name, cause } => {
            proved(py, "BindingNameUnencodable", &[("name", preview(py, name)?), ("cause", too_large(py, *cause)?)])
        }
        NoStatement::BindingValue { name, cause } => {
            proved(py, "BindingValueTooLarge", &[("name", preview(py, name)?), ("cause", too_large(py, *cause)?)])
        }
        NoStatement::Result(cause) => proved(py, "ResultTooLarge", &[("cause", too_large(py, *cause)?)]),
    }
}

fn undecodable<'py>(py: Python<'py>, e: &Undecodable) -> Result<Bound<'py, PyAny>, Fault> {
    match e {
        Undecodable::Cbor(cause) => proved(py, "NotCbor", &[("cause", cause.py(py)?)]),
        Undecodable::Statement(cause) => {
            proved(py, "NotStatement", &[("cause", DecodeRefusal::from(cause.clone()).py(py)?)])
        }
        Undecodable::Encode(ToCborError::Canonical(cause)) => proved(py, "NotEncodable", &[("cause", cause.py(py)?)]),
        Undecodable::Encode(ToCborError::TooLarge(cause)) => {
            proved(py, "NotEncodable", &[("cause", too_large(py, *cause)?)])
        }
        Undecodable::NotCanonical => proved(py, "NotCanonical", &[]),
        Undecodable::ErrorRecord(record) => proved(py, "NotAnErrorRecord", &[("record", failed(py, record)?)]),
    }
}

fn mismatch<'py>(py: Python<'py>, m: &Mismatch) -> Result<Bound<'py, PyAny>, Fault> {
    let ints = |name: &str, e: u64, c: u64| -> Result<Bound<'py, PyAny>, Fault> {
        proved(py, name, &[("expected", py_u64(py, e)?), ("committed", py_u64(py, c)?)])
    };
    let digests = |name: &str, e: &[u8; 32], c: &[u8; 32]| -> Result<Bound<'py, PyAny>, Fault> {
        proved(py, name, &[("expected", py_bytes(py, e)), ("committed", py_bytes(py, c))])
    };
    match m {
        Mismatch::Language { expected, committed } => ints("LanguageMismatch", *expected, *committed),
        Mismatch::Schedule { expected, committed } => ints("ScheduleMismatch", *expected, *committed),
        Mismatch::Program { expected, committed } => digests("ProgramMismatch", expected, committed),
        Mismatch::Input { expected, committed } => digests("InputMismatch", expected, committed),
        Mismatch::Bindings { expected, committed } => digests("BindingsMismatch", expected, committed),
        Mismatch::GasLimit { expected, committed } => ints("GasLimitMismatch", *expected, *committed),
        Mismatch::GasUsed { expected, committed } => ints("GasUsedMismatch", *expected, *committed),
        Mismatch::Outcome { expected, committed } => proved(
            py,
            "OutcomeMismatch",
            &[("expected", outcome(py, expected)?), ("committed", outcome(py, committed)?)],
        ),
    }
}

fn check_refusal<'py>(py: Python<'py>, e: &CheckRefusal) -> Result<Bound<'py, PyAny>, Fault> {
    match e {
        CheckRefusal::PublicValues(cause) => proved(py, "PublicValuesRefused", &[("cause", undecodable(py, cause)?)]),
        CheckRefusal::NoStatement(cause) => proved(py, "NoStatementRefused", &[("cause", no_statement(py, cause)?)]),
        CheckRefusal::Mismatch(m) => proved(py, "StatementMismatch", &[("mismatch", mismatch(py, m)?)]),
    }
}

fn refused(r: Result<Bound<'_, PyAny>, Fault>) -> Fail<'_> {
    match r {
        Ok(e) => Fail::Refused(e),
        Err(f) => Fail::Internal(f),
    }
}

/// Why the binding has no call for the guest before the Rust SDK reads one: what only a host argument can be.
enum Unread {
    /// The gas limit is not a 64-bit unsigned integer: its sign and its magnitude's bit length, never its digits.
    GasLimit { negative: bool, bits: u64 },
    /// The bindings name a binding twice: a dict holds two keys that are the same text apart only when a `str`
    /// subclass's own `__eq__` or `__hash__` tells them apart. The guest refuses a call that names a binding twice.
    DuplicateBinding(Preview),
}

fn unread<'py>(py: Python<'py>, u: &Unread) -> Result<Bound<'py, PyAny>, Fault> {
    match u {
        Unread::GasLimit { negative, bits } => {
            proved(py, "GasLimitOutOfRange", &[("negative", py_bool(py, *negative)), ("bits", py_u64(py, *bits)?)])
        }
        Unread::DuplicateBinding(name) => proved(py, "DuplicateBinding", &[("name", preview(py, name)?)]),
    }
}

/// The gas limit's type: `None` (the default) or an int, else a `TypeMismatch` (`integer`), in O(1).
fn gas_type<'py>(obj: Option<&Bound<'py, PyAny>>, place: At) -> Result<Option<Bound<'py, PyAny>>, Fail<'py>> {
    match obj.filter(|g| !g.is_none()) {
        None => Ok(None),
        Some(g) if !is_int(g) => Err(place.refused(HostType::Integer)),
        Some(g) => Ok(Some(g.clone())),
    }
}

/// A gas limit of its type ([`gas_type`]) read as the guest reads it: its sign and its magnitude's bit length from
/// `int`'s own methods (never a subclass's), and [`Unread::GasLimit`] outside 0 to 2**64 - 1.
fn gas_limit<'py>(g: Option<&Bound<'py, PyAny>>) -> Result<Result<u64, Unread>, Fail<'py>> {
    let Some(g) = g else { return Ok(Ok(GasLimit::DEFAULT.0.value())) };
    let int_type = g.py().get_type::<PyInt>();
    let negative: bool = int_type.getattr("__lt__")?.call1((g, 0))?.extract()?;
    let bits: u64 = int_type.getattr("bit_length")?.call1((g,))?.extract()?;
    if negative || bits > u64::from(u64::BITS) {
        return Ok(Err(Unread::GasLimit { negative, bits }));
    }
    Ok(Ok(g.extract::<u64>()?))
}

/// The bindings as the guest reads them, or the names that refuse them where their digest is computed.
enum Env {
    /// Every name is text: the bindings by name.
    Text(BTreeMap<String, Value>),
    /// A name is not text (it holds a surrogate code point, which no CBOR text encodes): the first such name in
    /// code-point order, previewed, and the refusal of the first text name before it in that order whose encoding
    /// passes the ceiling, if one does, which the bindings' digest reads first.
    NotText { first: Preview, before: Option<NoStatement> },
}

/// The bindings, in the dict's order. Every entry's type first, each in O(1) as the dict's iterator gives it and
/// nothing converted: a `str` name and a `Value` (else a `TypeMismatch`, `bindings`, and nothing past it taken). Then
/// the names, in order, each read once, up to the first found again ([`Unread::DuplicateBinding`]), with none past it
/// read, compared and never hashed. Only then is a name or a value copied.
fn env<'py>(bindings: Option<&Bound<'py, PyAny>>, place: At) -> Result<Result<Env, Unread>, Fail<'py>> {
    let held = bindings_held(bindings, place)?;
    let names = match distinct_names(held.iter().map(|(k, _)| k))? {
        Ok(names) => names,
        Err(name) => return Ok(Err(Unread::DuplicateBinding(name.preview()))),
    };
    Ok(Ok(match first_not_text(&names) {
        Some(first) => Env::NotText { first: first.preview(), before: unencodable_before(&names, first) },
        None => Env::Text(
            names
                .iter()
                .zip(&held)
                .filter_map(|(n, (_, v))| n.text().map(|t| (String::from(t), v.get().0.clone())))
                .collect(),
        ),
    }))
}

/// The refusal of the first text name before `first` in code-point order whose encoding passes the ceiling (known from
/// its length, so no name is copied to find it): the bindings' digest reads it before `first`.
fn unencodable_before(names: &[HostName<'_>], first: &HostName<'_>) -> Option<NoStatement> {
    first_refused_before(names, first, |t| cbor::encodable_text(t).map(drop))
}

/// The refusal of the first text name before `first`, in code-point order, that `encodable` refuses.
fn first_refused_before(
    names: &[HostName<'_>],
    first: &HostName<'_>,
    encodable: impl Fn(&str) -> Result<(), TooLarge>,
) -> Option<NoStatement> {
    names
        .iter()
        .filter(|n| *n < first)
        .filter_map(|n| n.text().and_then(|t| encodable(t).err().map(|cause| (n, t, cause))))
        .min_by(|a, b| a.0.cmp(b.0))
        .map(|(_, t, cause)| NoStatement::BindingName { name: Preview::of(t), cause })
}

/// The refusal of bindings holding a name that is not text, where the bindings' digest is computed: after the
/// program's and the input's digests, and after the text name before it ([`unencodable_before`]).
fn before_not_text(program: &Program, data: &Value, before: Option<NoStatement>) -> Result<(), NoStatement> {
    proved::program_digest(program)?;
    proved::input_digest(data)?;
    before.map_or(Ok(()), Err)
}

/// What `proved::check_statement` checks before it reads a binding, in its order: the public values decoded, then
/// `language`, `schedule`, `gasLimit`, `program` and `input` compared, the call's value first. Bindings holding a name
/// the Rust SDK's call cannot hold are refused after these, where the bindings' digest is computed.
fn check_before_bindings(
    program: &Program,
    data: &Value,
    gas_limit: u64,
    public_values: &[u8],
) -> Result<(), CheckRefusal> {
    fn same<T: PartialEq>(
        expected: T,
        committed: T,
        mismatch: impl FnOnce(T, T) -> Mismatch,
    ) -> Result<(), CheckRefusal> {
        if expected == committed {
            Ok(())
        } else {
            Err(CheckRefusal::Mismatch(Box::new(mismatch(expected, committed))))
        }
    }
    let committed = proved::decode_statement(public_values).map_err(CheckRefusal::PublicValues)?;
    same(u64::from(VERSION), committed.language, |expected, committed| Mismatch::Language { expected, committed })?;
    let schedule = u64::from(GasSchedule::LATEST.version);
    same(schedule, committed.schedule, |expected, committed| Mismatch::Schedule { expected, committed })?;
    same(gas_limit, committed.gas_limit, |expected, committed| Mismatch::GasLimit { expected, committed })?;
    let p = proved::program_digest(program).map_err(CheckRefusal::NoStatement)?;
    same(p, committed.program, |expected, committed| Mismatch::Program { expected, committed })?;
    let input = proved::input_digest(data).map_err(CheckRefusal::NoStatement)?;
    same(input, committed.input, |expected, committed| Mismatch::Input { expected, committed })
}

/// The refusal of a name that is not text: `BindingName`, with the canonical refusal of its unpaired surrogate.
fn not_text<'py>(py: Python<'py>, first: &Preview) -> Result<Bound<'py, PyAny>, Fault> {
    proved(
        py,
        "BindingNameUnencodable",
        &[("name", preview(py, first)?), ("cause", CanonicalError::UnpairedSurrogate.py(py)?)],
    )
}

#[pyfunction]
#[pyo3(signature = (program, data, bindings = None, gas_limit = None))]
fn jlvm_statement(
    program: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
    bindings: Option<&Bound<'_, PyAny>>,
    gas_limit: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let py = program.py();
    call(py, || -> Answer<'_> {
        // every argument's type, each in O(1) and in parameter order; then the gas limit's range; then the bindings
        // read; only then is anything copied
        let p = program_arg(program, at(0))?;
        let d = data.cast::<PyValue>().map_err(|_| at(1).refused(HostType::Value))?;
        bindings_type(bindings, at(2))?;
        let g = gas_type(gas_limit, at(3))?;
        let limit = self::gas_limit(g.as_ref())?.map_err(|u| refused(unread(py, &u)))?;
        let env = match env(bindings, at(2))?.map_err(|u| refused(unread(py, &u)))? {
            Env::Text(env) => env,
            Env::NotText { first, before } => {
                let data = d.get().0.clone();
                py.detach(|| before_not_text(p, &data, before)).map_err(|e| refused(no_statement(py, &e)))?;
                return Err(refused(not_text(py, &first)));
            }
        };
        let c = Call { program: p.clone(), data: d.get().0.clone(), env, gas_limit: limit };
        let jlvm = jlvm()?;
        let s = py.detach(|| proved::statement(jlvm, &c)).map_err(|e| refused(no_statement(py, &e)))?;
        Ok(statement(py, &s)?)
    })
}

#[pyfunction]
fn jlvm_decode_statement(public_values: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = public_values.py();
    call(py, || -> Answer<'_> {
        let b = bytes(public_values, at(0))?;
        let s = py.detach(|| proved::decode_statement(&b)).map_err(|e| refused(undecodable(py, &e)))?;
        Ok(statement(py, &s)?)
    })
}

#[pyfunction]
#[pyo3(signature = (program, data, public_values, bindings = None, gas_limit = None))]
fn jlvm_check_statement(
    program: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
    public_values: &Bound<'_, PyAny>,
    bindings: Option<&Bound<'_, PyAny>>,
    gas_limit: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let py = program.py();
    call(py, || -> Answer<'_> {
        // every argument's type, each in O(1) and in parameter order (the public values measured, never copied); then
        // the gas limit's range; then the bindings read; only then is anything copied
        let no_statement =
            |u: Unread| refused(unread(py, &u).and_then(|e| proved(py, "NoStatementRefused", &[("cause", e)])));
        let p = program_arg(program, at(0))?;
        let d = data.cast::<PyValue>().map_err(|_| at(1).refused(HostType::Value))?;
        bytes_len(public_values, at(2))?;
        bindings_type(bindings, at(3))?;
        let g = gas_type(gas_limit, at(4))?;
        let limit = self::gas_limit(g.as_ref())?.map_err(no_statement)?;
        let env = env(bindings, at(3))?.map_err(no_statement)?;
        let b = bytes(public_values, at(2))?;
        let env = match env {
            Env::Text(env) => env,
            Env::NotText { first, before } => {
                let data = d.get().0.clone();
                // the program's and the input's digests computed once, by the fields compared
                py.detach(|| {
                    check_before_bindings(p, &data, limit, &b)?;
                    before.map_or(Ok(()), |e| Err(CheckRefusal::NoStatement(e)))
                })
                .map_err(|e| refused(check_refusal(py, &e)))?;
                return Err(refused(
                    not_text(py, &first).and_then(|e| proved(py, "NoStatementRefused", &[("cause", e)])),
                ));
            }
        };
        let c = Call { program: p.clone(), data: d.get().0.clone(), env, gas_limit: limit };
        let jlvm = jlvm()?;
        let s = py.detach(|| proved::check_statement(jlvm, &c, &b)).map_err(|e| refused(check_refusal(py, &e)))?;
        Ok(statement(py, &s)?)
    })
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(jlvm_statement, m)?)?;
    m.add_function(wrap_pyfunction!(jlvm_decode_statement, m)?)?;
    m.add_function(wrap_pyfunction!(jlvm_check_statement, m)?)?;
    m.add("JLVM_INPUT_TAG", proved::INPUT_TAG)?;
    m.add("JLVM_BINDING_TAG", proved::BINDING_TAG)?;
    m.add("JLVM_BINDINGS_TAG", proved::BINDINGS_TAG)?;
    m.add("JLVM_RESULT_TAG", proved::RESULT_TAG)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::rc::Rc;

    use dilf4s_core::Preview;
    use dilf4s_core::cbor::TooLarge;
    use dilf4s_jlvm::proved::NoStatement;

    use super::first_refused_before;
    use crate::boundary::HostName;

    /// Of the text names before the first that is not text, the first in code-point order that is refused, whatever
    /// the dict's order: here every name of two bytes or more, under a ceiling of one byte.
    #[test]
    fn the_first_refused_name_before_the_first_that_is_not_text_is_the_first_in_code_point_order() {
        let ceiling = TooLarge { limit: 1 };
        let short = |t: &str| if t.len() < 2 { Ok(()) } else { Err(ceiling) };
        let surrogate = HostName::NotText(Rc::new(b"\xed\xa0\x80".to_vec()));
        let names = [
            HostName::Text("bb"),
            HostName::Text("\u{e000}x"),
            HostName::Text("ab"),
            HostName::Text("a"),
            surrogate.clone(),
        ];
        let refused = |t: &str| Some(NoStatement::BindingName { name: Preview::of(t), cause: ceiling });
        assert_eq!(first_refused_before(&names, &surrogate, short), refused("ab"), "the first in code-point order");
        let mut reversed = names.clone();
        reversed.reverse();
        assert_eq!(first_refused_before(&reversed, &surrogate, short), refused("ab"), "in any order");
        assert_eq!(first_refused_before(&names[3..], &surrogate, short), None, "none refused before it");
        assert_eq!(first_refused_before(&names, &surrogate, |_| Ok(())), None, "none refused");
    }
}
