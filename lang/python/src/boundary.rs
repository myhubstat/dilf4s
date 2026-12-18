//! The boundary between Python and the Rust SDK.
//!
//! Every public function takes its arguments as Python objects and reads each once, here, with Python's concrete
//! C API (never an attribute, method or protocol a caller's subclass could override, so no caller code runs): an
//! argument of the wrong type is a `TypeMismatch` refusal, never a Python exception. Mutable buffers (`bytearray`,
//! `memoryview`) are copied once, and `bytes` are borrowed, being immutable. What a call gives back is an `Ok` or
//! an `Err` of `dilf4s._result`, its refusal one of the package's frozen error dataclasses. The one exception is a
//! stream: `Replica.restore` also takes an iterator of chunks, whose `__next__` is the caller's code and runs
//! ([`items_lazily`]).
//!
//! A Python exception leaves a call only for what is no refusal: the package's own modules failing to import, the
//! interpreter failing (memory exhausted, an interrupt), or a caller's iterator raising, which is raised unchanged
//! (except `StopIteration` or a subclass, which the iterator protocol reads as the end of the items).

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::error::{HostType, SchemaReason};
use dilf4s_core::{BigInt, CanonicalError};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::PyUnicodeEncodeError;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyInt, PyIterator, PyList, PyMemoryView, PyString, PyTuple, PyType,
};

use crate::errors::Refusal;
use crate::value::PyValue;

/// Why a call gives no value: a refusal, or what stops it that is no refusal.
pub(crate) enum Fail<'py> {
    /// The refusal, as one of the package's error dataclasses.
    Refused(Bound<'py, PyAny>),
    /// `canonical.TypeMismatch` of this reason: an argument not of its type, built as a dataclass when the call
    /// answers, so a call whose family holds the reason otherwise (`encode`, `number`, `render`, ...) holds it so.
    Mismatch(SchemaReason),
    /// What is no refusal.
    Internal(Fault),
}

/// What stops a call that is no refusal: raised from the call, never given as an `Err`.
pub(crate) enum Fault {
    /// A Python exception (the interpreter's, a caller's iterator's, or a module of the package failing to import),
    /// raised as itself.
    Raised(PyErr),
    /// A version of one version key's type given to a versioned trie of the other: each trie reads its version
    /// arguments as its own key's, so none is.
    ForeignVersion,
    /// The JLVM's cryptographic backend failing to build (it decodes SP1's Groth16 verifying key, which is pinned, so
    /// it never does): its typed refusal, kept for the exception's cause.
    JlvmBackend(&'static dilf4s_jlvm::CryptoFailure),
}

impl From<PyErr> for Fault {
    fn from(e: PyErr) -> Self {
        Self::Raised(e)
    }
}

impl From<PyErr> for Fail<'_> {
    fn from(e: PyErr) -> Self {
        Self::Internal(Fault::Raised(e))
    }
}

impl From<Fault> for Fail<'_> {
    fn from(f: Fault) -> Self {
        Self::Internal(f)
    }
}

impl<'py> Fail<'py> {
    /// This failure, a `TypeMismatch` given as `family` holds one: the call's own family, whose kind holds the reason.
    pub(crate) fn mismatch_as<E: Refusal>(self, py: Python<'py>, family: impl FnOnce(SchemaReason) -> E) -> Self {
        match self {
            Self::Mismatch(reason) => family(reason).refuse(py),
            other => other,
        }
    }

    /// This failure, a `TypeMismatch` of a part of the argument at `place` given as one of that argument (`expected`):
    /// anything that is no `TypeMismatch` passes through, as itself.
    pub(crate) fn refused_as(self, place: At, expected: HostType) -> Self {
        match self {
            Self::Mismatch(_) => place.refused(expected),
            other => other,
        }
    }
}

impl Fault {
    /// The exception the call raises. A typed cause is kept as the exception's second argument, beside its message:
    /// the refusal object the boundary builds for it, never only its rendering.
    fn raised(self, py: Python<'_>) -> PyErr {
        let with_cause = |message: alloc::string::String, cause: Result<Bound<'_, PyAny>, Fault>| match cause {
            Ok(c) => pyo3::exceptions::PyRuntimeError::new_err((message, c.unbind())),
            Err(f) => f.raised(py),
        };
        match self {
            Self::Raised(e) => e,
            Self::ForeignVersion => {
                pyo3::exceptions::PyRuntimeError::new_err("a version of another version key reached a versioned trie")
            }
            Self::JlvmBackend(e) => {
                let message = alloc::format!("the JLVM backend failed to build: {e}");
                // each failure's typed form: the family's refusal, or the reason no family gave
                let cause = match e {
                    dilf4s_jlvm::CryptoFailure::Refused(c) => c.py(py),
                    dilf4s_jlvm::CryptoFailure::NoRecoveredKey => {
                        dilf4s_core::generated::jlvm_errors::JlvmCryptoReason::NoRecoveredKey.py(py)
                    }
                };
                with_cause(message, cause)
            }
        }
    }
}

/// A call's outcome before it is wrapped: the value, or why there is none.
pub(crate) type Answer<'py> = Result<Bound<'py, PyAny>, Fail<'py>>;

/// The package's Python modules the native module builds objects of, each imported once, the first time it is needed.
macro_rules! modules {
    ($($module:ident => $name:literal,)*) => {
        #[derive(Clone, Copy)]
        pub(crate) enum Module {
            $($module,)*
        }

        impl Module {
            const fn name(self) -> &'static str {
                match self {
                    $(Self::$module => $name,)*
                }
            }

            /// The module, once imported.
            fn cell(self) -> &'static PyOnceLock<Py<PyModule>> {
                match self {
                    $(Self::$module => {
                        static CELL: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
                        &CELL
                    })*
                }
            }
        }
    };
}

// the base's modules, then proofs' and store's (L3), then crypto's (L2b), then the codec families' (L1), then the
// signing families' (L2a), then the JLVM's reasons (L4), then its warning (L5a), then the proved-call statement types,
// then the sigma prover's: no module is numbered, so an appended one needs nothing else
modules! {
    Result => "dilf4s._result",
    Preview => "dilf4s._preview",
    JlvmTypes => "dilf4s._jlvm_types",
    Canonical => "dilf4s.errors.canonical",
    NumberBound => "dilf4s.errors.number_bound",
    UnsupportedItem => "dilf4s.errors.unsupported_item",
    StateKey => "dilf4s.errors.state_key",
    Hash => "dilf4s.errors.hash",
    Crypto => "dilf4s.errors.crypto",
    Key => "dilf4s.errors.key",
    Vrf => "dilf4s.errors.vrf",
    Kes => "dilf4s.errors.kes",
    Sigma => "dilf4s.errors.sigma",
    Zk => "dilf4s.errors.zk",
    Groth16 => "dilf4s.errors.groth16",
    Merkle => "dilf4s.errors.merkle",
    Trie => "dilf4s.errors.trie",
    Poseidon => "dilf4s.errors.poseidon",
    PoseidonMerkle => "dilf4s.errors.poseidon_merkle",
    VersionedTrie => "dilf4s.errors.versioned_trie",
    Store => "dilf4s.errors.store",
    Jlvm => "dilf4s.errors.jlvm",
    JlvmCryptoCause => "dilf4s.errors.jlvm_crypto_cause",
    ProofTypes => "dilf4s._proof_types",
    MerkleProofReason => "dilf4s.errors.merkle_proof_reason",
    MerkleEncodingReason => "dilf4s.errors.merkle_encoding_reason",
    MerkleDigestSubject => "dilf4s.errors.merkle_digest_subject",
    TrieKeyReason => "dilf4s.errors.trie_key_reason",
    TrieKeyMode => "dilf4s.errors.trie_key_mode",
    TrieProofReason => "dilf4s.errors.trie_proof_reason",
    TrieEncodingReason => "dilf4s.errors.trie_encoding_reason",
    TrieDigestSubject => "dilf4s.errors.trie_digest_subject",
    PoseidonEncodingReason => "dilf4s.errors.poseidon_encoding_reason",
    PoseidonElementSubject => "dilf4s.errors.poseidon_element_subject",
    TrustedRoot => "dilf4s.errors.trusted_root",
    VersionRefusal => "dilf4s.errors.version_refusal",
    VtProofQuery => "dilf4s.errors.vt_proof_query",
    VtMalformedReason => "dilf4s.errors.vt_malformed_reason",
    VtSnapshotRefusal => "dilf4s.errors.vt_snapshot_refusal",
    VtLimitSubject => "dilf4s.errors.vt_limit_subject",
    StoreEncodingReason => "dilf4s.errors.store_encoding_reason",
    StoreCorruptionReason => "dilf4s.errors.store_corruption_reason",
    StoreConfigReason => "dilf4s.errors.store_config_reason",
    DecodeRefusal => "dilf4s.errors.decode_refusal",
    DecodeReason => "dilf4s.errors.decode_reason",
    PathSegment => "dilf4s.errors.path_segment",
    IntegerBound => "dilf4s.errors.integer_bound",
    KesMalformedReason => "dilf4s.errors.kes_malformed_reason",
    KesInconsistency => "dilf4s.errors.kes_inconsistency",
    SigmaPropositionReason => "dilf4s.errors.sigma_proposition_reason",
    GroupDecodeReason => "dilf4s.errors.group_decode_reason",
    ZkMalformedReason => "dilf4s.errors.zk_malformed_reason",
    ZkPointReason => "dilf4s.errors.zk_point_reason",
    Groth16MalformedReason => "dilf4s.errors.groth16_malformed_reason",
    Groth16InvalidReason => "dilf4s.errors.groth16_invalid_reason",
    SchemaReason => "dilf4s.errors.schema_reason",
    JsonDecoderReason => "dilf4s.errors.json_decoder_reason",
    JsonDecoderPath => "dilf4s.errors.json_decoder_path",
    Encode => "dilf4s.errors.encode",
    Render => "dilf4s.errors.render",
    Number => "dilf4s.errors.number",
    Build => "dilf4s.errors.build",
    CryptoSubject => "dilf4s.errors.crypto_subject",
    CryptoEncodingReason => "dilf4s.errors.crypto_encoding_reason",
    CryptoKeyReason => "dilf4s.errors.crypto_key_reason",
    Ecrecover => "dilf4s.errors.ecrecover",
    EcrecoverKeyFault => "dilf4s.errors.ecrecover_key_fault",
    MnemonicReason => "dilf4s.errors.mnemonic_reason",
    WordListReason => "dilf4s.errors.word_list_reason",
    DerivationReason => "dilf4s.errors.derivation_reason",
    JlvmMalformedReason => "dilf4s.errors.jlvm_malformed_reason",
    JlvmPathRefusal => "dilf4s.errors.jlvm_path_refusal",
    JlvmCallName => "dilf4s.errors.jlvm_call_name",
    JlvmArgumentCount => "dilf4s.errors.jlvm_argument_count",
    JlvmTypeReason => "dilf4s.errors.jlvm_type_reason",
    JlvmRole => "dilf4s.errors.jlvm_role",
    JlvmArithmeticReason => "dilf4s.errors.jlvm_arithmetic_reason",
    JlvmDomainReason => "dilf4s.errors.jlvm_domain_reason",
    JlvmCryptoReason => "dilf4s.errors.jlvm_crypto_reason",
    JlvmConstruct => "dilf4s.errors.jlvm_construct",
    JlvmLimitReason => "dilf4s.errors.jlvm_limit_reason",
    JlvmWarning => "dilf4s.errors.jlvm_warning",
    ProvedTypes => "dilf4s._proved_types",
    SigmaProver => "dilf4s.errors.sigma_prover",
}

static OK: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static ERR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static INT: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

/// One of the package's modules, imported once.
fn module(py: Python<'_>, m: Module) -> PyResult<&Bound<'_, PyModule>> {
    m.cell().get_or_try_init(py, || py.import(m.name()).map(Bound::unbind)).map(|m| m.bind(py))
}

/// The class `name` of module `m`.
pub(crate) fn class<'py>(py: Python<'py>, m: Module, name: &str) -> PyResult<Bound<'py, PyAny>> {
    module(py, m)?.getattr(name)
}

/// An instance of the class `name` of module `m`, built from keyword arguments.
pub(crate) fn instance<'py>(
    py: Python<'py>,
    m: Module,
    name: &str,
    fields: &[(&str, Bound<'py, PyAny>)],
) -> PyResult<Bound<'py, PyAny>> {
    let kwargs = PyDict::new(py);
    for (k, v) in fields {
        kwargs.set_item(*k, v)?;
    }
    class(py, m, name)?.call((), Some(&kwargs))
}

/// An instance of the class at `index` of family module `m`'s `CLASSES` (its kinds' classes, in the schema's order of
/// the family's kinds, which a generated kind enum's `index()` follows), built from keyword arguments.
pub(crate) fn of_kind<'py>(
    py: Python<'py>,
    m: Module,
    index: usize,
    fields: &[(&str, Bound<'py, PyAny>)],
) -> PyResult<Bound<'py, PyAny>> {
    let kwargs = PyDict::new(py);
    for (k, v) in fields {
        kwargs.set_item(*k, v)?;
    }
    module(py, m)?.getattr(pyo3::intern!(py, "CLASSES"))?.get_item(index)?.call((), Some(&kwargs))
}

/// `Ok(value)` or `Err(refusal)`; what is no refusal is raised.
pub(crate) fn respond(py: Python<'_>, answer: Answer<'_>) -> PyResult<Py<PyAny>> {
    let refusal = match answer {
        Ok(v) => return Ok(OK.import(py, Module::Result.name(), "Ok")?.call1((v,))?.unbind()),
        Err(Fail::Refused(e)) => e,
        Err(Fail::Mismatch(reason)) => CanonicalError::TypeMismatch { reason }.py(py).map_err(|f| f.raised(py))?,
        Err(Fail::Internal(f)) => return Err(f.raised(py)),
    };
    Ok(ERR.import(py, Module::Result.name(), "Err")?.call1((refusal,))?.unbind())
}

/// Runs a call's body and wraps what it gives.
pub(crate) fn call<'py>(py: Python<'py>, body: impl FnOnce() -> Answer<'py>) -> PyResult<Py<PyAny>> {
    respond(py, body())
}

/// Where an argument stands in its call: its position in the Python signature, from 0 (a method's `self` is not
/// counted), and the element refused, when the argument is a list or tuple of the right type and one element is not.
#[derive(Clone, Copy)]
pub(crate) struct At {
    position: u64,
    element: Option<u64>,
}

/// The argument at `position`.
pub(crate) const fn at(position: u64) -> At {
    At { position, element: None }
}

impl At {
    /// The element `index` of this list or tuple argument.
    pub(crate) fn element(self, index: usize) -> Self {
        Self { element: Some(u64::try_from(index).unwrap_or(u64::MAX)), ..self }
    }

    /// `TypeMismatch`: the argument (or its element) is not `expected`.
    pub(crate) const fn refused<'py>(self, expected: HostType) -> Fail<'py> {
        Fail::Mismatch(SchemaReason::ArgumentType { expected, position: self.position, element: self.element })
    }
}

/// `TypeMismatch`: a method called on an object of its class that is not `expected` (a key of another scheme).
pub(crate) const fn receiver<'py>(expected: HostType) -> Fail<'py> {
    Fail::Mismatch(SchemaReason::ReceiverType { expected })
}

// ------------------------------------------------------------------------------------------------ arguments

/// Bytes: `bytes` borrowed (they are immutable), `bytearray` and `memoryview` copied once (they are not). A
/// `memoryview` gives its `tobytes()`: its memory's bytes in C order, whatever its format or strides; a released one is
/// a `TypeMismatch`. Nothing else is bytes, so a `str` or an `int` is a `TypeMismatch` (`bytes`, at `at`).
pub(crate) fn bytes<'a, 'py>(obj: &'a Bound<'py, PyAny>, at: At) -> Result<Cow<'a, [u8]>, Fail<'py>> {
    let py = obj.py();
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(Cow::Borrowed(b.as_bytes()));
    }
    if let Ok(b) = obj.cast::<PyByteArray>() {
        return Ok(Cow::Owned(b.to_vec()));
    }
    if obj.is_instance_of::<PyMemoryView>() {
        // the type's own method, so nothing a caller defines runs; a released view raises ValueError
        let copied = py.get_type::<PyMemoryView>().getattr("tobytes")?.call1((obj,));
        return match copied {
            Ok(b) => Ok(Cow::Owned(b.cast::<PyBytes>().map_err(PyErr::from)?.as_bytes().to_vec())),
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => Err(at.refused(HostType::Bytes)),
            Err(e) => Err(e.into()),
        };
    }
    Err(at.refused(HostType::Bytes))
}

/// The length of a bytes argument, measured without copying it: a `bytearray`'s or a `memoryview`'s own size (a
/// `memoryview` cannot be subclassed, so reading its `nbytes` runs nothing a caller defines). Refused as [`bytes`]
/// refuses: anything else, or a released `memoryview`, is a `TypeMismatch`.
pub(crate) fn bytes_len<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<usize, Fail<'py>> {
    let py = obj.py();
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(b.as_bytes().len());
    }
    if let Ok(b) = obj.cast::<PyByteArray>() {
        return Ok(b.len());
    }
    if obj.is_instance_of::<PyMemoryView>() {
        return match obj.getattr("nbytes").and_then(|n| n.extract::<usize>()) {
            Ok(n) => Ok(n),
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => Err(at.refused(HostType::Bytes)),
            Err(e) => Err(e.into()),
        };
    }
    Err(at.refused(HostType::Bytes))
}

/// Where a byte argument read through [`Reads`] lives: the caller's `bytes` (immutable, so borrowed), or the call's one
/// copy of a mutable buffer.
pub(crate) enum Held<'a> {
    /// A `bytes` object's own bytes.
    Borrowed(&'a [u8]),
    /// The index of a `bytearray`'s or `memoryview`'s copy.
    Copied(usize),
}

/// A call's byte arguments from a collection: `bytes` borrowed, and each `bytearray` or `memoryview` copied once,
/// however many times the collection names it (by its identity, which holds while the collection holds it). A
/// collection of many references to one buffer then costs that buffer once, never its size times the count.
#[derive(Default)]
pub(crate) struct Reads {
    copies: Vec<Vec<u8>>,
    by_object: BTreeMap<usize, usize>,
}

impl Reads {
    /// Reads `obj` as [`bytes`] does, refusing what it refuses.
    pub(crate) fn read<'a, 'py>(&mut self, obj: &'a Bound<'py, PyAny>, at: At) -> Result<Held<'a>, Fail<'py>> {
        if let Ok(b) = obj.cast::<PyBytes>() {
            return Ok(Held::Borrowed(b.as_bytes()));
        }
        let key = obj.as_ptr().addr();
        if let Some(&copied) = self.by_object.get(&key) {
            return Ok(Held::Copied(copied));
        }
        self.copies.push(bytes(obj, at)?.into_owned());
        let copied = self.copies.len().saturating_sub(1);
        self.by_object.insert(key, copied);
        Ok(Held::Copied(copied))
    }

    /// An optional argument (absent or `None` is `None`), read as [`Reads::read`] reads it.
    pub(crate) fn optional<'a, 'py>(
        &mut self,
        obj: Option<&'a Bound<'py, PyAny>>,
        at: At,
    ) -> Result<Option<Held<'a>>, Fail<'py>> {
        obj.filter(|o| !o.is_none()).map(|o| self.read(o, at)).transpose()
    }

    /// The bytes `held` names.
    pub(crate) fn get<'s>(&'s self, held: &Held<'s>) -> &'s [u8] {
        match held {
            Held::Borrowed(b) => b,
            Held::Copied(at) => self.copies.get(*at).map_or(&[], Vec::as_slice),
        }
    }
}

/// Text that is a value's (`Value.text`, a map key, JSON text): `None` when it holds a surrogate code point, which no
/// Rust text can, and which the caller refuses as its own family does (`UnpairedSurrogate`, for core). Anything but a
/// `str` is a `TypeMismatch` (`expected`, at `at`).
pub(crate) fn text<'a, 'py>(
    obj: &'a Bound<'py, PyAny>,
    expected: HostType,
    at: At,
) -> Result<Option<&'a str>, Fail<'py>> {
    let py = obj.py();
    let s = obj.cast::<PyString>().map_err(|_| at.refused(expected))?;
    match s.to_str() {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.is_instance_of::<PyUnicodeEncodeError>(py) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether an argument is a `str` (else a `TypeMismatch`, `expected`, at `at`), unread: a call checks a text's type
/// with its other arguments' and reads it ([`text`], [`name`]) once every type is checked, so a later argument of
/// another type is refused before the text is converted.
pub(crate) fn text_kind<'py>(obj: &Bound<'py, PyAny>, expected: HostType, at: At) -> Result<(), Fail<'py>> {
    if obj.is_instance_of::<PyString>() { Ok(()) } else { Err(at.refused(expected)) }
}

/// A name, tag, key or path: its text with each surrogate code point replaced by U+FFFD. Every grammar these are read
/// against refuses U+FFFD, so the refusal (and its preview: the replacement is 3 UTF-8 bytes, as Rust's preview counts
/// an unpaired surrogate) is the one the text itself would get. Anything but a `str` is a `TypeMismatch` (`expected`:
/// what the call reads the name as, at `at`).
pub(crate) fn name<'a, 'py>(obj: &'a Bound<'py, PyAny>, expected: HostType, at: At) -> Result<Cow<'a, str>, Fail<'py>> {
    let py = obj.py();
    let s = obj.cast::<PyString>().map_err(|_| at.refused(expected))?;
    match s.to_str() {
        Ok(t) => Ok(Cow::Borrowed(t)),
        Err(e) if e.is_instance_of::<PyUnicodeEncodeError>(py) => {
            Ok(Cow::Owned(from_wtf8(&surrogates_passed(s)?, |out, _| {
                out.push(char::REPLACEMENT_CHARACTER);
            })))
        }
        Err(e) => Err(e.into()),
    }
}

/// A `str`'s generalised UTF-8: each surrogate code point as its 3-byte form (ED A0..BF xx), by the type's own method.
fn surrogates_passed(s: &Bound<'_, PyString>) -> PyResult<Vec<u8>> {
    let py = s.py();
    let encoded = py.get_type::<PyString>().getattr("encode")?.call1((s, "utf-8", "surrogatepass"))?;
    Ok(encoded.cast::<PyBytes>().map_err(PyErr::from)?.as_bytes().to_vec())
}

/// A host binding's name as the caller's `str` gives it (jlvm.md section 4.1): its text, or, when it holds a surrogate
/// code point, which no text holds, its code points in generalized UTF-8 (each surrogate in its 3-byte form, as
/// `surrogatepass` writes it). Either form's byte order is code-point order, a surrogate its own code point, as every
/// SDK orders names, and names are equal and ordered by it. A name that is not text holds the bytes `surrogatepass`
/// gave, shared, never copied, by every clone.
#[derive(Clone)]
pub(crate) enum HostName<'a> {
    Text(&'a str),
    NotText(Rc<Vec<u8>>),
}

impl PartialEq for HostName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.code_points() == other.code_points()
    }
}

impl Eq for HostName<'_> {}

impl PartialOrd for HostName<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HostName<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.code_points().cmp(other.code_points())
    }
}

impl HostName<'_> {
    /// The name's code points, encoded.
    pub(crate) fn code_points(&self) -> &[u8] {
        match self {
            Self::Text(t) => t.as_bytes(),
            Self::NotText(b) => b,
        }
    }

    /// The name previewed: each surrogate as U+FFFD, three UTF-8 bytes, as every SDK previews an unpaired surrogate.
    pub(crate) fn preview(&self) -> dilf4s_core::Preview {
        match self {
            Self::Text(t) => dilf4s_core::Preview::of(t),
            Self::NotText(b) => dilf4s_core::Preview::of(&from_wtf8(b, |out, _| out.push(char::REPLACEMENT_CHARACTER))),
        }
    }

    /// The name's text, if it is text.
    pub(crate) const fn text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            Self::NotText(_) => None,
        }
    }
}

/// The name a `str` gives, read once with the concrete API.
pub(crate) fn host_name<'a>(s: &'a Bound<'_, PyString>) -> PyResult<HostName<'a>> {
    let py = s.py();
    match s.to_str() {
        Ok(t) => Ok(HostName::Text(t)),
        Err(e) if e.is_instance_of::<PyUnicodeEncodeError>(py) => Ok(HostName::NotText(Rc::new(surrogates_passed(s)?))),
        Err(e) => Err(e),
    }
}

/// The names `strs` give, each read once ([`host_name`]), in order, up to the first found again: the same code points as
/// an earlier one (`Err`, that name), with none past it read. Names are compared, never hashed; a dict holds two keys
/// of the same text apart only when a `str` subclass's `__eq__` or `__hash__` tells them apart.
pub(crate) fn distinct_names<'a, 'py: 'a>(
    strs: impl IntoIterator<Item = &'a Bound<'py, PyString>>,
) -> PyResult<Result<Vec<HostName<'a>>, HostName<'a>>> {
    let mut seen = alloc::collections::BTreeSet::new();
    let mut names = Vec::new();
    for s in strs {
        let name = host_name(s)?;
        if !seen.insert(name.clone()) {
            return Ok(Err(name));
        }
        names.push(name);
    }
    Ok(Ok(names))
}

/// The first of `names`, in code-point order, that is not text.
pub(crate) fn first_not_text<'n, 'a>(names: &'n [HostName<'a>]) -> Option<&'n HostName<'a>> {
    names.iter().filter(|n| n.text().is_none()).min()
}

/// JSON text, each surrogate code point (which no Rust text holds) transcribed so the parser refuses it where it
/// stands, as the TypeScript parser refuses a lone surrogate: inside a string, where it is a character of the string,
/// as its `\uXXXX` escape (`UnpairedSurrogate`); anywhere else (outside a string, or just after a backslash, where it
/// would end an escape) as U+FFFD, which no JSON syntax accepts there either (a syntax error, or `invalidEscape`), at
/// the same UTF-8 offset (both are 3 bytes). The lexical state is tracked across the text, so an escape the input
/// begins is never completed by the transcription. Anything but a `str` is a `TypeMismatch` (`text`, at `at`).
pub(crate) fn json_text<'a, 'py>(obj: &'a Bound<'py, PyAny>, at: At) -> Result<Cow<'a, str>, Fail<'py>> {
    json_text_given(obj, at).map(|(text, _)| text)
}

/// [`json_text`], with the length of the text as given: its UTF-8, each surrogate code point counted as the 3 bytes of
/// its generalized UTF-8 form (what a JLVM evaluation charges for it, jlvm.md section 7).
pub(crate) fn json_text_given<'a, 'py>(obj: &'a Bound<'py, PyAny>, at: At) -> Result<(Cow<'a, str>, u64), Fail<'py>> {
    let py = obj.py();
    let s = obj.cast::<PyString>().map_err(|_| at.refused(HostType::Text))?;
    match s.to_str() {
        Ok(t) => Ok((Cow::Borrowed(t), u64::try_from(t.len()).unwrap_or(u64::MAX))),
        Err(e) if e.is_instance_of::<PyUnicodeEncodeError>(py) => {
            let mut lexer = JsonLexer::default();
            let wtf8 = surrogates_passed(s)?;
            let given = u64::try_from(wtf8.len()).unwrap_or(u64::MAX);
            let text = from_wtf8(&wtf8, |out, code| {
                lexer.advance(out.as_bytes().get(lexer.seen..).unwrap_or_default());
                if lexer.in_string && !lexer.escaped {
                    out.push_str("\\u");
                    out.extend([12u32, 8, 4, 0].map(|at| char::from_digit((code >> at) & 0xf, 16).unwrap_or('0')));
                } else {
                    out.push(char::REPLACEMENT_CHARACTER);
                    lexer.escaped = false;
                }
                lexer.seen = out.len();
            });
            Ok((Cow::Owned(text), given))
        }
        Err(e) => Err(e.into()),
    }
}

/// Where JSON text stands, as far as strings and escapes go: inside a string or not, and just after a backslash in one.
#[derive(Default)]
struct JsonLexer {
    in_string: bool,
    escaped: bool,
    /// How much of the text it has read.
    seen: usize,
}

impl JsonLexer {
    /// Reads `text`, the next part of the text. The structural bytes are ASCII, and no byte of a multi-byte character
    /// is one, so the bytes are read one by one.
    fn advance(&mut self, text: &[u8]) {
        for b in text {
            match (self.in_string, self.escaped, *b) {
                (true, true, _) => self.escaped = false,
                (true, false, b'\\') => self.escaped = true,
                (_, false, b'"') => self.in_string = !self.in_string,
                _ => {}
            }
        }
    }
}

/// Generalised UTF-8 as text, each surrogate's 3-byte form written by `surrogate` (given the text so far and the code
/// unit), any other ill-formed byte as U+FFFD (a `str` has none).
fn from_wtf8(wtf8: &[u8], mut surrogate: impl FnMut(&mut String, u32)) -> String {
    let mut out = String::with_capacity(wtf8.len().saturating_add(16));
    let mut rest = wtf8;
    loop {
        match core::str::from_utf8(rest) {
            Ok(tail) => {
                out.push_str(tail);
                return out;
            }
            Err(e) => {
                let (good, bad) = rest.split_at_checked(e.valid_up_to()).unwrap_or((rest, &[]));
                out.push_str(core::str::from_utf8(good).unwrap_or_default());
                // a surrogate's 3-byte form (ED A0..BF 80..BF), which UTF-8 refuses at its second byte
                let (unit, after) = match bad {
                    [0xed, b1 @ 0xa0..=0xbf, b2 @ 0x80..=0xbf, after @ ..] => {
                        surrogate(&mut out, 0xd000u32 | (u32::from(*b1 & 0x3f) << 6) | u32::from(*b2 & 0x3f));
                        (&[][..], after)
                    }
                    _ => bad.split_at_checked(e.error_len().unwrap_or(bad.len()).max(1)).unwrap_or((bad, &[])),
                };
                if !unit.is_empty() {
                    out.push(char::REPLACEMENT_CHARACTER);
                }
                rest = after;
            }
        }
    }
}

/// An `int` that is not a `bool` (whose subclass of `int` would read `True` as 1).
fn int<'a, 'py>(obj: &'a Bound<'py, PyAny>) -> Option<&'a Bound<'py, PyInt>> {
    if obj.is_instance_of::<PyBool>() { None } else { obj.cast::<PyInt>().ok() }
}

/// Whether `obj` is an `int` that is not a `bool`: the boundary's type check, without reading the number.
pub(crate) fn is_int(obj: &Bound<'_, PyAny>) -> bool {
    int(obj).is_some()
}

/// A gas limit: an int (else a `TypeMismatch`), and `Err` with the `Limit` reason of one outside 0 to 2**53 - 1
/// (jlvm.md section 7): `NegativeGas`, or `GasRange` naming the limit by its bit length.
pub(crate) fn gas_limit_arg<'py>(
    obj: &Bound<'py, PyAny>,
    at: At,
) -> Result<Result<u64, dilf4s_jlvm::LimitReason>, Fail<'py>> {
    let py = obj.py();
    let n = int(obj).ok_or_else(|| at.refused(HostType::Integer))?;
    let max = dilf4s_jlvm::GasLimit::MAX.0.value();
    if let Ok(v) = n.extract::<u64>() {
        // named here, by the limit's own bit length: past 2**63 - 1 the evaluator's gas saturates
        let bits = u64::from(u64::BITS.saturating_sub(v.leading_zeros()));
        return Ok(if v > max { Err(dilf4s_jlvm::LimitReason::GasRange { bits, max }) } else { Ok(v) });
    }
    // the sign and the width from int's own methods, never a subclass's overrides
    let int_type = INT.get_or_try_init(py, || Ok::<_, PyErr>(py.get_type::<PyInt>().into_any().unbind()))?.bind(py);
    let negative: bool = int_type.getattr("__lt__")?.call1((n, 0))?.extract()?;
    if negative {
        return Ok(Err(dilf4s_jlvm::LimitReason::NegativeGas));
    }
    let bits: u64 = int_type.getattr("bit_length")?.call1((n,))?.extract()?;
    Ok(Err(dilf4s_jlvm::LimitReason::GasRange { bits, max }))
}

/// A byte limit: any int (else a `TypeMismatch`, `integer`), applied as every SDK applies a limit (conformance.md
/// section 4): a negative one is 0, and one past `usize` is past every encoding, so the ceiling.
pub(crate) fn byte_limit_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<usize, Fail<'py>> {
    let py = obj.py();
    let n = int(obj).ok_or_else(|| at.refused(HostType::Integer))?;
    if let Ok(v) = n.extract::<usize>() {
        return Ok(v);
    }
    // the sign from int's own method, never a subclass's override
    let int_type = INT.get_or_try_init(py, || Ok::<_, PyErr>(py.get_type::<PyInt>().into_any().unbind()))?.bind(py);
    let negative: bool = int_type.getattr("__lt__")?.call1((n, 0))?.extract()?;
    Ok(if negative { 0 } else { usize::MAX })
}

/// An int from 0 to 2**64 - 1, else a `TypeMismatch` (`uint64`).
pub(crate) fn u64_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<u64, Fail<'py>> {
    int(obj).and_then(|n| n.extract::<u64>().ok()).ok_or_else(|| at.refused(HostType::Uint64))
}

/// An int from -2**63 to 2**63 - 1, else a `TypeMismatch` (`int64`): for an argument the callee refuses by its value,
/// as the reference's `Long` is (a KES period).
pub(crate) fn i64_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<i64, Fail<'py>> {
    int(obj).and_then(|n| n.extract::<i64>().ok()).ok_or_else(|| at.refused(HostType::Int64))
}

/// An int from 0 to 2**32 - 1, else a `TypeMismatch` (`uint32`).
pub(crate) fn u32_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<u32, Fail<'py>> {
    int(obj).and_then(|n| n.extract::<u32>().ok()).ok_or_else(|| at.refused(HostType::Uint32))
}

/// An int from 0 to 2**64 - 1, as a `usize` (64 bits on every supported target), else a `TypeMismatch` (`uint64`).
pub(crate) fn usize_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<usize, Fail<'py>> {
    int(obj).and_then(|n| n.extract::<usize>().ok()).ok_or_else(|| at.refused(HostType::Uint64))
}

/// An int saturated to 64 bits (`i64::MIN` or `i64::MAX` beyond them), else a `TypeMismatch` (`integer`): for an
/// argument whose range the callee refuses with the value it was given, such as a Poseidon Merkle verifier's depth.
pub(crate) fn i64_saturating_arg<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<i64, Fail<'py>> {
    let py = obj.py();
    let n = int(obj).ok_or_else(|| at.refused(HostType::Integer))?;
    if let Ok(small) = n.extract::<i64>() {
        return Ok(small);
    }
    // the sign by int's own comparison, never a subclass's, and its failure kept as the cause
    let int_type = INT.get_or_try_init(py, || Ok::<_, PyErr>(py.get_type::<PyInt>().into_any().unbind()))?.bind(py);
    let negative: bool = int_type.getattr("__lt__")?.call1((n, 0))?.extract()?;
    Ok(if negative { i64::MIN } else { i64::MAX })
}

/// An integer of any width that is not wider than `max_bits` in Python's `bit_length` (a bound on its allocation:
/// Java's `bitLength`, which the data model bounds, is never greater), or `Ok(None)` when it is wider; anything but an
/// `int` is a `TypeMismatch` (`integer`). Read with `int`'s own `bit_length` and `to_bytes`, never through decimal text
/// (superlinear, and capped by Python).
pub(crate) fn bigint<'py>(obj: &Bound<'py, PyAny>, at: At, max_bits: u64) -> Result<Option<BigInt>, Fail<'py>> {
    let py = obj.py();
    let n = int(obj).ok_or_else(|| at.refused(HostType::Integer))?;
    if let Ok(small) = n.extract::<i64>() {
        return Ok(Some(BigInt::from(small)));
    }
    let int_type = INT.get_or_try_init(py, || Ok::<_, PyErr>(py.get_type::<PyInt>().into_any().unbind()))?.bind(py);
    let bits: u64 = int_type.getattr("bit_length")?.call1((n,))?.extract()?;
    if bits > max_bits {
        return Ok(None);
    }
    // the sign takes one more bit
    let length = bits.saturating_add(8) / 8;
    let kwargs = PyDict::new(py);
    kwargs.set_item("signed", true)?;
    let le = int_type.getattr("to_bytes")?.call((n, length, "little"), Some(&kwargs))?;
    Ok(Some(BigInt::from_signed_bytes_le(le.cast::<PyBytes>().map_err(PyErr::from)?.as_bytes())))
}

/// A canonical value: a `dilf4s.Value`, never converted from anything else (else a `TypeMismatch`, `value`).
pub(crate) fn value<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<dilf4s_core::Value, Fail<'py>> {
    obj.cast::<PyValue>().map(|v| v.get().0.clone()).map_err(|_| at.refused(HostType::Value))
}

/// How many items a sequence argument holds, none of them read. A sequence argument is a `list` or a `tuple` (or a
/// subclass of one), read with the concrete API, so no caller code runs reading it and its count is exact before any
/// item is read. Anything else is a `TypeMismatch` (`array`), another sequence (a `range`, a `UserList`) included, as
/// the TypeScript SDK takes arrays only: such a sequence's length and items are its own code's, which could raise, lie
/// or expand a small argument into a large one, so a caller holding one passes `list(it)`, running that code itself.
pub(crate) fn count<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<usize, Fail<'py>> {
    if let Ok(t) = obj.cast::<PyTuple>() {
        return Ok(t.len());
    }
    obj.cast::<PyList>().map(PyListMethods::len).map_err(|_| at.refused(HostType::Array))
}

/// The items of a sequence argument, read once, refused as [`count`] refuses.
pub(crate) fn items<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<Vec<Bound<'py, PyAny>>, Fail<'py>> {
    if let Ok(t) = obj.cast::<PyTuple>() {
        return Ok(t.iter().collect());
    }
    obj.cast::<PyList>().map(|l| l.iter().collect()).map_err(|_| at.refused(HostType::Array))
}

/// The items of a sequence argument, each taken as it is reached and none collected, refused as [`count`] refuses: a
/// caller that checks each as it takes it stops at the first it refuses, taking none past it. Reading a list or tuple
/// runs no caller code, so the items are the ones [`count`] counted.
pub(crate) fn each_item<'py>(
    obj: &Bound<'py, PyAny>,
    at: At,
) -> Result<Box<dyn Iterator<Item = Bound<'py, PyAny>> + 'py>, Fail<'py>> {
    if let Ok(t) = obj.cast::<PyTuple>() {
        return Ok(Box::new(t.clone().into_iter()));
    }
    let list = obj.cast::<PyList>().map_err(|_| at.refused(HostType::Array))?;
    Ok(Box::new(list.clone().into_iter()))
}

/// A stream argument's items, each taken when it is wanted, or what taking it raised.
pub(crate) type Items<'py> = Box<dyn Iterator<Item = Result<Bound<'py, PyAny>, Fail<'py>>> + 'py>;

/// The items of a stream argument, one at a time, none collected: a list's items as it holds them when each is
/// reached, a tuple's, or an iterator's (a generator's, say) as it yields them. A list or tuple is read as [`count`]
/// says, running no caller code. An iterator is the one argument whose code runs: a stream (as TypeScript's
/// `Replica.restore` takes an `Iterable`), so a caller need not hold a whole snapshot to have it read within a budget.
/// Its `__next__` runs when the next item is wanted and never after a refusal, while the call holds nothing of an
/// earlier item; what it raises is raised unchanged, except `StopIteration` (or a subclass), which ends the items as
/// the iterator protocol says. Anything else is a `TypeMismatch` (`iterable`).
pub(crate) fn items_lazily<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<Items<'py>, Fail<'py>> {
    if let Ok(t) = obj.cast::<PyTuple>() {
        return Ok(Box::new(t.clone().into_iter().map(Ok)));
    }
    if let Ok(l) = obj.cast::<PyList>() {
        return Ok(Box::new(l.clone().into_iter().map(Ok)));
    }
    let stream = obj.cast::<PyIterator>().map_err(|_| at.refused(HostType::Iterable))?;
    Ok(Box::new(stream.clone().map(|item| item.map_err(Fail::from))))
}

/// The items of a sequence argument holding at most `max`, or the count of one holding more, which is refused by its
/// count with none of its items read: an argument refused for its count alone costs only that.
pub(crate) fn items_within<'py>(
    obj: &Bound<'py, PyAny>,
    at: At,
    max: usize,
) -> Result<Result<Vec<Bound<'py, PyAny>>, usize>, Fail<'py>> {
    let n = count(obj, at)?;
    if n > max { Ok(Err(n)) } else { items(obj, at).map(Ok) }
}

/// Exactly `N` items (a pair, a triple), by the count before any item is read: anything else, a list or tuple of
/// another count included, is a `TypeMismatch` (`expected`, at `at`, the element of a list or tuple argument).
pub(crate) fn tuple_of<'py, const N: usize>(
    obj: &Bound<'py, PyAny>,
    expected: HostType,
    at: At,
) -> Result<[Bound<'py, PyAny>; N], Fail<'py>> {
    let held = items_within(obj, at, N).map_err(|f| f.refused_as(at, expected))?;
    held.ok().and_then(|v| <[_; N]>::try_from(v).ok()).ok_or_else(|| at.refused(expected))
}

/// A `dict` entry.
pub(crate) type Entry<'py> = (Bound<'py, PyAny>, Bound<'py, PyAny>);

/// The entries of a `dict`, read once (no `items` a caller's subclass defines runs); anything else is a `TypeMismatch`
/// (`expected`: the dict the call takes, at `at`).
pub(crate) fn entries<'py>(obj: &Bound<'py, PyAny>, expected: HostType, at: At) -> Result<Vec<Entry<'py>>, Fail<'py>> {
    obj.cast::<PyDict>().map(|d| d.iter().collect()).map_err(|_| at.refused(expected))
}

// ------------------------------------------------------------------------------------------------ results

/// A Python `int` of any width, through `int.from_bytes` (never decimal text).
pub(crate) fn py_int<'py>(py: Python<'py>, n: &BigInt) -> PyResult<Bound<'py, PyAny>> {
    if let Ok(small) = i64::try_from(n) {
        return small.into_bound_py_any(py);
    }
    let int_type = INT.get_or_try_init(py, || Ok::<_, PyErr>(py.get_type::<PyInt>().into_any().unbind()))?.bind(py);
    let kwargs = PyDict::new(py);
    kwargs.set_item("signed", true)?;
    int_type.getattr("from_bytes")?.call((PyBytes::new(py, &n.to_signed_bytes_le()), "little"), Some(&kwargs))
}

/// Python `bytes`.
pub(crate) fn py_bytes<'py>(py: Python<'py>, b: &[u8]) -> Bound<'py, PyAny> {
    PyBytes::new(py, b).into_any()
}

/// A Python `str`.
pub(crate) fn py_str<'py>(py: Python<'py>, s: &str) -> Bound<'py, PyAny> {
    PyString::new(py, s).into_any()
}

/// A Python `bool`.
pub(crate) fn py_bool(py: Python<'_>, b: bool) -> Bound<'_, PyAny> {
    PyBool::new(py, b).to_owned().into_any()
}

/// A Python `int` of a `u64`.
pub(crate) fn py_u64(py: Python<'_>, n: u64) -> PyResult<Bound<'_, PyAny>> {
    n.into_bound_py_any(py)
}

/// A Python `tuple`.
pub(crate) fn py_tuple<'py>(py: Python<'py>, items: Vec<Bound<'py, PyAny>>) -> PyResult<Bound<'py, PyAny>> {
    PyTuple::new(py, items).map(Bound::into_any)
}

/// `None`.
pub(crate) fn py_none(py: Python<'_>) -> Bound<'_, PyAny> {
    py.None().into_bound(py)
}
