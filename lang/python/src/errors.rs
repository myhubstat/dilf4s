//! Each Rust error family as its Python dataclasses (`dilf4s.errors`, generated from the same schemas).
//!
//! A family's kind finds its Python class by position: the kind enum's `index()` indexes the module's `CLASSES`, both in
//! the schema's order of the family's kinds, never by the kind's text. Each match below is exhaustive, so a kind the
//! Rust SDK gains fails to compile here until it is mapped. Field names are the Rust fields'
//! own identifiers (`stringify!`): models-gen's Python emitter names each dataclass field as its Rust emitter names the
//! Rust field, a Python keyword with a trailing `_`.

use alloc::vec::Vec;

use dilf4s_core::error::{
    BuildError, CodecMisuse, DecodeReason, DecodeRefusal, EncodeError, HostType, IntegerBound, JsonDecoderPath,
    JsonDecoderReason, JsonKind, NumberError, PathSegment, PreviewRefusal, ProfilePattern, RenderError, SchemaReason,
    ValueKind,
};
use dilf4s_core::generated::codec_errors::{CanonicalError, NumberBound, StateKeyError, UnsupportedItem};
use dilf4s_core::generated::crypto_errors::{
    CryptoEncodingReason, CryptoError, CryptoKeyReason, CryptoSubject, DerivationReason, EcrecoverError,
    EcrecoverKeyFault, Groth16Error, Groth16InvalidReason, Groth16MalformedReason, GroupDecodeReason, KesError,
    KesInconsistency, KesMalformedReason, KeyError, MnemonicReason, SigmaError, SigmaPropositionReason,
    SigmaProverError, VrfError, WordListReason, ZkError, ZkMalformedReason, ZkPointReason,
};
use dilf4s_core::generated::hash_errors::HashError;
use dilf4s_core::generated::jlvm_errors::{
    JlvmArgumentCount, JlvmArithmeticReason, JlvmCallName, JlvmConstruct, JlvmCryptoCause, JlvmCryptoReason,
    JlvmDomainReason, JlvmError, JlvmLimitReason, JlvmMalformedReason, JlvmPathRefusal, JlvmRole, JlvmTypeReason,
};
use dilf4s_core::generated::proofs_errors::{
    MerkleDigestSubject, MerkleEncodingReason, MerkleError, MerkleProofReason, PoseidonElementSubject,
    PoseidonEncodingReason, PoseidonError, PoseidonMerkleError, TrieDigestSubject, TrieEncodingReason, TrieError,
    TrieKeyMode, TrieKeyReason, TrieProofReason, TrustedRoot, VersionRefusal, VersionedTrieError, VtLimitSubject,
    VtMalformedReason, VtProofQuery, VtSnapshotRefusal,
};
use dilf4s_core::generated::store_errors::{StoreConfigReason, StoreCorruptionReason, StoreEncodingReason, StoreError};
use dilf4s_core::{BigInt, Preview};
use dilf4s_signing::kes::KesRefusal;
use pyo3::IntoPyObjectExt;
use pyo3::prelude::*;

use crate::boundary::{Fail, Fault, Module, instance, of_kind, py_bool, py_int, py_none, py_str, py_tuple};

/// A Rust value as the Python one an error field holds.
pub(crate) trait Field {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault>;
}

impl Field for String {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        Ok(py_str(py, self))
    }
}

impl Field for bool {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        Ok(py_bool(py, *self))
    }
}

macro_rules! int_field {
    ($($t:ty),*) => {$(
        impl Field for $t {
            fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
                Ok(self.into_bound_py_any(py)?)
            }
        }
    )*};
}

int_field!(u64, i64, u32, i32);

impl Field for i128 {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        Ok(py_int(py, &BigInt::from(*self))?)
    }
}

impl Field for BigInt {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        Ok(py_int(py, self)?)
    }
}

impl Field for Preview {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        Ok(preview(py, self)?)
    }
}

impl<T: Field> Field for Option<T> {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        self.as_ref().map_or_else(|| Ok(py_none(py)), |v| v.field(py))
    }
}

/// A bounded array of a schema: a tuple.
impl<T: Field> Field for Vec<T> {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let items = self.iter().map(|x| x.field(py)).collect::<Result<Vec<_>, _>>()?;
        Ok(py_tuple(py, items)?)
    }
}

/// A schema's choice of texts (a reason, a refusal, a site), as its wire text: the generated `Display` of a choice of
/// texts writes each alternative's text as the schema writes it, so the projection cannot fail.
macro_rules! text_field {
    ($($t:ty),*) => {$(
        impl Field for $t {
            fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
                Ok(pyo3::types::PyString::new(py, &alloc::string::ToString::to_string(self)).into_any())
            }
        }
    )*};
}

text_field!(
    dilf4s_core::generated::codec_errors::JsonSyntaxReason,
    dilf4s_core::generated::codec_errors::NonCanonicalReason,
    dilf4s_core::generated::codec_errors::NotJson,
    dilf4s_core::generated::crypto_errors::PathRefusal,
    dilf4s_core::generated::crypto_errors::SigningScheme,
    dilf4s_core::generated::crypto_errors::CryptoBackendOperation,
    dilf4s_core::generated::crypto_errors::PassphraseReason,
    dilf4s_core::generated::hash_errors::ExpansionRefusal,
    dilf4s_core::generated::hash_errors::HashAlgorithm,
    dilf4s_core::generated::proofs_errors::VtRootComponent,
    dilf4s_core::generated::jlvm_errors::JlvmSite,
    dilf4s_core::generated::jlvm::JlvmOp,
    dilf4s_core::generated::jlvm_errors::JlvmOperationForm,
    dilf4s_core::generated::jlvm_errors::JlvmRemovedOp,
    dilf4s_core::generated::jlvm_errors::JlvmTreeHead,
    CodecMisuse,
    HostType,
    JsonKind,
    PreviewRefusal,
    ProfilePattern,
    dilf4s_core::generated::proofs_errors::MerkleProofForm,
    dilf4s_core::generated::proofs_errors::MerkleHead,
    dilf4s_core::generated::proofs_errors::TrieNodeReason,
    dilf4s_core::generated::proofs_errors::TrieQuery,
    dilf4s_core::generated::proofs_errors::TrieRecordField,
    dilf4s_core::generated::proofs_errors::VersionKeyFormat,
    dilf4s_core::generated::proofs_errors::VtDigestSubject,
    dilf4s_core::generated::proofs_errors::VtProofPart,
    dilf4s_core::generated::proofs_errors::VtTopSlot,
    dilf4s_core::generated::proofs_errors::VtSnapshotPart,
    dilf4s_core::generated::proofs_errors::VtSnapshotResource,
    dilf4s_core::generated::store_errors::StoreContext,
    dilf4s_core::generated::store_errors::StoreBackendOperation,
    dilf4s_core::generated::store_errors::StoreRecord
);

// the VRF, KES, sigma, zk and Groth16 families' choices of texts, and a value's kind (which every decode reason names)
text_field!(
    ValueKind,
    dilf4s_core::generated::crypto_errors::VrfSubject,
    dilf4s_core::generated::crypto_errors::VrfHashToCurveReason,
    dilf4s_core::generated::crypto_errors::KesSubject,
    dilf4s_core::generated::crypto_errors::KesTree,
    dilf4s_core::generated::crypto_errors::KesKeyPart,
    dilf4s_core::generated::crypto_errors::SigmaPointRole,
    dilf4s_core::generated::crypto_errors::SigmaPropositionType,
    dilf4s_core::generated::crypto_errors::ZkEncoding,
    dilf4s_core::generated::crypto_errors::ZkCoordinate,
    dilf4s_core::generated::crypto_errors::ZkGroup,
    dilf4s_core::generated::crypto_errors::ZkOperation,
    dilf4s_core::generated::crypto_errors::Groth16Subject,
    dilf4s_core::generated::crypto_errors::Groth16KeyPoint,
    dilf4s_core::generated::crypto_errors::Groth16ProofPoint,
    dilf4s_core::generated::crypto_errors::Groth16Coordinate,
    dilf4s_core::generated::crypto_errors::Groth16Framing
);

/// The SDK's `Preview`.
pub(crate) fn preview<'py>(py: Python<'py>, p: &Preview) -> PyResult<Bound<'py, PyAny>> {
    instance(
        py,
        Module::Preview,
        "Preview",
        &[
            ("head", py_str(py, p.head())),
            ("length", p.length().into_bound_py_any(py)?),
            ("truncated", py_bool(py, p.is_truncated())),
        ],
    )
}

/// A Rust error as its Python dataclass.
pub(crate) trait Refusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault>;

    /// The refusal of a call.
    fn refuse<'py>(&self, py: Python<'py>) -> Fail<'py> {
        match self.py(py) {
            Ok(e) => Fail::Refused(e),
            Err(e) => Fail::Internal(e),
        }
    }
}

impl<T: Refusal> Field for T {
    fn field<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        self.py(py)
    }
}

/// The kind at index `$kind` of family module `$module` (its kind enum's `index()`), with these fields (bound by the match arm, named as in Rust).
macro_rules! kind {
    ($py:expr, $module:expr, $kind:expr $(, $field:ident)*) => {
        Ok(of_kind($py, $module, $kind, &[$((stringify!($field), Field::field($field, $py)?)),*])?)
    };
}

impl Refusal for CanonicalError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Canonical;
        match self {
            Self::UnpairedSurrogate => kind!(py, m, k),
            Self::DuplicateKey { key } => kind!(py, m, k, key),
            Self::RationalTooWide { limit } | Self::IntegerTooWide { limit } | Self::DepthExceeded { limit } => {
                kind!(py, m, k, limit)
            }
            Self::JsonSyntax { offset, reason } => kind!(py, m, k, offset, reason),
            Self::InvalidNumber { length, offset, bound } => kind!(py, m, k, length, offset, bound),
            Self::NotJsonRepresentable { what } => kind!(py, m, k, what),
            Self::TypeMismatch { reason } => kind!(py, m, k, reason),
            Self::UnexpectedEnd { offset } | Self::TrailingBytes { offset } | Self::InvalidUtf8 { offset } => {
                kind!(py, m, k, offset)
            }
            Self::NonCanonical { offset, reason } => kind!(py, m, k, offset, reason),
            Self::Unsupported { offset, item } => kind!(py, m, k, offset, item),
        }
    }
}

impl Refusal for NumberBound {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::NumberBound;
        match self {
            Self::Digits { digits, limit } => kind!(py, m, k, digits, limit),
            Self::Scale { scale, limit } => kind!(py, m, k, scale, limit),
            Self::Exponents { exponents, limit } => kind!(py, m, k, exponents, limit),
        }
    }
}

impl Refusal for UnsupportedItem {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::UnsupportedItem;
        match self {
            Self::FloatOrSimple { info } | Self::ReservedInfo { info } => kind!(py, m, k, info),
            Self::SimpleValue { value } => kind!(py, m, k, value),
            Self::IndefiniteLength | Self::NonTextKey => kind!(py, m, k),
            Self::Tag { tag } => kind!(py, m, k, tag),
        }
    }
}

impl Refusal for SchemaReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::SchemaReason;
        match self {
            Self::ScaleBound { actual, maximum } => kind!(py, m, k, actual, maximum),
            Self::JsonDecoderRefusal { reason, path } => kind!(py, m, k, reason, path),
            Self::IntegerRange { negative, bits, lower, upper } => kind!(py, m, k, negative, bits, lower, upper),
            Self::ByteLength { actual, lower, upper }
            | Self::TextLength { actual, lower, upper }
            | Self::ArrayLength { actual, lower, upper } => kind!(py, m, k, actual, lower, upper),
            Self::PatternMismatch { pattern, actual } => kind!(py, m, k, pattern, actual),
            Self::IntegerLiteral { expected, negative, actual_bits } => {
                kind!(py, m, k, expected, negative, actual_bits)
            }
            Self::TextLiteral { expected, actual } => kind!(py, m, k, expected, actual),
            Self::UnknownTextAlternative { actual } => kind!(py, m, k, actual),
            Self::UnknownEnumCase { enum_name } => kind!(py, m, k, enum_name),
            Self::NoAlternative { choice_name } => kind!(py, m, k, choice_name),
            Self::InvalidPreview { refusal } => kind!(py, m, k, refusal),
            Self::Misuse { misuse } => kind!(py, m, k, misuse),
            Self::ArgumentType { expected, position, element } => kind!(py, m, k, expected, position, element),
            Self::ReceiverType { expected } | Self::ValueType { expected } => kind!(py, m, k, expected),
        }
    }
}

impl Refusal for IntegerBound {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::IntegerBound;
        match self {
            Self::Exact { value } => kind!(py, m, k, value),
            Self::Wide { negative, bits } => kind!(py, m, k, negative, bits),
        }
    }
}

impl Refusal for JsonDecoderReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JsonDecoderReason;
        match self {
            Self::WrongType { expected, actual } => kind!(py, m, k, expected, actual),
            Self::MissingField => kind!(py, m, k),
            Self::Custom { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for JsonDecoderPath {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JsonDecoderPath;
        match self {
            Self::Unnamed => kind!(py, m, k),
            Self::Path { segments, depth } => kind!(py, m, k, segments, depth),
        }
    }
}

impl Refusal for PathSegment {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::PathSegment;
        match self {
            Self::Key { key } => kind!(py, m, k, key),
            Self::Index { index } => kind!(py, m, k, index),
        }
    }
}

impl Refusal for DecodeReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::DecodeReason;
        match self {
            Self::ExpectedType { expected, actual } => kind!(py, m, k, expected, actual),
            Self::IntegerRange { negative, bits, lower, upper } => kind!(py, m, k, negative, bits, lower, upper),
            Self::ByteLength { actual, lower, upper }
            | Self::TextLength { actual, lower, upper }
            | Self::ArrayLength { actual, lower, upper } => kind!(py, m, k, actual, lower, upper),
            Self::MissingKey { key } => kind!(py, m, k, key),
            Self::UnknownKeys { count, first } => kind!(py, m, k, count, first),
            Self::IntegerLiteral { expected, negative, actual_bits } => {
                kind!(py, m, k, expected, negative, actual_bits)
            }
            Self::TextLiteral { expected, actual } => kind!(py, m, k, expected, actual),
            Self::PatternMismatch { pattern, actual } => kind!(py, m, k, pattern, actual),
            Self::UnknownTextAlternative { actual } => kind!(py, m, k, actual),
            Self::NoMapAlternative { keys } => kind!(py, m, k, keys),
            Self::UnknownEnumInteger { enum_name, negative, actual_bits } => {
                kind!(py, m, k, enum_name, negative, actual_bits)
            }
            Self::InvalidPreview { refusal } => kind!(py, m, k, refusal),
            Self::OverWeight { limit } => kind!(py, m, k, limit),
            Self::Canonical { cause } => kind!(py, m, k, cause),
            Self::Misuse { misuse } => kind!(py, m, k, misuse),
        }
    }
}

impl Refusal for DecodeRefusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::DecodeRefusal;
        match self {
            Self::Canonical { cause } => kind!(py, m, k, cause),
            Self::Decode { reason, path, depth } => kind!(py, m, k, reason, path, depth),
        }
    }
}

impl Refusal for EncodeError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Encode;
        match self {
            Self::TooLarge { limit } => kind!(py, m, k, limit),
            Self::TypeMismatch { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for RenderError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Render;
        match self {
            Self::Canonical { cause } => kind!(py, m, k, cause),
            Self::TooLarge { limit } => kind!(py, m, k, limit),
        }
    }
}

impl Refusal for NumberError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Number;
        match self {
            Self::DivisionByZero => kind!(py, m, k),
            Self::RationalTooWide { limit } | Self::IntegerTooWide { limit } => kind!(py, m, k, limit),
            Self::TypeMismatch { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for BuildError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Build;
        match self {
            Self::Canonical { cause } => kind!(py, m, k, cause),
            Self::TooManyCopies { copies, limit } => kind!(py, m, k, copies, limit),
        }
    }
}

impl Refusal for StateKeyError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::StateKey;
        match self {
            Self::Empty | Self::NotUtf8 => kind!(py, m, k),
            Self::TooLong { limit } => kind!(py, m, k, limit),
            Self::TooManySegments { key, limit } => kind!(py, m, k, key, limit),
            Self::InvalidSegment { key, segment } => kind!(py, m, k, key, segment),
            Self::SegmentTooLong { key, segment, limit } => kind!(py, m, k, key, segment, limit),
            Self::NamespaceFull { namespace } => kind!(py, m, k, namespace),
        }
    }
}

impl Refusal for HashError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Hash;
        match self {
            Self::InvalidLength { algorithm, expected, actual } => kind!(py, m, k, algorithm, expected, actual),
            Self::InvalidHex { offset } => kind!(py, m, k, offset),
            Self::InvalidDomainTag { tag } => kind!(py, m, k, tag),
            Self::InvalidExpansion { refusal, algorithm, limit } => kind!(py, m, k, refusal, algorithm, limit),
            Self::UnknownAlgorithm { name } => kind!(py, m, k, name),
        }
    }
}

impl Refusal for CryptoError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Crypto;
        match self {
            Self::InvalidEncoding { subject, reason } => kind!(py, m, k, subject, reason),
            Self::InvalidKey { reason } => kind!(py, m, k, reason),
            Self::BackendFailure { operation } => kind!(py, m, k, operation),
        }
    }
}

impl Refusal for CryptoSubject {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::CryptoSubject;
        match self {
            Self::SigningKey { scheme } | Self::VerifyingKey { scheme } | Self::Signature { scheme } => {
                kind!(py, m, k, scheme)
            }
            Self::Bip340Message
            | Self::Bip340AuxiliaryRandomness
            | Self::NonceRandomness
            | Self::RistrettoSeed
            | Self::BlsAggregate
            | Self::HashToCurveDst
            | Self::EcrecoverDigest
            | Self::EcrecoverSignature => kind!(py, m, k),
        }
    }
}

impl Refusal for CryptoEncodingReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::CryptoEncodingReason;
        match self {
            Self::Width { expected, actual } => kind!(py, m, k, expected, actual),
            Self::ScalarRange
            | Self::HighS
            | Self::NotAPoint
            | Self::Identity
            | Self::NotInGroup
            | Self::EmptyAggregate
            | Self::InvalidDst => kind!(py, m, k),
            Self::Recovery { error } => kind!(py, m, k, error),
        }
    }
}

impl Refusal for CryptoKeyReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::CryptoKeyReason;
        match self {
            Self::ScalarRange { scheme }
            | Self::NotCompressed { scheme }
            | Self::NotAPoint { scheme }
            | Self::NotInGroup { scheme }
            | Self::Identity { scheme } => kind!(py, m, k, scheme),
            Self::Ed25519Bip32Scalar | Self::Eip2333Index | Self::ZeroNonce => kind!(py, m, k),
            Self::Eip2333SeedLength { actual } => kind!(py, m, k, actual),
            Self::Recovery { error } => kind!(py, m, k, error),
        }
    }
}

impl Refusal for EcrecoverError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Ecrecover;
        match self {
            Self::DigestLength { actual } | Self::SignatureLength { actual } => kind!(py, m, k, actual),
            Self::InvalidRecoveryId { actual } => kind!(py, m, k, actual),
            Self::InvalidPublicKey { fault } => kind!(py, m, k, fault),
        }
    }
}

impl Refusal for EcrecoverKeyFault {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::EcrecoverKeyFault;
        match self {
            Self::Length { actual } => kind!(py, m, k, actual),
            Self::Prefix { actual, length } => kind!(py, m, k, actual, length),
            Self::NotOnCurve => kind!(py, m, k),
        }
    }
}

impl Refusal for KeyError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Key;
        match self {
            Self::InvalidEntropy { actual } => kind!(py, m, k, actual),
            Self::InvalidMnemonic { reason } => kind!(py, m, k, reason),
            Self::InvalidWordList { reason, separator } => kind!(py, m, k, reason, separator),
            Self::InvalidPassphrase { reason } => kind!(py, m, k, reason),
            Self::InvalidDerivation { reason } => kind!(py, m, k, reason),
            Self::InvalidPath { refusal, segment, digits } => kind!(py, m, k, refusal, segment, digits),
        }
    }
}

impl Refusal for MnemonicReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::MnemonicReason;
        match self {
            Self::UnassignedCodePoint | Self::RuntimeUnicode | Self::Checksum => kind!(py, m, k),
            Self::WordCount { actual } => kind!(py, m, k, actual),
            Self::UnknownWord { word } => kind!(py, m, k, word),
        }
    }
}

impl Refusal for WordListReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::WordListReason;
        match self {
            Self::Count { actual } => kind!(py, m, k, actual),
            Self::UnassignedCodePoint { word } | Self::RuntimeUnicode { word } => kind!(py, m, k, word),
            Self::Separator | Self::InvalidWords | Self::MissingResource => kind!(py, m, k),
        }
    }
}

impl Refusal for DerivationReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::DerivationReason;
        match self {
            Self::IndexRange
            | Self::HardenedOnly
            | Self::PrivateKeyRequired
            | Self::NonCanonicalPoint
            | Self::TweakRange
            | Self::ZeroKey => kind!(py, m, k),
            Self::SeedLength { actual } | Self::RootLength { actual } | Self::ChainCodeLength { actual } => {
                kind!(py, m, k, actual)
            }
            Self::Crypto { error } => kind!(py, m, k, error),
        }
    }
}

impl Refusal for VrfError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Vrf;
        match self {
            Self::Malformed { subject, expected, actual } => kind!(py, m, k, subject, expected, actual),
            Self::InvalidPublicKey
            | Self::SmallOrderPublicKey
            | Self::InvalidGamma
            | Self::NonCanonicalScalar
            | Self::ChallengeMismatch
            | Self::KeyMismatch
            | Self::ZeroNonce => kind!(py, m, k),
            Self::HashToCurveFailed { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for KesError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Kes;
        match self {
            Self::Malformed { reason } => kind!(py, m, k, reason),
            Self::PeriodOutOfRange { period, first, total } => kind!(py, m, k, period, first, total),
            Self::Exhausted { period } => kind!(py, m, k, period),
            Self::InconsistentKey { reason } => kind!(py, m, k, reason),
        }
    }
}

/// A KES operation that signs with a leaf: the scheme's own refusal as `KesError`, and a leaf signer's (a zero nonce)
/// as the `CryptoError` it is, as TypeScript gives it.
impl Refusal for KesRefusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        match self {
            Self::Kes(e) => e.py(py),
            Self::Leaf(e) => e.py(py),
        }
    }
}

impl Refusal for KesMalformedReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::KesMalformedReason;
        match self {
            Self::Width { subject, expected, actual } => kind!(py, m, k, subject, expected, actual),
            Self::Depth { actual, max } | Self::Height { actual, max } => kind!(py, m, k, actual, max),
            Self::Heights { super_height, sub_height, max } => kind!(py, m, k, super_height, sub_height, max),
            Self::HashOutput { output_size, minimum } => kind!(py, m, k, output_size, minimum),
        }
    }
}

impl Refusal for KesInconsistency {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::KesInconsistency;
        match self {
            Self::RightSeed { height } | Self::ActiveSubtree { height } => kind!(py, m, k, height),
            Self::RightSeedState { period, height } => kind!(py, m, k, period, height),
            Self::LeafKey | Self::UncertifiedSubtree => kind!(py, m, k),
            Self::LeafNotErased { tree } | Self::ErasedLeaf { tree } => kind!(py, m, k, tree),
            Self::Truncated { part } => kind!(py, m, k, part),
        }
    }
}

impl Refusal for SigmaError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Sigma;
        match self {
            Self::InvalidProposition { reason } => kind!(py, m, k, reason),
            Self::InvalidPoint { role, reason } => kind!(py, m, k, role, reason),
            Self::ProofLength { expected, actual } => kind!(py, m, k, expected, actual),
            Self::ResponseOutOfRange => kind!(py, m, k),
        }
    }
}

impl Refusal for SigmaProverError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::SigmaProver;
        match self {
            Self::InvalidProposition { error } => kind!(py, m, k, error),
            Self::InvalidChildren { actual, limit } => kind!(py, m, k, actual, limit),
            Self::UnsatisfiedProposition => kind!(py, m, k),
            Self::InvalidChallengeLength { expected, actual } => kind!(py, m, k, expected, actual),
            Self::MissingWitness { path } | Self::ExpectedRealNode { path } => kind!(py, m, k, path),
            Self::UnexpectedRealChild { index } => kind!(py, m, k, index),
            Self::InvalidRealChildCount { path, expected, actual } => kind!(py, m, k, path, expected, actual),
        }
    }
}

impl Refusal for SigmaPropositionReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::SigmaPropositionReason;
        match self {
            Self::Identity { role } => kind!(py, m, k, role),
            Self::Depth { max } | Self::Leaves { max } | Self::Children { max } | Self::Weight { max } => {
                kind!(py, m, k, max)
            }
            Self::Threshold { k: threshold, children } => Ok(of_kind(
                py,
                m,
                k,
                &[("k", Field::field(threshold, py)?), ("children", Field::field(children, py)?)],
            )?),
            Self::EmptyChildren
            | Self::ChildrenArray
            | Self::ThresholdInteger
            | Self::UnknownType
            | Self::ExpectedObject => kind!(py, m, k),
            Self::PointBytes { role, actual } => kind!(py, m, k, role, actual),
            Self::Fields { proposition, count } => kind!(py, m, k, proposition, count),
        }
    }
}

impl Refusal for GroupDecodeReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::GroupDecodeReason;
        match self {
            Self::Width { expected, actual } => kind!(py, m, k, expected, actual),
            Self::InvalidPrefix { actual } => kind!(py, m, k, actual),
            Self::CoordinateRange | Self::NotOnCurve | Self::NonCanonicalEncoding => kind!(py, m, k),
        }
    }
}

impl Refusal for ZkError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        match self {
            Self::Malformed { reason } => kind!(py, Module::Zk, k, reason),
            Self::InvalidPoint { reason } => kind!(py, Module::Zk, k, reason),
        }
    }
}

impl Refusal for ZkMalformedReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::ZkMalformedReason;
        match self {
            Self::Width { encoding, expected, actual } => kind!(py, m, k, encoding, expected, actual),
            Self::PairingInputWidth { actual } => kind!(py, m, k, actual),
            Self::NonCanonical { coordinate } => kind!(py, m, k, coordinate),
            Self::Backend { operation, status, input_width } => kind!(py, m, k, operation, status, input_width),
            Self::BackendFailure { operation, input_width } => kind!(py, m, k, operation, input_width),
        }
    }
}

impl Refusal for ZkPointReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::ZkPointReason;
        match self {
            Self::NotOnCurve { group } => kind!(py, m, k, group),
            Self::NotInSubgroup => kind!(py, m, k),
            Self::Backend { operation, status, input_width } => kind!(py, m, k, operation, status, input_width),
        }
    }
}

impl Refusal for Groth16Error {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Groth16;
        match self {
            Self::Malformed { reason } => kind!(py, m, k, reason),
            Self::InvalidProof { reason } => kind!(py, m, k, reason),
            Self::PairingCheckFailed => kind!(py, m, k),
            Self::Rejected { framing } => kind!(py, m, k, framing),
        }
    }
}

impl Refusal for Groth16MalformedReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Groth16MalformedReason;
        match self {
            Self::Width { subject, index, expected, actual } => kind!(py, m, k, subject, index, expected, actual),
            Self::EmptyIc => kind!(py, m, k),
            Self::KeyIdentity { point, index } => kind!(py, m, k, point, index),
            Self::NonCanonical { coordinate } => kind!(py, m, k, coordinate),
            Self::InputCount { expected, actual } => kind!(py, m, k, expected, actual),
            Self::Curve { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for Groth16InvalidReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Groth16InvalidReason;
        match self {
            Self::Identity { point } => kind!(py, m, k, point),
            Self::InputNotInField { index } => kind!(py, m, k, index),
            Self::Curve { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for MerkleProofReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::MerkleProofReason;
        match self {
            Self::PathTooShort { proof } | Self::PathTooLong { proof } => kind!(py, m, k, proof),
            Self::EmptyOldTree | Self::EqualSizes | Self::EmptyPath => kind!(py, m, k),
        }
    }
}

impl Refusal for MerkleDigestSubject {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::MerkleDigestSubject;
        match self {
            Self::Path { index } | Self::LeafHashes { index } => kind!(py, m, k, index),
            Self::LeafHash | Self::Root | Self::OldRoot | Self::NewRoot => kind!(py, m, k),
        }
    }
}

impl Refusal for MerkleEncodingReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::MerkleEncodingReason;
        match self {
            Self::Value { cause } => kind!(py, m, k, cause),
            Self::InvalidDigest { subject, error } => kind!(py, m, k, subject, error),
            Self::HeadSize { head, negative, bits } => kind!(py, m, k, head, negative, bits),
            Self::HeadShape { head } => kind!(py, m, k, head),
        }
    }
}

impl Refusal for MerkleError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Merkle;
        match self {
            Self::IndexOutOfRange { index, size } => kind!(py, m, k, index, size),
            Self::InvalidSizes { old_size, new_size } => kind!(py, m, k, old_size, new_size),
            Self::InvalidProof { reason } => kind!(py, m, k, reason),
            Self::RootMismatch { expected, computed } => kind!(py, m, k, expected, computed),
            Self::Encoding { reason } => kind!(py, m, k, reason),
            Self::TooLarge { limit } => kind!(py, m, k, limit),
        }
    }
}

impl Refusal for TrieKeyMode {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrieKeyMode;
        match self {
            Self::Fixed { bytes } => kind!(py, m, k, bytes),
            Self::Variable { max_bytes } => kind!(py, m, k, max_bytes),
        }
    }
}

impl Refusal for TrieKeyReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrieKeyReason;
        match self {
            Self::FixedLength { bytes, actual } => kind!(py, m, k, bytes, actual),
            Self::VariableLength { max_bytes, actual } => kind!(py, m, k, max_bytes, actual),
            Self::FixedWidth { maximum } | Self::VariableWidth { maximum } => kind!(py, m, k, maximum),
            Self::StoreMode { store, trie } => kind!(py, m, k, store, trie),
            Self::KeyOrder => kind!(py, m, k),
        }
    }
}

impl Refusal for TrieProofReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrieProofReason;
        match self {
            Self::LeafEnd { bit, mode } | Self::BranchValue { bit, mode } | Self::BranchDepth { bit, mode } => {
                kind!(py, m, k, bit, mode)
            }
            Self::BranchChildren | Self::IncompleteListing => kind!(py, m, k),
        }
    }
}

impl Refusal for TrieDigestSubject {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrieDigestSubject;
        match self {
            Self::Root => kind!(py, m, k),
            Self::Record { index, field } => kind!(py, m, k, index, field),
            Self::ValueHash { index } => kind!(py, m, k, index),
        }
    }
}

impl Refusal for TrieEncodingReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrieEncodingReason;
        match self {
            Self::Value { cause } => kind!(py, m, k, cause),
            Self::InvalidDigest { subject, error } => kind!(py, m, k, subject, error),
            Self::SegmentLength { bits, bytes } => kind!(py, m, k, bits, bytes),
            Self::SegmentPadding
            | Self::BranchChildren
            | Self::UnfinishedBranches
            | Self::TrailingRecords
            | Self::NullEntryValue
            | Self::ModeShape => kind!(py, m, k),
        }
    }
}

impl Refusal for TrieError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Trie;
        match self {
            Self::InvalidKey { reason } => kind!(py, m, k, reason),
            Self::MissingNode { hash } => kind!(py, m, k, hash),
            Self::InvalidNode { reason } => kind!(py, m, k, reason),
            Self::InvalidProof { reason } => kind!(py, m, k, reason),
            Self::RootMismatch { expected, computed } => kind!(py, m, k, expected, computed),
            Self::Encoding { reason } => kind!(py, m, k, reason),
            Self::NotCovered { query } => kind!(py, m, k, query),
            Self::TooLarge { limit } => kind!(py, m, k, limit),
        }
    }
}

impl Refusal for PoseidonError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Poseidon;
        match self {
            Self::InputCount { count, max } => kind!(py, m, k, count, max),
            Self::NonCanonical { negative, bits } => kind!(py, m, k, negative, bits),
        }
    }
}

impl Refusal for PoseidonElementSubject {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::PoseidonElementSubject;
        match self {
            Self::Sibling { index } | Self::Entry { index } => kind!(py, m, k, index),
            Self::Leaf | Self::Root => kind!(py, m, k),
        }
    }
}

impl Refusal for PoseidonEncodingReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::PoseidonEncodingReason;
        match self {
            Self::Value { cause } => kind!(py, m, k, cause),
            Self::Element { subject, error } => kind!(py, m, k, subject, error),
        }
    }
}

impl Refusal for PoseidonMerkleError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::PoseidonMerkle;
        match self {
            Self::Position { negative, position_bits, depth } => kind!(py, m, k, negative, position_bits, depth),
            Self::Depth { negative, depth_bits } => kind!(py, m, k, negative, depth_bits),
            Self::OccupiedPosition { position_bits } => kind!(py, m, k, position_bits),
            Self::Encoding { reason } => kind!(py, m, k, reason),
            Self::DepthMismatch { expected, actual } => kind!(py, m, k, expected, actual),
        }
    }
}

impl Refusal for TrustedRoot {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::TrustedRoot;
        match self {
            Self::Digest { hex } => kind!(py, m, k, hex),
            Self::Width { bytes } => kind!(py, m, k, bytes),
        }
    }
}

impl Refusal for VersionRefusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VersionRefusal;
        match self {
            Self::Width { format, maximum } => kind!(py, m, k, format, maximum),
            Self::EncodedWidth { expected, actual } => kind!(py, m, k, expected, actual),
            Self::ValueRange { negative, bits, maximum } => kind!(py, m, k, negative, bits, maximum),
            Self::EncodedRange { bits, maximum } => kind!(py, m, k, bits, maximum),
            Self::CallerKey => kind!(py, m, k),
        }
    }
}

/// A range's kind, `from` as the dataclass's `from_` (a Python keyword, escaped by models-gen's Python emitter).
fn range<'py>(
    py: Python<'py>,
    m: Module,
    k: usize,
    from: &impl Field,
    until: &impl Field,
) -> Result<Bound<'py, PyAny>, Fault> {
    Ok(of_kind(py, m, k, &[("from_", from.field(py)?), ("until", until.field(py)?)])?)
}

impl Refusal for VtProofQuery {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VtProofQuery;
        match self {
            Self::Key { key } => kind!(py, m, k, key),
            Self::Namespace { namespace } => kind!(py, m, k, namespace),
            // `from` is a Python keyword: the dataclass's attribute is `from_`
            Self::StateRange { from, until } => range(py, m, k, from, until),
            Self::TopSlot { slot } => kind!(py, m, k, slot),
            Self::Version { version } | Self::HistoryThrough { version } => kind!(py, m, k, version),
            Self::HistoryFromHead => kind!(py, m, k),
            Self::Versions { from, until } => range(py, m, k, from, until),
        }
    }
}

impl Refusal for VtSnapshotRefusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VtSnapshotRefusal;
        match self {
            Self::UntrustedHead
            | Self::MissingInitialHead
            | Self::RepeatedHead
            | Self::AfterHeadVersion
            | Self::StateAfterHistory
            | Self::WrongHeadStateRoot
            | Self::IncompleteHistory => kind!(py, m, k),
            Self::ChunkSize { part, actual, maximum } => kind!(py, m, k, part, actual, maximum),
            Self::NullValue { key } => kind!(py, m, k, key),
            Self::KeysOutOfOrder { previous, next } => kind!(py, m, k, previous, next),
            Self::VersionsOutOfOrder { previous, next } => kind!(py, m, k, previous, next),
            Self::VersionAfterHead { version } => kind!(py, m, k, version),
        }
    }
}

impl Refusal for VtMalformedReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VtMalformedReason;
        match self {
            Self::Value { cause } => kind!(py, m, k, cause),
            Self::InvalidDigest { subject, error } => kind!(py, m, k, subject, error),
            Self::MissingProof { part } => kind!(py, m, k, part),
            Self::WrongTopSlot { slot } => kind!(py, m, k, slot),
            Self::MissingVersion
            | Self::InvalidHeadHistory
            | Self::HistoricalProofForCurrent
            | Self::MissingAsOfStateRoot
            | Self::WriteRemoveOverlap
            | Self::DuplicateWrite => kind!(py, m, k),
            Self::VersionMismatch { actual, expected } => kind!(py, m, k, actual, expected),
            Self::WrongHistoricalStateRoot { version }
            | Self::CommittedVersionClaimedAbsent { version }
            | Self::AbsentVersionClaimedPresent { version } => kind!(py, m, k, version),
            Self::AnswerAfterTarget { answer, target } => kind!(py, m, k, answer, target),
            Self::WrongAsOfHistory { target } => kind!(py, m, k, target),
            Self::NullUpsert { key } => kind!(py, m, k, key),
            Self::Snapshot { refusal } => kind!(py, m, k, refusal),
        }
    }
}

impl Refusal for VtLimitSubject {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VtLimitSubject;
        match self {
            Self::Proof | Self::Delta | Self::SnapshotChunk | Self::ValueCommitment => kind!(py, m, k),
            Self::StateValue { key } => kind!(py, m, k, key),
            Self::SnapshotTotal { resource } => kind!(py, m, k, resource),
        }
    }
}

impl Refusal for VersionedTrieError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::VersionedTrie;
        match self {
            Self::Key { error } => kind!(py, m, k, error),
            Self::Store { error } => kind!(py, m, k, error),
            Self::Trie { error } => kind!(py, m, k, error),
            Self::InvalidVersion { reason } => kind!(py, m, k, reason),
            Self::Malformed { reason } => kind!(py, m, k, reason),
            Self::Empty => kind!(py, m, k),
            Self::VersionNotIncreasing { head, next } => kind!(py, m, k, head, next),
            Self::VersionConflict { expected, actual } => kind!(py, m, k, expected, actual),
            Self::CommitRewrite { version } | Self::NotRetained { version } | Self::UnknownVersion { version } => {
                kind!(py, m, k, version)
            }
            Self::RootMismatch { component, expected, computed } => kind!(py, m, k, component, expected, computed),
            Self::NotCovered { query } => kind!(py, m, k, query),
            Self::TooLarge { subject, limit } => kind!(py, m, k, subject, limit),
            Self::TooDeep { subject, depth, limit } => kind!(py, m, k, subject, depth, limit),
        }
    }
}

impl Refusal for StoreEncodingReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::StoreEncodingReason;
        match self {
            Self::FixedWidth { expected, actual } => kind!(py, m, k, expected, actual),
            Self::InvalidUtf8 | Self::UnterminatedComponent | Self::InvalidEscape => kind!(py, m, k),
            Self::Value { cause } => kind!(py, m, k, cause),
            Self::Hash { error } => kind!(py, m, k, error),
            Self::EncodedSize { limit } => kind!(py, m, k, limit),
            Self::StateKey { error } => kind!(py, m, k, error),
            Self::NamespaceCharacters { actual, maximum } => kind!(py, m, k, actual, maximum),
            Self::NamespaceBytes { name, minimum, maximum } => kind!(py, m, k, name, minimum, maximum),
        }
    }
}

impl Refusal for StoreCorruptionReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::StoreCorruptionReason;
        match self {
            Self::Width { record, actual, expected } => kind!(py, m, k, record, actual, expected),
            Self::VersionRecordCount { actual, expected } => kind!(py, m, k, actual, expected),
            Self::Value { context, cause } => kind!(py, m, k, context, cause),
            Self::Hash { error } => kind!(py, m, k, error),
            Self::TrieBranchInvariant => kind!(py, m, k),
            Self::NodeHashMismatch { expected, computed } => kind!(py, m, k, expected, computed),
            Self::MissingPerfectNode { level, index } => kind!(py, m, k, level, index),
            Self::SequenceRecordTooShort { actual, minimum } => kind!(py, m, k, actual, minimum),
            Self::MissingSequenceEntry { sequence } | Self::MissingHead { sequence } => kind!(py, m, k, sequence),
            Self::StoresOutOfStep { state, history, values } => kind!(py, m, k, state, history, values),
            Self::IndexOutOfStep { sequence, current_present, next_present } => {
                kind!(py, m, k, sequence, current_present, next_present)
            }
        }
    }
}

impl Refusal for StoreConfigReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::StoreConfigReason;
        match self {
            Self::ScanChunkSize { actual, minimum } => kind!(py, m, k, actual, minimum),
            Self::BlockCacheBytes { actual, minimum } => kind!(py, m, k, actual, minimum),
        }
    }
}

impl Refusal for StoreError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Store;
        match self {
            Self::Encoding { context, reason } => kind!(py, m, k, context, reason),
            Self::NotFound { key_bytes, prefix } => kind!(py, m, k, key_bytes, prefix),
            Self::VersionConflict { expected, actual } => kind!(py, m, k, expected, actual),
            Self::UnknownVersion { requested, latest } => kind!(py, m, k, requested, latest),
            Self::Pruned { requested, floor } => kind!(py, m, k, requested, floor),
            Self::Backend { operation } => kind!(py, m, k, operation),
            Self::Corrupt { reason } => kind!(py, m, k, reason),
            Self::InvalidConfig { reason } => kind!(py, m, k, reason),
        }
    }
}

impl Refusal for JlvmError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::Jlvm;
        match self {
            Self::Malformed { reason } => kind!(py, m, k, reason),
            Self::Type { op, reason } => kind!(py, m, k, op, reason),
            Self::Arity { op, expected, actual } => kind!(py, m, k, op, expected, actual),
            Self::Arithmetic { op, reason } => kind!(py, m, k, op, reason),
            Self::Domain { op, reason } => kind!(py, m, k, op, reason),
            Self::Crypto { op, reason, cause } => kind!(py, m, k, op, reason, cause),
            Self::Limit { reason } => kind!(py, m, k, reason),
            Self::OutOfGas { available } => kind!(py, m, k, available),
        }
    }
}

impl Refusal for JlvmMalformedReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmMalformedReason;
        match self {
            Self::Canonical { cause } | Self::Data { cause } | Self::ObjectKey { cause } => kind!(py, m, k, cause),
            Self::Render { cause } => kind!(py, m, k, cause),
            Self::Decode { reason, path, depth } => kind!(py, m, k, reason, path, depth),
            Self::NotJson
            | Self::HexTextSurface
            | Self::MissingSubexpression
            | Self::ObjectShape
            | Self::VarPathShape
            | Self::VarArguments
            | Self::UnquotedDefault
            | Self::NullDefault
            | Self::BindingShape
            | Self::BindingsShape
            | Self::DuplicateBinding => kind!(py, m, k),
            Self::VarPath { refusal } => kind!(py, m, k, refusal),
            Self::UnspellablePath { path } => kind!(py, m, k, path),
            Self::SpreadUnsupported { op } | Self::SpreadArgumentList { op } | Self::IndexFault { op } => {
                kind!(py, m, k, op)
            }
            Self::SpreadKind { op, actual } => kind!(py, m, k, op, actual),
            Self::BindingShadow { path, name } => kind!(py, m, k, path, name),
            Self::FormArguments { op, expected, actual } => kind!(py, m, k, op, expected, actual),
            Self::BindingName { name } | Self::UnboundBinding { name } | Self::UnknownOperation { name } => {
                kind!(py, m, k, name)
            }
            Self::UnsupportedOperation { op, form } => kind!(py, m, k, op, form),
            Self::ArrayCall { call } => kind!(py, m, k, call),
            Self::RemovedOperation { op } => kind!(py, m, k, op),
        }
    }
}

impl Refusal for JlvmPathRefusal {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmPathRefusal;
        match self {
            Self::EmptyPathSegment { path } | Self::EmptyBindingName { path } => kind!(py, m, k, path),
        }
    }
}

impl Refusal for JlvmCallName {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmCallName;
        match self {
            Self::Operation { op, name } => kind!(py, m, k, op, name),
            Self::Variable => kind!(py, m, k),
            Self::Removed { op } => kind!(py, m, k, op),
        }
    }
}

impl Refusal for JlvmArgumentCount {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmArgumentCount;
        match self {
            Self::Exactly { count } => kind!(py, m, k, count),
            Self::Between { min, max } => kind!(py, m, k, min, max),
            Self::AtLeast { min } => kind!(py, m, k, min),
        }
    }
}

impl Refusal for JlvmTypeReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmTypeReason;
        match self {
            Self::Expected { expected, actual, role } => kind!(py, m, k, expected, actual, role),
            Self::Ordering { left, right } => kind!(py, m, k, left, right),
            Self::Length { actual } | Self::TextRendering { actual } => kind!(py, m, k, actual),
            Self::Membership { needle, haystack } => kind!(py, m, k, needle, haystack),
            Self::ResultText { cause } => kind!(py, m, k, cause),
            Self::Entry => kind!(py, m, k),
        }
    }
}

impl Refusal for JlvmRole {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmRole;
        match self {
            Self::Argument
            | Self::Key
            | Self::Keys
            | Self::Mode
            | Self::Entries
            | Self::Prefix
            | Self::From
            | Self::Until
            | Self::Root
            | Self::Leaf
            | Self::Rfc6962Leaf
            | Self::Index
            | Self::Siblings
            | Self::Depth
            | Self::Vkey
            | Self::PublicValues
            | Self::Proof
            | Self::PublicKey
            | Self::Alpha
            | Self::A
            | Self::B
            | Self::Point
            | Self::Scalar
            | Self::Sum
            | Self::Pairing
            | Self::Path
            | Self::Segment
            | Self::Spread => kind!(py, m, k),
            Self::HeadRoot { head } => kind!(py, m, k, head),
            Self::Input { index } | Self::Sibling { index } | Self::Pair { index } | Self::PairG1 { index } => {
                kind!(py, m, k, index)
            }
            Self::PairG2 { index } => kind!(py, m, k, index),
        }
    }
}

impl Refusal for JlvmArithmeticReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmArithmeticReason;
        match self {
            Self::DivisionByZero => kind!(py, m, k),
            Self::ExponentRange { limit } => kind!(py, m, k, limit),
            Self::NonTerminatingDecimal { negative, numerator_bits, denominator_bits } => {
                kind!(py, m, k, negative, numerator_bits, denominator_bits)
            }
        }
    }
}

impl Refusal for JlvmDomainReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmDomainReason;
        match self {
            Self::EmptySeparator
            | Self::InvalidHex
            | Self::NegativeInteger
            | Self::PathSegmentWidth
            | Self::MerkleProfile
            | Self::TrieModeShape => kind!(py, m, k),
            Self::TrieMode { reason } => kind!(py, m, k, reason),
            Self::IntegerWidth { max } => kind!(py, m, k, max),
            Self::IntegerDoesNotFit { width } => kind!(py, m, k, width),
            Self::ComputedPath { refusal } => kind!(py, m, k, refusal),
        }
    }
}

impl Refusal for JlvmCryptoReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmCryptoReason;
        match self {
            Self::Refused { role } => kind!(py, m, k, role),
            Self::Unavailable | Self::NoRecoveredKey => kind!(py, m, k),
            Self::ByteWidth { role, expected, actual } => kind!(py, m, k, role, expected, actual),
            Self::PairCount { max, actual } => kind!(py, m, k, max, actual),
            Self::PairWidth { index, actual } => kind!(py, m, k, index, actual),
            Self::TreeSize { head } | Self::TreeHead { head } => kind!(py, m, k, head),
        }
    }
}

impl Refusal for JlvmConstruct {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmConstruct;
        match self {
            Self::Operation { op } => kind!(py, m, k, op),
            Self::ArrayLiteral | Self::ObjectLiteral => kind!(py, m, k),
        }
    }
}

impl Refusal for JlvmLimitReason {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmLimitReason;
        match self {
            Self::NumberBits { op, max } | Self::ValueEncoding { op, max } | Self::DedupElements { op, max } => {
                kind!(py, m, k, op, max)
            }
            Self::ValueWeight { construct, max } => kind!(py, m, k, construct, max),
            Self::Canonical { construct, cause } => kind!(py, m, k, construct, cause),
            Self::NegativeGas => kind!(py, m, k),
            Self::GasRange { bits, max } => kind!(py, m, k, bits, max),
            Self::SurfaceDepth { actual, max } => kind!(py, m, k, actual, max),
            Self::ProgramSize { max }
            | Self::ProgramDepth { max }
            | Self::CanonicalDepth { max }
            | Self::CanonicalWeight { max }
            | Self::ProgramEncoding { max } => kind!(py, m, k, max),
        }
    }
}

/// The native error, through its typed view: the normative fields, each reason typed.
impl Refusal for dilf4s_jlvm::JlvmError {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        self.view().py(py)
    }
}

impl Refusal for JlvmCryptoCause {
    fn py<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>, Fault> {
        let k = self.kind().index();
        let m = Module::JlvmCryptoCause;
        match self {
            Self::Signing { error } => kind!(py, m, k, error),
            Self::Sigma { error } => kind!(py, m, k, error),
            Self::Zk { error } => kind!(py, m, k, error),
            Self::Groth16 { error } => kind!(py, m, k, error),
            Self::Vrf { error } => kind!(py, m, k, error),
            Self::Hash { error } => kind!(py, m, k, error),
            Self::Merkle { error } => kind!(py, m, k, error),
            Self::Trie { error } => kind!(py, m, k, error),
            Self::Poseidon { error } => kind!(py, m, k, error),
            Self::PoseidonMerkle { error } => kind!(py, m, k, error),
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, reason = "unit tests fail with diagnostics")]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use dilf4s_core::generated::crypto_errors::{CryptoError, CryptoKeyReason, KesError, VrfError};
    use dilf4s_signing::kes::KesRefusal;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList, PyModule};

    use super::Refusal;

    /// `dilf4s` as a bare package over its sources, so its error modules (pure Python) import without the native
    /// module, of which a unit test of this crate has no build.
    fn sources(py: Python<'_>) -> PyResult<()> {
        let package = PyModule::new(py, "dilf4s")?;
        package.setattr("__path__", PyList::new(py, [concat!(env!("CARGO_MANIFEST_DIR"), "/python/dilf4s")])?)?;
        py.import("sys")?.getattr("modules")?.set_item("dilf4s", package)
    }

    /// `module.name(**fields)`.
    fn built<'py>(
        py: Python<'py>,
        module: &str,
        name: &str,
        fields: &[(&str, Bound<'py, PyAny>)],
    ) -> Bound<'py, PyAny> {
        let kwargs = PyDict::new(py);
        for (k, v) in fields {
            kwargs.set_item(*k, v).unwrap_or_else(|e| panic!("{name}'s {k}: {e}"));
        }
        py.import(module)
            .and_then(|m| m.getattr(name))
            .and_then(|class| class.call((), Some(&kwargs)))
            .unwrap_or_else(|e| panic!("{module}.{name}: {e}"))
    }

    /// The Python value of `refusal`.
    fn python<'py>(py: Python<'py>, refusal: &impl Refusal) -> Bound<'py, PyAny> {
        let Ok(value) = refusal.py(py) else { panic!("the refusal has no Python value") };
        value
    }

    /// Whether `value` is exactly an instance of `module.name` and equals `expected` (the dataclasses' own equality,
    /// field by field).
    fn is_exactly(value: &Bound<'_, PyAny>, module: &str, name: &str, expected: &Bound<'_, PyAny>) -> bool {
        let py = value.py();
        let class = py.import(module).and_then(|m| m.getattr(name)).unwrap_or_else(|e| panic!("{module}.{name}: {e}"));
        value.get_type().is(&class) && value.eq(expected).unwrap_or_else(|e| panic!("{name}'s equality: {e}"))
    }

    #[test]
    fn a_kes_leaf_refusal_is_the_leaf_signer_s_crypto_error_and_the_scheme_s_own_its_kes_error() {
        let _one = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
        Python::initialize();
        Python::attach(|py| {
            sources(py).unwrap_or_else(|e| panic!("the dilf4s sources: {e}"));
            let zero_nonce = CryptoError::InvalidKey { reason: CryptoKeyReason::ZeroNonce };
            let reason = built(py, "dilf4s.errors.crypto_key_reason", "ZeroNonce", &[]);
            let invalid_key = built(py, "dilf4s.errors.crypto", "InvalidKey", &[("reason", reason)]);
            let leaf = python(py, &KesRefusal::Leaf(zero_nonce.clone()));
            assert!(is_exactly(&leaf, "dilf4s.errors.crypto", "InvalidKey", &invalid_key), "a leaf's refusal");
            assert!(
                is_exactly(&python(py, &zero_nonce), "dilf4s.errors.crypto", "InvalidKey", &invalid_key),
                "the signers' own refusal, which a KES leaf's is"
            );
            let period = 3u64.into_pyobject(py).unwrap_or_else(|e| panic!("period: {e}")).into_any();
            let exhausted = built(py, "dilf4s.errors.kes", "Exhausted", &[("period", period)]);
            let own = python(py, &KesRefusal::Kes(KesError::Exhausted { period: 3 }));
            assert!(is_exactly(&own, "dilf4s.errors.kes", "Exhausted", &exhausted), "the scheme's own refusal");
        });
    }

    #[test]
    fn a_vrf_prover_s_zero_nonce_is_the_vrf_error_s_zero_nonce() {
        let _one = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
        Python::initialize();
        Python::attach(|py| {
            sources(py).unwrap_or_else(|e| panic!("the dilf4s sources: {e}"));
            let expected = built(py, "dilf4s.errors.vrf", "ZeroNonce", &[]);
            assert!(
                is_exactly(&python(py, &VrfError::ZeroNonce), "dilf4s.errors.vrf", "ZeroNonce", &expected),
                "the prover's refusal, its own VRF kind"
            );
        });
    }

    /// One test at a time imports the `dilf4s` sources: two importing them at once can deadlock in Python's import
    /// locks (`_DeadlockError`).
    static SOURCES: Mutex<()> = Mutex::new(());
}
