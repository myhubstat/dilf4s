//! A proved call's statement (`docs/specs/zk-jlvm.md` sections 2 and 3): what the SP1 guest `dilf4s-zk-jlvm-call`
//! commits for a call, computed natively by [`statement`], and the check a verifier makes after `groth16_verify`,
//! [`check_statement`], of a proof's public values against the call it has in mind. The guest computes its statement
//! with this same code (`lang/rust/zk/cases`).
//!
//! A statement holds digests, never the call's bytes: the program's identity, and SHA-256 tagged hashes of the input
//! data's, each binding's and the result's value commitment (`merkle.md` section 2). Each digest is within the encoding
//! ceiling (`conformance.md` section 4); a call one of whose digests passes it has no statement ([`NoStatement`]).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dilf4s_core::cbor::{self, TooLarge};
use dilf4s_core::codec::{Model as _, ToCborError};
use dilf4s_core::commitment::committable;
use dilf4s_core::generated::zk_jlvm::{
    ZkJlvmCause, ZkJlvmError, ZkJlvmGroth16Cause, ZkJlvmHashCause, ZkJlvmMerkleCause, ZkJlvmOutcome,
    ZkJlvmPoseidonCause, ZkJlvmPoseidonMerkleCause, ZkJlvmResult, ZkJlvmSigmaCause, ZkJlvmSigningCause,
    ZkJlvmStatement, ZkJlvmTrieCause, ZkJlvmVrfCause, ZkJlvmZkCause,
};
use dilf4s_core::hash::{Hasher as _, Hashing, Sha256};
use dilf4s_core::{CanonicalError, DecodeFailure, Preview, Value};

use crate::{
    Config, CryptoBackend, CryptoCause, ErrorSite as _, Gas, GasLimit, GasSchedule, Jlvm, JlvmError, JlvmErrorKind,
    PROGRAM_TAG, Program, VERSION,
};

/// The tag of the input data's digest.
pub const INPUT_TAG: &str = "dilf4s/zk/jlvm/input/v1";
/// The tag of one host binding's digest.
pub const BINDING_TAG: &str = "dilf4s/zk/jlvm/binding/v1";
/// The tag of the host bindings' digest.
pub const BINDINGS_TAG: &str = "dilf4s/zk/jlvm/bindings/v1";
/// The tag of a result value's digest.
pub const RESULT_TAG: &str = "dilf4s/zk/jlvm/result/v1";

/// A proved call (`zk-jlvm.md` section 1): the program, the input data, the host bindings by name and the gas limit,
/// run under language [`VERSION`] and the latest gas schedule. A map holds each name once; the guest refuses a call
/// that names a binding twice before it has a `Call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The program.
    pub program: Program,
    /// The input data.
    pub data: Value,
    /// The host bindings, read as `$name`; a binding to null is not an unbound name.
    pub env: BTreeMap<String, Value>,
    /// The gas limit, as the guest reads it: any 64-bit unsigned integer, one over [`GasLimit::MAX`] included.
    pub gas_limit: u64,
}

/// Why a call has no statement: a digest it needs passes the encoding ceiling. Nothing is evaluated for a call whose
/// program, data or bindings have no digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoStatement {
    /// The program's identity: its canonical encoding passes the ceiling (`Limit` `ProgramEncoding`).
    // boxed: a JLVM error holding a typed decode failure is large
    Program(Box<JlvmError>),
    /// The input data's commitment passes the ceiling.
    Input(TooLarge),
    /// A binding's name's encoding passes the ceiling, known from its length.
    BindingName {
        /// The name.
        name: Preview,
        /// The ceiling.
        cause: TooLarge,
    },
    /// A binding's value's commitment passes the ceiling.
    BindingValue {
        /// The binding's name.
        name: Preview,
        /// The ceiling.
        cause: TooLarge,
    },
    /// The result's commitment passes the ceiling (no JLVM value reaches it: its weight is capped at 2^24).
    Result(TooLarge),
}

impl fmt::Display for NoStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(e) => write!(f, "the program has no identity: {e}"),
            Self::Input(e) => write!(f, "the input data has no digest: {e}"),
            Self::BindingName { name, cause } => write!(f, "binding {name}: its name has no encoding: {cause}"),
            Self::BindingValue { name, cause } => write!(f, "binding {name}: its value has no digest: {cause}"),
            Self::Result(e) => write!(f, "the result has no digest: {e}"),
        }
    }
}

impl core::error::Error for NoStatement {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Program(e) => Some(e.as_ref()),
            Self::Input(e)
            | Self::Result(e)
            | Self::BindingName { cause: e, .. }
            | Self::BindingValue { cause: e, .. } => Some(e),
        }
    }
}

/// Why public values are not a statement (`zk-jlvm.md` section 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Undecodable {
    /// They are not canonical CBOR.
    Cbor(CanonicalError),
    /// They are not a `zk-jlvm-statement`.
    Statement(DecodeFailure),
    /// The decoded statement cannot be encoded again.
    Encode(ToCborError),
    /// They are not the decoded statement's canonical encoding.
    NotCanonical,
    /// Their outcome is no error's record: `op` is present exactly for the kinds `Type`, `Arity`, `Arithmetic`,
    /// `Domain` and `Crypto`, and `cause` for `Crypto` alone (`zk-jlvm.md` section 2).
    ErrorRecord(ZkJlvmError),
}

impl fmt::Display for Undecodable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "the public values are not canonical CBOR: {e}"),
            Self::Statement(e) => write!(f, "the public values are not a statement: {e}"),
            Self::Encode(e) => write!(f, "the statement does not encode: {e}"),
            Self::NotCanonical => f.write_str("the public values are not the statement's canonical encoding"),
            Self::ErrorRecord(e) => write!(f, "the public values' outcome is no error's record: {e:?}"),
        }
    }
}

impl core::error::Error for Undecodable {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Cbor(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Statement(e) => Some(e),
            Self::NotCanonical | Self::ErrorRecord(_) => None,
        }
    }
}

/// A field of a statement, by the key the schema gives it. `version` is not one: a statement of another version does
/// not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatementField {
    /// `language`.
    Language,
    /// `schedule`.
    Schedule,
    /// `program`.
    Program,
    /// `input`.
    Input,
    /// `bindings`.
    Bindings,
    /// `gasLimit`.
    GasLimit,
    /// `gasUsed`.
    GasUsed,
    /// `outcome`.
    Outcome,
}

impl StatementField {
    /// Every field, in the schema's order.
    pub const ALL: [Self; 8] = [
        Self::Language,
        Self::Schedule,
        Self::Program,
        Self::Input,
        Self::Bindings,
        Self::GasLimit,
        Self::GasUsed,
        Self::Outcome,
    ];

    /// The key the schema gives the field.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Language => "language",
            Self::Schedule => "schedule",
            Self::Program => "program",
            Self::Input => "input",
            Self::Bindings => "bindings",
            Self::GasLimit => "gasLimit",
            Self::GasUsed => "gasUsed",
            Self::Outcome => "outcome",
        }
    }
}

/// A field whose committed value is not the call's: `expected`, the call's, and `committed`, the public values'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// The language version.
    Language {
        /// The call's.
        expected: u64,
        /// The public values'.
        committed: u64,
    },
    /// The gas schedule's version.
    Schedule {
        /// The call's.
        expected: u64,
        /// The public values'.
        committed: u64,
    },
    /// The program's identity.
    Program {
        /// The call's.
        expected: [u8; 32],
        /// The public values'.
        committed: [u8; 32],
    },
    /// The input data's digest.
    Input {
        /// The call's.
        expected: [u8; 32],
        /// The public values'.
        committed: [u8; 32],
    },
    /// The host bindings' digest.
    Bindings {
        /// The call's.
        expected: [u8; 32],
        /// The public values'.
        committed: [u8; 32],
    },
    /// The gas limit.
    GasLimit {
        /// The call's.
        expected: u64,
        /// The public values'.
        committed: u64,
    },
    /// The gas used.
    GasUsed {
        /// The call's.
        expected: u64,
        /// The public values'.
        committed: u64,
    },
    /// The outcome: a result's digest, or an error's record.
    Outcome {
        /// The call's.
        expected: ZkJlvmOutcome,
        /// The public values'.
        committed: ZkJlvmOutcome,
    },
}

impl Mismatch {
    /// The field.
    pub const fn field(&self) -> StatementField {
        match self {
            Self::Language { .. } => StatementField::Language,
            Self::Schedule { .. } => StatementField::Schedule,
            Self::Program { .. } => StatementField::Program,
            Self::Input { .. } => StatementField::Input,
            Self::Bindings { .. } => StatementField::Bindings,
            Self::GasLimit { .. } => StatementField::GasLimit,
            Self::GasUsed { .. } => StatementField::GasUsed,
            Self::Outcome { .. } => StatementField::Outcome,
        }
    }
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = self.field().wire();
        match self {
            Self::Language { expected, committed }
            | Self::Schedule { expected, committed }
            | Self::GasLimit { expected, committed }
            | Self::GasUsed { expected, committed } => {
                write!(f, "{field}: the call's is {expected}, the public values' {committed}")
            }
            Self::Program { expected, committed }
            | Self::Input { expected, committed }
            | Self::Bindings { expected, committed } => write!(
                f,
                "{field}: the call's is {}, the public values' {}",
                dilf4s_core::hex::encode(expected),
                dilf4s_core::hex::encode(committed)
            ),
            Self::Outcome { expected, committed } => {
                write!(f, "{field}: the call's is {expected:?}, the public values' {committed:?}")
            }
        }
    }
}

impl core::error::Error for Mismatch {}

/// Why public values are not the statement of a call ([`check_statement`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckRefusal {
    /// The public values are not a statement.
    PublicValues(Undecodable),
    /// The call has no statement.
    NoStatement(NoStatement),
    /// A field of the statement is not the call's.
    // boxed: an outcome holds an error record
    Mismatch(Box<Mismatch>),
}

impl fmt::Display for CheckRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicValues(e) => e.fmt(f),
            Self::NoStatement(e) => write!(f, "the call has no statement: {e}"),
            Self::Mismatch(e) => write!(f, "the statement is not the call's: {e}"),
        }
    }
}

impl core::error::Error for CheckRefusal {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::PublicValues(e) => Some(e),
            Self::NoStatement(e) => Some(e),
            Self::Mismatch(e) => Some(e.as_ref()),
        }
    }
}

/// A hash with `taggedHash_SHA-256(tag, ·)`'s prefix `SHA-256(tag) || SHA-256(tag)` absorbed. The tags are constants
/// of the domain-tag grammar, so nothing about them can fail.
fn tagged(tag: &str) -> Hashing<Sha256> {
    let t = Sha256::hash_parts(&[tag.as_bytes()]);
    let mut h = Hashing::new();
    h.update(&t);
    h.update(&t);
    h
}

fn finish(h: Hashing<Sha256>) -> [u8; 32] {
    *h.finish().output()
}

/// The program's identity, `taggedHash_SHA-256(PROGRAM_TAG, cbor(program))` (`jlvm.md` section 1), as
/// [`Program::id`] gives it under SHA-256.
pub fn program_digest(program: &Program) -> Result<[u8; 32], NoStatement> {
    let encoding = program.encode().map_err(|e| NoStatement::Program(Box::new(e)))?;
    let mut h = tagged(PROGRAM_TAG);
    h.update(&encoding);
    Ok(finish(h))
}

/// `taggedHash_SHA-256(tag, commit(value))`, the commitment streamed into the hash, or the ceiling it passes: checked
/// before anything is hashed.
fn value_digest(tag: &str, value: &Value) -> Result<[u8; 32], TooLarge> {
    let c = committable(value)?;
    let mut h = tagged(tag);
    c.stream_into(&mut h);
    Ok(finish(h))
}

/// The input data's digest, `taggedHash_SHA-256(INPUT_TAG, commit(data))`.
pub fn input_digest(data: &Value) -> Result<[u8; 32], NoStatement> {
    value_digest(INPUT_TAG, data).map_err(NoStatement::Input)
}

/// A result's digest, `taggedHash_SHA-256(RESULT_TAG, commit(value))`.
pub fn result_digest(value: &Value) -> Result<[u8; 32], NoStatement> {
    value_digest(RESULT_TAG, value).map_err(NoStatement::Result)
}

/// The host bindings' digest: [`BINDINGS_TAG`] over each binding's [`BINDING_TAG`] digest of `cbor(name) ||
/// commit(value)`, in name order (a map's, UTF-8 byte order). A map of values would drop a binding to null, which
/// differs from an unbound name. Every name's encoding (from its length) and then every commitment is checked against
/// the ceiling before anything is hashed; each name is then streamed from where it is, never copied or encoded whole.
pub fn bindings_digest(env: &BTreeMap<String, Value>) -> Result<[u8; 32], NoStatement> {
    let names = env
        .keys()
        .map(|name| {
            cbor::encodable_text(name).map_err(|cause| NoStatement::BindingName { name: Preview::of(name), cause })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let values = env
        .iter()
        .map(|(name, value)| {
            committable(value).map_err(|cause| NoStatement::BindingValue { name: Preview::of(name), cause })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut all = tagged(BINDINGS_TAG);
    for (name, value) in names.into_iter().zip(values) {
        let mut b = tagged(BINDING_TAG);
        name.stream_into(&mut b);
        value.stream_into(&mut b);
        all.update(&finish(b));
    }
    Ok(finish(all))
}

/// A `Crypto` error's committed cause: its family and that family's kind.
pub fn committed_cause(c: &CryptoCause) -> ZkJlvmCause {
    match c {
        CryptoCause::Signing { error } => ZkJlvmCause::ZkJlvmSigningCause(ZkJlvmSigningCause { signing: error.kind() }),
        CryptoCause::Sigma { error } => ZkJlvmCause::ZkJlvmSigmaCause(ZkJlvmSigmaCause { sigma: error.kind() }),
        CryptoCause::Zk { error } => ZkJlvmCause::ZkJlvmZkCause(ZkJlvmZkCause { zk: error.kind() }),
        CryptoCause::Groth16 { error } => ZkJlvmCause::ZkJlvmGroth16Cause(ZkJlvmGroth16Cause { groth16: error.kind() }),
        CryptoCause::Vrf { error } => ZkJlvmCause::ZkJlvmVrfCause(ZkJlvmVrfCause { vrf: error.kind() }),
        CryptoCause::Hash { error } => ZkJlvmCause::ZkJlvmHashCause(ZkJlvmHashCause { hash: error.kind() }),
        CryptoCause::Merkle { error } => ZkJlvmCause::ZkJlvmMerkleCause(ZkJlvmMerkleCause { merkle: error.kind() }),
        CryptoCause::Trie { error } => ZkJlvmCause::ZkJlvmTrieCause(ZkJlvmTrieCause { trie: error.kind() }),
        CryptoCause::Poseidon { error } => {
            ZkJlvmCause::ZkJlvmPoseidonCause(ZkJlvmPoseidonCause { poseidon: error.kind() })
        }
        CryptoCause::PoseidonMerkle { error } => {
            ZkJlvmCause::ZkJlvmPoseidonMerkleCause(ZkJlvmPoseidonMerkleCause { poseidon_merkle: error.kind() })
        }
    }
}

/// The statement's record of an error (`zk-jlvm.md` section 2): its kind, its `op`, and a `Crypto` error's cause by
/// its family and kind. Never its reason, which the vectors pin but no statement commits.
pub fn error_record(e: &JlvmError) -> ZkJlvmError {
    ZkJlvmError { error: e.kind(), op: e.site(), cause: e.cause().map(committed_cause) }
}

/// The call's language version.
fn language() -> u64 {
    u64::from(VERSION)
}

/// The call's gas schedule's version.
fn schedule() -> u64 {
    u64::from(GasSchedule::LATEST.version)
}

/// Runs `call`: the gas it used and its outcome as the statement commits it.
fn run<B: CryptoBackend>(jlvm: &Jlvm<B>, call: &Call) -> Result<(u64, ZkJlvmOutcome), NoStatement> {
    let config = Config { limit: GasLimit(Gas::new(call.gas_limit)), schedule: GasSchedule::LATEST };
    let outcome = jlvm.evaluate(&call.program, &call.data, &call.env, &config);
    let record = match &outcome.result {
        Ok(v) => ZkJlvmOutcome::ZkJlvmResult(ZkJlvmResult { result: result_digest(v)? }),
        Err(e) => ZkJlvmOutcome::ZkJlvmError(error_record(e)),
    };
    Ok((outcome.gas_used.value(), record))
}

/// The statement of `call` (`zk-jlvm.md` section 2): its digests, then its evaluation. A call with no statement is
/// refused before it is run when its program, data or bindings have no digest, and after it when its result has none.
pub fn statement<B: CryptoBackend>(jlvm: &Jlvm<B>, call: &Call) -> Result<ZkJlvmStatement, NoStatement> {
    let program = program_digest(&call.program)?;
    let input = input_digest(&call.data)?;
    let bindings = bindings_digest(&call.env)?;
    let (gas_used, outcome) = run(jlvm, call)?;
    Ok(ZkJlvmStatement {
        language: language(),
        schedule: schedule(),
        program,
        input,
        bindings,
        gas_limit: call.gas_limit,
        gas_used,
        outcome,
    })
}

/// The statement's canonical CBOR: what the guest commits as its public values.
pub fn public_values(s: &ZkJlvmStatement) -> Result<Vec<u8>, ToCborError> {
    s.to_cbor()
}

/// Whether `e` is a record an error has (`zk-jlvm.md` section 2): `op` exactly for the kinds with a site, and `cause`
/// for `Crypto` alone.
fn is_error_record(e: &ZkJlvmError) -> bool {
    let sited = match e.error {
        JlvmErrorKind::Type
        | JlvmErrorKind::Arity
        | JlvmErrorKind::Arithmetic
        | JlvmErrorKind::Domain
        | JlvmErrorKind::Crypto => true,
        JlvmErrorKind::Malformed | JlvmErrorKind::Limit | JlvmErrorKind::OutOfGas => false,
    };
    e.op.is_some() == sited && (e.cause.is_none() || e.error == JlvmErrorKind::Crypto)
}

/// Public values decoded as a statement: canonical CBOR of exactly one `zk-jlvm-statement`, nothing before or after,
/// that re-encodes to themselves, and whose outcome, if an error's, is a record an error has.
pub fn decode_statement(bytes: &[u8]) -> Result<ZkJlvmStatement, Undecodable> {
    let value = cbor::decode(bytes).map_err(Undecodable::Cbor)?;
    let statement = ZkJlvmStatement::from_value(&value).map_err(Undecodable::Statement)?;
    // one encoding per statement: anything the decoder tolerates that the encoder would not write is refused
    let again = public_values(&statement).map_err(Undecodable::Encode)?;
    if again.as_slice() != bytes {
        return Err(Undecodable::NotCanonical);
    }
    match &statement.outcome {
        ZkJlvmOutcome::ZkJlvmError(e) if !is_error_record(e) => Err(Undecodable::ErrorRecord(e.clone())),
        ZkJlvmOutcome::ZkJlvmError(_) | ZkJlvmOutcome::ZkJlvmResult(_) => Ok(statement),
    }
}

fn same<T: PartialEq>(expected: T, committed: T, mismatch: impl FnOnce(T, T) -> Mismatch) -> Result<(), CheckRefusal> {
    if expected == committed { Ok(()) } else { Err(CheckRefusal::Mismatch(Box::new(mismatch(expected, committed)))) }
}

/// Checks that `public_values` are the statement of `call` (`zk-jlvm.md` section 3), after `groth16_verify` has
/// accepted a proof of them under the guest's key: the statement it decodes to, or the first refusal, in this order.
/// The public values are decoded first ([`CheckRefusal::PublicValues`]). The fields the call alone gives are compared
/// next, before the call is run, the cheapest first: `language`, `schedule`, `gasLimit`, then the digests `program`,
/// `input` and `bindings`. The call is then run, and `gasUsed` and `outcome` compared. A field that differs is
/// [`CheckRefusal::Mismatch`], with the call's value and the committed one; a call with no statement is
/// [`CheckRefusal::NoStatement`], where its digest is computed.
pub fn check_statement<B: CryptoBackend>(
    jlvm: &Jlvm<B>,
    call: &Call,
    public_values: &[u8],
) -> Result<ZkJlvmStatement, CheckRefusal> {
    let committed = decode_statement(public_values).map_err(CheckRefusal::PublicValues)?;
    same(language(), committed.language, |expected, committed| Mismatch::Language { expected, committed })?;
    same(schedule(), committed.schedule, |expected, committed| Mismatch::Schedule { expected, committed })?;
    same(call.gas_limit, committed.gas_limit, |expected, committed| Mismatch::GasLimit { expected, committed })?;
    let program = program_digest(&call.program).map_err(CheckRefusal::NoStatement)?;
    same(program, committed.program, |expected, committed| Mismatch::Program { expected, committed })?;
    let input = input_digest(&call.data).map_err(CheckRefusal::NoStatement)?;
    same(input, committed.input, |expected, committed| Mismatch::Input { expected, committed })?;
    let bindings = bindings_digest(&call.env).map_err(CheckRefusal::NoStatement)?;
    same(bindings, committed.bindings, |expected, committed| Mismatch::Bindings { expected, committed })?;
    let (gas_used, outcome) = run(jlvm, call).map_err(CheckRefusal::NoStatement)?;
    same(gas_used, committed.gas_used, |expected, committed| Mismatch::GasUsed { expected, committed })?;
    if outcome == committed.outcome {
        Ok(committed)
    } else {
        Err(CheckRefusal::Mismatch(Box::new(Mismatch::Outcome { expected: outcome, committed: committed.outcome })))
    }
}
