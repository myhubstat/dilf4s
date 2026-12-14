//! Every way a parse or an evaluation can fail (`JlvmError.scala`). Evaluation failures are reported with the gas they
//! used ([`crate::Outcome`]).
//!
//! [`JlvmError`] is the native error: each kind carries a closed reason with structured payloads and the typed cause it
//! wraps, as the reference's does. Its wire view ([`JlvmErrorView`], generated from `shared/schemas/jlvm-errors.cddl`)
//! holds every normative field and no text: [`JlvmError::view`] projects each native reason onto the schema's, one
//! exhaustive match per native type, so a native case added here does not compile until it is projected. The native
//! error keeps what the schema leaves informative (the gas an evaluation would have needed, the typed cause of a
//! non-terminating decimal, a value encoder's refusal) and renders its message ([`Display`](core::fmt::Display)) for
//! presentation only.

use alloc::boxed::Box;
use core::fmt;

use dilf4s_core::cbor::TooLarge;
use dilf4s_core::codec::MAX_WIRE_PATH;
use dilf4s_core::generated::codec_errors::{NotJson, RenderError};
use dilf4s_core::generated::jlvm_errors as views;
use dilf4s_core::{CanonicalError, DecodeFailure, Preview, Value};
use dilf4s_proofs::trie::TrieKeyReason;

use crate::op::{Op, OpClass as _};
use crate::radix::InvalidIndex;

pub use dilf4s_core::generated::codec_errors::ValueKind;
pub use dilf4s_core::generated::jlvm_errors::{
    JlvmCryptoCause as CryptoCause, JlvmCryptoCauseKind as CryptoCauseKind, JlvmError as JlvmErrorView, JlvmErrorKind,
    JlvmOperationForm as OperationForm, JlvmSite as Site, JlvmTreeHead as TreeHead,
};

/// The kind of `v`, as a refusal names it.
pub const fn kind_of(v: &Value) -> ValueKind {
    dilf4s_core::codec::kind_of_value(v)
}

/// A size, count or index as the wire holds it: `usize` is at most 64 bits on every supported target.
fn size(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Where an error arose, as its `op` field holds it: an operation ([`Site::JlvmOp`]) or the `var` read of a computed
/// path ([`Site::Var`]).
pub trait AtSite {
    /// The site.
    fn site(self) -> Site;
}

impl AtSite for Site {
    fn site(self) -> Site {
        self
    }
}

impl AtSite for Op {
    fn site(self) -> Site {
        Site::JlvmOp(self)
    }
}

/// What the evaluator asks of an error beyond its kind.
pub trait ErrorSite {
    /// Where an operation-level error arose: its normative `op`. `None` for `Malformed`, `Limit` and `OutOfGas`.
    fn site(&self) -> Option<Site>;
}

// ------------------------------------------------------------------------------------------------ the error

/// A parse or evaluation failure (`JlvmError.scala`): its kind, the site of an operation-level kind, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JlvmError {
    /// Not a program of this language version.
    Malformed(MalformedReason),
    /// An operation received a value of the wrong kind.
    Type {
        /// Where it arose (normative).
        op: Site,
        /// What was wrong.
        reason: TypeReason,
    },
    /// An operation received the wrong number of arguments.
    Arity {
        /// Where it arose (normative).
        op: Site,
        /// The counts it takes.
        expected: ArgumentCount,
        /// The count it received.
        actual: usize,
    },
    /// Division by zero, an exponent out of range, a non-terminating rational where text is required.
    Arithmetic {
        /// Where it arose (normative).
        op: Site,
        /// What was wrong.
        reason: ArithmeticReason,
    },
    /// A value of the right kind outside the operation's domain.
    Domain {
        /// Where it arose (normative).
        op: Site,
        /// What was wrong.
        reason: DomainReason,
    },
    /// Malformed cryptographic input (a well-formed but invalid proof is false, not an error).
    Crypto {
        /// Where it arose (normative).
        op: Site,
        /// What was wrong, with the family's typed refusal when one refused.
        reason: CryptoReason,
    },
    /// A resource bound.
    Limit(LimitReason),
    /// The gas limit was reached.
    OutOfGas {
        /// The gas the evaluation would have used with the refused charge (saturating): informative, so not in the view.
        required: u64,
        /// The limit.
        available: u64,
    },
}

impl JlvmError {
    /// The error's kind (normative).
    pub const fn kind(&self) -> JlvmErrorKind {
        match self {
            Self::Malformed(_) => JlvmErrorKind::Malformed,
            Self::Type { .. } => JlvmErrorKind::Type,
            Self::Arity { .. } => JlvmErrorKind::Arity,
            Self::Arithmetic { .. } => JlvmErrorKind::Arithmetic,
            Self::Domain { .. } => JlvmErrorKind::Domain,
            Self::Crypto { .. } => JlvmErrorKind::Crypto,
            Self::Limit(_) => JlvmErrorKind::Limit,
            Self::OutOfGas { .. } => JlvmErrorKind::OutOfGas,
        }
    }

    /// A `Crypto` error's normative cause: the typed refusal of the family the operation called, when one refused.
    pub fn cause(&self) -> Option<&CryptoCause> {
        match self {
            Self::Crypto { reason: CryptoReason::Refused { cause, .. }, .. } => Some(cause),
            Self::Malformed(_)
            | Self::Type { .. }
            | Self::Arity { .. }
            | Self::Arithmetic { .. }
            | Self::Domain { .. }
            | Self::Crypto { .. }
            | Self::Limit(_)
            | Self::OutOfGas { .. } => None,
        }
    }

    /// The wire view (`jlvm-errors.cddl`): every normative field, each reason typed, no text.
    pub fn view(&self) -> JlvmErrorView {
        match self {
            Self::Malformed(r) => JlvmErrorView::Malformed { reason: r.view() },
            Self::Type { op, reason } => JlvmErrorView::Type { op: *op, reason: reason.view() },
            Self::Arity { op, expected, actual } => {
                JlvmErrorView::Arity { op: *op, expected: expected.view(), actual: size(*actual) }
            }
            Self::Arithmetic { op, reason } => JlvmErrorView::Arithmetic { op: *op, reason: reason.view() },
            Self::Domain { op, reason } => JlvmErrorView::Domain { op: *op, reason: reason.view() },
            Self::Crypto { op, reason } => {
                JlvmErrorView::Crypto { op: *op, reason: reason.view(), cause: self.cause().cloned() }
            }
            Self::Limit(r) => JlvmErrorView::Limit { reason: r.view() },
            Self::OutOfGas { available, .. } => JlvmErrorView::OutOfGas { available: *available },
        }
    }
}

impl ErrorSite for JlvmError {
    fn site(&self) -> Option<Site> {
        match self {
            Self::Type { op, .. }
            | Self::Arity { op, .. }
            | Self::Arithmetic { op, .. }
            | Self::Domain { op, .. }
            | Self::Crypto { op, .. } => Some(*op),
            Self::Malformed(_) | Self::Limit(_) | Self::OutOfGas { .. } => None,
        }
    }
}

/// A view's `op`: its error's normative site.
impl ErrorSite for JlvmErrorView {
    fn site(&self) -> Option<Site> {
        match self {
            Self::Type { op, .. }
            | Self::Arity { op, .. }
            | Self::Arithmetic { op, .. }
            | Self::Domain { op, .. }
            | Self::Crypto { op, .. } => Some(*op),
            Self::Malformed { .. } | Self::Limit { .. } | Self::OutOfGas { .. } => None,
        }
    }
}

impl fmt::Display for JlvmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(r) => r.fmt(f),
            Self::Type { reason, .. } => reason.fmt(f),
            Self::Arity { expected, actual, .. } => write!(f, "takes {expected} arguments, got {actual}"),
            Self::Arithmetic { reason, .. } => reason.fmt(f),
            Self::Domain { reason, .. } => reason.fmt(f),
            Self::Crypto { reason, .. } => reason.fmt(f),
            Self::Limit(r) => r.fmt(f),
            Self::OutOfGas { required, available } => {
                write!(f, "out of gas: {required} required, {available} available")
            }
        }
    }
}

impl core::error::Error for JlvmError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Malformed(r) => r.source(),
            Self::Domain { reason, .. } => reason.source(),
            Self::Crypto { reason, .. } => reason.source(),
            Self::Limit(r) => r.source(),
            Self::Type { .. } | Self::Arity { .. } | Self::Arithmetic { .. } | Self::OutOfGas { .. } => None,
        }
    }
}

// ------------------------------------------------------------------------------------------------ payloads

/// A number.
pub const NUMBER: &[ValueKind] = &[ValueKind::Int, ValueKind::Rational];

/// Which argument, or which part of one, an error is about (`JlvmError.Role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// An operation's argument.
    Argument,
    /// A key.
    Key,
    /// An array of keys.
    Keys,
    /// A trie key mode.
    Mode,
    /// Claimed trie entries.
    Entries,
    /// A trie prefix.
    Prefix,
    /// A trie range's lower bound.
    From,
    /// A trie range's upper bound.
    Until,
    /// A root.
    Root,
    /// A leaf.
    Leaf,
    /// An RFC 6962 leaf.
    Rfc6962Leaf,
    /// A tree head's root.
    HeadRoot(TreeHead),
    /// A leaf index.
    Index,
    /// A sibling list.
    Siblings,
    /// A Poseidon Merkle tree's depth.
    Depth,
    /// A Groth16 verifying key.
    Vkey,
    /// Groth16 public values.
    PublicValues,
    /// A proof.
    Proof,
    /// A VRF public key.
    PublicKey,
    /// A VRF input.
    Alpha,
    /// A BN254 sum's first point.
    A,
    /// A BN254 sum's second point.
    B,
    /// A BN254 product's point.
    Point,
    /// A BN254 product's scalar.
    Scalar,
    /// A BN254 sum.
    Sum,
    /// A BN254 pairing.
    Pairing,
    /// A Poseidon input, by index.
    Input(usize),
    /// A sibling, by index.
    Sibling(usize),
    /// A pairing's pair, by index.
    Pair(usize),
    /// A pair's G1 point.
    PairG1(usize),
    /// A pair's G2 point.
    PairG2(usize),
    /// A computed `var` path.
    Path,
    /// A computed path's segment.
    Segment,
    /// A spread's argument.
    Spread,
}

impl Role {
    /// The wire view (`jlvm-role`).
    pub fn view(self) -> views::JlvmRole {
        use views::JlvmRole as W;
        match self {
            Self::Argument => W::Argument,
            Self::Key => W::Key,
            Self::Keys => W::Keys,
            Self::Mode => W::Mode,
            Self::Entries => W::Entries,
            Self::Prefix => W::Prefix,
            Self::From => W::From,
            Self::Until => W::Until,
            Self::Root => W::Root,
            Self::Leaf => W::Leaf,
            Self::Rfc6962Leaf => W::Rfc6962Leaf,
            Self::HeadRoot(head) => W::HeadRoot { head },
            Self::Index => W::Index,
            Self::Siblings => W::Siblings,
            Self::Depth => W::Depth,
            Self::Vkey => W::Vkey,
            Self::PublicValues => W::PublicValues,
            Self::Proof => W::Proof,
            Self::PublicKey => W::PublicKey,
            Self::Alpha => W::Alpha,
            Self::A => W::A,
            Self::B => W::B,
            Self::Point => W::Point,
            Self::Scalar => W::Scalar,
            Self::Sum => W::Sum,
            Self::Pairing => W::Pairing,
            Self::Input(i) => W::Input { index: size(i) },
            Self::Sibling(i) => W::Sibling { index: size(i) },
            Self::Pair(i) => W::Pair { index: size(i) },
            Self::PairG1(i) => W::PairG1 { index: size(i) },
            Self::PairG2(i) => W::PairG2 { index: size(i) },
            Self::Path => W::Path,
            Self::Segment => W::Segment,
            Self::Spread => W::Spread,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(i) => write!(f, "input[{i}]"),
            Self::Sibling(i) => write!(f, "sibling[{i}]"),
            Self::Pair(i) => write!(f, "pair[{i}]"),
            Self::PairG1(i) => write!(f, "pair[{i}].g1"),
            Self::PairG2(i) => write!(f, "pair[{i}].g2"),
            Self::HeadRoot(h) => write!(f, "{h}.root"),
            Self::Argument => f.write_str("argument"),
            Self::Key => f.write_str("key"),
            Self::Keys => f.write_str("keys"),
            Self::Mode => f.write_str("mode"),
            Self::Entries => f.write_str("entries"),
            Self::Prefix => f.write_str("prefix"),
            Self::From => f.write_str("from"),
            Self::Until => f.write_str("until"),
            Self::Root => f.write_str("root"),
            Self::Leaf => f.write_str("leaf"),
            Self::Rfc6962Leaf => f.write_str("an rfc6962 leaf"),
            Self::Index => f.write_str("index"),
            Self::Siblings => f.write_str("siblings"),
            Self::Depth => f.write_str("depth"),
            Self::Vkey => f.write_str("vkey"),
            Self::PublicValues => f.write_str("publicValues"),
            Self::Proof => f.write_str("proof"),
            Self::PublicKey => f.write_str("pk"),
            Self::Alpha => f.write_str("alpha"),
            Self::A => f.write_str("a"),
            Self::B => f.write_str("b"),
            Self::Point => f.write_str("point"),
            Self::Scalar => f.write_str("scalar"),
            Self::Sum => f.write_str("a + b"),
            Self::Pairing => f.write_str("a pair"),
            Self::Path => f.write_str("a computed path"),
            Self::Segment => f.write_str("a path segment"),
            Self::Spread => f.write_str("a spread argument"),
        }
    }
}

/// What builds a value a weight or canonical-form bound refused (`JlvmError.Construct`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Construct {
    /// An operation's result.
    Operation(Op),
    /// An array literal.
    ArrayLiteral,
    /// An object literal.
    ObjectLiteral,
}

impl Construct {
    /// The wire view (`jlvm-construct`).
    pub const fn view(self) -> views::JlvmConstruct {
        match self {
            Self::Operation(op) => views::JlvmConstruct::Operation { op },
            Self::ArrayLiteral => views::JlvmConstruct::ArrayLiteral,
            Self::ObjectLiteral => views::JlvmConstruct::ObjectLiteral,
        }
    }
}

impl From<Op> for Construct {
    fn from(op: Op) -> Self {
        Self::Operation(op)
    }
}

impl fmt::Display for Construct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(op) => f.write_str(op.wire()),
            Self::ArrayLiteral => f.write_str("array"),
            Self::ObjectLiteral => f.write_str("object"),
        }
    }
}

/// The argument counts an operation or a form takes (`JlvmError.ArgumentCount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArgumentCount {
    /// Exactly this many.
    Exactly(usize),
    /// From the first to the second, inclusive.
    Between(usize, usize),
    /// At least this many.
    AtLeast(usize),
}

impl ArgumentCount {
    /// The wire view (`jlvm-argument-count`).
    pub fn view(self) -> views::JlvmArgumentCount {
        match self {
            Self::Exactly(n) => views::JlvmArgumentCount::Exactly { count: size(n) },
            Self::Between(lo, hi) => views::JlvmArgumentCount::Between { min: size(lo), max: size(hi) },
            Self::AtLeast(lo) => views::JlvmArgumentCount::AtLeast { min: size(lo) },
        }
    }
}

impl fmt::Display for ArgumentCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exactly(n) => write!(f, "{n}"),
            Self::Between(lo, hi) => write!(f, "{lo} to {hi}"),
            Self::AtLeast(lo) => write!(f, "at least {lo}"),
        }
    }
}

/// A name that is not an operation although it reads like one (`JlvmError.RemovedOp`, `Parser.Removed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RemovedOp {
    /// `prove_dlog_verify`.
    ProveDlog,
    /// `prove_dhtuple_verify`.
    ProveDhTuple,
    /// `mpt_verify`.
    Mpt,
    /// `mpt_prefix_verify`.
    MptPrefix,
    /// `smt_verify`.
    Smt,
    /// `noop`.
    Noop,
}

impl RemovedOp {
    /// The removed name, if `name` is one.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "prove_dlog_verify" => Some(Self::ProveDlog),
            "prove_dhtuple_verify" => Some(Self::ProveDhTuple),
            "mpt_verify" => Some(Self::Mpt),
            "mpt_prefix_verify" => Some(Self::MptPrefix),
            "smt_verify" => Some(Self::Smt),
            "noop" => Some(Self::Noop),
            _ => None,
        }
    }

    /// The name.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::ProveDlog => "prove_dlog_verify",
            Self::ProveDhTuple => "prove_dhtuple_verify",
            Self::Mpt => "mpt_verify",
            Self::MptPrefix => "mpt_prefix_verify",
            Self::Smt => "smt_verify",
            Self::Noop => "noop",
        }
    }

    /// What to write instead.
    pub const fn hint(self) -> &'static str {
        match self {
            Self::ProveDlog => "use a one-leaf sigma_verify over {\"type\": \"dlog\"} (docs/specs/sigma.md)",
            Self::ProveDhTuple => "use a one-leaf sigma_verify over {\"type\": \"dhtuple\"} (docs/specs/sigma.md)",
            Self::Mpt | Self::Smt => "use trie_verify (docs/specs/trie.md)",
            Self::MptPrefix => "use trie_prefix_verify (docs/specs/trie.md)",
            Self::Noop => "omit it: it does nothing",
        }
    }

    /// The wire view (`jlvm-removed-op`).
    pub const fn view(self) -> views::JlvmRemovedOp {
        match self {
            Self::ProveDlog => views::JlvmRemovedOp::ProveDlogVerify,
            Self::ProveDhTuple => views::JlvmRemovedOp::ProveDhtupleVerify,
            Self::Mpt => views::JlvmRemovedOp::MptVerify,
            Self::MptPrefix => views::JlvmRemovedOp::MptPrefixVerify,
            Self::Smt => views::JlvmRemovedOp::SmtVerify,
            Self::Noop => views::JlvmRemovedOp::Noop,
        }
    }
}

/// A name that heads an array and reads as a call (`JlvmError.CallName`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallName {
    /// An operation, as it was spelled.
    Operation(Op, Preview),
    /// `var`.
    Variable,
    /// A removed name.
    Removed(RemovedOp),
}

impl CallName {
    /// The call name `text` is, if it is one.
    pub fn parse(text: &str) -> Option<Self> {
        if text == "var" {
            Some(Self::Variable)
        } else if let Some(r) = RemovedOp::from_name(text) {
            Some(Self::Removed(r))
        } else {
            Op::from_name(text).map(|op| Self::Operation(op, Preview::of(text)))
        }
    }

    /// The wire view (`jlvm-call-name`).
    pub fn view(&self) -> views::JlvmCallName {
        match self {
            Self::Operation(op, name) => views::JlvmCallName::Operation { op: *op, name: name.clone() },
            Self::Variable => views::JlvmCallName::Variable,
            Self::Removed(op) => views::JlvmCallName::Removed { op: op.view() },
        }
    }
}

impl fmt::Display for CallName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(_, name) => write!(f, "\"{}\"", name.short()),
            Self::Variable => f.write_str("\"var\""),
            Self::Removed(op) => write!(f, "\"{}\"", op.wire()),
        }
    }
}

/// Why a `var` path's text does not parse (`JlvmError.PathRefusal`): in a program it is `Malformed`, computed at run
/// time a `Domain` error of the `var` read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathRefusal {
    /// An empty segment in the path.
    EmptyPathSegment(Preview),
    /// An empty binding name: `$` alone or `$` before a `.`.
    EmptyBindingName(Preview),
}

impl PathRefusal {
    /// The wire view (`jlvm-path-refusal`).
    pub fn view(&self) -> views::JlvmPathRefusal {
        match self {
            Self::EmptyPathSegment(path) => views::JlvmPathRefusal::EmptyPathSegment { path: path.clone() },
            Self::EmptyBindingName(path) => views::JlvmPathRefusal::EmptyBindingName { path: path.clone() },
        }
    }
}

impl fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPathSegment(p) => write!(f, "empty segment in var path {p}"),
            Self::EmptyBindingName(p) => write!(f, "empty binding name in {p}"),
        }
    }
}

// ------------------------------------------------------------------------------------------------ reasons

/// Why a text or form is not a program (`JlvmError.MalformedReason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MalformedReason {
    /// The strict parser or the canonical CBOR decoder refused it.
    Canonical(CanonicalError),
    /// The strict parser or the canonical CBOR decoder refused the data's text or encoding (jlvm.md section 7, "Inputs
    /// and results").
    Data(CanonicalError),
    /// A canonical form that is not a `jlvm-program`, as its generated decoder refuses it: the path is from the form's
    /// root.
    Decode(DecodeFailure),
    /// The surface text is not JSON.
    NotJson,
    /// A literal or default with no JSON rendering within the rendering bound: a program's surface cannot be written
    /// ([`crate::render`]).
    Render(RenderError),
    /// A literal or default holding text that reads as `0x` hex, which would read back as bytes: a program's surface
    /// cannot be written ([`crate::render`]).
    HexTextSurface,
    /// A form's node without its one sub-expression: the evaluator's own fault, never an input's.
    MissingSubexpression,
    /// `object` given other than an object.
    ObjectShape,
    /// A `var` path of the wrong shape.
    VarPathShape,
    /// `var` given other than a path or `[path, default]`.
    VarArguments,
    /// An object or array `var` default that is not quoted.
    UnquotedDefault,
    /// A `var` path that does not parse.
    VarPath(PathRefusal),
    /// A `var` path with no text form.
    UnspellablePath(Preview),
    /// A null `var` default.
    NullDefault,
    /// A spread of an operation that does not spread.
    SpreadUnsupported(Op),
    /// A spread of an argument list.
    SpreadArgumentList(Op),
    /// A spread whose argument is always of a kind that is not an array.
    SpreadKind {
        /// The operation.
        op: Op,
        /// Its argument's kind.
        actual: ValueKind,
    },
    /// A data path starting with a name `let` binds.
    BindingShadow {
        /// The path.
        path: Preview,
        /// The bound name.
        name: Preview,
    },
    /// An object literal's keys are not a map's.
    ObjectKey(CanonicalError),
    /// A special form given the wrong number of arguments.
    FormArguments {
        /// The form.
        op: Op,
        /// The counts it takes.
        expected: ArgumentCount,
        /// The count it received.
        actual: usize,
    },
    /// A name `let` cannot bind.
    BindingName(Preview),
    /// A `let` binding that is not `[name, expression]`.
    BindingShape,
    /// `let` given other than `[bindings, body]`.
    BindingsShape,
    /// `let` binding a name twice.
    DuplicateBinding,
    /// A `$name` read with nothing bound to it.
    UnboundBinding(Preview),
    /// An operation dispatched where it has no handler: the evaluator's own fault, never an input's.
    UnsupportedOperation {
        /// The operation.
        op: Op,
        /// The dispatcher.
        form: OperationForm,
    },
    /// An operation whose deduplicating index lost a node: the evaluator's own fault, never an input's, and never
    /// recorded in a vector (`jlvm-malformed-reason`'s `IndexFault`), with the index's refusal.
    IndexFault(Op, InvalidIndex),
    /// An array whose first element reads as a call.
    ArrayCall(CallName),
    /// A removed operation.
    RemovedOperation(RemovedOp),
    /// An unknown operation.
    UnknownOperation(Preview),
}

impl MalformedReason {
    /// The wire view (`jlvm-malformed-reason`).
    pub fn view(&self) -> views::JlvmMalformedReason {
        use views::JlvmMalformedReason as W;
        match self {
            Self::Canonical(cause) => W::Canonical { cause: cause.clone() },
            Self::Data(cause) => W::Data { cause: cause.clone() },
            Self::Decode(f) => W::Decode {
                reason: f.reason.clone(),
                path: f.path.iter().take(MAX_WIRE_PATH).cloned().collect(),
                depth: size(f.path.len()),
            },
            Self::NotJson => W::NotJson,
            Self::Render(cause) => W::Render { cause: cause.clone() },
            Self::HexTextSurface => W::HexTextSurface,
            Self::MissingSubexpression => W::MissingSubexpression,
            Self::ObjectShape => W::ObjectShape,
            Self::VarPathShape => W::VarPathShape,
            Self::VarArguments => W::VarArguments,
            Self::UnquotedDefault => W::UnquotedDefault,
            Self::VarPath(r) => W::VarPath { refusal: r.view() },
            Self::UnspellablePath(path) => W::UnspellablePath { path: path.clone() },
            Self::NullDefault => W::NullDefault,
            Self::SpreadUnsupported(op) => W::SpreadUnsupported { op: *op },
            Self::SpreadArgumentList(op) => W::SpreadArgumentList { op: *op },
            Self::SpreadKind { op, actual } => W::SpreadKind { op: *op, actual: *actual },
            Self::BindingShadow { path, name } => W::BindingShadow { path: path.clone(), name: name.clone() },
            Self::ObjectKey(cause) => W::ObjectKey { cause: cause.clone() },
            Self::FormArguments { op, expected, actual } => {
                W::FormArguments { op: *op, expected: expected.view(), actual: size(*actual) }
            }
            Self::BindingName(name) => W::BindingName { name: name.clone() },
            Self::BindingShape => W::BindingShape,
            Self::BindingsShape => W::BindingsShape,
            Self::DuplicateBinding => W::DuplicateBinding,
            Self::UnboundBinding(name) => W::UnboundBinding { name: name.clone() },
            Self::UnsupportedOperation { op, form } => W::UnsupportedOperation { op: *op, form: *form },
            Self::IndexFault(op, _) => W::IndexFault { op: *op },
            Self::ArrayCall(call) => W::ArrayCall { call: call.view() },
            Self::RemovedOperation(op) => W::RemovedOperation { op: op.view() },
            Self::UnknownOperation(name) => W::UnknownOperation { name: name.clone() },
        }
    }

    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Canonical(e) | Self::Data(e) | Self::ObjectKey(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Render(e) => Some(e),
            Self::IndexFault(_, e) => Some(e),
            Self::NotJson
            | Self::HexTextSurface
            | Self::MissingSubexpression
            | Self::ObjectShape
            | Self::VarPathShape
            | Self::VarArguments
            | Self::UnquotedDefault
            | Self::VarPath(_)
            | Self::UnspellablePath(_)
            | Self::NullDefault
            | Self::SpreadUnsupported(_)
            | Self::SpreadArgumentList(_)
            | Self::SpreadKind { .. }
            | Self::BindingShadow { .. }
            | Self::FormArguments { .. }
            | Self::BindingName(_)
            | Self::BindingShape
            | Self::BindingsShape
            | Self::DuplicateBinding
            | Self::UnboundBinding(_)
            | Self::UnsupportedOperation { .. }
            | Self::ArrayCall(_)
            | Self::RemovedOperation(_)
            | Self::UnknownOperation(_) => None,
        }
    }
}

impl fmt::Display for MalformedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canonical(e) => e.fmt(f),
            Self::Data(e) => write!(f, "the data: {e}"),
            Self::Decode(e) => write!(f, "not a canonical program: {e}"),
            Self::NotJson => f.write_str("not JSON"),
            Self::Render(e) => write!(f, "a literal has no surface form: {e}"),
            Self::HexTextSurface => {
                f.write_str("a literal holding 0x-hex text has no surface form: it would read back as bytes")
            }
            Self::MissingSubexpression => f.write_str("the form has no sub-expression"),
            Self::ObjectShape => f.write_str("object takes an object: {\"object\": {key: expression, ...}}"),
            Self::VarPathShape => f.write_str("a var path is text, an integer, or an expression computing one"),
            Self::VarArguments => f.write_str("var takes a path, or [path, default]"),
            Self::UnquotedDefault => f.write_str(
                "a var default is a literal value: quote an object or array default with {\"literal\": ...}",
            ),
            Self::VarPath(r) => r.fmt(f),
            Self::UnspellablePath(p) => write!(
                f,
                "the var path {p} has no text form: it reads back as another path; read a key holding '.', an empty \
                 key or a key starting with '$' with the exact-segment form {{\"var\": [[...]]}}"
            ),
            Self::NullDefault => {
                f.write_str("a var default is never null: the canonical form cannot tell it from no default")
            }
            Self::SpreadUnsupported(op) => write!(f, "{} does not spread its argument", op.wire()),
            Self::SpreadArgumentList(op) => {
                write!(f, "a spread {} takes one expression, not an argument list", op.wire())
            }
            Self::SpreadKind { op, actual } => {
                write!(f, "a spread {} takes an array, and its argument is always of kind {actual}", op.wire())
            }
            Self::BindingShadow { path, name } => write!(
                f,
                "{path} starts with {name}, which let binds: read the binding with a leading '$', the data as \
                 {{\"var\": [[name, ...]]}}, or a callback element's field as \"$current.\" and the name"
            ),
            Self::ObjectKey(e) => write!(f, "an object key is not well-formed: {e}"),
            Self::FormArguments { op, expected, actual } => {
                write!(f, "{} takes {expected} arguments, got {actual}", op.wire())
            }
            Self::BindingName(n) => {
                write!(f, "let cannot bind {n}: names are non-empty, without '.' or a leading '$'")
            }
            Self::BindingShape => f.write_str("a let binding is [name, expression]"),
            Self::BindingsShape => f.write_str("let takes [bindings, body]"),
            Self::DuplicateBinding => f.write_str("let binds a name twice"),
            Self::UnboundBinding(n) => write!(f, "the binding {n} is not bound"),
            Self::UnsupportedOperation { op, form } => write!(f, "{} has no {form} form", op.wire()),
            Self::IndexFault(op, _) => write!(f, "{}: the evaluator's deduplicating index is inconsistent", op.wire()),
            Self::ArrayCall(call) => {
                let suggestion = match call {
                    CallName::Removed(op) => alloc::format!("\"{}\" is not an operation: {}", op.wire(), op.hint()),
                    CallName::Operation(..) | CallName::Variable => {
                        alloc::format!("write the call as {{{call}: [...]}}")
                    }
                };
                write!(
                    f,
                    "an array may not start with {call}, which reads as a call: {suggestion}; quote data as \
                     {{\"literal\": [...]}}, or start it with {{\"literal\": {call}}}"
                )
            }
            Self::RemovedOperation(op) => write!(f, "\"{}\" is not an operation: {}", op.wire(), op.hint()),
            Self::UnknownOperation(n) => write!(
                f,
                "unknown operation {n}: write single-key data as {{\"object\": {{...}}}} or {{\"literal\": {{...}}}}"
            ),
        }
    }
}

/// Why an operation's argument is of the wrong kind (`JlvmError.TypeReason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeReason {
    /// One of `expected`, got `actual`.
    Expected {
        /// The kinds it takes.
        expected: &'static [ValueKind],
        /// The kind it received.
        actual: ValueKind,
        /// Which argument.
        role: Role,
    },
    /// Two values that do not order.
    Ordering(ValueKind, ValueKind),
    /// A value with no length.
    Length(ValueKind),
    /// A value with no text rendering.
    TextRendering(ValueKind),
    /// A membership test of these kinds.
    Membership {
        /// The needle's kind.
        needle: ValueKind,
        /// The haystack's kind.
        haystack: ValueKind,
    },
    /// A trie entry that is not `[key, value]` with a value.
    Entry,
}

impl TypeReason {
    /// The wire view (`jlvm-type-reason`).
    pub fn view(&self) -> views::JlvmTypeReason {
        use views::JlvmTypeReason as W;
        match self {
            Self::Expected { expected, actual, role } => {
                W::Expected { expected: expected.to_vec(), actual: *actual, role: role.view() }
            }
            Self::Ordering(left, right) => W::Ordering { left: *left, right: *right },
            Self::Length(actual) => W::Length { actual: *actual },
            Self::TextRendering(actual) => W::TextRendering { actual: *actual },
            Self::Membership { needle, haystack } => W::Membership { needle: *needle, haystack: *haystack },
            Self::Entry => W::Entry,
        }
    }
}

impl fmt::Display for TypeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expected { expected, actual, role } => {
                write!(f, "{role}: expected ")?;
                for (i, k) in expected.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" or ")?;
                    }
                    k.fmt(f)?;
                }
                write!(f, ", got {actual}")
            }
            Self::Ordering(a, b) => write!(f, "cannot order {a} and {b}"),
            Self::Length(k) => write!(f, "cannot take the length of {k}"),
            Self::TextRendering(k) => write!(f, "cannot render {k} as text"),
            Self::Membership { needle, haystack } => write!(f, "cannot look for {needle} in {haystack}"),
            Self::Entry => f.write_str("an entry is [key, value], with a value"),
        }
    }
}

/// Why an arithmetic operation has no result (`JlvmError.ArithmeticReason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArithmeticReason {
    /// Division by zero.
    DivisionByZero,
    /// An exponent that is not an integer in `-limit..limit`.
    ExponentRange(u64),
    /// A rational with no finite decimal form, by its sign and the bit lengths of its numerator's magnitude and its
    /// denominator (conformance.md section 8).
    NonTerminatingDecimal {
        /// Whether the rational is negative.
        negative: bool,
        /// The bit length of the numerator's magnitude.
        numerator_bits: u64,
        /// The denominator's bit length.
        denominator_bits: u64,
        /// The decimal renderer's refusal: native only, as the bit lengths say all the wire needs.
        cause: NotJson,
    },
}

impl ArithmeticReason {
    /// The wire view (`jlvm-arithmetic-reason`).
    pub const fn view(self) -> views::JlvmArithmeticReason {
        match self {
            Self::DivisionByZero => views::JlvmArithmeticReason::DivisionByZero,
            Self::ExponentRange(limit) => views::JlvmArithmeticReason::ExponentRange { limit },
            Self::NonTerminatingDecimal { negative, numerator_bits, denominator_bits, .. } => {
                views::JlvmArithmeticReason::NonTerminatingDecimal { negative, numerator_bits, denominator_bits }
            }
        }
    }
}

impl fmt::Display for ArithmeticReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DivisionByZero => f.write_str("division by zero"),
            Self::ExponentRange(n) => write!(f, "the exponent must be an integer in -{n}..{n}"),
            Self::NonTerminatingDecimal { negative, numerator_bits, denominator_bits, .. } => {
                let sign = if *negative { "negative " } else { "" };
                write!(f, "a {sign}rational of {numerator_bits}/{denominator_bits} bits has no finite decimal form")
            }
        }
    }
}

/// Why a value of the right kind is outside an operation's domain (`JlvmError.DomainReason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainReason {
    /// An empty `split` separator.
    EmptySeparator,
    /// Text that is not `0x` and lowercase hex.
    InvalidHex,
    /// A negative integer where an unsigned one is required.
    NegativeInteger,
    /// An integer path segment wider than 64 bits.
    PathSegmentWidth,
    /// A Merkle profile other than `"rfc6962"`.
    MerkleProfile,
    /// A trie key mode that is not `{"fixed": n}` or `{"variable": max}`.
    TrieModeShape,
    /// A trie key mode whose width the trie refuses (`FixedWidth` or `VariableWidth`, trie.md section 1).
    TrieMode(TrieKeyReason),
    /// A width outside `0..max`.
    IntegerWidth(u64),
    /// An integer that does not fit in this many bytes.
    IntegerDoesNotFit(u64),
    /// A path computed at run time that does not parse.
    ComputedPath(PathRefusal),
}

impl DomainReason {
    /// The wire view (`jlvm-domain-reason`).
    pub fn view(&self) -> views::JlvmDomainReason {
        use views::JlvmDomainReason as W;
        match self {
            Self::EmptySeparator => W::EmptySeparator,
            Self::InvalidHex => W::InvalidHex,
            Self::NegativeInteger => W::NegativeInteger,
            Self::PathSegmentWidth => W::PathSegmentWidth,
            Self::MerkleProfile => W::MerkleProfile,
            Self::TrieModeShape => W::TrieModeShape,
            Self::TrieMode(reason) => W::TrieMode { reason: reason.clone() },
            Self::IntegerWidth(max) => W::IntegerWidth { max: *max },
            Self::IntegerDoesNotFit(width) => W::IntegerDoesNotFit { width: *width },
            Self::ComputedPath(r) => W::ComputedPath { refusal: r.view() },
        }
    }

    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::TrieMode(r) => Some(r),
            Self::EmptySeparator
            | Self::InvalidHex
            | Self::NegativeInteger
            | Self::PathSegmentWidth
            | Self::MerkleProfile
            | Self::TrieModeShape
            | Self::IntegerWidth(_)
            | Self::IntegerDoesNotFit(_)
            | Self::ComputedPath(_) => None,
        }
    }
}

impl fmt::Display for DomainReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySeparator => f.write_str("the separator must not be empty"),
            Self::InvalidHex => f.write_str("expected 0x followed by an even number of lowercase hex digits"),
            Self::NegativeInteger => f.write_str("negative integer"),
            Self::PathSegmentWidth => f.write_str("an integer path segment must fit in 64 bits"),
            Self::MerkleProfile => f.write_str("the only optional profile is \"rfc6962\""),
            Self::TrieModeShape => f.write_str("a mode is {\"fixed\": n} or {\"variable\": max}"),
            Self::TrieMode(TrieKeyReason::FixedWidth { maximum }) => {
                write!(f, "fixed key length must be 1..{maximum}")
            }
            Self::TrieMode(TrieKeyReason::VariableWidth { maximum }) => {
                write!(f, "variable key limit must be 0..{maximum}")
            }
            Self::TrieMode(
                r @ (TrieKeyReason::FixedLength { .. }
                | TrieKeyReason::VariableLength { .. }
                | TrieKeyReason::StoreMode { .. }
                | TrieKeyReason::KeyOrder),
            ) => write!(f, "the trie key mode: {r}"),
            Self::IntegerWidth(n) => write!(f, "the width must be in 0..{n}"),
            Self::IntegerDoesNotFit(w) => write!(f, "the integer does not fit in {w} bytes"),
            Self::ComputedPath(r) => r.fmt(f),
        }
    }
}

/// Why a cryptographic operation's input is malformed (`JlvmError.CryptoReason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoReason {
    /// The family the operation called refused this argument.
    Refused {
        /// The family's typed refusal (the error's normative `cause`), boxed: a family's typed reasons (a decoder's
        /// refusal among them) are wide, and every `Result` of the evaluator carries this error.
        cause: Box<CryptoCause>,
        /// Which argument.
        role: Role,
    },
    /// An operation with no cryptographic handler: the evaluator's own fault, never an input's.
    Unavailable,
    /// `ecrecover`'s signature recovers no key.
    NoRecoveredKey,
    /// An argument of the wrong width.
    ByteWidth {
        /// Which argument.
        role: Role,
        /// The width it takes.
        expected: usize,
        /// Its width.
        actual: usize,
    },
    /// Too many pairing pairs.
    PairCount {
        /// The most.
        max: usize,
        /// The count.
        actual: usize,
    },
    /// A pair that is not `[g1, g2]`.
    PairWidth {
        /// The pair.
        index: usize,
        /// Its element count.
        actual: usize,
    },
    /// A tree head whose size is not a tree size.
    TreeSize(TreeHead),
    /// A tree head that is not `{root, size}`.
    TreeHead(TreeHead),
}

impl CryptoReason {
    /// The wire view (`jlvm-crypto-reason`); a refusal's cause is the error's own field.
    pub fn view(&self) -> views::JlvmCryptoReason {
        use views::JlvmCryptoReason as W;
        match self {
            Self::Refused { role, .. } => W::Refused { role: role.view() },
            Self::Unavailable => W::Unavailable,
            Self::NoRecoveredKey => W::NoRecoveredKey,
            Self::ByteWidth { role, expected, actual } => {
                W::ByteWidth { role: role.view(), expected: size(*expected), actual: size(*actual) }
            }
            Self::PairCount { max, actual } => W::PairCount { max: size(*max), actual: size(*actual) },
            Self::PairWidth { index, actual } => W::PairWidth { index: size(*index), actual: size(*actual) },
            Self::TreeSize(head) => W::TreeSize { head: *head },
            Self::TreeHead(head) => W::TreeHead { head: *head },
        }
    }

    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Refused { cause, .. } => Some(family_error(cause)),
            Self::Unavailable
            | Self::NoRecoveredKey
            | Self::ByteWidth { .. }
            | Self::PairCount { .. }
            | Self::PairWidth { .. }
            | Self::TreeSize(_)
            | Self::TreeHead(_) => None,
        }
    }
}

impl fmt::Display for CryptoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { cause, role } => write!(f, "{role}: {cause}"),
            Self::Unavailable => f.write_str("not available yet"),
            Self::NoRecoveredKey => {
                f.write_str("the signature recovers no key (r or s out of range, high s, or r not an x-coordinate)")
            }
            Self::ByteWidth { role, expected, actual } => write!(f, "{role}: expected {expected} bytes, got {actual}"),
            Self::PairCount { max, actual } => write!(f, "at most {max} pairs, got {actual}"),
            Self::PairWidth { index, actual } => write!(f, "pair[{index}]: expected [g1, g2], got {actual} elements"),
            Self::TreeSize(h) => write!(f, "{h}.size is a tree size"),
            Self::TreeHead(h) => write!(f, "{h} is a tree head {{root, size}}"),
        }
    }
}

/// The refusing family's own typed error inside a [`CryptoCause`]: what a `Crypto` error's `source()` is.
pub fn family_error(cause: &CryptoCause) -> &(dyn core::error::Error + 'static) {
    match cause {
        CryptoCause::Signing { error } => error,
        CryptoCause::Sigma { error } => error,
        CryptoCause::Zk { error } => error,
        CryptoCause::Groth16 { error } => error,
        CryptoCause::Vrf { error } => error,
        CryptoCause::Hash { error } => error,
        CryptoCause::Merkle { error } => error,
        CryptoCause::Trie { error } => error,
        CryptoCause::Poseidon { error } => error,
        CryptoCause::PoseidonMerkle { error } => error,
    }
}

/// Which resource bound refused (`JlvmError.LimitReason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitReason {
    /// An operand, or a result checked before it is computed, past the number bound.
    NumberBits {
        /// The operation.
        op: Op,
        /// The bound.
        max: u64,
    },
    /// A result past the weight bound.
    ValueWeight {
        /// What built it.
        at: Construct,
        /// The bound.
        max: u64,
    },
    /// A result the canonical value model refused (its depth, or a duplicate key).
    Canonical {
        /// What built it.
        at: Construct,
        /// The refusal.
        cause: CanonicalError,
    },
    /// A value whose encoding, or a byte string, passes the bytes an equality key may hold.
    ValueEncoding {
        /// The operation.
        op: Op,
        /// The encoder's refusal, which holds the bound.
        cause: TooLarge,
    },
    /// An array past the elements `unique` reads, or `intersect` reads in each of its arrays.
    DedupElements {
        /// The operation.
        op: Op,
        /// The bound.
        max: u64,
    },
    /// A negative gas limit (a binding's caller can write one).
    NegativeGas,
    /// A gas limit past the largest, by its bit length (a caller's number is described by its size).
    GasRange {
        /// The limit's bit length.
        bits: u64,
        /// The largest limit.
        max: u64,
    },
    /// A program whose JSON surface nests too deep.
    SurfaceDepth {
        /// Its depth.
        actual: u64,
        /// The bound.
        max: u64,
    },
    /// A program larger than the size bound.
    ProgramSize(u64),
    /// A program deeper than the depth bound.
    ProgramDepth(u64),
    /// A program deeper than its canonical form allows.
    CanonicalDepth(u64),
    /// A form heavier than any program's.
    CanonicalWeight(u64),
    /// A program whose canonical encoding is past the encoding ceiling.
    ProgramEncoding {
        /// The encoder's refusal, which holds the ceiling.
        cause: TooLarge,
    },
}

impl LimitReason {
    /// The wire view (`jlvm-limit-reason`).
    pub fn view(&self) -> views::JlvmLimitReason {
        use views::JlvmLimitReason as W;
        match self {
            Self::NumberBits { op, max } => W::NumberBits { op: *op, max: *max },
            Self::ValueWeight { at, max } => W::ValueWeight { construct: at.view(), max: *max },
            Self::Canonical { at, cause } => W::Canonical { construct: at.view(), cause: cause.clone() },
            Self::ValueEncoding { op, cause } => W::ValueEncoding { op: *op, max: size(cause.limit) },
            Self::DedupElements { op, max } => W::DedupElements { op: *op, max: *max },
            Self::NegativeGas => W::NegativeGas,
            Self::GasRange { bits, max } => W::GasRange { bits: *bits, max: *max },
            Self::SurfaceDepth { actual, max } => W::SurfaceDepth { actual: *actual, max: *max },
            Self::ProgramSize(max) => W::ProgramSize { max: *max },
            Self::ProgramDepth(max) => W::ProgramDepth { max: *max },
            Self::CanonicalDepth(max) => W::CanonicalDepth { max: *max },
            Self::CanonicalWeight(max) => W::CanonicalWeight { max: *max },
            Self::ProgramEncoding { cause } => W::ProgramEncoding { max: size(cause.limit) },
        }
    }

    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Canonical { cause, .. } => Some(cause),
            Self::ValueEncoding { cause, .. } | Self::ProgramEncoding { cause } => Some(cause),
            Self::NumberBits { .. }
            | Self::ValueWeight { .. }
            | Self::DedupElements { .. }
            | Self::NegativeGas
            | Self::GasRange { .. }
            | Self::SurfaceDepth { .. }
            | Self::ProgramSize(_)
            | Self::ProgramDepth(_)
            | Self::CanonicalDepth(_)
            | Self::CanonicalWeight(_) => None,
        }
    }
}

impl fmt::Display for LimitReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NumberBits { op, max } => write!(f, "{}: a number exceeds {max} bits", op.wire()),
            Self::ValueWeight { at, max } => write!(f, "{at}: the result exceeds weight {max}"),
            Self::Canonical { at, cause } => write!(f, "{at}: {cause}"),
            Self::ValueEncoding { op, cause } => write!(f, "{}: {cause}", op.wire()),
            Self::DedupElements { op, max } => write!(f, "{}: an array has more than {max} elements", op.wire()),
            Self::NegativeGas => f.write_str("a gas limit is negative"),
            Self::GasRange { bits, .. } => write!(f, "a gas limit of {bits} bits is over 2^53 - 1"),
            Self::SurfaceDepth { actual, max } => {
                write!(f, "the program's JSON surface nests {actual} deep, deeper than {max}")
            }
            Self::ProgramSize(n) => write!(f, "the program is larger than {n}"),
            Self::ProgramDepth(n) => write!(f, "the program nests deeper than {n}"),
            Self::CanonicalDepth(n) => {
                write!(f, "the program nests deeper than its canonical form allows ({n} levels)")
            }
            Self::CanonicalWeight(n) => write!(f, "the form weighs more than any program's, {n}"),
            Self::ProgramEncoding { cause } => write!(f, "the program's encoding: {cause}"),
        }
    }
}

// ------------------------------------------------------------------------------------------------ constructors

/// The evaluator's constructors of each kind, each from a typed reason.
pub(crate) trait Raise {
    fn malformed(reason: MalformedReason) -> Self;
    fn type_error(op: impl AtSite, reason: TypeReason) -> Self;
    /// A [`TypeReason::Expected`] of `actual`'s kind, about `role`.
    fn expected(op: impl AtSite, role: Role, expected: &'static [ValueKind], actual: &Value) -> Self;
    fn arity(op: impl AtSite, expected: ArgumentCount, actual: usize) -> Self;
    fn arithmetic(op: impl AtSite, reason: ArithmeticReason) -> Self;
    fn domain(op: impl AtSite, reason: DomainReason) -> Self;
    fn crypto(op: impl AtSite, reason: CryptoReason) -> Self;
    fn limit(reason: LimitReason) -> Self;
}

impl Raise for JlvmError {
    fn malformed(reason: MalformedReason) -> Self {
        Self::Malformed(reason)
    }

    fn type_error(op: impl AtSite, reason: TypeReason) -> Self {
        Self::Type { op: op.site(), reason }
    }

    fn expected(op: impl AtSite, role: Role, expected: &'static [ValueKind], actual: &Value) -> Self {
        Self::Type { op: op.site(), reason: TypeReason::Expected { expected, actual: kind_of(actual), role } }
    }

    fn arity(op: impl AtSite, expected: ArgumentCount, actual: usize) -> Self {
        Self::Arity { op: op.site(), expected, actual }
    }

    fn arithmetic(op: impl AtSite, reason: ArithmeticReason) -> Self {
        Self::Arithmetic { op: op.site(), reason }
    }

    fn domain(op: impl AtSite, reason: DomainReason) -> Self {
        Self::Domain { op: op.site(), reason }
    }

    fn crypto(op: impl AtSite, reason: CryptoReason) -> Self {
        Self::Crypto { op: op.site(), reason }
    }

    fn limit(reason: LimitReason) -> Self {
        Self::Limit(reason)
    }
}
