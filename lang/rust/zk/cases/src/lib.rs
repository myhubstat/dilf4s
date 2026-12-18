//! What the SP1 guest computes over the shared vectors (`shared/vectors`), and what the host computes natively to
//! compare it with.
//!
//! The guest and the host run this same code. The guest builds it for `riscv64im-succinct-zkvm-elf` with the SP1
//! patches, so the cryptography goes through their `target_os = "zkvm"` paths (precompiles and hints). The host builds
//! it with the crates.io releases the SDK ships. Every outcome is the full result, its failure the typed refusal of the
//! family that refused ([`Refusal`]), carried whole as its canonical CBOR ([`Failure`]), so any difference between the
//! two shows.

#![no_std]

extern crate alloc;

pub mod call;
pub mod leaves;
#[cfg(feature = "vectors")]
pub mod vectors;
pub mod wire;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::fmt;

use dilf4s_core::built::{self, BuildError};
use dilf4s_core::codec::{MAX_WIRE_PATH, ToCborError};
use dilf4s_core::generated::codec_errors::{EncodeError, NotJson, PathSegment};
use dilf4s_core::generated::jlvm_errors::JlvmError as JlvmErrorView;
use dilf4s_core::hash::HashAlgorithm;
use dilf4s_core::{CanonicalError, cbor};
use dilf4s_jlvm::{
    ArithmeticReason, Config, CryptoCause, CryptoFailure, Gas, GasLimit, GasSchedule, Input, Jlvm, JlvmError,
    MalformedReason, Native, parse_value,
};
use dilf4s_proofs::poseidon::merkle::{PoseidonMerkleError, PoseidonMerkleProof, compute_root};
use dilf4s_proofs::poseidon::{self, Fr, PoseidonError, fr_from_be_bytes, fr_to_be_bytes};
use dilf4s_proofs::zk::groth16::{self, Groth16Error};
use dilf4s_proofs::zk::{self, ZkError};
use dilf4s_signing::vrf::SuiteId;
use dilf4s_signing::{CryptoError, KesError, SchemeId, SigmaError, VrfError, bls, ecrecover, kes, sigma};
use serde::{Deserialize, Serialize};

use crate::leaves::{Leaf, LeafError};
pub use crate::wire::Wire;

/// One computation over vector inputs.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Case {
    /// A signature checked by `SchemeId::verify_bytes`.
    Verify {
        /// The scheme, carried by its name ([`wire::scheme`]).
        #[serde(with = "wire::scheme")]
        scheme: SchemeId,
        /// The verifying key.
        key: Vec<u8>,
        /// The message.
        message: Vec<u8>,
        /// The signature.
        signature: Vec<u8>,
    },
    /// A BLS proof of possession.
    BlsPop {
        /// The verifying key.
        key: Vec<u8>,
        /// The proof.
        proof: Vec<u8>,
    },
    /// Ethereum signer recovery.
    EcRecover {
        /// The 32-byte digest.
        digest: Vec<u8>,
        /// `r || s || v`.
        signature: Vec<u8>,
    },
    /// A sigma proof, checked through the JLVM path: the proposition's canonical value, then `verify_value`.
    Sigma {
        /// The proposition's canonical value, as canonical CBOR.
        proposition: Vec<u8>,
        /// The proof.
        proof: Vec<u8>,
        /// The message.
        message: Vec<u8>,
    },
    /// EIP-196 addition.
    Bn254Add {
        /// The first point.
        a: Vec<u8>,
        /// The second point.
        b: Vec<u8>,
    },
    /// EIP-196 scalar multiplication.
    Bn254Mul {
        /// The point.
        point: Vec<u8>,
        /// The scalar.
        scalar: Vec<u8>,
    },
    /// The EIP-197 pairing check.
    Bn254Pairing {
        /// The (G1, G2) pairs.
        pairs: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// An SP1 Groth16 proof, checked against SP1's verifying key.
    Sp1Groth16 {
        /// The program's verifying key hash.
        program_vkey: Vec<u8>,
        /// The public values.
        public_values: Vec<u8>,
        /// The proof bytes.
        proof: Vec<u8>,
    },
    /// A Groth16 proof under a key given as its points, of any width (`VerifyingKey::from_slices`), for its public
    /// inputs.
    Groth16 {
        /// `alpha`, a G1 point.
        alpha: Vec<u8>,
        /// `beta`, a G2 point.
        beta: Vec<u8>,
        /// `gamma`, a G2 point.
        gamma: Vec<u8>,
        /// `delta`, a G2 point.
        delta: Vec<u8>,
        /// `IC_0`, then one G1 point per public input.
        ic: Vec<Vec<u8>>,
        /// The proof, `A || B || C`.
        proof: Vec<u8>,
        /// The public inputs, 32-byte big-endian words.
        inputs: Vec<[u8; 32]>,
    },
    /// Poseidon of 1 to 4 field elements (big-endian).
    Poseidon {
        /// The inputs.
        inputs: Vec<Vec<u8>>,
    },
    /// The root a Poseidon Merkle proof folds a leaf to.
    PoseidonRoot {
        /// The leaf (big-endian).
        leaf: Vec<u8>,
        /// The proof's canonical value, as canonical CBOR.
        proof: Vec<u8>,
    },
    /// ECVRF verification: the output `beta` or the refusal.
    Vrf {
        /// The suite, carried by its name ([`wire::suite`]).
        #[serde(with = "wire::suite")]
        suite: SuiteId,
        /// The verifying key.
        key: Vec<u8>,
        /// The input `alpha`.
        alpha: Vec<u8>,
        /// The proof `pi`.
        proof: Vec<u8>,
    },
    /// KES verification: the construction from its parameters (a refusal there is the outcome), then the signature.
    KesVerify {
        /// The construction and its parameters.
        scheme: KesScheme,
        /// The verifying key.
        key: Vec<u8>,
        /// The period: the caller's signed integer, as the vector gives it.
        period: i64,
        /// The message.
        message: Vec<u8>,
        /// The signature.
        signature: Vec<u8>,
    },
    /// A JLVM evaluation, as the conformance vectors run it.
    Jlvm {
        /// The program text.
        program: String,
        /// The program given as canonical CBOR in place of its text (`programCbor` in jlvm-vectors.cddl).
        program_cbor: Option<Vec<u8>>,
        /// The data text.
        data: String,
        /// The data given as canonical CBOR in place of its text (`dataCbor` in jlvm-vectors.cddl).
        data_cbor: Option<Vec<u8>>,
        /// The host bindings' texts.
        env: Vec<(String, String)>,
        /// The host bindings built with shared parts (`built` in jlvm-vectors.cddl), built where the case runs.
        built: Vec<(String, Recipe)>,
        /// The gas limit.
        gas_limit: u64,
    },
}

/// A KES construction and its parameters, as `kes-vectors.cddl` gives them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum KesScheme {
    /// The dilf4s sum composition.
    Sum {
        /// The hash, carried by its name ([`wire::hash`]).
        #[serde(with = "wire::hash")]
        hash: HashAlgorithm,
        /// The height.
        height: u64,
    },
    /// The dilf4s product composition.
    Product {
        /// The hash, carried by its name ([`wire::hash`]).
        #[serde(with = "wire::hash")]
        hash: HashAlgorithm,
        /// The super tree's height.
        super_height: u64,
        /// The sub trees' height.
        sub_height: u64,
    },
    /// Cardano's `SumKES`.
    Cardano {
        /// The depth.
        depth: u64,
    },
}

/// A KES height as the SDK takes it: one past `u32` is past every limit, so it is refused as such.
fn kes_height(h: u64) -> u32 {
    u32::try_from(h).unwrap_or(u32::MAX)
}

fn kes_verify(
    scheme: &KesScheme,
    key: &[u8],
    period: i64,
    message: &[u8],
    signature: &[u8],
) -> Result<Output, Refusal> {
    match scheme {
        KesScheme::Sum { hash: h, height } => {
            kes::KesSum::new(*h, kes_height(*height)).and_then(|k| k.verify(key, period, message, signature))
        }
        KesScheme::Product { hash: h, super_height, sub_height } => {
            kes::KesProduct::new(*h, kes_height(*super_height), kes_height(*sub_height))
                .and_then(|k| k.verify(key, period, message, signature))
        }
        KesScheme::Cardano { depth } => {
            kes::CardanoSumKes::new(kes_height(*depth)).and_then(|k| k.verify(key, period, message, signature))
        }
    }
    .map(Output::Bool)
    .map_err(Refusal::from)
}

/// A `built-value` recipe, its leaf and templates as canonical CBOR: built by `dilf4s_core::built::build` on whichever
/// side runs the case, so the guest and the native run build the same value the same way.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// The leaf.
    pub leaf: Vec<u8>,
    /// The steps, in order.
    pub steps: Vec<RecipeStep>,
}

/// A step of a [`Recipe`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum RecipeStep {
    /// Replace every text `"$"` in the template by the value so far, `times` times over.
    Wrap {
        /// The template.
        template: Vec<u8>,
        /// How many times.
        times: u64,
    },
    /// An array of `n` of the value so far.
    Copies(u64),
}

impl Recipe {
    /// The value it describes.
    pub fn build(&self) -> Result<dilf4s_jlvm::Value, BuildError> {
        let steps: Vec<built::Step<'_>> = self
            .steps
            .iter()
            .map(|s| match s {
                RecipeStep::Wrap { template, times } => built::Step::Wrap { template, times: *times },
                RecipeStep::Copies(n) => built::Step::Copies(*n),
            })
            .collect();
        built::build(&self.leaf, &steps)
    }
}

/// What a case gives when it does not fail.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// A verdict.
    Bool(bool),
    /// Bytes: a point, a field element, a digest.
    Bytes(Vec<u8>),
    /// A recovered address, or none.
    Address(Option<Vec<u8>>),
    /// Success with nothing to return.
    Unit,
    /// A JLVM outcome: the value's canonical CBOR or the error, the gas and the ordered warning contents.
    Jlvm {
        /// The value's canonical CBOR, or the error: its wire view (`jlvm-errors.cddl`, every normative field) and what
        /// the native error keeps beyond it (boxed: the other outcomes are small).
        result: Result<Vec<u8>, Box<JlvmRefusal>>,
        /// The gas used.
        gas: u64,
        /// The warnings, including their full preview contents, in order.
        warnings: Vec<Warning>,
    },
}

/// A JLVM error as a case's outcome carries it: its wire view, every normative field, which is compared with the
/// corpus, and what the native error keeps beyond the view, which is compared between the guest and the native run
/// alone (`jlvm-errors.cddl` leaves it informative).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct JlvmRefusal {
    /// The wire view (`jlvm-errors.cddl`).
    pub view: Wire<JlvmErrorView>,
    /// What the view leaves out.
    pub informative: Informative,
}

/// What a native JLVM error keeps beyond its wire view.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Informative {
    /// Nothing: the view holds the whole error.
    Nothing,
    /// `OutOfGas`: the gas the evaluation would have used with the refused charge.
    Required(u64),
    /// `NonTerminatingDecimal`: the decimal renderer's refusal.
    Decimal(Wire<NotJson>),
    /// A form's `Decode` refusal: its path's segments past the [`MAX_WIRE_PATH`] the view keeps (none for a shorter
    /// path), so two refusals that differ only deeper than the view are told apart.
    DecodePath(Vec<Wire<PathSegment>>),
}

impl JlvmRefusal {
    /// A native error's view and what it keeps beyond it, each through its codec.
    pub fn of(e: &JlvmError) -> Result<Self, Unencodable> {
        let informative = match e {
            JlvmError::OutOfGas { required, .. } => Informative::Required(*required),
            JlvmError::Arithmetic { reason, .. } => match reason {
                ArithmeticReason::NonTerminatingDecimal { cause, .. } => {
                    Informative::Decimal(wire(Family::NotJson, cause)?)
                }
                ArithmeticReason::DivisionByZero | ArithmeticReason::ExponentRange(_) => Informative::Nothing,
            },
            JlvmError::Malformed(reason) => match reason {
                MalformedReason::Decode(f) => Informative::DecodePath(
                    f.path
                        .iter()
                        .skip(MAX_WIRE_PATH)
                        .map(|segment| wire(Family::PathSegment, segment))
                        .collect::<Result<_, _>>()?,
                ),
                // the rest's views are whole: a cause is a wire family, IndexFault's InvalidIndex holds nothing
                MalformedReason::Canonical(_)
                | MalformedReason::Data(_)
                | MalformedReason::NotJson
                | MalformedReason::Render(_)
                | MalformedReason::HexTextSurface
                | MalformedReason::MissingSubexpression
                | MalformedReason::ObjectShape
                | MalformedReason::VarPathShape
                | MalformedReason::VarArguments
                | MalformedReason::UnquotedDefault
                | MalformedReason::VarPath(_)
                | MalformedReason::UnspellablePath(_)
                | MalformedReason::NullDefault
                | MalformedReason::SpreadUnsupported(_)
                | MalformedReason::SpreadArgumentList(_)
                | MalformedReason::SpreadKind { .. }
                | MalformedReason::BindingShadow { .. }
                | MalformedReason::ObjectKey(_)
                | MalformedReason::FormArguments { .. }
                | MalformedReason::BindingName(_)
                | MalformedReason::BindingShape
                | MalformedReason::BindingsShape
                | MalformedReason::DuplicateBinding
                | MalformedReason::UnboundBinding(_)
                | MalformedReason::UnsupportedOperation { .. }
                | MalformedReason::IndexFault(..)
                | MalformedReason::ArrayCall(_)
                | MalformedReason::RemovedOperation(_)
                | MalformedReason::UnknownOperation(_) => Informative::Nothing,
            },
            // every other kind's view is whole: a retained cause is a wire family (`Crypto`'s, `Canonical`'s) and an
            // encoder's TooLarge is its limit
            JlvmError::Type { .. }
            | JlvmError::Arity { .. }
            | JlvmError::Domain { .. }
            | JlvmError::Crypto { .. }
            | JlvmError::Limit(_) => Informative::Nothing,
        };
        Ok(Self { view: wire(Family::JlvmError, &e.view())?, informative })
    }
}

/// An ordered JLVM warning (`jlvm-errors.cddl`'s `jlvm-warning`) with every normative field, committed by the
/// conformance guest: the generated type's fields, carried as plain data across the guest's boundary.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A plain path in a callback also names a key in an enclosing frame or the data.
    AmbiguousPath {
        /// The first 32 Unicode code points of the path.
        head: String,
        /// The full path's UTF-8 length.
        length: u64,
    },
}

impl From<&dilf4s_jlvm::Warning> for Warning {
    fn from(warning: &dilf4s_jlvm::Warning) -> Self {
        match warning {
            dilf4s_jlvm::Warning::AmbiguousPath { path } => {
                Self::AmbiguousPath { head: path.head().to_string(), length: path.length() }
            }
        }
    }
}

/// Why a case failed, natively: the typed refusal of the family that refused, as the SDK returns it.
#[derive(Debug)]
pub enum Refusal {
    /// A signature scheme's key or signature, or `ecrecover`'s input, refused.
    Crypto(CryptoError),
    /// Bytes that are not canonical CBOR (a proposition's or a Poseidon proof's).
    Canonical(CanonicalError),
    /// A sigma proposition or proof refused.
    Sigma(SigmaError),
    /// A BN254 operation's input refused.
    Zk(ZkError),
    /// An SP1 Groth16 proof, or the verifying key, refused.
    Groth16(Groth16Error),
    /// A field element or a Poseidon input refused.
    Poseidon(PoseidonError),
    /// A Poseidon Merkle proof refused.
    PoseidonMerkle(PoseidonMerkleError),
    /// A VRF key or proof refused.
    Vrf(VrfError),
    /// A KES construction, key, period or signature refused.
    Kes(KesError),
    /// A built binding's recipe does not build: a broken vector, never a row's outcome.
    Build(BuildError),
    /// A JLVM result whose encoding passes the encoding ceiling (the gas schedule's result charge bounds it first).
    Encode(EncodeError),
    /// The JLVM's cryptographic backend did not start.
    Backend(CryptoFailure),
}

macro_rules! refusals {
    ($($error:ty => $case:ident),* $(,)?) => {
        $(impl From<$error> for Refusal {
            fn from(e: $error) -> Self {
                Self::$case(e)
            }
        })*
    };
}

refusals! {
    CryptoError => Crypto,
    CanonicalError => Canonical,
    SigmaError => Sigma,
    ZkError => Zk,
    Groth16Error => Groth16,
    PoseidonError => Poseidon,
    PoseidonMerkleError => PoseidonMerkle,
    VrfError => Vrf,
    KesError => Kes,
    BuildError => Build,
    EncodeError => Encode,
}

/// A family whose values cross the guest's boundary as canonical CBOR ([`Wire`]).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `crypto-errors.cddl`'s `crypto-error`.
    Crypto,
    /// `codec-errors.cddl`'s `canonical-error`.
    Canonical,
    /// `crypto-errors.cddl`'s `sigma-error`.
    Sigma,
    /// `crypto-errors.cddl`'s `zk-error`.
    Zk,
    /// `crypto-errors.cddl`'s `groth16-error`.
    Groth16,
    /// `proofs-errors.cddl`'s `poseidon-error`.
    Poseidon,
    /// `proofs-errors.cddl`'s `poseidon-merkle-error`.
    PoseidonMerkle,
    /// `crypto-errors.cddl`'s `vrf-error`.
    Vrf,
    /// `crypto-errors.cddl`'s `kes-error`.
    Kes,
    /// `codec-errors.cddl`'s `build-error`.
    Build,
    /// `codec-errors.cddl`'s `encode-error`.
    Encode,
    /// `jlvm-errors.cddl`'s `jlvm-crypto-cause`.
    CryptoCause,
    /// `jlvm-errors.cddl`'s `jlvm-error`.
    JlvmError,
    /// `codec-errors.cddl`'s `not-json`.
    NotJson,
    /// `codec-errors.cddl`'s `path-segment`.
    PathSegment,
}

/// A native value its family's codec refuses to encode, so it cannot cross the boundary: the value breaks its own
/// schema. A harness fault, never a case's outcome. Only a family's codec makes one ([`wire`]), so its cause is always
/// that codec's refusal. The guest commits it as an [`Unwired`] ([`Body::Run`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unencodable {
    family: Family,
    cause: ToCborError,
}

impl Unencodable {
    /// The value's family.
    pub const fn family(&self) -> Family {
        self.family
    }

    /// The codec's refusal, or the encoder's past the ceiling.
    pub const fn cause(&self) -> &ToCborError {
        &self.cause
    }
}

impl fmt::Display for Unencodable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a {:?} value does not encode: {}", self.family, self.cause)
    }
}

impl core::error::Error for Unencodable {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// An [`Unencodable`] as the guest commits it: the family, and the codec's refusal whole, as its own canonical CBOR.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Unwired {
    /// The value's family.
    pub family: Family,
    /// The codec's refusal, or the encoder's past the ceiling.
    pub cause: UnwiredCause,
}

/// An [`Unencodable`]'s cause as the guest commits it, in its own family.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum UnwiredCause {
    /// The codec's refusal.
    Canonical(Wire<CanonicalError>),
    /// The encoder's refusal of an encoding past the ceiling.
    TooLarge(Wire<EncodeError>),
}

impl Unwired {
    /// `e` as the guest commits it; or, if its cause does not encode either, both refusals whole ([`Unwirable`]).
    pub fn of(e: &Unencodable) -> Result<Self, Box<Unwirable>> {
        let cause = match &e.cause {
            ToCborError::Canonical(c) => Wire::new(c).map(UnwiredCause::Canonical),
            ToCborError::TooLarge(t) => Wire::new(&EncodeError::from(*t)).map(UnwiredCause::TooLarge),
        };
        match cause {
            Ok(cause) => Ok(Self { family: e.family, cause }),
            Err(refused) => Err(Box::new(Unwirable { unencodable: e.clone(), refused })),
        }
    }
}

/// An [`Unencodable`] whose cause its own codec refuses too, with both refusals whole. The integer rule
/// (`conformance.md` section 6) keeps a codec's refusal within its schema, so no harness value reaches one; the guest
/// halts on it rather than commit a part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwirable {
    /// The value that did not encode, with its codec's refusal.
    pub unencodable: Unencodable,
    /// Why that refusal does not encode.
    pub refused: ToCborError,
}

impl fmt::Display for Unwirable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, and that refusal does not encode: {}", self.unencodable, self.refused)
    }
}

impl core::error::Error for Unwirable {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.unencodable)
    }
}

/// A family's value through its codec ([`Wire::new`]), or why it does not encode.
pub(crate) fn wire<T: dilf4s_core::codec::Model>(family: Family, value: &T) -> Result<Wire<T>, Unencodable> {
    Wire::new(value).map_err(|cause| Unencodable { family, cause })
}

/// Why a case failed, as it crosses the boundary: the typed refusal of the family that refused, as its schema defines it
/// (`crypto-errors.cddl`, `codec-errors.cddl`, `proofs-errors.cddl`, `jlvm-errors.cddl`), each carried whole
/// ([`Wire`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A signature scheme's key or signature, or `ecrecover`'s input, refused.
    Crypto(Wire<CryptoError>),
    /// Bytes that are not canonical CBOR (a proposition's or a Poseidon proof's).
    Canonical(Wire<CanonicalError>),
    /// A sigma proposition or proof refused.
    Sigma(Wire<SigmaError>),
    /// A BN254 operation's input refused.
    Zk(Wire<ZkError>),
    /// An SP1 Groth16 proof, or the verifying key, refused.
    Groth16(Wire<Groth16Error>),
    /// A field element or a Poseidon input refused.
    Poseidon(Wire<PoseidonError>),
    /// A Poseidon Merkle proof refused.
    PoseidonMerkle(Wire<PoseidonMerkleError>),
    /// A VRF key or proof refused.
    Vrf(Wire<VrfError>),
    /// A KES construction, key, period or signature refused.
    Kes(Wire<KesError>),
    /// A built binding's recipe does not build: a broken vector, never a row's outcome.
    Build(Wire<BuildError>),
    /// `codec-errors.cddl`'s `encode-error`.
    Encode(Wire<EncodeError>),
    /// The JLVM's cryptographic backend did not start (boxed: a family's refusal is large, and this one is rare).
    Backend(Box<BackendFailure>),
}

/// Why the JLVM's cryptographic backend did not start ([`CryptoFailure`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum BackendFailure {
    /// A family refused (its Groth16 verifying key).
    Refused(Wire<CryptoCause>),
    /// No key recovered: never a backend's start, but [`CryptoFailure`]'s other case.
    NoRecoveredKey,
}

impl BackendFailure {
    /// A backend's failure through its cause's codec.
    pub fn of(f: &CryptoFailure) -> Result<Self, Unencodable> {
        match f {
            CryptoFailure::Refused(cause) => wire(Family::CryptoCause, cause.as_ref()).map(Self::Refused),
            CryptoFailure::NoRecoveredKey => Ok(Self::NoRecoveredKey),
        }
    }
}

impl Failure {
    /// A native refusal as it crosses the boundary: the family's value through its codec.
    pub fn of(refusal: &Refusal) -> Result<Self, Unencodable> {
        match refusal {
            Refusal::Crypto(e) => wire(Family::Crypto, e).map(Self::Crypto),
            Refusal::Canonical(e) => wire(Family::Canonical, e).map(Self::Canonical),
            Refusal::Sigma(e) => wire(Family::Sigma, e).map(Self::Sigma),
            Refusal::Zk(e) => wire(Family::Zk, e).map(Self::Zk),
            Refusal::Groth16(e) => wire(Family::Groth16, e).map(Self::Groth16),
            Refusal::Poseidon(e) => wire(Family::Poseidon, e).map(Self::Poseidon),
            Refusal::PoseidonMerkle(e) => wire(Family::PoseidonMerkle, e).map(Self::PoseidonMerkle),
            Refusal::Vrf(e) => wire(Family::Vrf, e).map(Self::Vrf),
            Refusal::Kes(e) => wire(Family::Kes, e).map(Self::Kes),
            Refusal::Build(e) => wire(Family::Build, e).map(Self::Build),
            Refusal::Encode(e) => wire(Family::Encode, e).map(Self::Encode),
            Refusal::Backend(f) => BackendFailure::of(f).map(|b| Self::Backend(Box::new(b))),
        }
    }
}

/// A case's outcome: its output, or its typed failure.
pub type Outcome = Result<Output, Failure>;

/// A native result as an outcome: a refusal through its family's codec.
fn settle(result: Result<Output, Refusal>) -> Result<Outcome, Unencodable> {
    match result {
        Ok(output) => Ok(Ok(output)),
        Err(refusal) => Failure::of(&refusal).map(Err),
    }
}

/// What the guest is asked.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Run these cases.
    Run(Vec<Case>),
    /// Issue #33: each leaf's commitment in one form, or none (the baseline): [`leaves::commit`].
    Leaves {
        /// The form, or none.
        form: Option<leaves::Form>,
        /// The leaves.
        leaves: Vec<Leaf>,
    },
}

/// What the guest commits.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Whether the code ran with `target_os = "zkvm"`: the patches' zkVM paths.
    pub zkvm: bool,
    /// The answer.
    pub body: Body,
}

/// The answer to a request.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Each case's outcome, in order; or a value that did not encode, with its cause ([`Unwired`]).
    Run(Result<Vec<Outcome>, Unwired>),
    /// What [`leaves::commit`] gives.
    Leaves(Result<Vec<Vec<u8>>, LeafError>),
}

fn field(bytes: &[u8]) -> Result<Fr, Refusal> {
    fr_from_be_bytes(bytes).map_err(Refusal::from)
}

/// The bindings, read as the conformance harness reads them, in the vectors' code-point order of their names: the
/// first that does not parse is the outcome, with no gas.
fn parse_bindings(env: &[(String, String)]) -> Result<BTreeMap<String, dilf4s_jlvm::Value>, JlvmError> {
    env.iter().map(|(k, v)| parse_value(v).map(|x| (k.clone(), x))).collect()
}

/// A JLVM row's program and data: each its text, or its canonical CBOR where the row gives one.
struct Given<'a> {
    program: &'a str,
    program_cbor: Option<&'a [u8]>,
    data: &'a str,
    data_cbor: Option<&'a [u8]>,
}

impl<'a> Given<'a> {
    fn program(&self) -> Input<'a> {
        self.program_cbor.map_or(Input::Text(self.program), Input::Cbor)
    }

    fn data(&self) -> Input<'a> {
        self.data_cbor.map_or(Input::Text(self.data), Input::Cbor)
    }
}

/// A row run as the vectors run it: the bindings, then the limit, each refusal with no gas; then the program and the
/// data as given, read and charged by the evaluation (jlvm.md section 7).
fn jlvm_case(
    jlvm: &Result<Jlvm<Native>, CryptoFailure>,
    given: &Given<'_>,
    env: &[(String, String)],
    built: &[(String, Recipe)],
    gas_limit: u64,
) -> Result<Outcome, Unencodable> {
    let jlvm = match jlvm {
        Ok(jlvm) => jlvm,
        Err(e) => return settle(Err(Refusal::Backend(e.clone()))),
    };
    // a recipe that does not build is a broken vector, not an outcome
    let built = match built.iter().map(|(k, r)| r.build().map(|v| (k.clone(), v))).collect::<Result<Vec<_>, _>>() {
        Ok(built) => built,
        Err(e) => return settle(Err(Refusal::Build(e))),
    };
    let (result, gas, warnings) = match parse_bindings(env) {
        Err(e) => (Err(e), Gas::ZERO, Vec::new()),
        Ok(mut env) => match GasLimit::requested(gas_limit) {
            // a limit past the largest, named by its own bit length (a Gas would saturate it), with no gas used
            Err(reason) => (Err(JlvmError::Limit(reason)), Gas::ZERO, Vec::new()),
            Ok(limit) => {
                env.extend(built);
                let config = Config { limit, schedule: GasSchedule::LATEST };
                let o = jlvm.evaluate_input(given.program(), given.data(), &env, &config);
                (o.result, o.gas_used, o.warnings.iter().map(Warning::from).collect())
            }
        },
    };
    let result = match result {
        Ok(v) => match cbor::encode(&v) {
            Ok(encoded) => Ok(encoded),
            Err(e) => return settle(Err(Refusal::Encode(EncodeError::from(e)))),
        },
        Err(e) => Err(Box::new(JlvmRefusal::of(&e)?)),
    };
    Ok(Ok(Output::Jlvm { result, gas: gas.value(), warnings }))
}

fn groth16_case(
    key: &Result<groth16::VerifyingKey, Groth16Error>,
    program_vkey: &[u8],
    public_values: &[u8],
    proof: &[u8],
) -> Result<Output, Refusal> {
    let key = key.as_ref().map_err(|e| Refusal::from(e.clone()))?;
    groth16::sp1::verify_with(key, program_vkey, public_values, proof).map(|()| Output::Unit).map_err(Refusal::from)
}

/// Runs each case, decoding SP1's Groth16 verifying key and building the JLVM once, and only if a case needs them (so
/// a family's precompile calls are its own). A refusal that does not encode ([`Unencodable`]) ends the run.
pub fn run(cases: &[Case]) -> Result<Vec<Outcome>, Unencodable> {
    let groth16_key = OnceCell::new();
    let jlvm = OnceCell::new();
    cases
        .iter()
        .map(|case| match case {
            Case::Verify { scheme, key, message, signature } => {
                settle(scheme.verify_bytes(key, message, signature).map(Output::Bool).map_err(Refusal::from))
            }
            Case::BlsPop { key, proof } => settle(
                bls::VerifyingKey::from_bytes(key)
                    .and_then(|k| bls::Signature::from_bytes(proof).map(|p| bls::pop_verify(&k, &p)))
                    .map(Output::Bool)
                    .map_err(Refusal::from),
            ),
            Case::EcRecover { digest, signature } => settle(
                ecrecover::recover(digest, signature)
                    .map(|a| Output::Address(a.map(|a| a.to_vec())))
                    .map_err(Refusal::from),
            ),
            Case::Sigma { proposition, proof, message } => settle(
                cbor::decode(proposition)
                    .map_err(Refusal::from)
                    .and_then(|p| sigma::verify_value(&p, proof, message).map_err(Refusal::from))
                    .map(Output::Bool),
            ),
            Case::Bn254Add { a, b } => settle(zk::add(a, b).map(|p| Output::Bytes(p.to_vec())).map_err(Refusal::from)),
            Case::Bn254Mul { point, scalar } => {
                settle(zk::mul(point, scalar).map(|p| Output::Bytes(p.to_vec())).map_err(Refusal::from))
            }
            Case::Bn254Pairing { pairs } => {
                let pairs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(a, b)| (a.as_slice(), b.as_slice())).collect();
                settle(zk::pairing(&pairs).map(Output::Bool).map_err(Refusal::from))
            }
            Case::Sp1Groth16 { program_vkey, public_values, proof } => {
                let key = groth16_key.get_or_init(groth16::sp1::verifying_key);
                settle(groth16_case(key, program_vkey, public_values, proof))
            }
            Case::Groth16 { alpha, beta, gamma, delta, ic, proof, inputs } => {
                let ic: Vec<&[u8]> = ic.iter().map(Vec::as_slice).collect();
                settle(
                    groth16::VerifyingKey::from_slices(alpha, beta, gamma, delta, &ic)
                        .and_then(|key| groth16::verify(&key, proof, inputs))
                        .map(|()| Output::Unit)
                        .map_err(Refusal::from),
                )
            }
            Case::Poseidon { inputs } => {
                settle(inputs.iter().map(|x| field(x)).collect::<Result<Vec<_>, _>>().and_then(|xs| {
                    poseidon::hash(&xs).map(|h| Output::Bytes(fr_to_be_bytes(h).to_vec())).map_err(Refusal::from)
                }))
            }
            Case::PoseidonRoot { leaf, proof } => settle(field(leaf).and_then(|leaf| {
                let value = cbor::decode(proof)?;
                let proof = PoseidonMerkleProof::from_value(&value)?;
                Ok(Output::Bytes(fr_to_be_bytes(compute_root(leaf, &proof)).to_vec()))
            })),
            Case::Vrf { suite, key, alpha, proof } => settle(
                suite.verify_bytes(key, alpha, proof).map(|beta| Output::Bytes(beta.to_vec())).map_err(Refusal::from),
            ),
            Case::KesVerify { scheme, key, period, message, signature } => {
                settle(kes_verify(scheme, key, *period, message, signature))
            }
            Case::Jlvm { program, program_cbor, data, data_cbor, env, built, gas_limit } => {
                let jlvm = jlvm.get_or_init(|| Native::new().map(Jlvm::new));
                let given =
                    Given { program, program_cbor: program_cbor.as_deref(), data, data_cbor: data_cbor.as_deref() };
                jlvm_case(jlvm, &given, env, built, *gas_limit)
            }
        })
        .collect()
}
