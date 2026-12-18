//! `shared/vectors/zk_jlvm_v4.json` (`shared/schemas/zk-jlvm-vectors.cddl`): the calls, each a row of `jlvm_v4.json`,
//! with its statement and public values computed natively; the guest's key; and a real SP1 Groth16 proof where one
//! has been made (`README.md`, "Proving a JLVM call"). [`expected`] is what the file must hold, so a changed guest, a
//! changed statement or a changed row makes the committed file stale.

use core::fmt;
use std::collections::BTreeMap;
use std::path::PathBuf;

use dilf4s_core::codec::{Model, ToCborError};
use dilf4s_core::generated::jlvm_vectors::{JlvmCase, JlvmOutcome, JlvmVectors};
use dilf4s_core::generated::zk_jlvm::{ZkJlvmOutcome, ZkJlvmStatement};
use dilf4s_core::generated::zk_jlvm_vectors::{
    ZkJlvmCall, ZkJlvmOutcomeHex, ZkJlvmResultHex, ZkJlvmStatementHex, ZkJlvmVectors,
};
use dilf4s_core::hash::HashError;
use dilf4s_core::json::RenderError;
use dilf4s_core::{CanonicalError, DecodeFailure, hex, json};
use dilf4s_jlvm::proved::{NoStatement, Undecodable, decode_statement, public_values, result_digest};
use dilf4s_jlvm::{Config, CryptoFailure, GasLimit, GasSchedule, Input, Jlvm, Native, Value, parse_value};
use dilf4s_proofs::zk::groth16::{self, Groth16Error};
use dilf4s_zk_cases::call::{Call, Rejected, Unparsed, statement};
use sp1_sdk::{SP1Proof, SP1ProofMode, SP1ProofWithPublicValues};

use crate::GuestKey;

/// Why `zk_jlvm_v4.json` could not be computed or read: a file that does not load, a row that is not a call or whose
/// statement disagrees with it, or a pinned proof that no longer verifies.
#[derive(Debug)]
pub enum VectorError {
    /// A vector file could not be read.
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        cause: std::io::Error,
    },
    /// A vector file is not canonical JSON.
    Json {
        /// The file.
        path: PathBuf,
        /// Why.
        cause: CanonicalError,
    },
    /// A vector file does not fit its schema.
    Schema {
        /// The file.
        path: PathBuf,
        /// Why (boxed, as the next two: these refusals are large and rare).
        cause: Box<DecodeFailure>,
    },
    /// `jlvm_v4.json` has no row of this name, one of [`CALLS`].
    NoRow(&'static str),
    /// No call of [`CALLS`] has this name.
    NoCall(String),
    /// A row of [`CALLS`] has built bindings, which a call cannot hold.
    Built {
        /// The row.
        row: String,
    },
    /// A row's texts are not a call.
    NotACall {
        /// The row.
        row: String,
        /// Why.
        cause: Box<Unparsed>,
    },
    /// The JLVM's backend did not start.
    Backend(CryptoFailure),
    /// A call has no statement.
    NoStatement {
        /// The row.
        row: String,
        /// Why.
        cause: Box<Rejected>,
    },
    /// A row's value is not hex.
    ValueHex {
        /// The row.
        row: String,
        /// Why.
        cause: HashError,
    },
    /// A row's program CBOR (`programCbor`) is not hex.
    ProgramCborHex {
        /// The row.
        row: String,
        /// Why.
        cause: HashError,
    },
    /// A row's data CBOR (`dataCbor`) is not hex.
    DataCborHex {
        /// The row.
        row: String,
        /// Why.
        cause: HashError,
    },
    /// A row's value is not canonical CBOR.
    ValueCbor {
        /// The row.
        row: String,
        /// Why.
        cause: CanonicalError,
    },
    /// A row's value has no result digest.
    ValueDigest {
        /// The row.
        row: String,
        /// Why.
        cause: Box<NoStatement>,
    },
    /// The native statement disagrees with its row: another outcome, or other gas. The row's program and data as it
    /// gives them, evaluated natively, must use the row's gas, and the statement the gas of the call's canonical CBOR
    /// evaluated natively.
    Disagrees {
        /// The row.
        row: String,
        /// The native statement.
        statement: Box<ZkJlvmStatement>,
        /// The row's outcome.
        outcome: Box<JlvmOutcome>,
        /// The row's gas.
        gas_used: u64,
        /// The gas of the row's program and data as it gives them (its canonical CBOR where it has it, else its
        /// texts), evaluated natively.
        row_gas: u64,
        /// The gas of the call's canonical CBOR, evaluated natively.
        cbor_gas: u64,
    },
    /// A statement that does not encode as public values.
    PublicValues {
        /// The row.
        row: String,
        /// Why.
        cause: ToCborError,
    },
    /// A committed proof that is not hex.
    ProofHex {
        /// The row.
        row: String,
        /// Why.
        cause: HashError,
    },
    /// A call's proof does not verify under the guest's key and its public values: the guest or the statement
    /// changed, so it must be made again ([`reprove`]).
    Unverified {
        /// The row.
        row: String,
        /// The guest's key.
        key: Box<GuestKey>,
        /// Why.
        cause: Box<VerifyError>,
    },
    /// A call whose proof the file pins ([`Proof::Required`]) has none ([`reprove`]).
    Unproved {
        /// The row.
        row: String,
    },
    /// The file has no canonical value (outside its schema, or past the encoding budget).
    Encode(ToCborError),
    /// The file's value has no JSON rendering within the bound.
    Render(RenderError),
}

impl fmt::Display for VectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, cause } => write!(f, "{}: {cause}", path.display()),
            Self::Json { path, cause } => write!(f, "{} is not canonical JSON: {cause}", path.display()),
            Self::Schema { path, cause } => write!(f, "{} does not fit its schema: {cause}", path.display()),
            Self::NoRow(name) => write!(f, "jlvm_v4.json has no row {name}"),
            Self::NoCall(name) => write!(f, "no call {name}"),
            Self::Built { row } => write!(f, "{row}: a call has no built bindings"),
            Self::NotACall { row, cause } => write!(f, "{row}: not a call: {cause}"),
            Self::Backend(e) => write!(f, "the JLVM backend: {e}"),
            Self::NoStatement { row, cause } => write!(f, "{row}: no statement: {cause}"),
            Self::ValueHex { row, cause } => write!(f, "{row}: its value's hex: {cause}"),
            Self::ProgramCborHex { row, cause } => write!(f, "{row}: its program CBOR's hex: {cause}"),
            Self::DataCborHex { row, cause } => write!(f, "{row}: its data CBOR's hex: {cause}"),
            Self::ValueCbor { row, cause } => write!(f, "{row}: its value is not canonical CBOR: {cause}"),
            Self::ValueDigest { row, cause } => write!(f, "{row}: its value's digest: {cause}"),
            Self::Disagrees { row, statement, outcome, gas_used, row_gas, cbor_gas } => write!(
                f,
                "{row}: the statement {statement:?} disagrees with jlvm_v4.json's {outcome:?} (gas {gas_used}; the \
                 row as it gives its inputs natively {row_gas}, the call's canonical CBOR natively {cbor_gas})"
            ),
            Self::PublicValues { row, cause } => write!(f, "{row}: the statement's public values: {cause}"),
            Self::ProofHex { row, cause } => write!(f, "{row}: its proof's hex: {cause}"),
            Self::Unverified { row, key, cause } => write!(
                f,
                "{row}: its proof does not verify under the guest's key {} and its public values ({cause}): the \
                 guest or the statement changed; {}",
                key.vkey,
                reprove()
            ),
            Self::Unproved { row } => write!(f, "{row}: the call has no Groth16 proof; {}", reprove()),
            Self::Encode(e) => write!(f, "the file has no canonical value: {e}"),
            Self::Render(e) => write!(f, "the file's JSON: {e}"),
        }
    }
}

impl core::error::Error for VectorError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Read { cause, .. } => Some(cause),
            Self::Json { cause, .. } | Self::ValueCbor { cause, .. } => Some(cause),
            Self::Encode(cause) | Self::PublicValues { cause, .. } => Some(cause),
            Self::Schema { cause, .. } => Some(cause.as_ref()),
            Self::NotACall { cause, .. } => Some(cause.as_ref()),
            Self::Backend(e) => Some(e),
            Self::NoStatement { cause, .. } => Some(cause.as_ref()),
            Self::ValueDigest { cause, .. } => Some(cause.as_ref()),
            Self::ValueHex { cause, .. }
            | Self::ProofHex { cause, .. }
            | Self::ProgramCborHex { cause, .. }
            | Self::DataCborHex { cause, .. } => Some(cause),
            Self::Unverified { cause, .. } => Some(cause.as_ref()),
            Self::Render(e) => Some(e),
            Self::NoRow(_) | Self::NoCall(_) | Self::Built { .. } | Self::Disagrees { .. } | Self::Unproved { .. } => {
                None
            }
        }
    }
}

/// Why a proof does not verify ([`verify`]): the key's hash is not hex, or dilf4s's verifier refuses the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The key's hash is not hex.
    KeyHex(HashError),
    /// The verifier's refusal.
    Proof(Groth16Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyHex(e) => write!(f, "the key's hash: {e}"),
            Self::Proof(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::KeyHex(e) => Some(e),
            Self::Proof(e) => Some(e),
        }
    }
}

/// What is wrong with a committed call's public values ([`check_public_values`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicValuesProblem {
    /// They are not hex.
    Hex {
        /// The call.
        call: String,
        /// Why.
        cause: HashError,
    },
    /// They are not a statement.
    Undecodable {
        /// The call.
        call: String,
        /// Why.
        cause: Box<Undecodable>,
    },
    /// They decode to another statement than the file's.
    Differs {
        /// The call.
        call: String,
        /// The statement they decode to.
        decoded: Box<ZkJlvmStatement>,
    },
}

impl fmt::Display for PublicValuesProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hex { call, cause } => write!(f, "{call}: the public values are not hex: {cause}"),
            Self::Undecodable { call, cause } => write!(f, "{call}: the public values are not a statement: {cause}"),
            Self::Differs { call, decoded } => {
                write!(f, "{call}: the public values decode to {decoded:?}, not the file's statement")
            }
        }
    }
}

impl core::error::Error for PublicValuesProblem {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Hex { cause, .. } => Some(cause),
            Self::Undecodable { cause, .. } => Some(cause.as_ref()),
            Self::Differs { .. } => None,
        }
    }
}

/// Why a proof SP1 loaded gives no bytes for the file to pin ([`groth16_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofBytesError {
    /// A proof of another mode: the file pins Groth16 proofs.
    NotGroth16(SP1ProofMode),
    /// SP1's mock Groth16 proof, an empty one.
    Mock,
    /// The frame SP1 would make is not the verifier's width ([`groth16::sp1::PROOF_BYTES`]): the encoded proof's hex
    /// digits (two a byte, after the 4-byte selector) and the bytes of the TEE proof SP1 puts before them.
    Width {
        /// The encoded proof's digits.
        digits: u64,
        /// The TEE proof's bytes (0 for none).
        tee: u64,
    },
    /// Its encoded proof, of the frame's width, is not hex.
    Hex(HashError),
}

impl fmt::Display for ProofBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotGroth16(mode) => {
                let name = match mode {
                    SP1ProofMode::Core => "core",
                    SP1ProofMode::Compressed => "compressed",
                    SP1ProofMode::Plonk => "Plonk",
                    SP1ProofMode::Groth16 => "Groth16",
                };
                write!(f, "a {name} proof, not a Groth16 one")
            }
            Self::Mock => f.write_str("SP1's mock Groth16 proof, not a real one"),
            Self::Width { digits, tee } => write!(
                f,
                "a Groth16 proof of {digits} digits after a {tee}-byte TEE proof, not {FRAMED_DIGITS} digits alone"
            ),
            Self::Hex(e) => write!(f, "the Groth16 proof's hex: {e}"),
        }
    }
}

impl core::error::Error for ProofBytesError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Hex(e) => Some(e),
            Self::NotGroth16(_) | Self::Mock | Self::Width { .. } => None,
        }
    }
}

/// The hex digits of a Groth16 proof SP1 frames at the verifier's width: two a byte, after the selector.
const FRAMED_DIGITS: usize = (groth16::sp1::PROOF_BYTES - groth16::sp1::SELECTOR.len()) * 2;
const _: () = assert!(groth16::sp1::SELECTOR.len() == 4, "the frame takes the key hash's first four bytes");

/// A real Groth16 proof's bytes, framed as SP1 frames them ([`SP1ProofWithPublicValues::bytes`]: the first four bytes
/// of the circuit key's hash, then the decoded proof), cheapest check first: the proof's mode, SP1's mock, the frame's
/// width from the stored lengths (SP1's `bytes()` would prepend a TEE proof), then one decode of the digits. SP1's own
/// `bytes()` panics on another mode and on digits it cannot decode.
pub fn groth16_bytes(proof: &SP1ProofWithPublicValues) -> Result<Vec<u8>, ProofBytesError> {
    let SP1Proof::Groth16(groth16) = &proof.proof else {
        return Err(ProofBytesError::NotGroth16(SP1ProofMode::from(&proof.proof)));
    };
    let digits = groth16.encoded_proof.len();
    if digits == 0 {
        return Err(ProofBytesError::Mock);
    }
    let tee = proof.tee_proof.as_deref().map_or(0, <[u8]>::len);
    if digits != FRAMED_DIGITS || tee != 0 {
        let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        return Err(ProofBytesError::Width { digits: size(digits), tee: size(tee) });
    }
    let decoded = hex::decode(&groth16.encoded_proof).map_err(ProofBytesError::Hex)?;
    let [s0, s1, s2, s3, ..] = groth16.groth16_vkey_hash;
    let mut framed = Vec::with_capacity(groth16::sp1::PROOF_BYTES);
    framed.extend_from_slice(&[s0, s1, s2, s3]);
    framed.extend_from_slice(&decoded);
    Ok(framed)
}

/// Whether the file must hold a call's Groth16 proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// The file pins the call's proof: none is [`VectorError::Unproved`].
    Required,
    /// The call's statement and public values; a proof, when one is given or committed, must still verify.
    Optional,
}

/// A `jlvm_v4.json` row the file covers: the row's name, its key in that file, and whether its proof is pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Covered {
    /// The row's name.
    pub name: &'static str,
    /// Whether the file must hold its proof.
    pub proof: Proof,
}

const fn optional(name: &'static str) -> Covered {
    Covered { name, proof: Proof::Optional }
}

/// The `jlvm_v4.json` rows the file covers: a success that calls `ecrecover` (the one proved), an error a cryptographic
/// operation raises, out of gas with a host binding, a sigma threshold, a host binding read, a `Type` and an
/// `Arithmetic` error, a `Crypto` error with a cause, and the two calls whose `gasUsed` zk-jlvm.md section 2 sets apart:
/// a gas limit over the maximum (`Limit`, no gas used) and a program that does not compile (its inputs' charges).
pub const CALLS: [Covered; 10] = [
    Covered { name: PROVED, proof: Proof::Required },
    optional("contract multisig_wallet: an unrecoverable signature is an error"),
    optional("contract erc721: mint with too little gas"),
    optional("contract threshold_treasury: 2 of 3 sign"),
    optional("contract vesting: release at 1333"),
    optional("metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)"),
    optional("metakit JsonLogicSpec: division by zero should throw error for integer division"),
    optional("dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes"),
    optional("dilf4s gas limit: 2^53 is Limit, with no gas used"),
    optional("dilf4s input charges: a program that does not compile uses its input charges"),
];

/// The call whose Groth16 proof the file pins: the one row of [`CALLS`] with [`Proof::Required`], named here for the
/// CLI's default and the re-proving instructions.
pub const PROVED: &str = "contract multisig_wallet: 2 of 3 owners sign";

/// How to make the proof again, on euler (`README.md`, "Proving a JLVM call", "On euler"): GitHub's hosted runners
/// cannot prove (a core proof of the smallest call needs more than their 16 GB).
pub fn reprove() -> String {
    format!(
        "re-prove on euler (lang/rust/zk/README.md, \"On euler\", steps 4 to 6, with EXPECT set to the key built here, \
         without 0x): in lang/rust/zk, `cargo run --release \
         --features cuda --manifest-path host/Cargo.toml --bin dilf4s-zk-jlvm -- prove --case \"{PROVED}\" --mode \
         groth16 --out /tmp/dilf4s-out`, then `cargo run --release --features cuda --manifest-path host/Cargo.toml \
         --bin dilf4s-zk-jlvm -- vector --proof \"{PROVED}=/tmp/dilf4s-out/proof-groth16.bin\"`, and commit \
         shared/vectors/zk_jlvm_v4.json"
    )
}

/// The SP1 release that proves, and the Groth16 circuit `groth16::sp1` verifies.
pub const SP1: &str = "v6.10.0";
/// The Groth16 circuit version.
pub const CIRCUIT: &str = "v6.1.0";

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../shared/vectors")
}

/// The committed file's path.
pub fn path() -> PathBuf {
    vectors_dir().join("zk_jlvm_v4.json")
}

fn load<T: Model>(path: PathBuf) -> Result<T, VectorError> {
    match std::fs::read_to_string(&path) {
        Ok(text) => parsed(path, &text),
        Err(cause) => Err(VectorError::Read { path, cause }),
    }
}

fn parsed<T: Model>(path: PathBuf, text: &str) -> Result<T, VectorError> {
    let value = match json::parse(text) {
        Ok(value) => value,
        Err(cause) => return Err(VectorError::Json { path, cause }),
    };
    T::from_value(&value).map_err(|cause| VectorError::Schema { path, cause: Box::new(cause) })
}

/// The committed file, if there is one: only an absent file is none, and any other read failure keeps its cause.
pub fn committed() -> Result<Option<ZkJlvmVectors>, VectorError> {
    let path = path();
    match std::fs::read_to_string(&path) {
        Ok(text) => parsed(path, &text).map(Some),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(cause) => Err(VectorError::Read { path, cause }),
    }
}

/// A row as a call: its texts in canonical form ([`Call::of_surface`]), its bindings in name order, and its gas limit
/// (the file's when it has none).
pub fn call_of(row: &JlvmCase, default_limit: u64) -> Result<Call, VectorError> {
    if row.built.is_some() {
        return Err(VectorError::Built { row: row.name.clone() });
    }
    let env: Vec<(String, String)> = row.env.iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
    Call::of_surface(&row.program, &row.data, &env, row.gas_limit.unwrap_or(default_limit))
        .map_err(|cause| VectorError::NotACall { row: row.name.clone(), cause: Box::new(cause) })
}

/// Each of [`CALLS`] as a call, with its row and what the file must hold of it.
pub fn calls() -> Result<Vec<(Covered, JlvmCase, Call)>, VectorError> {
    let v: JlvmVectors = load(vectors_dir().join("jlvm_v4.json"))?;
    CALLS
        .iter()
        .map(|covered| {
            let row = v.cases.iter().find(|c| c.name == covered.name).ok_or(VectorError::NoRow(covered.name))?;
            Ok((*covered, row.clone(), call_of(row, v.gas_limit)?))
        })
        .collect()
}

/// A call by its name in [`CALLS`].
pub fn call(name: &str) -> Result<Call, VectorError> {
    calls()?
        .into_iter()
        .find(|(_, r, _)| r.name == name)
        .map(|(_, _, c)| c)
        .ok_or_else(|| VectorError::NoCall(name.into()))
}

/// A statement with its digests as hex, as the file holds it.
pub fn statement_hex(s: &ZkJlvmStatement) -> ZkJlvmStatementHex {
    ZkJlvmStatementHex {
        language: s.language,
        schedule: s.schedule,
        program: hex::encode(&s.program),
        input: hex::encode(&s.input),
        bindings: hex::encode(&s.bindings),
        gas_limit: s.gas_limit,
        gas_used: s.gas_used,
        outcome: match &s.outcome {
            ZkJlvmOutcome::ZkJlvmResult(r) => {
                ZkJlvmOutcomeHex::ZkJlvmResultHex(ZkJlvmResultHex { result: hex::encode(&r.result) })
            }
            ZkJlvmOutcome::ZkJlvmError(e) => ZkJlvmOutcomeHex::ZkJlvmError(e.clone()),
        },
    }
}

/// The gas of one evaluation of the row's bindings and limit, natively, of the program and the data given as `program`
/// and `data`: 0 for a limit past the largest, refused before anything is read (jlvm.md section 7).
fn given_gas(
    jlvm: &Jlvm<Native>,
    env: &BTreeMap<String, Value>,
    gas_limit: u64,
    program: Input<'_>,
    data: Input<'_>,
) -> u64 {
    GasLimit::requested(gas_limit).map_or(0, |limit| {
        let config = Config { limit, schedule: GasSchedule::LATEST };
        jlvm.evaluate_input(program, data, env, &config).gas_used.value()
    })
}

/// The statement natively, checked against what its row says: the same outcome (error kind and normative fields, or
/// a value whose commitment digest is the statement's), and the same gas once the inputs are charged as the call gives
/// them. The row gives the program and the data as text or as canonical CBOR (`programCbor`, `dataCbor`), and the call
/// as the canonical CBOR the guest reads, whose charges can differ (zk-jlvm.md section 1): so the row evaluated
/// natively as it gives them must use the row's gas, and the statement the gas of the call's canonical CBOR evaluated
/// natively. A bug native code shares with the guest cannot pass.
pub fn native(jlvm: &Jlvm<Native>, row: &JlvmCase, call: &Call) -> Result<ZkJlvmStatement, VectorError> {
    let s = statement(jlvm, call)
        .map_err(|cause| VectorError::NoStatement { row: row.name.clone(), cause: Box::new(cause) })?;
    let env = row
        .env
        .iter()
        .flatten()
        .map(|(k, v)| {
            parse_value(v).map(|v| (k.clone(), v)).map_err(|e| VectorError::NotACall {
                row: row.name.clone(),
                cause: Box::new(Unparsed::Binding(k.clone(), Box::new(e))),
            })
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let program_cbor = row
        .program_cbor
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|cause| VectorError::ProgramCborHex { row: row.name.clone(), cause })?;
    let data_cbor = row
        .data_cbor
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|cause| VectorError::DataCborHex { row: row.name.clone(), cause })?;
    let program = program_cbor.as_deref().map_or(Input::Text(&row.program), Input::Cbor);
    let data = data_cbor.as_deref().map_or(Input::Text(&row.data), Input::Cbor);
    let row_gas = given_gas(jlvm, &env, call.gas_limit, program, data);
    let cbor_gas = given_gas(jlvm, &env, call.gas_limit, Input::Cbor(&call.program), Input::Cbor(&call.data));
    let agrees = match (&row.outcome, &s.outcome) {
        (JlvmOutcome::JlvmValue(v), ZkJlvmOutcome::ZkJlvmResult(r)) => {
            let bytes = hex::decode(&v.cbor).map_err(|cause| VectorError::ValueHex { row: row.name.clone(), cause })?;
            let value = dilf4s_core::cbor::decode(&bytes)
                .map_err(|cause| VectorError::ValueCbor { row: row.name.clone(), cause })?;
            result_digest(&value)
                .map_err(|cause| VectorError::ValueDigest { row: row.name.clone(), cause: Box::new(cause) })?
                == r.result
        }
        (JlvmOutcome::JlvmError(want), ZkJlvmOutcome::ZkJlvmError(got)) => {
            dilf4s_zk_cases::vectors::committed(&want.error) == *got
        }
        (JlvmOutcome::JlvmValue(_), ZkJlvmOutcome::ZkJlvmError(_))
        | (JlvmOutcome::JlvmError(_), ZkJlvmOutcome::ZkJlvmResult(_)) => false,
    };
    if !agrees || row_gas != row.gas_used || s.gas_used != cbor_gas {
        return Err(VectorError::Disagrees {
            row: row.name.clone(),
            statement: Box::new(s),
            outcome: Box::new(row.outcome.clone()),
            gas_used: row.gas_used,
            row_gas,
            cbor_gas,
        });
    }
    Ok(s)
}

/// Whether `proof` is a valid SP1 Groth16 proof of `public` under `key`, by dilf4s's own verifier (zk.md section 2).
pub fn verify(key: &GuestKey, public: &[u8], proof: &[u8]) -> Result<(), VerifyError> {
    groth16::sp1::verify(&key.vkey_bytes().map_err(VerifyError::KeyHex)?, public, proof).map_err(VerifyError::Proof)
}

/// What the file must hold under the guest's `key`: every call's native statement and public values, and, for a call
/// with a proof, `proofs`' (the CLI's new one, by the call's name) or else the committed file's, if it still verifies
/// against `key` and these public values. A call with [`Proof::Required`] must have one. A proof that no longer
/// verifies, or none for such a call, is an error: it is never dropped, only made again ([`reprove`]). A proof for a
/// call the file does not hold is refused first ([`VectorError::NoCall`]), before anything runs.
pub fn expected(
    key: &GuestKey,
    committed: Option<&ZkJlvmVectors>,
    proofs: &BTreeMap<String, Vec<u8>>,
) -> Result<ZkJlvmVectors, VectorError> {
    if let Some(name) = proofs.keys().find(|n| !CALLS.iter().any(|c| c.name == n.as_str())) {
        return Err(VectorError::NoCall(name.clone()));
    }
    let jlvm = dilf4s_zk_cases::call::jlvm().map_err(VectorError::Backend)?;
    let calls = calls()?
        .into_iter()
        .map(|(covered, row, call)| {
            let s = native(&jlvm, &row, &call)?;
            let public =
                public_values(&s).map_err(|cause| VectorError::PublicValues { row: row.name.clone(), cause })?;
            let old =
                committed.and_then(|c| c.calls.iter().find(|x| x.name == row.name)).and_then(|x| x.proof_bytes.clone());
            let proof = match proofs.get(&row.name) {
                Some(p) => Some(p.clone()),
                None => old
                    .map(|h| hex::decode(&h).map_err(|cause| VectorError::ProofHex { row: row.name.clone(), cause }))
                    .transpose()?,
            };
            let proof = match proof {
                Some(p) => match verify(key, &public, &p) {
                    Ok(()) => Some(hex::encode(&p)),
                    Err(cause) => {
                        return Err(VectorError::Unverified {
                            row: row.name.clone(),
                            key: Box::new(key.clone()),
                            cause: Box::new(cause),
                        });
                    }
                },
                None => match covered.proof {
                    Proof::Required => return Err(VectorError::Unproved { row: row.name.clone() }),
                    Proof::Optional => None,
                },
            };
            Ok(ZkJlvmCall {
                name: row.name.clone(),
                program: row.program.clone(),
                data: row.data.clone(),
                env: row.env.clone(),
                gas_limit: call.gas_limit,
                statement: statement_hex(&s),
                public_values: hex::encode(&public),
                proof_bytes: proof,
            })
        })
        .collect::<Result<Vec<_>, VectorError>>()?;
    Ok(ZkJlvmVectors {
        sp1: SP1.into(),
        circuit: CIRCUIT.into(),
        program_vkey: key.vkey.strip_prefix("0x").unwrap_or(&key.vkey).into(),
        elf_sha256: key.elf_sha256.clone(),
        calls,
    })
}

/// The file's text: its canonical JSON, two-space indented, one member or element per line.
pub fn render(v: &ZkJlvmVectors) -> Result<String, VectorError> {
    let value = v.to_value().map_err(VectorError::Encode)?;
    let compact = json::render_within(&value, 1 << 26).map_err(VectorError::Render)?;
    Ok(indent(&compact))
}

/// Indents compact JSON: a new line after each `{`, `[` and `,` outside text, and before each closing one; empty
/// containers stay on one line.
fn indent(compact: &str) -> String {
    let mut out = String::with_capacity(compact.len().saturating_mul(2));
    let mut depth = 0usize;
    let (mut in_text, mut escaped) = (false, false);
    let mut chars = compact.chars().peekable();
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    while let Some(c) = chars.next() {
        if in_text {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_text = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                in_text = true;
                out.push(c);
            }
            '{' | '[' if matches!(chars.peek(), Some('}' | ']')) => {
                out.push(c);
                out.extend(chars.next());
            }
            '{' | '[' => {
                out.push(c);
                depth = depth.saturating_add(1);
                newline(&mut out, depth);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            other => out.push(other),
        }
    }
    out.push('\n');
    out
}

/// Each committed call's public values decoded, checked against its statement, and re-encoded: one encoding per
/// statement, and the file's two forms of it agree.
pub fn check_public_values(v: &ZkJlvmVectors) -> Vec<PublicValuesProblem> {
    v.calls
        .iter()
        .filter_map(|c| {
            let call = || c.name.clone();
            let decoded = hex::decode(&c.public_values)
                .map_err(|cause| PublicValuesProblem::Hex { call: call(), cause })
                .and_then(|b| {
                    decode_statement(&b)
                        .map_err(|cause| PublicValuesProblem::Undecodable { call: call(), cause: Box::new(cause) })
                });
            match decoded {
                Ok(s) if statement_hex(&s) == c.statement => None,
                Ok(s) => Some(PublicValuesProblem::Differs { call: call(), decoded: Box::new(s) }),
                Err(problem) => Some(problem),
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]
mod tests {
    use super::*;

    /// A row given as canonical CBOR is checked by the gas of the form it gives, not by its texts', which are charged
    /// otherwise: its native statement agrees with it, and a row whose gas is not its form's is refused.
    #[test]
    fn a_row_given_as_canonical_cbor_is_checked_as_it_gives_its_inputs() {
        let v: JlvmVectors = load(vectors_dir().join("jlvm_v4.json")).unwrap();
        let name = "dilf4s input charges: a program and data both given as encodings";
        let row = v.cases.iter().find(|c| c.name == name).unwrap().clone();
        assert!(row.program_cbor.is_some() && row.data_cbor.is_some(), "the row gives both as canonical CBOR");
        let jlvm = dilf4s_zk_cases::call::jlvm().unwrap();
        let call = call_of(&row, v.gas_limit).unwrap();
        let texts =
            given_gas(&jlvm, &BTreeMap::new(), call.gas_limit, Input::Text(&row.program), Input::Text(&row.data));
        assert_ne!(texts, row.gas_used, "the texts are charged otherwise than the row's encodings");
        assert_eq!(native(&jlvm, &row, &call).unwrap().gas_used, row.gas_used, "the call reads the row's encodings");
        let off = JlvmCase { gas_used: row.gas_used + 1, ..row.clone() };
        match native(&jlvm, &off, &call) {
            Err(VectorError::Disagrees { row_gas, gas_used, cbor_gas, .. }) => {
                assert_eq!(
                    (row_gas, gas_used, cbor_gas),
                    (row.gas_used, row.gas_used + 1, row.gas_used),
                    "the gas each way"
                );
            }
            other => panic!("a row whose gas is not its form's: {other:?}"),
        }
    }
}
