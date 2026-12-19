//! The cases, read from `shared/vectors`, each with what its vector says the outcome is. Off the guest only.

extern crate std;

use alloc::borrow::ToOwned as _;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::cmp::Ordering;
use core::fmt;
use std::path::PathBuf;

use dilf4s_core::codec::Model;
use dilf4s_core::generated::crypto_errors::{
    CryptoErrorKind, Groth16ErrorKind, SigmaErrorKind, VrfErrorKind, ZkErrorKind,
};
use dilf4s_core::generated::hash_errors::HashErrorKind;
use dilf4s_core::generated::jlvm::{JlvmExpr, JlvmOp, JlvmProgram};
use dilf4s_core::generated::jlvm_errors::{JlvmError as JlvmErrorView, JlvmErrorKind, JlvmSite};
use dilf4s_core::generated::jlvm_vectors::{JlvmCase, JlvmOutcome, JlvmVectors};
use dilf4s_core::generated::kes_vectors::{
    KesCheck, KesConstruction, KesOutcome, KesParameters, KesRefusal, KesVectors,
};
use dilf4s_core::generated::poseidon_vectors::PoseidonVectors;
use dilf4s_core::generated::proofs_errors::{
    MerkleErrorKind, PoseidonErrorKind, PoseidonMerkleErrorKind, TrieErrorKind,
};
use dilf4s_core::generated::sigma_dilf4s_vectors::SigmaDilf4sVectors;
use dilf4s_core::generated::sigma_refusal_vectors::{SigmaOutcome, SigmaRefusalVectors};
use dilf4s_core::generated::sigma_vectors::{SigmaCase, SigmaKind, SigmaProposition, SigmaType, SigmaVectors};
use dilf4s_core::generated::signing_vectors::{EcrecoverRecovered, SigningScheme, SigningVectors, VerificationResult};
use dilf4s_core::generated::vrf_vectors::{VrfResult, VrfVectors};
use dilf4s_core::generated::zk_jlvm::{ZkJlvmCause, ZkJlvmError};
use dilf4s_core::generated::zk_vectors::{ZkBoolResult, ZkGroth16Result, ZkPointResult, ZkVectors, ZkWord};
use dilf4s_core::hash::{HashAlgorithm, HashError, Hasher as _, Sha256};
use dilf4s_core::{CanonicalError, DecodeFailure, Preview, Value, cbor, hex, json};
use dilf4s_proofs::poseidon::merkle::{PoseidonMerkleError, PoseidonMerkleProof};
use dilf4s_proofs::poseidon::{PoseidonError, fr_from_int, fr_to_be_bytes};
use dilf4s_signing::CryptoError;
use dilf4s_signing::ecrecover::address_of_key;
/// The closed types the readers take a scheme and a suite as, for callers without `dilf4s-signing`.
pub use dilf4s_signing::{SchemeId, vrf::SuiteId};
use num_bigint::{BigInt, BigUint};

use crate::leaves::Leaf;
use crate::{
    Case, Failure, Family, KesScheme, Outcome, Output, Recipe, RecipeStep, Refusal, Unencodable, Warning, Wire, wire,
};

/// Why the vectors could not be read as cases: a file that does not load, or a row that does not fit what the harness
/// reads from it. A broken vector, never a case's outcome.
#[derive(Debug)]
pub enum VectorError {
    /// A vector file could not be read.
    Read {
        /// The file.
        file: &'static str,
        /// Why.
        cause: std::io::Error,
    },
    /// A vector file is not canonical JSON.
    Json {
        /// The file.
        file: &'static str,
        /// Why.
        cause: CanonicalError,
    },
    /// A vector file does not fit its schema.
    Schema {
        /// The file.
        file: &'static str,
        /// Why (boxed: a decoder's refusal is large and rare, and every vector reader returns this error).
        cause: Box<DecodeFailure>,
    },
    /// A row's hex is not hex.
    Hex(HashError),
    /// A row's decimal text is not a decimal integer.
    NotDecimal(Preview),
    /// A row's decimal is not a field element.
    Field(PoseidonError),
    /// A row's sigma proposition is not a canonical value.
    Proposition(CanonicalError),
    /// A row's sigma proposition lacks a point its type has.
    MissingPoint,
    /// A row names a signature scheme no `SchemeId` has.
    Scheme(Preview),
    /// A row names a VRF suite no `SuiteId` has.
    Suite(Preview),
    /// A row names a hash no `HashAlgorithm` has.
    Hash(HashError),
    /// A KES row's construction with another construction's parameters.
    KesParameters(KesConstruction),
    /// A sigma vector file and its outcomes in `sigma_refusals_v3.json` have different numbers of cases.
    SigmaOutcomes {
        /// The file.
        file: SigmaFile,
        /// Its cases.
        cases: usize,
        /// The outcomes `sigma_refusals_v3.json` gives it.
        outcomes: usize,
    },
    /// A Poseidon Merkle proof of the file that is no proof.
    PoseidonProof(PoseidonMerkleError),
    /// A vector's value whose encoding passes the encoding ceiling.
    Encode(cbor::TooLarge),
    /// A committed secp256k1 key that has no address.
    Address(CryptoError),
    /// No `jlvm_v5.json` row has this error kind (the coverage gate, conformance.md section 6).
    UncoveredKind(JlvmErrorKind),
    /// No `jlvm_v5.json` row has an error whose `op` is `var`.
    UncoveredVar,
    /// A picked `jlvm_v5.json` row past the file's end.
    NoRow(usize),
    /// A refusal or view a row expects that its family's codec does not encode, so it cannot be compared with what
    /// crosses the guest's boundary.
    Unencodable(Unencodable),
    /// A value row's program that the JLVM does not parse, or whose canonical form it does not encode (boxed: the
    /// JLVM's error is large and rare).
    Program(Box<dilf4s_jlvm::JlvmError>),
    /// A program's canonical form that is not the generated `jlvm-program`.
    ProgramForm(Box<DecodeFailure>),
    /// A `groth16` row's public input that is not a 32-byte word: its width. A file that fits its schema has none (its
    /// `zk-word` is 64 hex digits); the conversion to a word stays a refusal rather than a panic.
    InputWidth(usize),
}

/// The failure a row expects: its family's refusal, through the codec it crosses the boundary in.
fn refused(refusal: impl Into<Refusal>) -> Result<Expect, VectorError> {
    Failure::of(&refusal.into()).map(Expect::Failure).map_err(VectorError::Unencodable)
}

impl fmt::Display for VectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { file, cause } => write!(f, "{file}: {cause}"),
            Self::Json { file, cause } => write!(f, "{file} is not canonical JSON: {cause}"),
            Self::Schema { file, cause } => write!(f, "{file} does not fit its schema: {cause}"),
            Self::Hex(e) => write!(f, "a row's hex: {e}"),
            Self::NotDecimal(text) => write!(f, "not a decimal: {text}"),
            Self::Field(e) => write!(f, "a row's decimal is no field element: {e}"),
            Self::Proposition(e) => write!(f, "a sigma proposition is not a canonical value: {e}"),
            Self::MissingPoint => f.write_str("a sigma proposition lacks a point"),
            Self::Scheme(name) => write!(f, "no signature scheme {name}"),
            Self::Suite(name) => write!(f, "no VRF suite {name}"),
            Self::Hash(e) => write!(f, "a KES row's hash: {e}"),
            Self::KesParameters(c) => write!(f, "a KES row's construction {c} has another's parameters"),
            Self::SigmaOutcomes { file, cases, outcomes } => {
                write!(f, "{}: {cases} cases, {outcomes} outcomes", file.name())
            }
            Self::PoseidonProof(e) => write!(f, "a Poseidon Merkle proof of poseidon_v1.json: {e}"),
            Self::Encode(e) => write!(f, "a vector's value: {e}"),
            Self::Address(e) => write!(f, "a committed secp256k1 key has no address: {e}"),
            Self::UncoveredKind(k) => write!(f, "jlvm_v5.json: no row has error {k}"),
            Self::UncoveredVar => f.write_str("jlvm_v5.json: no row has op var"),
            Self::NoRow(i) => write!(f, "jlvm_v5.json: no row {i}"),
            Self::Unencodable(e) => write!(f, "a row's expected outcome: {e}"),
            Self::Program(e) => write!(f, "a value row's program: {e}"),
            Self::ProgramForm(e) => write!(f, "a program's canonical form: {e}"),
            Self::InputWidth(n) => write!(f, "zk_v3.json: a groth16 row's input of {n} bytes is no 32-byte word"),
        }
    }
}

impl core::error::Error for VectorError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Read { cause, .. } => Some(cause),
            Self::Json { cause, .. } | Self::Proposition(cause) => Some(cause),
            Self::Schema { cause, .. } => Some(cause.as_ref()),
            Self::Hex(e) | Self::Hash(e) => Some(e),
            Self::Field(e) => Some(e),
            Self::PoseidonProof(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Address(e) => Some(e),
            Self::Unencodable(e) => Some(e),
            Self::Program(e) => Some(e.as_ref()),
            Self::ProgramForm(e) => Some(e.as_ref()),
            Self::NotDecimal(_)
            | Self::MissingPoint
            | Self::Scheme(_)
            | Self::Suite(_)
            | Self::KesParameters(_)
            | Self::SigmaOutcomes { .. }
            | Self::UncoveredKind(_)
            | Self::UncoveredVar
            | Self::NoRow(_)
            | Self::InputWidth(_) => None,
        }
    }
}

/// What the vector says a case gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// Exactly this output.
    Output(Output),
    /// Exactly this failure: the whole typed error the row records.
    Failure(Failure),
    /// Some bytes: a verified output the vector does not give.
    Verified,
    /// A JLVM outcome: the value's canonical CBOR or the whole error the row records, the gas and the ordered warning
    /// contents.
    Jlvm {
        /// The canonical CBOR, or the error's wire view (every normative field) as it crosses the boundary.
        result: Result<Vec<u8>, Wire<JlvmErrorView>>,
        /// The gas used.
        gas: u64,
        /// The warnings with every field, in order.
        warnings: Vec<Warning>,
    },
    /// One parity of a signature from the signing vectors: some address or none. The pair's two cases together must
    /// recover the signer exactly once ([`Expect::signer_pairs_hold`]).
    SignerParity {
        /// The signer's address.
        signer: Vec<u8>,
    },
}

impl Expect {
    /// Whether an outcome is what the vector says.
    pub fn holds(&self, outcome: &Outcome) -> bool {
        match self {
            Self::Output(want) => outcome.as_ref().is_ok_and(|got| got == want),
            Self::Failure(want) => outcome.as_ref().err() == Some(want),
            Self::Verified => matches!(outcome, Ok(Output::Bytes(_))),
            Self::Jlvm { result, gas, warnings } => match outcome {
                Ok(Output::Jlvm { result: got, gas: g, warnings: w }) => {
                    // the corpus records the view; what the native error keeps beyond it is compared guest to native
                    got.as_ref().map_err(|r| &r.view) == result.as_ref() && g == gas && w == warnings
                }
                Ok(_) | Err(_) => false,
            },
            Self::SignerParity { .. } => matches!(outcome, Ok(Output::Address(_))),
        }
    }

    /// Of each two consecutive `SignerParity` cases (`v` = 27 then 28), exactly one recovers the signer: the pairs
    /// that do not, each whole.
    #[must_use]
    pub fn signer_pairs_hold(named: &[Named], outcomes: &[Outcome]) -> Vec<SignerPairMiss> {
        let pairs: Vec<(&Named, &Outcome)> =
            named.iter().zip(outcomes).filter(|(n, _)| matches!(n.expect, Self::SignerParity { .. })).collect();
        pairs
            .chunks(2)
            .filter_map(|pair| {
                let recovered = pair
                    .iter()
                    .filter(|(n, o)| match &n.expect {
                        Self::SignerParity { signer } => matches!(o, Ok(Output::Address(Some(a))) if a == signer),
                        Self::Output(_) | Self::Failure(_) | Self::Verified | Self::Jlvm { .. } => false,
                    })
                    .count();
                (pair.len() != 2 || recovered != 1)
                    .then(|| SignerPairMiss { cases: pair.iter().map(|(n, _)| n.name.clone()).collect(), recovered })
            })
            .collect()
    }
}

/// `SignerParity` cases that should be a pair of which exactly one recovers the signer, and are not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerPairMiss {
    /// The cases' names: two, unless the parities do not pair up.
    pub cases: Vec<String>,
    /// How many of them recover the signer.
    pub recovered: usize,
}

/// A case with its name and what its vector says it gives.
#[derive(Debug, Clone)]
pub struct Named {
    /// The vector file and case.
    pub name: String,
    /// The case.
    pub case: Case,
    /// What the vector says.
    pub expect: Expect,
}

fn named(name: String, case: Case, expect: Expect) -> Named {
    Named { name, case, expect }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../shared/vectors")
}

/// A vector file parsed with the SDK's JSON parser and decoded into its generated type.
fn load<T: Model>(file: &'static str) -> Result<T, VectorError> {
    let text = std::fs::read_to_string(vectors_dir().join(file)).map_err(|cause| VectorError::Read { file, cause })?;
    let value = json::parse(&text).map_err(|cause| VectorError::Json { file, cause })?;
    T::from_value(&value).map_err(|cause| VectorError::Schema { file, cause: Box::new(cause) })
}

fn bytes(text: &str) -> Result<Vec<u8>, VectorError> {
    hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_err(VectorError::Hex)
}

fn decimal(text: &str) -> Result<BigInt, VectorError> {
    BigInt::parse_bytes(text.as_bytes(), 10).ok_or_else(|| VectorError::NotDecimal(Preview::of(text)))
}

fn decimal_bytes(text: &str) -> Result<Vec<u8>, VectorError> {
    let x = fr_from_int(&decimal(text)?).map_err(VectorError::Field)?;
    Ok(fr_to_be_bytes(x).to_vec())
}

/// A row's signature scheme, by the name the vectors spell.
pub fn scheme(name: &str) -> Result<SchemeId, VectorError> {
    SchemeId::from_name(name).ok_or_else(|| VectorError::Scheme(Preview::of(name)))
}

/// A row's VRF suite, by the name the vectors spell.
pub fn suite(name: &str) -> Result<SuiteId, VectorError> {
    SuiteId::from_name(name).ok_or_else(|| VectorError::Suite(Preview::of(name)))
}

/// The `verification` rows and committed signatures of `signing_v3.json` whose scheme `keep` picks, with the BLS
/// proofs of possession when it picks BLS.
pub fn signatures(keep: impl Fn(SchemeId) -> bool) -> Result<Vec<Named>, VectorError> {
    let v: SigningVectors = load("signing_v3.json")?;
    let mut out = Vec::new();
    for (i, c) in v.verification.iter().enumerate() {
        let id = scheme(&c.scheme)?;
        if !keep(id) {
            continue;
        }
        let expect = match &c.result {
            VerificationResult::Valid => Expect::Output(Output::Bool(true)),
            VerificationResult::Invalid => Expect::Output(Output::Bool(false)),
            // the whole error; the refused `part` is the native tests' (signing/tests/vectors.rs), as the guest
            // verifies the pair at once
            VerificationResult::VerificationRefusal(r) => refused(r.error.clone())?,
        };
        let case = Case::Verify {
            scheme: id,
            key: bytes(&c.verifying_key)?,
            message: bytes(&c.message)?,
            signature: bytes(&c.signature)?,
        };
        out.push(named(format!("verification {i} {} {}", c.scheme, c.name), case, expect));
    }
    for s in &v.signing {
        let id = scheme(&s.scheme)?;
        if keep(id) {
            out.extend(committed_signatures(id, s)?);
        }
    }
    if keep(SchemeId::BlsPop) {
        for (i, p) in v.bls_pop.iter().enumerate() {
            let case = Case::BlsPop { key: bytes(&p.verifying_key)?, proof: bytes(&p.proof)? };
            out.push(named(format!("blsPop {i}"), case, Expect::Output(Output::Bool(true))));
        }
    }
    Ok(out)
}

/// Each committed signature of one scheme's keys, which verifies.
fn committed_signatures(id: SchemeId, scheme: &SigningScheme) -> Result<Vec<Named>, VectorError> {
    let mut out = Vec::new();
    for key in &scheme.keys {
        for s in &key.signatures {
            let case = Case::Verify {
                scheme: id,
                key: bytes(&key.verifying_key)?,
                message: bytes(&s.message)?,
                signature: bytes(&s.signature)?,
            };
            out.push(named(format!("signing {} {}", id.name(), s.message), case, Expect::Output(Output::Bool(true))));
        }
    }
    Ok(out)
}

/// Recovery of each committed secp256k1 ECDSA signature, both parities, and every recovery of the `ecrecover` section.
pub fn ecrecover() -> Result<Vec<Named>, VectorError> {
    let v: SigningVectors = load("signing_v3.json")?;
    let mut out = Vec::new();
    for signing in &v.signing {
        if scheme(&signing.scheme)? != SchemeId::Secp256k1Ecdsa {
            continue;
        }
        for key in &signing.keys {
            let signer = address_of_key(&bytes(&key.verifying_key)?).map_err(VectorError::Address)?.to_vec();
            for s in &key.signatures {
                let digest = Sha256::hash_parts(&[&bytes(&s.message)?]).to_vec();
                for parity in [27u8, 28] {
                    let mut signature = bytes(&s.signature)?;
                    signature.push(parity);
                    out.push(named(
                        format!("ecrecover {} v={parity}", s.message),
                        Case::EcRecover { digest: digest.clone(), signature },
                        Expect::SignerParity { signer: signer.clone() },
                    ));
                }
            }
        }
    }
    // the ecrecover section: go-ethereum's precompile example, the signatures that recover no key, and every malformed
    // length and recovery id, each with the address, no key or the whole refusal its row records
    for row in &v.ecrecover.recoveries {
        let expect = match &row.result {
            EcrecoverRecovered::EcrecoverAddress(a) => Expect::Output(Output::Address(Some(bytes(&a.address)?))),
            EcrecoverRecovered::NoKey => Expect::Output(Output::Address(None)),
            EcrecoverRecovered::CryptoRefusal(r) => refused(r.error.clone())?,
        };
        let case = Case::EcRecover { digest: bytes(&row.digest)?, signature: bytes(&row.signature)? };
        out.push(named(format!("ecrecover {}", row.name), case, expect));
    }
    Ok(out)
}

/// The canonical value of a vector proposition, as the JLVM holds it.
fn proposition_value(p: &SigmaProposition) -> Result<Value, VectorError> {
    let ty = match p.r#type {
        SigmaType::Dlog => "dlog",
        SigmaType::Dhtuple => "dhtuple",
        SigmaType::And => "and",
        SigmaType::Or => "or",
        SigmaType::Threshold => "threshold",
    };
    let mut entries = vec![("type".to_owned(), Value::text(ty))];
    for (key, field) in [("pk", &p.pk), ("g", &p.g), ("h", &p.h), ("u", &p.u), ("v", &p.v)] {
        if let Some(hex) = field {
            entries.push((key.to_owned(), Value::bytes(bytes(hex)?)));
        }
    }
    if let Some(k) = p.k {
        entries.push(("k".to_owned(), Value::int(k)));
    }
    if let Some(children) = &p.children {
        let children = children.iter().map(proposition_value).collect::<Result<Vec<_>, _>>()?;
        entries.push(("children".to_owned(), Value::array(children).map_err(VectorError::Proposition)?));
    }
    Value::map(entries).map_err(VectorError::Proposition)
}

/// What a sigma outcome of `sigma_refusals_v3.json` says a case gives: a verdict, or the whole error.
fn sigma_expect(o: &SigmaOutcome) -> Result<Expect, VectorError> {
    Ok(match o {
        SigmaOutcome::Accepted => Expect::Output(Output::Bool(true)),
        SigmaOutcome::Rejected => Expect::Output(Output::Bool(false)),
        SigmaOutcome::SigmaFailure(f) => refused(f.error.clone())?,
    })
}

/// A sigma vector file: Ergo's cases, or dilf4s's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigmaFile {
    /// `sigma_v1.json`.
    Ergo,
    /// `sigma_dilf4s_v2.json`.
    Dilf4s,
}

impl SigmaFile {
    /// The file's name in `shared/vectors`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ergo => "sigma_v1.json",
            Self::Dilf4s => "sigma_dilf4s_v2.json",
        }
    }

    /// The file's cases, each file read through its own schema: `sigma-vectors.cddl` and `sigma-dilf4s-vectors.cddl`,
    /// which share the case and differ in their version alone.
    fn cases(self) -> Result<Vec<SigmaCase>, VectorError> {
        match self {
            Self::Ergo => load::<SigmaVectors>(self.name()).map(|v| v.cases),
            Self::Dilf4s => load::<SigmaDilf4sVectors>(self.name()).map(|v| v.cases),
        }
    }
}

/// Every case of a sigma vector file, with the reference's outcome on it, whole, from `sigma_refusals_v3.json` (the
/// file itself carries Ergo's verdict).
pub fn sigma(file: SigmaFile) -> Result<Vec<Named>, VectorError> {
    let cases = file.cases()?;
    let r: SigmaRefusalVectors = load("sigma_refusals_v3.json")?;
    let outcomes = match file {
        SigmaFile::Ergo => &r.ergo_cases,
        SigmaFile::Dilf4s => &r.dilf4s_cases,
    };
    if outcomes.len() != cases.len() {
        return Err(VectorError::SigmaOutcomes { file, cases: cases.len(), outcomes: outcomes.len() });
    }
    cases
        .iter()
        .zip(outcomes)
        .map(|(c, outcome)| {
            let expect = sigma_expect(outcome)?;
            let case = Case::Sigma {
                proposition: cbor::encode(&proposition_value(&c.proposition)?).map_err(VectorError::Encode)?,
                proof: bytes(&c.proof)?,
                message: bytes(&c.message)?,
            };
            Ok(named(format!("{} {} ({:?})", file.name(), c.name, c.kind), case, expect))
        })
        .collect()
}

/// A KES row's hash, by the name the vectors spell.
fn kes_hash(name: &str) -> Result<HashAlgorithm, VectorError> {
    HashAlgorithm::from_name(name).map_err(VectorError::Hash)
}

/// The guest's form of a KES construction and its parameters.
fn kes_scheme(construction: KesConstruction, parameters: &KesParameters) -> Result<KesScheme, VectorError> {
    match (construction, parameters) {
        (KesConstruction::Dilf4sSum, KesParameters::KesSumParameters(p)) => {
            Ok(KesScheme::Sum { hash: kes_hash(&p.hash)?, height: p.height })
        }
        (KesConstruction::Dilf4sProduct, KesParameters::KesProductParameters(p)) => {
            Ok(KesScheme::Product { hash: kes_hash(&p.hash)?, super_height: p.super_height, sub_height: p.sub_height })
        }
        (KesConstruction::CardanoSum, KesParameters::KesCardanoParameters(p)) => {
            Ok(KesScheme::Cardano { depth: p.depth })
        }
        (
            KesConstruction::Dilf4sSum | KesConstruction::Dilf4sProduct | KesConstruction::CardanoSum,
            KesParameters::KesSumParameters(_)
            | KesParameters::KesProductParameters(_)
            | KesParameters::KesCardanoParameters(_),
        ) => Err(VectorError::KesParameters(construction)),
    }
}

/// Every period's signature of `kes_v2.json`, and every `verify` row and refused `parameters` row of its refusals,
/// whole (the guest has no key generation, loading or evolution: those need the `sign` feature).
pub fn kes() -> Result<Vec<Named>, VectorError> {
    let v: KesVectors = load("kes_v2.json")?;
    let mut out = Vec::new();
    for (i, vector) in v.vectors.iter().enumerate() {
        let scheme = kes_scheme(vector.construction, &vector.parameters)?;
        for p in &vector.periods {
            let case = Case::KesVerify {
                scheme: scheme.clone(),
                key: bytes(&vector.verifying_key)?,
                period: p.period,
                message: bytes(&vector.message)?,
                signature: bytes(&p.signature)?,
            };
            out.push(named(format!("kes {i} period {}", p.period), case, Expect::Output(Output::Bool(true))));
        }
    }
    for c in v.refusals.iter().filter(|c| in_guest(c)) {
        let expect = match &c.outcome {
            KesOutcome::Accepted => Expect::Output(Output::Bool(true)),
            KesOutcome::Rejected => Expect::Output(Output::Bool(false)),
            KesOutcome::KesFailure(f) => refused(f.error.clone())?,
        };
        let field = |f: &Option<String>| bytes(f.as_deref().unwrap_or_default());
        let case = Case::KesVerify {
            scheme: kes_scheme(c.construction, &c.parameters)?,
            key: field(&c.verifying_key)?,
            period: c.period.unwrap_or_default(),
            message: field(&c.message)?,
            signature: field(&c.signature)?,
        };
        out.push(named(format!("kes refusal {:?} {:?} {}", c.construction, c.check, c.name), case, expect));
    }
    Ok(out)
}

/// Whether the guest runs a `kes_v2.json` refusal row: a verification, or parameters that are refused.
fn in_guest(c: &KesRefusal) -> bool {
    match c.check {
        KesCheck::Verify => true,
        KesCheck::Parameters => c.outcome != KesOutcome::Accepted,
        KesCheck::Generate | KesCheck::Load | KesCheck::Evolve => false,
    }
}

/// The `kes_v2.json` refusal rows the guest does not run, each by its check and name: generating, loading and evolving
/// need the `sign` feature, which the guest does not link, and accepted parameters leave nothing to verify. Native
/// tests (`lang/rust/signing/tests/kes_vectors.rs`) check each one's outcome.
pub fn kes_outside_guest() -> Result<Vec<(KesCheck, String)>, VectorError> {
    let v: KesVectors = load("kes_v2.json")?;
    Ok(v.refusals.iter().filter(|c| !in_guest(c)).map(|c| (c.check, c.name.clone())).collect())
}

/// Every call of `sigma_refusals_v3.json`: the proposition's canonical CBOR, its proof and message, with the whole
/// outcome.
pub fn sigma_refusals() -> Result<Vec<Named>, VectorError> {
    let v: SigmaRefusalVectors = load("sigma_refusals_v3.json")?;
    v.cases
        .iter()
        .map(|c| {
            let case = Case::Sigma {
                proposition: bytes(&c.proposition)?,
                proof: bytes(&c.proof)?,
                message: bytes(&c.message)?,
            };
            Ok(named(format!("sigma refusal {}", c.name), case, sigma_expect(&c.outcome)?))
        })
        .collect()
}

fn zk_point(r: &ZkPointResult) -> Result<Expect, VectorError> {
    Ok(match r {
        ZkPointResult::ZkPoint(p) => Expect::Output(Output::Bytes(bytes(&p.point)?)),
        ZkPointResult::ZkFailure(f) => refused(f.error.clone())?,
    })
}

/// Every BN254 addition, multiplication and pairing case, every SP1 Groth16 case and every Groth16 case under a key given
/// as its points (the `groth16` rows) of `zk_v3.json`, refusals whole.
pub fn bn254() -> Result<Vec<Named>, VectorError> {
    let v: ZkVectors = load("zk_v3.json")?;
    let mut out = Vec::new();
    for c in &v.add {
        let case = Case::Bn254Add { a: bytes(&c.a)?, b: bytes(&c.b)? };
        out.push(named(format!("add {}", c.name), case, zk_point(&c.result)?));
    }
    for c in &v.mul {
        let case = Case::Bn254Mul { point: bytes(&c.point)?, scalar: bytes(&c.scalar)? };
        out.push(named(format!("mul {}", c.name), case, zk_point(&c.result)?));
    }
    for c in &v.pairing {
        let pairs =
            c.pairs.iter().map(|p| Ok((bytes(&p.g1)?, bytes(&p.g2)?))).collect::<Result<Vec<_>, VectorError>>()?;
        let expect = match &c.result {
            ZkBoolResult::ZkBool(b) => Expect::Output(Output::Bool(b.value)),
            ZkBoolResult::ZkFailure(f) => refused(f.error.clone())?,
        };
        out.push(named(format!("pairing {}", c.name), Case::Bn254Pairing { pairs }, expect));
    }
    for c in &v.sp1_groth16 {
        let expect = match &c.result {
            ZkGroth16Result::Verified => Expect::Output(Output::Unit),
            ZkGroth16Result::ZkGroth16Failure(f) => refused(f.error.clone())?,
        };
        let case = Case::Sp1Groth16 {
            program_vkey: bytes(&c.program_vkey)?,
            public_values: bytes(&c.public_values)?,
            proof: bytes(&c.proof_bytes)?,
        };
        out.push(named(format!("sp1Groth16 {}", c.name), case, expect));
    }
    for c in &v.groth16 {
        let expect = match &c.result {
            ZkGroth16Result::Verified => Expect::Output(Output::Unit),
            ZkGroth16Result::ZkGroth16Failure(f) => refused(f.error.clone())?,
        };
        let word = |x: &ZkWord| {
            let b = bytes(x)?;
            <[u8; 32]>::try_from(b.as_slice()).map_err(|_| VectorError::InputWidth(b.len()))
        };
        let case = Case::Groth16 {
            alpha: bytes(&c.key.alpha)?,
            beta: bytes(&c.key.beta)?,
            gamma: bytes(&c.key.gamma)?,
            delta: bytes(&c.key.delta)?,
            ic: c.key.ic.iter().map(|p| bytes(p)).collect::<Result<_, _>>()?,
            proof: bytes(&c.proof)?,
            inputs: c.inputs.iter().map(word).collect::<Result<_, _>>()?,
        };
        out.push(named(format!("groth16 {}", c.name), case, expect));
    }
    Ok(out)
}

/// Every Poseidon hash of `poseidon_v1.json`, and the root each Merkle proof folds its position's leaf (0 when empty)
/// to.
pub fn poseidon() -> Result<Vec<Named>, VectorError> {
    let v: PoseidonVectors = load("poseidon_v1.json")?;
    let mut out = Vec::new();
    for c in &v.poseidon {
        let inputs = c.inputs.iter().map(|x| decimal_bytes(x)).collect::<Result<Vec<_>, _>>()?;
        let output = decimal_bytes(&c.output)?;
        out.push(named(
            format!("poseidon {:?}", c.inputs),
            Case::Poseidon { inputs },
            Expect::Output(Output::Bytes(output)),
        ));
    }
    let root = decimal_bytes(&v.merkle.root)?;
    for p in &v.merkle.proofs {
        let position = BigUint::parse_bytes(p.position.as_bytes(), 10)
            .ok_or_else(|| VectorError::NotDecimal(Preview::of(&p.position)))?;
        let siblings = p
            .siblings
            .iter()
            .map(|s| fr_from_int(&decimal(s)?).map_err(VectorError::Field))
            .collect::<Result<Vec<_>, VectorError>>()?;
        let proof = PoseidonMerkleProof::new(position, siblings).map_err(VectorError::PoseidonProof)?;
        let value = proof.to_value().map_err(VectorError::PoseidonProof)?;
        let leaf = v.merkle.leaves.get(&p.position).map_or("0", String::as_str);
        out.push(named(
            format!("poseidon merkle position {}", p.position),
            Case::PoseidonRoot {
                leaf: decimal_bytes(leaf)?,
                proof: cbor::encode(&value).map_err(VectorError::Encode)?,
            },
            Expect::Output(Output::Bytes(root.clone())),
        ));
    }
    Ok(out)
}

/// The `vrf_v3.json` cases of one suite: every committed proof, with its `beta`, then, when `rejections` is set,
/// every rejection row with the whole refusal it records (or any output, for its valid row).
pub fn vrf(id: SuiteId, rejections: bool) -> Result<Vec<Named>, VectorError> {
    let v: VrfVectors = load("vrf_v3.json")?;
    let mut out = Vec::new();
    for s in &v.suites {
        if suite(&s.suite)? != id {
            continue;
        }
        for (k, key) in s.keys.iter().enumerate() {
            for (i, p) in key.proofs.iter().enumerate() {
                let case = Case::Vrf {
                    suite: id,
                    key: bytes(&key.verifying_key)?,
                    alpha: bytes(&p.alpha)?,
                    proof: bytes(&p.pi)?,
                };
                out.push(named(
                    format!("vrf {} key {k} proof {i}", id.name()),
                    case,
                    Expect::Output(Output::Bytes(bytes(&p.beta)?)),
                ));
            }
        }
    }
    for r in v.rejections.iter().filter(|_| rejections) {
        if suite(&r.suite)? != id {
            continue;
        }
        let expect = match &r.result {
            VrfResult::Valid => Expect::Verified,
            VrfResult::VrfRefusal(r) => refused(r.error.clone())?,
        };
        let case =
            Case::Vrf { suite: id, key: bytes(&r.verifying_key)?, alpha: bytes(&r.alpha)?, proof: bytes(&r.pi)? };
        out.push(named(format!("vrf {} rejection {}", id.name(), r.name), case, expect));
    }
    Ok(out)
}

/// What a statement commits of a row's whole error (zk-jlvm.md): its kind, its `op`, and a `Crypto` error's cause by
/// its family and kind; never the reason, which the row pins but no statement commits. A native error's
/// [`dilf4s_jlvm::proved::error_record`] is this projection of its view.
pub fn committed(e: &JlvmErrorView) -> ZkJlvmError {
    use dilf4s_jlvm::ErrorSite as _;
    let cause = match e {
        JlvmErrorView::Crypto { cause, .. } => cause.as_ref(),
        JlvmErrorView::Malformed { .. }
        | JlvmErrorView::Type { .. }
        | JlvmErrorView::Arity { .. }
        | JlvmErrorView::Arithmetic { .. }
        | JlvmErrorView::Domain { .. }
        | JlvmErrorView::Limit { .. }
        | JlvmErrorView::OutOfGas { .. } => None,
    };
    ZkJlvmError { error: e.kind(), op: e.site(), cause: cause.map(dilf4s_jlvm::proved::committed_cause) }
}

/// A case's error as a statement commits it ([`committed`]), if its outcome is one.
fn committed_error(c: &JlvmCase) -> Option<ZkJlvmError> {
    match &c.outcome {
        JlvmOutcome::JlvmError(e) => Some(committed(&e.error)),
        JlvmOutcome::JlvmValue(_) => None,
    }
}

/// The index of the first case with each error kind of the schema, of the first whose `op` is `var`, and of the first
/// with each committed `cause`: so every kind, both kinds of site and every cause run wherever the picked cases do. A
/// kind with no row is an error (the coverage gate, conformance.md section 6).
fn first_errors(v: &JlvmVectors) -> Result<Vec<usize>, VectorError> {
    let mut firsts = JlvmErrorKind::ALL
        .iter()
        .map(|k| {
            v.cases
                .iter()
                .position(|c| committed_error(c).is_some_and(|e| e.error == *k))
                .ok_or(VectorError::UncoveredKind(*k))
        })
        .collect::<Result<Vec<_>, VectorError>>()?;
    let var = v
        .cases
        .iter()
        .position(|c| committed_error(c).is_some_and(|e| e.op == Some(JlvmSite::Var)))
        .ok_or(VectorError::UncoveredVar)?;
    firsts.push(var);
    // and the first row of each cause a Crypto error records, so every pinned cause runs in the guest too
    let mut causes: Vec<ZkJlvmCause> = Vec::new();
    for (i, c) in v.cases.iter().enumerate() {
        if let Some(cause) = committed_error(c).and_then(|e| e.cause)
            && !causes.contains(&cause)
        {
            causes.push(cause);
            firsts.push(i);
        }
    }
    Ok(firsts)
}

/// The operation at the root of a program, read from its canonical form (the generated `jlvm-expr`): the surface
/// parsed as the JLVM parses it, so an alias (`getKey`, `size`, ...) is the operation it names, and no text is matched.
/// `None` for a program whose root is not an operation; text that is not a program is refused, as only a program
/// returns a value.
fn root_op(program: &str) -> Result<Option<JlvmOp>, VectorError> {
    let form =
        dilf4s_jlvm::parse(program).and_then(|p| p.canonical()).map_err(|e| VectorError::Program(Box::new(e)))?;
    let program = JlvmProgram::from_value(&form).map_err(|e| VectorError::ProgramForm(Box::new(e)))?;
    Ok(match &program.expr {
        JlvmExpr::JlvmApply(a) => Some(a.op),
        JlvmExpr::JlvmSpread(s) => Some(s.spread),
        _ => None,
    })
}

/// What a `jlvm_v5.json` row shows of one operation, read exactly: from the typed site of the row's error, or from the
/// operation at the root of its program and the value it returned. A row shows nothing of an operation called deeper
/// down, which may not have run (a branch not taken), nor of one whose name is only text in the row. Ordered by the
/// schema's order of its kinds and causes ([`Shows::rank`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shows {
    /// The root operation returned a value that is not a negative verdict.
    Value,
    /// The root operation returned a negative verdict: `false`, or `ecvrf_verify`'s `{"valid": false}`.
    False,
    /// The operation refused: an error of this kind, with this committed cause, arose at its site.
    Refusal {
        /// The error's kind.
        error: JlvmErrorKind,
        /// A `Crypto` error's cause: its family and that family's kind.
        cause: Option<ZkJlvmCause>,
    },
}

/// A member's place in its closed type's `ALL`, the schema's order.
fn place<T: PartialEq>(all: &[T], x: &T) -> usize {
    all.iter().position(|a| a == x).unwrap_or(all.len())
}

/// A committed cause's place: its family's, in `ZkJlvmCause`'s order, then its kind's in that family's.
fn cause_rank(c: &ZkJlvmCause) -> (usize, usize) {
    match c {
        ZkJlvmCause::ZkJlvmSigningCause(c) => (0, place(&CryptoErrorKind::ALL, &c.signing)),
        ZkJlvmCause::ZkJlvmSigmaCause(c) => (1, place(&SigmaErrorKind::ALL, &c.sigma)),
        ZkJlvmCause::ZkJlvmZkCause(c) => (2, place(&ZkErrorKind::ALL, &c.zk)),
        ZkJlvmCause::ZkJlvmGroth16Cause(c) => (3, place(&Groth16ErrorKind::ALL, &c.groth16)),
        ZkJlvmCause::ZkJlvmVrfCause(c) => (4, place(&VrfErrorKind::ALL, &c.vrf)),
        ZkJlvmCause::ZkJlvmHashCause(c) => (5, place(&HashErrorKind::ALL, &c.hash)),
        ZkJlvmCause::ZkJlvmMerkleCause(c) => (6, place(&MerkleErrorKind::ALL, &c.merkle)),
        ZkJlvmCause::ZkJlvmTrieCause(c) => (7, place(&TrieErrorKind::ALL, &c.trie)),
        ZkJlvmCause::ZkJlvmPoseidonCause(c) => (8, place(&PoseidonErrorKind::ALL, &c.poseidon)),
        ZkJlvmCause::ZkJlvmPoseidonMerkleCause(c) => (9, place(&PoseidonMerkleErrorKind::ALL, &c.poseidon_merkle)),
    }
}

impl Shows {
    /// Its place: a value, a negative verdict, then refusals by kind and then cause (none first), each in the
    /// schema's order.
    fn rank(&self) -> (usize, usize, Option<(usize, usize)>) {
        match self {
            Self::Value => (0, 0, None),
            Self::False => (1, 0, None),
            Self::Refusal { error, cause } => (2, place(&JlvmErrorKind::ALL, error), cause.as_ref().map(cause_rank)),
        }
    }
}

impl Ord for Shows {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Shows {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Whether a value's canonical CBOR is a negative verdict ([`Shows::False`]).
fn negative_verdict(value: &[u8]) -> bool {
    ["false", r#"{"valid": false}"#]
        .iter()
        .any(|text| json::parse(text).is_ok_and(|v| cbor::encode(&v).is_ok_and(|e| e == value)))
}

/// The operation a row shows something of, and what ([`Shows`]). `None` for an error at no operation's site (out of
/// gas, a limit, malformed text, a `var` read) and for a value whose program's root is no operation. A value row whose
/// value is not hex, or whose program is not one, is refused.
pub fn shows(c: &JlvmCase) -> Result<Option<(JlvmOp, Shows)>, VectorError> {
    match &c.outcome {
        JlvmOutcome::JlvmError(e) => {
            let ZkJlvmError { error, op, cause } = committed(&e.error);
            Ok(match op {
                Some(JlvmSite::JlvmOp(op)) => Some((op, Shows::Refusal { error, cause })),
                Some(JlvmSite::Var) | None => None,
            })
        }
        JlvmOutcome::JlvmValue(x) => {
            let value = bytes(&x.cbor)?;
            let shown = if negative_verdict(&value) { Shows::False } else { Shows::Value };
            Ok(root_op(&c.program)?.map(|op| (op, shown)))
        }
    }
}

/// Whether a row is one of the operation sweep's (its typed `sweep`, `jlvm-sweep`: an operation over 0 to 3 arguments
/// of one kind) rather than a row with real inputs.
fn sweep(c: &JlvmCase) -> bool {
    c.sweep.is_some()
}

/// A `jlvm_v5.json` row the guest runs.
#[derive(Debug, Clone)]
pub struct JlvmRow {
    /// What it shows, of which operation ([`shows`]).
    pub shows: Option<(JlvmOp, Shows)>,
    /// The row, run as the conformance vectors run it, with what its vector says.
    pub named: Named,
}

/// The `jlvm_v5.json` rows the SP1 guest runs ([`jlvm`]), and what they show of each operation.
#[derive(Debug, Clone)]
pub struct JlvmSample {
    /// The rows, in file order.
    pub rows: Vec<JlvmRow>,
    /// What the rows show of each operation, and how many show it.
    pub run: BTreeMap<JlvmOp, BTreeMap<Shows, usize>>,
    /// What the whole file shows of each operation, and how many rows show it.
    pub file: BTreeMap<JlvmOp, BTreeMap<Shows, usize>>,
}

fn tally<'a>(rows: impl Iterator<Item = &'a (JlvmOp, Shows)>) -> BTreeMap<JlvmOp, BTreeMap<Shows, usize>> {
    let mut out: BTreeMap<JlvmOp, BTreeMap<Shows, usize>> = BTreeMap::new();
    for (op, s) in rows {
        let n = out.entry(*op).or_default().entry(s.clone()).or_default();
        *n = n.saturating_add(1);
    }
    out
}

/// Rows the guest runs of each operation and each thing a row shows of it ([`Shows`]), lightest first ([`Rows`]).
pub const PER_SHOWN: usize = 2;

/// The rows that show one thing of one operation, each in file order: those with real inputs, those with host-built
/// values (tests of the JLVM's bounds, the heaviest rows to run: one builds 508,399 digests), and the sweeps.
#[derive(Default)]
struct Rows {
    real: Vec<usize>,
    built: Vec<usize>,
    swept: Vec<usize>,
}

/// The JLVM rows the guest runs, chosen by operation from the closed list ([`JlvmOp`]), deterministically:
/// - for each operation and each thing a row shows of it ([`Shows`]: a value, a negative verdict, each kind and cause
///   of refusal), the first [`PER_SHOWN`] rows: those with real inputs, then those with host-built values, then the
///   sweeps;
/// - and of those with real inputs, the first `real(op)`;
/// - every 50th row, whatever it calls;
/// - every row carrying warnings, including order, previews, deduplication and the cap;
/// - the first row of each error kind, of the `var` site and of each cause ([`first_errors`]).
pub fn jlvm(real: impl Fn(JlvmOp) -> usize) -> Result<JlvmSample, VectorError> {
    let v: JlvmVectors = load("jlvm_v5.json")?;
    let shown = v.cases.iter().map(shows).collect::<Result<Vec<_>, VectorError>>()?;
    let mut groups: BTreeMap<&(JlvmOp, Shows), Rows> = BTreeMap::new();
    for (i, (c, s)) in v.cases.iter().zip(&shown).enumerate() {
        if let Some(key) = s {
            let rows = groups.entry(key).or_default();
            let bucket = match (sweep(c), c.built.as_ref().is_some_and(|b| !b.is_empty())) {
                (true, _) => &mut rows.swept,
                (false, true) => &mut rows.built,
                (false, false) => &mut rows.real,
            };
            bucket.push(i);
        }
    }
    let mut picked: BTreeSet<usize> = groups
        .iter()
        .flat_map(|((op, _), g)| {
            let lightest = g.real.iter().chain(&g.built).chain(&g.swept).take(PER_SHOWN);
            lightest.chain(g.real.iter().take(real(*op)))
        })
        .copied()
        .collect();
    picked.extend((0..v.cases.len()).step_by(50));
    picked.extend(first_errors(&v)?);
    picked.extend(v.cases.iter().enumerate().filter(|(_, c)| !c.warnings.is_empty()).map(|(i, _)| i));
    let rows = picked
        .iter()
        .map(|&i| {
            let c = v.cases.get(i).ok_or(VectorError::NoRow(i))?;
            Ok(JlvmRow { shows: shown.get(i).cloned().flatten(), named: jlvm_named(&v, c)? })
        })
        .collect::<Result<Vec<_>, VectorError>>()?;
    Ok(JlvmSample {
        run: tally(rows.iter().filter_map(|r| r.shows.as_ref())),
        file: tally(shown.iter().flatten()),
        rows,
    })
}

/// A row, run as the conformance vectors run it, with what its vector says: the value, or the whole error.
fn jlvm_named(v: &JlvmVectors, c: &JlvmCase) -> Result<Named, VectorError> {
    let result = match &c.outcome {
        JlvmOutcome::JlvmValue(x) => Ok(bytes(&x.cbor)?),
        JlvmOutcome::JlvmError(e) => Err(wire(Family::JlvmError, &e.error).map_err(VectorError::Unencodable)?),
    };
    let case = Case::Jlvm {
        program: c.program.clone(),
        program_cbor: c.program_cbor.as_deref().map(bytes).transpose()?,
        data: c.data.clone(),
        data_cbor: c.data_cbor.as_deref().map(bytes).transpose()?,
        env: c.env.iter().flatten().map(|(k, x)| (k.clone(), x.clone())).collect(),
        built: c
            .built
            .iter()
            .flatten()
            .map(|(k, b)| Ok((k.clone(), recipe(b)?)))
            .collect::<Result<_, VectorError>>()?,
        gas_limit: c.gas_limit.unwrap_or(v.gas_limit),
    };
    Ok(named(
        format!("jlvm {}", c.name),
        case,
        Expect::Jlvm { result, gas: c.gas_used, warnings: c.warnings.iter().map(Warning::from).collect() },
    ))
}

/// A `built` binding's recipe, its leaf and templates decoded from hex: built where the case runs.
fn recipe(b: &dilf4s_core::generated::jlvm_vectors::BuiltValue) -> Result<Recipe, VectorError> {
    use dilf4s_core::generated::jlvm_vectors::BuiltStep;
    let steps = b
        .steps
        .iter()
        .flatten()
        .map(|s| match s {
            BuiltStep::BuiltWrap(w) => Ok(RecipeStep::Wrap { template: bytes(&w.template)?, times: w.times }),
            BuiltStep::BuiltCopies(c) => Ok(RecipeStep::Copies(c.copies)),
        })
        .collect::<Result<Vec<_>, VectorError>>()?;
    Ok(Recipe { leaf: bytes(&b.leaf)?, steps })
}

fn hex_point(p: Option<&String>) -> Result<Vec<u8>, VectorError> {
    bytes(p.ok_or(VectorError::MissingPoint)?)
}

/// Issue #33's leaves: from each valid single-leaf proof of both sigma vector files, its challenge and response with
/// its points, split into generator leaves (dlog) and the rest (each DH tuple gives two).
pub fn leaves() -> Result<(Vec<Leaf>, Vec<Leaf>), VectorError> {
    const CHALLENGE: usize = 24;
    let files = [SigmaFile::Ergo.cases()?, SigmaFile::Dilf4s.cases()?];
    let mut generator = Vec::new();
    let mut other = Vec::new();
    for c in files.iter().flatten().filter(|c| c.kind == SigmaKind::Valid && c.ergo) {
        let proof = bytes(&c.proof)?;
        let (challenge, response) = (proof.get(..CHALLENGE), proof.get(CHALLENGE..));
        let (Some(challenge), Some(response)) = (challenge, response) else { continue };
        if response.len() != 32 {
            continue;
        }
        let leaf = |base: Option<Vec<u8>>, point: Vec<u8>| Leaf {
            base,
            point,
            challenge: challenge.to_vec(),
            response: response.to_vec(),
        };
        let p = &c.proposition;
        match p.r#type {
            SigmaType::Dlog => generator.push(leaf(None, hex_point(p.pk.as_ref())?)),
            SigmaType::Dhtuple => {
                other.push(leaf(Some(hex_point(p.g.as_ref())?), hex_point(p.u.as_ref())?));
                other.push(leaf(Some(hex_point(p.h.as_ref())?), hex_point(p.v.as_ref())?));
            }
            SigmaType::And | SigmaType::Or | SigmaType::Threshold => {}
        }
    }
    Ok((generator, other))
}
