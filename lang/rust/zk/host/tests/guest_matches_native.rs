//! The SP1 guest, executed (no proving) over the shared vectors, family by family. Each family checks:
//! - the guest ran the patches' `target_os = "zkvm"` paths (it says so, and the precompiles each patch reaches for were
//!   called);
//! - every guest outcome equals the native one, byte for byte, errors included;
//! - every native outcome is what the vector says, so a bug the guest and native code share cannot pass.
//!
//! The JLVM rows are picked by operation, from the closed list (`vectors::jlvm`); two tests that execute nothing check
//! that pick: every operation runs with each outcome it gives, and an operation is read from the program, never from
//! its name's text.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::indexing_slicing,
    reason = "tests fail by panicking and report by printing"
)]

use std::collections::BTreeMap;

use dilf4s_core::codec::MAX_WIRE_PATH;
use dilf4s_core::codec::{Model as _, ToCborError};
use dilf4s_core::generated::codec_errors::{DecodeReason, IntegerBound, NotJson, PathSegment, SchemaReason, ValueKind};
use dilf4s_core::generated::jlvm::JlvmOp;
use dilf4s_core::generated::jlvm_errors::{
    JlvmError as JlvmErrorView, JlvmErrorKind, JlvmRole, JlvmSite, JlvmTypeReason,
};
use dilf4s_core::generated::jlvm_vectors::{JlvmCase, JlvmError, JlvmOutcome, JlvmValue};
use dilf4s_core::generated::kes_vectors::KesCheck;
use dilf4s_core::generated::signing_vectors::SigningVectors;
use dilf4s_core::hash::HashError;
use dilf4s_core::json;
use dilf4s_core::{BigInt, CanonicalError, DecodeFailure};
use dilf4s_jlvm::{ArithmeticReason, JlvmError as NativeJlvmError, LimitReason, MalformedReason};
use dilf4s_zk_cases::vectors::{self, Expect, Named, SchemeId, Shows, SigmaFile, SignerPairMiss, SuiteId, VectorError};
use dilf4s_zk_cases::{
    Body, Case, Failure, Family, Informative, JlvmRefusal, Outcome, Output, Refusal, Request, Response, Unwired,
    UnwiredCause, Warning, Wire, run,
};
use dilf4s_zk_host::execute;
use sp1_core_executor::SyscallCode;
use sp1_sdk::{ExecutionReport, SP1PublicValues};

/// Executes a family's cases in the guest and checks them; `syscalls` must each have been called.
async fn check(family: &str, named: Vec<Named>, syscalls: &[SyscallCode]) {
    check_beyond(family, named, syscalls, None).await;
}

/// [`check`], each of `syscalls` called more often than in `base`: a run that does what every run of the family does
/// besides its own work, so the family is not credited with calls it did not make.
async fn check_beyond(family: &str, named: Vec<Named>, syscalls: &[SyscallCode], base: Option<&ExecutionReport>) {
    assert!(!named.is_empty(), "{family}: no cases");
    let cases: Vec<_> = named.iter().map(|n| n.case.clone()).collect();
    let native = run(&cases).unwrap_or_else(|e| panic!("{family}: natively, {e}"));
    let (response, report) = execute(&Request::Run(cases)).await.unwrap_or_else(|e| panic!("{family}: {e}"));
    assert!(response.zkvm, "{family}: the guest was not built for target_os = \"zkvm\"");
    let Body::Run(guest) = response.body else { panic!("{family}: the guest answered another request") };
    let guest = guest.unwrap_or_else(|u| panic!("{family}: in the guest, a value does not encode: {u:?}"));
    assert_eq!(guest.len(), named.len(), "{family}: outcome count");

    let mut failures: Vec<Miss<'_>> = Vec::new();
    for ((n, g), x) in named.iter().zip(&guest).zip(&native) {
        if g != x {
            failures.push(Miss::GuestDiffers { case: &n.name, guest: g, native: x });
        }
        if !n.expect.holds(x) {
            failures.push(Miss::Vector { case: &n.name, native: x, expect: &n.expect });
        }
    }
    failures.extend(Expect::signer_pairs_hold(&named, &native).into_iter().map(Miss::SignerPair));
    for code in syscalls {
        let (count, floor) = (report.syscall_counts[*code], base.map_or(0, |b| b.syscall_counts[*code]));
        if count <= floor {
            failures.push(Miss::PatchPathUnrun { code: *code, count, floor });
        }
    }
    let precompiles: Vec<String> = report
        .syscall_counts
        .iter()
        .filter(|(code, count)| {
            **count > 0
                && !matches!(
                    code,
                    SyscallCode::WRITE
                        | SyscallCode::HINT_LEN
                        | SyscallCode::HINT_READ
                        | SyscallCode::COMMIT
                        | SyscallCode::HALT
                )
        })
        .map(|(code, count)| format!("{code:?} {count}"))
        .collect();
    println!(
        "{family}: {} cases, {} instructions, {} syscalls ({})",
        named.len(),
        report.total_instruction_count(),
        report.total_syscall_count(),
        precompiles.join(", ")
    );
    assert!(failures.is_empty(), "{family}: {} failures:\n{failures:#?}", failures.len());
}

/// Why a family's run does not hold, with what was compared.
#[derive(Debug, PartialEq)]
enum Miss<'a> {
    /// The guest's outcome is not the native one.
    GuestDiffers { case: &'a str, guest: &'a Outcome, native: &'a Outcome },
    /// The native outcome is not what the vector says.
    Vector { case: &'a str, native: &'a Outcome, expect: &'a Expect },
    /// A signer pair does not recover its signer exactly once.
    SignerPair(SignerPairMiss),
    /// A syscall was made no more often than in a run without the family's cases: the patch's zkVM path did not run.
    PatchPathUnrun { code: SyscallCode, count: u64, floor: u64 },
}

fn scheme(ids: &'static [SchemeId]) -> impl Fn(SchemeId) -> bool {
    move |s| ids.contains(&s)
}

/// `signing_v3.json`, decoded into its generated type.
fn signing_vectors() -> SigningVectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../shared/vectors/signing_v3.json");
    let text = std::fs::read_to_string(path).unwrap();
    SigningVectors::from_value(&json::parse(&text).unwrap()).unwrap()
}

/// A row's scheme; a name no scheme has fails the test.
fn scheme_of(name: &str) -> SchemeId {
    vectors::scheme(name).unwrap_or_else(|e| panic!("signing_v3.json: {e}"))
}

/// Whether the scheme verifies Ed25519 signatures, under any of the three rules.
const fn is_ed25519(id: SchemeId) -> bool {
    match id {
        SchemeId::Ed25519 | SchemeId::Ed25519Strict | SchemeId::Ed25519Libsodium => true,
        SchemeId::P256Ecdsa
        | SchemeId::Secp256k1Ecdsa
        | SchemeId::Bip340
        | SchemeId::TaggedSchnorr
        | SchemeId::Ristretto255Schnorr
        | SchemeId::BlsPop => false,
    }
}

#[tokio::test]
async fn ed25519() {
    // counted apart in the file, so a missing verification row cannot hide behind another committed signature
    let v = signing_vectors();
    let rows = v.verification.iter().filter(|c| is_ed25519(scheme_of(&c.scheme))).count();
    let committed: Vec<usize> = v
        .signing
        .iter()
        .filter(|s| is_ed25519(scheme_of(&s.scheme)))
        .flat_map(|s| s.keys.iter().map(|k| k.signatures.len()))
        .collect();
    assert_eq!(rows, 633, "ed25519: verification rows under the three rules");
    assert_eq!(committed, [3, 3, 3], "ed25519: committed signatures per key");
    let cases = vectors::signatures(is_ed25519).unwrap();
    assert_eq!(cases.len(), 642, "ed25519: every verification row and committed signature is a case");
    check("ed25519", cases, &[SyscallCode::ED_ADD, SyscallCode::ED_DECOMPRESS]).await;
}

#[tokio::test]
async fn ristretto255() {
    let v = signing_vectors();
    let ristretto = |s: SchemeId| s == SchemeId::Ristretto255Schnorr;
    let rows = v.verification.iter().filter(|c| ristretto(scheme_of(&c.scheme))).count();
    let committed: Vec<usize> = v
        .signing
        .iter()
        .filter(|s| ristretto(scheme_of(&s.scheme)))
        .flat_map(|s| s.keys.iter().map(|k| k.signatures.len()))
        .collect();
    assert_eq!(rows, 11, "ristretto255: verification rows, the hedged and legacy nonces among them");
    assert_eq!(committed, [3, 3, 3], "ristretto255: committed signatures per key");
    let cases = vectors::signatures(ristretto).unwrap();
    assert_eq!(cases.len(), 20, "ristretto255: every verification row and committed signature is a case");
    check("ristretto255", cases, &[SyscallCode::ED_ADD]).await;
}

#[tokio::test]
async fn secp256k1() {
    let cases =
        vectors::signatures(scheme(&[SchemeId::Secp256k1Ecdsa, SchemeId::Bip340, SchemeId::TaggedSchnorr])).unwrap();
    check("secp256k1", cases, &[SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE, SyscallCode::SHA_COMPRESS])
        .await;
}

#[tokio::test]
async fn p256() {
    let cases = vectors::signatures(scheme(&[SchemeId::P256Ecdsa])).unwrap();
    check("p256", cases, &[SyscallCode::SECP256R1_ADD, SyscallCode::SECP256R1_DOUBLE]).await;
}

#[tokio::test]
async fn bls() {
    let cases = vectors::signatures(scheme(&[SchemeId::BlsPop])).unwrap();
    check("bls", cases, &[SyscallCode::BLS12381_FP_MUL, SyscallCode::BLS12381_FP2_MUL]).await;
}

#[tokio::test]
async fn ecrecover() {
    let cases = vectors::ecrecover().unwrap();
    let parities = cases.iter().filter(|n| matches!(n.expect, Expect::SignerParity { .. })).count();
    assert_eq!(parities, 18, "ecrecover: both parities of each of the 9 committed secp256k1 signatures");
    assert_eq!(cases.len() - parities, 38, "ecrecover: every recovery row of signing_v3.json");
    check("ecrecover", cases, &[SyscallCode::SECP256K1_ADD, SyscallCode::KECCAK_PERMUTE]).await;
}

/// A signer pair in which neither parity recovers the signer is named whole, with both its cases; executes nothing.
#[test]
fn a_signer_pair_that_recovers_nobody_is_a_typed_miss() {
    let cases = vectors::ecrecover().unwrap();
    let parities: Vec<&Named> = cases.iter().filter(|n| matches!(n.expect, Expect::SignerParity { .. })).collect();
    let nobody: Vec<_> = cases.iter().map(|_| Ok(Output::Address(None))).collect();
    let expected: Vec<SignerPairMiss> = parities
        .chunks(2)
        .map(|pair| SignerPairMiss { cases: pair.iter().map(|n| n.name.clone()).collect(), recovered: 0 })
        .collect();
    assert_eq!(expected.len(), 9, "the 9 committed secp256k1 signatures");
    assert!(expected.iter().all(|m| m.cases.len() == 2), "each pair has its two parities: {expected:#?}");
    assert_eq!(Expect::signer_pairs_hold(&cases, &nobody), expected);
}

#[tokio::test]
async fn sigma() {
    let mut cases = vectors::sigma(SigmaFile::Ergo).unwrap();
    cases.extend(vectors::sigma(SigmaFile::Dilf4s).unwrap());
    cases.extend(vectors::sigma_refusals().unwrap());
    check("sigma", cases, &[SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE]).await;
}

#[tokio::test]
async fn bn254_and_groth16() {
    let cases = vectors::bn254().unwrap();
    // each section of zk_v2.json counted apart, by the case it becomes
    let count = |pick: fn(&Case) -> bool| cases.iter().filter(|n| pick(&n.case)).count();
    assert_eq!(count(|c| matches!(c, Case::Bn254Add { .. })), 21, "bn254: additions");
    assert_eq!(count(|c| matches!(c, Case::Bn254Mul { .. })), 24, "bn254: multiplications");
    assert_eq!(count(|c| matches!(c, Case::Bn254Pairing { .. })), 22, "bn254: pairings");
    assert_eq!(count(|c| matches!(c, Case::Sp1Groth16 { .. })), 31, "bn254: SP1 Groth16 rows");
    assert_eq!(cases.len(), 98, "bn254: every row of those sections is a case");
    // the groth16 section builds keys from their points, which no guest case does: counted, and run natively alone
    assert_eq!(vectors::keyed_groth16().unwrap().len(), 14, "bn254: groth16 rows under a key built from its points");
    check("bn254", cases, &[SyscallCode::BN254_FP_ADD, SyscallCode::BN254_FP_MUL, SyscallCode::BN254_FP2_MUL]).await;
}

#[tokio::test]
async fn kes() {
    let cases = vectors::kes().unwrap();
    assert_eq!(cases.len(), 53, "kes: 18 period signatures, 27 verify rows and 8 refused parameters rows");
    // the refusal rows the guest cannot run, counted by check: they need `sign`, or leave nothing to verify
    let outside = vectors::kes_outside_guest().unwrap();
    let by = |check: KesCheck| outside.iter().filter(|(c, _)| *c == check).count();
    assert_eq!(
        [by(KesCheck::Generate), by(KesCheck::Load), by(KesCheck::Evolve), by(KesCheck::Parameters)],
        [6, 19, 6, 4],
        "kes: rows outside the guest, by check"
    );
    assert_eq!(outside.len(), 35, "kes: 35 of the 70 refusal rows are outside the guest");
    check("kes", cases, &[SyscallCode::ED_ADD, SyscallCode::ED_DECOMPRESS]).await;
}

#[tokio::test]
async fn poseidon() {
    check("poseidon", vectors::poseidon().unwrap(), &[]).await;
}

/// A run's cycles: instructions plus syscalls.
fn cycles(report: &ExecutionReport) -> u64 {
    report.total_instruction_count().saturating_add(report.total_syscall_count())
}

/// One VRF suite: every committed proof and rejection row, then the guest's cycles and gas per verification of a
/// committed proof (its run less an empty run's), and its `ED_ADD` calls.
async fn vrf(suite: SuiteId) {
    let name = suite.name();
    let cases = vectors::vrf(suite, true).unwrap();
    assert_eq!(cases.len(), 21, "{name}: 9 committed proofs and 12 rejection rows");
    check(name, cases, &[SyscallCode::ED_ADD, SyscallCode::ED_DECOMPRESS]).await;
    let proofs: Vec<_> = vectors::vrf(suite, false).unwrap().into_iter().map(|n| n.case).collect();
    assert_eq!(proofs.len(), 9, "{name}: committed proofs");
    let (_, empty) = execute(&Request::Run(Vec::new())).await.unwrap();
    let (_, report) = execute(&Request::Run(proofs.clone())).await.unwrap();
    let n = u64::try_from(proofs.len()).unwrap();
    let per = |run: u64, base: u64| run.saturating_sub(base).checked_div(n).unwrap();
    let cycles_per = per(cycles(&report), cycles(&empty));
    let gas_per = per(report.gas().unwrap(), empty.gas().unwrap());
    let ed_add = report.syscall_counts[SyscallCode::ED_ADD].checked_div(n).unwrap();
    println!("{name}: {cycles_per} cycles, {gas_per} gas, {ed_add} ED_ADD per verification ({} proofs)", proofs.len());
}

#[tokio::test]
async fn vrf_tai() {
    vrf(SuiteId::Tai).await;
}

#[tokio::test]
async fn vrf_ell2() {
    vrf(SuiteId::Ell2).await;
}

#[tokio::test]
async fn vrf_draft03() {
    vrf(SuiteId::Draft03).await;
}

/// What an operation gives besides a value, which every operation returns.
struct Gives {
    /// A negative verdict ([`Shows::False`]): `false`, or `ecvrf_verify`'s `{"valid": false}`.
    verdict: bool,
    /// A refusal: an error at its own site.
    refuses: bool,
}

/// What each operation of the closed list gives besides a value. An exhaustive match: a new operation does not compile
/// until it is classified here.
const fn gives(op: JlvmOp) -> Gives {
    let (verdict, refuses) = match op {
        // lazy and binding forms, and merge, which takes any values
        JlvmOp::If | JlvmOp::And | JlvmOp::Or | JlvmOp::Default | JlvmOp::Let | JlvmOp::Merge => (false, false),
        JlvmOp::Exists => (true, false),
        JlvmOp::Not
        | JlvmOp::Truthy
        | JlvmOp::Eq
        | JlvmOp::Ne
        | JlvmOp::StrictEq
        | JlvmOp::StrictNe
        | JlvmOp::Lt
        | JlvmOp::Le
        | JlvmOp::Gt
        | JlvmOp::Ge
        | JlvmOp::All
        | JlvmOp::Some
        | JlvmOp::None
        | JlvmOp::In
        | JlvmOp::Intersect
        | JlvmOp::StartsWith
        | JlvmOp::EndsWith
        | JlvmOp::Has
        | JlvmOp::Ed25519Verify
        | JlvmOp::Ed25519VerifyStrict
        | JlvmOp::Secp256k1Verify
        | JlvmOp::Bip340Verify
        | JlvmOp::BlsVerify
        | JlvmOp::BlsAggregateVerify
        | JlvmOp::PmtVerify
        | JlvmOp::Groth16Verify
        | JlvmOp::EcvrfVerify
        | JlvmOp::Bn254Pairing
        | JlvmOp::SchnorrVerify
        | JlvmOp::SigmaVerify
        | JlvmOp::MerkleVerify
        | JlvmOp::MerkleConsistencyVerify
        | JlvmOp::TrieVerify
        | JlvmOp::TriePrefixVerify
        | JlvmOp::TrieRangeVerify => (true, true),
        JlvmOp::Add
        | JlvmOp::Sub
        | JlvmOp::Mul
        | JlvmOp::Div
        | JlvmOp::Mod
        | JlvmOp::Min
        | JlvmOp::Max
        | JlvmOp::Abs
        | JlvmOp::Round
        | JlvmOp::RoundHalfUp
        | JlvmOp::Floor
        | JlvmOp::Ceil
        | JlvmOp::Pow
        | JlvmOp::Map
        | JlvmOp::Filter
        | JlvmOp::Reduce
        | JlvmOp::Find
        | JlvmOp::Count
        | JlvmOp::Unique
        | JlvmOp::Slice
        | JlvmOp::Reverse
        | JlvmOp::Flatten
        | JlvmOp::Length
        | JlvmOp::Cat
        | JlvmOp::Substr
        | JlvmOp::Lower
        | JlvmOp::Upper
        | JlvmOp::Join
        | JlvmOp::Split
        | JlvmOp::Trim
        | JlvmOp::Keys
        | JlvmOp::Values
        | JlvmOp::Entries
        | JlvmOp::Get
        | JlvmOp::Set
        | JlvmOp::Unset
        | JlvmOp::Missing
        | JlvmOp::MissingSome
        | JlvmOp::TypeOf
        | JlvmOp::Hex
        | JlvmOp::Unhex
        | JlvmOp::HexToInt
        | JlvmOp::BytesToInt
        | JlvmOp::IntToBytes
        | JlvmOp::Sha256
        | JlvmOp::Sha3_256
        | JlvmOp::Keccak256
        | JlvmOp::Blake2b256
        | JlvmOp::Ecrecover
        | JlvmOp::Poseidon
        | JlvmOp::Bn254Add
        | JlvmOp::Bn254Mul => (false, true),
    };
    Gives { verdict, refuses }
}

/// What an operation reaches of the SP1 patches (README.md, "The patches").
#[derive(Clone, Copy)]
enum Patched {
    /// None: the guest runs the same code as native builds.
    No,
    /// sha2 alone. Its precompiles cannot be credited to the operation's rows: SP1 hashes the guest's public values
    /// with them, as often as the output's length needs, so every family calls them, more as it has more cases (8
    /// `keccak256` rows, which hash nothing with SHA-256, make 25 `SHA_COMPRESS` calls; 10 `bn254_add` rows, 34).
    Sha2,
    /// Patches whose precompiles the operation's rows must call more often than a run without them.
    Calls(&'static [SyscallCode]),
}

impl Patched {
    /// The precompiles the operation's rows must be shown to call.
    const fn calls(self) -> &'static [SyscallCode] {
        match self {
            Self::No | Self::Sha2 => &[],
            Self::Calls(codes) => codes,
        }
    }
}

/// What each operation of the closed list reaches of the SP1 patches. An exhaustive match.
const fn patched(op: JlvmOp) -> Patched {
    match op {
        JlvmOp::Sha256
        | JlvmOp::MerkleVerify
        | JlvmOp::MerkleConsistencyVerify
        | JlvmOp::TrieVerify
        | JlvmOp::TriePrefixVerify
        | JlvmOp::TrieRangeVerify => Patched::Sha2,
        JlvmOp::Sha3_256 | JlvmOp::Keccak256 => Patched::Calls(&[SyscallCode::KECCAK_PERMUTE]),
        JlvmOp::Secp256k1Verify | JlvmOp::Bip340Verify | JlvmOp::SchnorrVerify | JlvmOp::SigmaVerify => {
            Patched::Calls(&[SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE])
        }
        JlvmOp::Ecrecover => {
            Patched::Calls(&[SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE, SyscallCode::KECCAK_PERMUTE])
        }
        JlvmOp::Ed25519Verify | JlvmOp::Ed25519VerifyStrict | JlvmOp::EcvrfVerify => Patched::Calls(&[SyscallCode::ED_ADD, SyscallCode::ED_DECOMPRESS]),
        JlvmOp::BlsVerify | JlvmOp::BlsAggregateVerify => {
            Patched::Calls(&[SyscallCode::BLS12381_FP_MUL, SyscallCode::BLS12381_FP2_MUL])
        }
        JlvmOp::Bn254Add | JlvmOp::Bn254Mul => Patched::Calls(&[SyscallCode::BN254_FP_ADD, SyscallCode::BN254_FP_MUL]),
        JlvmOp::Bn254Pairing | JlvmOp::Groth16Verify => {
            Patched::Calls(&[SyscallCode::BN254_FP_MUL, SyscallCode::BN254_FP2_MUL])
        }
        JlvmOp::If
        | JlvmOp::And
        | JlvmOp::Or
        | JlvmOp::Not
        | JlvmOp::Truthy
        | JlvmOp::Default
        | JlvmOp::Let
        | JlvmOp::Eq
        | JlvmOp::Ne
        | JlvmOp::StrictEq
        | JlvmOp::StrictNe
        | JlvmOp::Lt
        | JlvmOp::Le
        | JlvmOp::Gt
        | JlvmOp::Ge
        | JlvmOp::Add
        | JlvmOp::Sub
        | JlvmOp::Mul
        | JlvmOp::Div
        | JlvmOp::Mod
        | JlvmOp::Min
        | JlvmOp::Max
        | JlvmOp::Abs
        | JlvmOp::Round
        | JlvmOp::RoundHalfUp
        | JlvmOp::Floor
        | JlvmOp::Ceil
        | JlvmOp::Pow
        | JlvmOp::Map
        | JlvmOp::Filter
        | JlvmOp::Reduce
        | JlvmOp::All
        | JlvmOp::Some
        | JlvmOp::None
        | JlvmOp::Find
        | JlvmOp::Count
        | JlvmOp::Merge
        | JlvmOp::In
        | JlvmOp::Intersect
        | JlvmOp::Unique
        | JlvmOp::Slice
        | JlvmOp::Reverse
        | JlvmOp::Flatten
        | JlvmOp::Length
        | JlvmOp::Cat
        | JlvmOp::Substr
        | JlvmOp::Lower
        | JlvmOp::Upper
        | JlvmOp::Join
        | JlvmOp::Split
        | JlvmOp::Trim
        | JlvmOp::StartsWith
        | JlvmOp::EndsWith
        | JlvmOp::Keys
        | JlvmOp::Values
        | JlvmOp::Entries
        | JlvmOp::Get
        | JlvmOp::Has
        | JlvmOp::Set
        | JlvmOp::Unset
        | JlvmOp::Exists
        | JlvmOp::Missing
        | JlvmOp::MissingSome
        | JlvmOp::TypeOf
        | JlvmOp::Hex
        | JlvmOp::Unhex
        | JlvmOp::HexToInt
        | JlvmOp::BytesToInt
        | JlvmOp::IntToBytes
        // BLAKE2b and Poseidon are not patched
        | JlvmOp::Blake2b256
        | JlvmOp::Poseidon
        | JlvmOp::PmtVerify => Patched::No,
    }
}

/// Rows with real inputs the guest runs of each operation and each outcome a row shows of it ([`Shows`]), besides the
/// first [`vectors::PER_SHOWN`]: up to 8 of an operation that reaches an SP1 patch, since each gives that guest-only
/// code other inputs; none more of one that runs the same code in the guest as natively.
const fn real_inputs(op: JlvmOp) -> usize {
    if matches!(patched(op), Patched::No) { 0 } else { 8 }
}

/// The JLVM rows `vectors::jlvm` picks by operation, executed as one family per operation that reaches an SP1 patch (so
/// each operation's own rows are shown to call its patches' precompiles, sha2's aside: `Patched::Sha2`), then one
/// family of the rest.
#[tokio::test]
async fn jlvm() {
    let sample = vectors::jlvm(real_inputs).unwrap();
    // every JLVM run builds the cryptographic backend, which calls the BN254 precompiles: a run of one case that calls
    // no cryptographic operation is the floor each family's own calls must exceed
    let plain = Case::Jlvm {
        program: String::from(r#"{"+": [1, 2]}"#),
        program_cbor: None,
        data: String::from("null"),
        data_cbor: None,
        env: Vec::new(),
        built: Vec::new(),
        gas_limit: 1_000_000,
    };
    let (_, base) = execute(&Request::Run(vec![plain])).await.unwrap();
    let mut families: BTreeMap<JlvmOp, Vec<Named>> = BTreeMap::new();
    let mut rest: Vec<Named> = Vec::new();
    for row in sample.rows {
        match row.shows.map(|(op, _)| op).filter(|op| !matches!(patched(*op), Patched::No)) {
            Some(op) => families.entry(op).or_default().push(row.named),
            None => rest.push(row.named),
        }
    }
    for (op, named) in families {
        check_beyond(&format!("jlvm {}", op.wire()), named, patched(op).calls(), Some(&base)).await;
    }
    check("jlvm", rest, &[]).await;
}

/// Every operation of the closed list runs in the guest: with a value, with a negative verdict where it gives one, and
/// with a refusal where it refuses (`gives`); with every outcome `jlvm_v4.json` has of it; and an operation said never
/// to refuse has no refusal in the file.
#[test]
fn every_operation_runs_in_the_guest() {
    let sample = vectors::jlvm(real_inputs).unwrap();
    let empty = BTreeMap::new();
    let mut failures: Vec<CoverageMiss> = Vec::new();
    for op in JlvmOp::ALL {
        let run = sample.run.get(&op).unwrap_or(&empty);
        let file = sample.file.get(&op).unwrap_or(&empty);
        failures.extend(coverage(op, gives(op), run, file));
        let per =
            |m: &BTreeMap<Shows, usize>| m.iter().map(|(s, n)| format!("{s:?} {n}")).collect::<Vec<_>>().join(", ");
        println!("{}: {}", op.wire(), per(run));
    }
    assert!(failures.is_empty(), "{} failures:\n{failures:#?}", failures.len());
}

/// What the rows run in the guest lack of an operation, beside what it gives and what `jlvm_v4.json` shows of it.
#[derive(Debug, PartialEq)]
enum Uncovered {
    /// No row run in the guest returns a value.
    NoValue,
    /// It gives a negative verdict, and no row run in the guest returns one.
    NoNegativeVerdict,
    /// It refuses, and no row run in the guest refuses.
    NoRefusal,
    /// It is said never to refuse, yet `jlvm_v4.json` has these refusals at its site.
    RefusesInFile { refusals: Vec<Shows> },
    /// `jlvm_v4.json` shows this of it, and no row run in the guest does.
    Unrun(Shows),
}

/// An operation of the closed list that the rows run in the guest do not cover, and what they lack.
#[derive(Debug, PartialEq)]
struct CoverageMiss {
    op: JlvmOp,
    uncovered: Uncovered,
}

/// What the rows run in the guest (`run`) lack of `op`, given what it gives and what `jlvm_v4.json` shows of it
/// (`file`), each counted by what it shows.
fn coverage(
    op: JlvmOp,
    Gives { verdict, refuses }: Gives,
    run: &BTreeMap<Shows, usize>,
    file: &BTreeMap<Shows, usize>,
) -> Vec<CoverageMiss> {
    let refusal = |s: &&Shows| matches!(s, Shows::Refusal { .. });
    let refused_in_file: Vec<Shows> = file.keys().filter(refusal).cloned().collect();
    let lacks = [
        (!run.contains_key(&Shows::Value)).then_some(Uncovered::NoValue),
        (verdict && !run.contains_key(&Shows::False)).then_some(Uncovered::NoNegativeVerdict),
        (refuses && !run.keys().any(|s| refusal(&s))).then_some(Uncovered::NoRefusal),
        (!refuses && !refused_in_file.is_empty()).then_some(Uncovered::RefusesInFile { refusals: refused_in_file }),
    ];
    lacks
        .into_iter()
        .flatten()
        .chain(file.keys().filter(|s| !run.contains_key(*s)).cloned().map(Uncovered::Unrun))
        .map(|uncovered| CoverageMiss { op, uncovered })
        .collect()
}

/// The coverage gate names what an operation lacks, typed: an operation that gives a negative verdict and refuses,
/// whose rows in the guest only return values; one said never to refuse, with a refusal in the file and no row; and
/// one whose rows in the guest only refuse.
#[test]
fn an_operation_the_guest_rows_miss_is_a_typed_miss() {
    let refusal = Shows::Refusal { error: JlvmErrorKind::Type, cause: None };
    let run = BTreeMap::from([(Shows::Value, 1)]);
    let file = BTreeMap::from([(Shows::Value, 2), (Shows::False, 1), (refusal.clone(), 1)]);
    let miss = |op, uncovered| CoverageMiss { op, uncovered };
    assert_eq!(
        coverage(JlvmOp::Sha3_256, Gives { verdict: true, refuses: true }, &run, &file),
        vec![
            miss(JlvmOp::Sha3_256, Uncovered::NoNegativeVerdict),
            miss(JlvmOp::Sha3_256, Uncovered::NoRefusal),
            miss(JlvmOp::Sha3_256, Uncovered::Unrun(Shows::False)),
            miss(JlvmOp::Sha3_256, Uncovered::Unrun(refusal.clone())),
        ]
    );
    let file = BTreeMap::from([(refusal.clone(), 1)]);
    assert_eq!(
        coverage(JlvmOp::Merge, Gives { verdict: false, refuses: false }, &BTreeMap::new(), &file),
        vec![
            miss(JlvmOp::Merge, Uncovered::NoValue),
            miss(JlvmOp::Merge, Uncovered::RefusesInFile { refusals: vec![refusal.clone()] }),
            miss(JlvmOp::Merge, Uncovered::Unrun(refusal)),
        ]
    );
    assert_eq!(
        coverage(JlvmOp::Sha3_256, Gives { verdict: true, refuses: true }, &file, &file),
        vec![miss(JlvmOp::Sha3_256, Uncovered::NoValue), miss(JlvmOp::Sha3_256, Uncovered::NoNegativeVerdict)]
    );
}

/// The rows the guest runs of `jlvm_v4.json`, exactly (`README.md`, "The JLVM rows"): a row the picks gain or
/// lose shows here, and the README's count moves with this one.
#[test]
fn the_jlvm_sample_is_exact() {
    let sample = vectors::jlvm(real_inputs).unwrap();
    assert_eq!(sample.rows.len(), 770, "the JLVM rows the guest runs");
}

/// A value that does not encode crosses SP1's public values with its codec's refusal whole, as that refusal's own
/// canonical CBOR, payload and all: here an `UnexpectedEnd` one past its offset's bound, 2^63 - 1, refused as a
/// `TypeMismatch` naming the offset's bit length and the range. An `Unencodable` is made only by a codec, so its cause is
/// that codec's refusal; one its own codec refused too would be no response (`Unwirable`: the guest halts).
#[test]
fn an_unencodable_value_crosses_the_boundary_with_its_cause() {
    let bound: u64 = 1 << 63;
    let at = CanonicalError::UnexpectedEnd { offset: bound - 1 };
    assert!(Wire::new(&at).is_ok(), "an offset of 2^63 - 1 encodes: {at:?}");
    let past = Refusal::Canonical(CanonicalError::UnexpectedEnd { offset: bound });
    let Err(unencodable) = Failure::of(&past) else { panic!("an offset of 2^63 does not encode: {past:?}") };
    let range = SchemaReason::IntegerRange {
        negative: false,
        bits: 64,
        lower: Some(IntegerBound::Exact { value: BigInt::from(0) }),
        upper: Some(IntegerBound::Exact { value: BigInt::from(bound - 1) }),
    };
    assert_eq!(unencodable.family(), Family::Canonical, "the value's family");
    let cause = CanonicalError::TypeMismatch { reason: range };
    assert_eq!(unencodable.cause(), &ToCborError::Canonical(cause.clone()), "the codec's refusal");
    let sent = Unwired::of(&unencodable).unwrap_or_else(|u| panic!("a codec's refusal encodes: {u}"));
    let mut values = SP1PublicValues::new();
    values.write(&Response { zkvm: true, body: Body::Run(Err(sent.clone())) });
    let read = SP1PublicValues::from(values.as_slice()).read::<Response>();
    let Body::Run(Err(read)) = read.body else { panic!("the refusal, read back: {:?}", read.body) };
    assert_eq!(read, sent, "the refusal, read back");
    assert_eq!(read.family, Family::Canonical, "its family");
    let UnwiredCause::Canonical(wired) = &read.cause else {
        panic!("the codec's refusal, in its family: {:?}", read.cause)
    };
    assert_eq!(wired.decode(), Ok(cause), "its cause, decoded whole");
}

#[test]
fn the_jlvm_sample_keeps_every_warning_row() {
    let sample = vectors::jlvm(real_inputs).unwrap();
    let warnings: Vec<_> = sample
        .rows
        .iter()
        .filter_map(|row| match &row.named.expect {
            Expect::Jlvm { warnings, .. } if !warnings.is_empty() => Some(warnings),
            _ => None,
        })
        .collect();
    assert_eq!(warnings.len(), 8, "every warning-bearing row is executed");
    assert_eq!(warnings.iter().map(|w| w.len()).sum::<usize>(), 72, "all warning entries are checked");
}

/// What a native JLVM error keeps beyond its view makes a guest outcome differ from a native one, while a row, which
/// records the view, holds for both.
#[test]
fn a_jlvm_refusal_keeps_what_its_view_leaves_out() {
    let decimal = |cause| NativeJlvmError::Arithmetic {
        op: JlvmSite::JlvmOp(JlvmOp::Cat),
        reason: ArithmeticReason::NonTerminatingDecimal {
            negative: true,
            numerator_bits: 1,
            denominator_bits: 2,
            cause,
        },
    };
    let gas = |required| NativeJlvmError::OutOfGas { required, available: 10 };
    // a form's decode refusal 17 segments deep: the view keeps the first 16 and the depth
    let deep = |last: u64| {
        let mut path: Vec<PathSegment> = (0..16).map(|index| PathSegment::Index { index }).collect();
        path.push(PathSegment::Index { index: last });
        NativeJlvmError::Malformed(MalformedReason::Decode(DecodeFailure {
            path,
            reason: DecodeReason::NoMapAlternative { keys: 2 },
        }))
    };
    let pairs = [
        (deep(16), deep(17), Informative::DecodePath(vec![Wire::new(&PathSegment::Index { index: 16 }).unwrap()])),
        (gas(12), gas(13), Informative::Required(12)),
        (
            decimal(NotJson::NonTerminatingRational),
            decimal(NotJson::OverLongNumber),
            Informative::Decimal(Wire::new(&NotJson::NonTerminatingRational).unwrap()),
        ),
    ];
    for (one, other, informative) in pairs {
        let (a, b) = (JlvmRefusal::of(&one).unwrap(), JlvmRefusal::of(&other).unwrap());
        assert_eq!(a, JlvmRefusal { view: Wire::new(&one.view()).unwrap(), informative }, "{one:?}");
        assert_eq!(a.view, b.view, "{one:?}: the same view");
        assert_ne!(a, b, "{one:?}: a different outcome");
        let expected = Expect::Jlvm { result: Err(Wire::new(&one.view()).unwrap()), gas: 10, warnings: Vec::new() };
        for refusal in [a, b] {
            let outcome = Output::Jlvm { result: Err(Box::new(refusal)), gas: 10, warnings: Vec::new() };
            assert!(expected.holds(&Ok(outcome)));
        }
    }
    let limit = NativeJlvmError::Limit(LimitReason::NegativeGas);
    assert_eq!(
        JlvmRefusal::of(&limit).unwrap(),
        JlvmRefusal { view: Wire::new(&limit.view()).unwrap(), informative: Informative::Nothing }
    );
    // a path the view holds whole leaves nothing out
    let shallow = NativeJlvmError::Malformed(MalformedReason::Decode(DecodeFailure {
        path: (0..MAX_WIRE_PATH).map(|i| PathSegment::Index { index: u64::try_from(i).unwrap() }).collect(),
        reason: DecodeReason::NoMapAlternative { keys: 2 },
    }));
    assert_eq!(JlvmRefusal::of(&shallow).unwrap().informative, Informative::DecodePath(Vec::new()));
}

#[test]
fn warning_expectations_reject_changed_contents_with_the_same_count() {
    let warning = |head: &str, length| Warning::AmbiguousPath { head: head.into(), length };
    let wanted = vec![warning("x", 1), warning("y", 1)];
    let expected = Expect::Jlvm { result: Ok(Vec::new()), gas: 1, warnings: wanted.clone() };
    let outcome = |warnings| Ok(Output::Jlvm { result: Ok(Vec::new()), gas: 1, warnings });
    assert!(expected.holds(&outcome(wanted)));
    for altered in [
        vec![warning("z", 1), warning("y", 1)],
        vec![warning("x", 2), warning("y", 1)],
        vec![warning("y", 1), warning("x", 1)],
    ] {
        assert!(!expected.holds(&outcome(altered)));
    }
}

/// A row as `jlvm_v4.json` has it, of the given program and data texts.
fn row(program: &str, data: &str, outcome: JlvmOutcome) -> JlvmCase {
    JlvmCase {
        name: String::from("a row"),
        program: program.into(),
        program_cbor: None,
        data: data.into(),
        data_cbor: None,
        env: None,
        built: None,
        gas_limit: None,
        sweep: None,
        outcome,
        gas_used: 0,
        warnings: Vec::new(),
    }
}

/// The selector reads which operation a row shows from the program's canonical form and the error's typed site, never
/// from text: an operation whose name is inside another's (`in` in `min`, `!` in `!=`, `hex` in `unhex`), or that is
/// named by a `var` path, a literal, an object key or the data, is not the one the row shows; an alias is the
/// operation it names.
#[test]
fn the_selector_reads_operations_not_names() {
    let value = || JlvmOutcome::JlvmValue(JlvmValue { cbor: String::from("f5"), json: None });
    let mut failures: Vec<SelectorMiss> = Vec::new();
    let mut pairs = 0usize;
    for outer in JlvmOp::ALL {
        for inner in JlvmOp::ALL.into_iter().filter(|o| *o != outer && outer.wire().contains(o.wire())) {
            pairs = pairs.saturating_add(1);
            let (a, b) = (inner.wire(), outer.wire());
            let program = format!(
                r#"{{"{b}": [{{"var": "{a}"}}, "{a}", {{"object": {{"{a}": "{a}"}}}}, {{"literal": {{"{a}": ["{a}"]}}}}]}}"#
            );
            let data = format!(r#"{{"{a}": "{a}"}}"#);
            failures.extend(select(&program, &data, value(), Selected::Op(Some(outer))));
        }
    }
    // 43 pairs, among them `if` in `ed25519_verify_strict` and `ed25519_verify` in `ed25519_verify_strict`
    assert_eq!(pairs, 43, "operations' names inside another's");
    for (alias, op) in
        [("getKey", JlvmOp::Get), ("setKey", JlvmOp::Set), ("deleteKey", JlvmOp::Unset), ("size", JlvmOp::Length)]
    {
        let program = format!(r#"{{"{alias}": [{{"var": "m"}}, "k"]}}"#);
        failures.extend(select(&program, "null", value(), Selected::Op(Some(op))));
    }
    // an error's site is typed: it is the operation that refused, whatever the root and whatever the text names
    let refused = JlvmOutcome::JlvmError(JlvmError {
        error: JlvmErrorView::Type {
            op: JlvmSite::JlvmOp(JlvmOp::Sha3_256),
            reason: JlvmTypeReason::Expected {
                expected: vec![ValueKind::Bytes, ValueKind::Text],
                actual: ValueKind::Null,
                role: JlvmRole::Argument,
            },
        },
    });
    let program = r#"{"cat": ["sha256", {"sha3_256": [{"var": "bls_aggregate_verify"}]}]}"#;
    let sha3_refusal = (JlvmOp::Sha3_256, Shows::Refusal { error: JlvmErrorKind::Type, cause: None });
    failures.extend(select(program, "null", refused, Selected::Row(Some(sha3_refusal))));
    // a program that calls nothing shows nothing, whatever its path and its data name
    let (program, data) = (r#"{"var": "bip340_verify"}"#, r#"{"bip340_verify": "sha3_256"}"#);
    failures.extend(select(program, data, value(), Selected::Row(None)));
    assert!(failures.is_empty(), "{} failures:\n{failures:#?}", failures.len());
}

/// What a selector check compares: the operation a row shows, or that operation with what the row shows of it.
#[derive(Debug, PartialEq)]
enum Selected {
    Op(Option<JlvmOp>),
    Row(Option<(JlvmOp, Shows)>),
}

/// A selector input whose row shows other than what the check expects: the input, and both selections.
#[derive(Debug, PartialEq)]
struct SelectorMiss {
    program: String,
    data: String,
    expected: Selected,
    actual: Selected,
}

/// The selector over a row of `program` and `data` giving `outcome`, compared with `expected` at its precision.
fn select(program: &str, data: &str, outcome: JlvmOutcome, expected: Selected) -> Option<SelectorMiss> {
    let shown = vectors::shows(&row(program, data, outcome)).unwrap();
    let actual = match expected {
        Selected::Op(_) => Selected::Op(shown.map(|(op, _)| op)),
        Selected::Row(_) => Selected::Row(shown),
    };
    (actual != expected).then(|| SelectorMiss { program: program.to_owned(), data: data.to_owned(), expected, actual })
}

/// A selector check that fails names its input and both selections, typed: an alias expected as another operation,
/// and a program that calls nothing expected to show a value.
#[test]
fn a_selector_mismatch_is_a_typed_miss() {
    let value = JlvmOutcome::JlvmValue(JlvmValue { cbor: String::from("f5"), json: None });
    let program = r#"{"getKey": [{"var": "m"}, "k"]}"#;
    assert_eq!(select(program, "null", value.clone(), Selected::Op(Some(JlvmOp::Get))), None, "getKey is get");
    assert_eq!(
        select(program, "null", value.clone(), Selected::Op(Some(JlvmOp::Set))),
        Some(SelectorMiss {
            program: program.to_owned(),
            data: String::from("null"),
            expected: Selected::Op(Some(JlvmOp::Set)),
            actual: Selected::Op(Some(JlvmOp::Get)),
        })
    );
    let (program, data) = (r#"{"var": "bip340_verify"}"#, r#"{"bip340_verify": "sha3_256"}"#);
    assert_eq!(
        select(program, data, value, Selected::Row(Some((JlvmOp::Bip340Verify, Shows::Value)))),
        Some(SelectorMiss {
            program: program.to_owned(),
            data: data.to_owned(),
            expected: Selected::Row(Some((JlvmOp::Bip340Verify, Shows::Value))),
            actual: Selected::Row(None),
        })
    );
}

/// A value row the selector cannot read is refused with its typed cause, never taken to show nothing: a value that is
/// not hex, and a program the JLVM does not parse.
#[test]
fn the_selector_refuses_a_row_it_cannot_read() {
    let not_hex = JlvmOutcome::JlvmValue(JlvmValue { cbor: String::from("f5x"), json: None });
    let shown = vectors::shows(&row(r#"{"not": [false]}"#, "null", not_hex));
    assert!(
        matches!(shown, Err(VectorError::Hex(HashError::InvalidHex { offset: 2 }))),
        "a value that is not hex: {shown:?}"
    );
    let text = r#"{"not": [false]"#;
    let value = JlvmOutcome::JlvmValue(JlvmValue { cbor: String::from("f5"), json: None });
    let parsed = dilf4s_jlvm::parse(text).unwrap_err();
    let shown = vectors::shows(&row(text, "null", value));
    assert!(
        matches!(&shown, Err(VectorError::Program(e)) if **e == parsed),
        "a program that does not parse: {shown:?}"
    );
}
