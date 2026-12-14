//! `shared/vectors/sigma_v1.json` (Ergo's proofs) and `sigma_dilf4s_v2.json` (the Scala prover's), both with Ergo's
//! verdict on every case (`docs/specs/sigma.md`), then the malformed inputs of sections 1, 3 and 6.
//!
//! Each case goes through the JLVM path: the proposition in its canonical form, decoded by `Proposition::from_value`.
//! The verdicts are exact: a tampered challenge or message is `Ok(false)`, never an error, and a proof of the wrong
//! length is the `ProofLength` error (where Ergo ignores trailing bytes).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::as_conversions,
    clippy::doc_markdown,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;
mod sigma_form;

use common::{bytes, load};
use dilf4s_core::Value;
use dilf4s_core::generated::codec_errors::ValueKind;
use dilf4s_core::generated::sigma_dilf4s_vectors::SigmaDilf4sVectors;
use dilf4s_core::generated::sigma_refusal_vectors::{SigmaFailure, SigmaOutcome, SigmaRefusalVectors};
use dilf4s_core::generated::sigma_vectors::{SigmaCase, SigmaKind, SigmaProposition, SigmaType, SigmaVectors};
use dilf4s_signing::error::{GroupDecodeReason, SigmaPointRole, SigmaPropositionReason, SigmaPropositionType};
use dilf4s_signing::sigma::{self, MAX_DEPTH, MAX_WEIGHT, Proposition};
use dilf4s_signing::{SigmaError, SigmaErrorKind};
use sigma_form::{hex0x, to_value};

/// The same proposition through the constructors.
fn build(p: &SigmaProposition) -> Result<Proposition, SigmaError> {
    let point = |h: &Option<String>| hex0x(h.as_ref().unwrap());
    let children = || p.children.as_ref().unwrap().iter().map(build).collect::<Result<Vec<_>, _>>();
    match p.r#type {
        SigmaType::Dlog => Proposition::dlog(&point(&p.pk)),
        SigmaType::Dhtuple => Proposition::dh_tuple(&point(&p.g), &point(&p.h), &point(&p.u), &point(&p.v)),
        SigmaType::And => Proposition::and(children()?),
        SigmaType::Or => Proposition::or(children()?),
        SigmaType::Threshold => Proposition::threshold(p.k.unwrap() as usize, children()?),
    }
}

#[derive(Default, Debug)]
struct Tally {
    cases: usize,
    valid: usize,
    rejected: usize,
    response_out_of_range: usize,
    wrong_length: usize,
    ergo_accepts_trailing: usize,
}

/// Why a sigma vector case does not give what its kind and Ergo's verdict call for, with what was compared.
///
/// `Proposition`, `WrongLength` and `Verdict` are reached from a case (the self-tests below `dilf4s_proofs`).
/// `Constructors`, `Verify`, `DlogBytes` and `ValidLength` are not reached from any vector-shaped input while the SDK
/// agrees with itself: the constructors and `from_value` read the same proposition, the three verification entry points
/// share one verifier, and a proof of another length is refused as `ProofLength` before any verdict. They stay to name
/// such a disagreement if one appears.
#[derive(Debug, PartialEq)]
enum CaseFailure {
    /// The canonical form does not decode: the decoder's whole refusal.
    Proposition(SigmaError),
    /// The constructors build another proposition than the canonical form's, or refuse it.
    Constructors { built: Result<Proposition, SigmaError>, decoded: Proposition },
    /// `verify` over the decoded proposition disagrees with `verify_value` over its canonical form.
    Verify { value: Result<bool, SigmaError>, decoded: Result<bool, SigmaError> },
    /// `verify_dlog_bytes` disagrees with `verify_value`.
    DlogBytes { value: Result<bool, SigmaError>, bytes: Result<bool, SigmaError> },
    /// A valid proof is not as long as its proposition's proofs.
    ValidLength { proof: usize, proposition: usize },
    /// A trailing-byte or truncated proof is refused with other lengths than its own and its proposition's.
    WrongLength { expected: u64, actual: u64, proposition: usize },
    /// Our verdict is not one the case's kind allows beside Ergo's.
    Verdict { ours: Result<bool, SigmaError>, ergo: bool },
}

/// A case that failed: its name and kind, and why.
#[derive(Debug, PartialEq)]
struct Failed {
    name: String,
    kind: SigmaKind,
    failure: CaseFailure,
}

fn check(c: &SigmaCase, tally: &mut Tally) -> Result<(), Failed> {
    verdict(c, tally).map_err(|failure| Failed { name: c.name.clone(), kind: c.kind, failure })
}

fn verdict(c: &SigmaCase, tally: &mut Tally) -> Result<(), CaseFailure> {
    let (proof, message) = (hex0x(&c.proof), hex0x(&c.message));
    let value = to_value(&c.proposition);
    let prop = Proposition::from_value(&value).map_err(CaseFailure::Proposition)?;
    let built = build(&c.proposition);
    if built.as_ref() != Ok(&prop) {
        return Err(CaseFailure::Constructors { built, decoded: prop });
    }
    let ours = sigma::verify_value(&value, &proof, &message);
    let decoded = sigma::verify(&prop, &proof, &message);
    if ours != decoded {
        return Err(CaseFailure::Verify { value: ours, decoded });
    }
    if c.proposition.r#type == SigmaType::Dlog {
        let pk = hex0x(c.proposition.pk.as_ref().unwrap());
        let bytes = sigma::verify_dlog_bytes(&pk, &message, &proof);
        if bytes != ours {
            return Err(CaseFailure::DlogBytes { value: ours, bytes });
        }
    }
    tally.cases += 1;
    match (&c.kind, &ours) {
        (SigmaKind::Valid, Ok(true)) if c.ergo => {
            tally.valid += 1;
            if proof.len() == prop.proof_length() {
                Ok(())
            } else {
                Err(CaseFailure::ValidLength { proof: proof.len(), proposition: prop.proof_length() })
            }
        }
        (SigmaKind::OtherMessage | SigmaKind::FlippedChallenge | SigmaKind::FlippedResponse, Ok(false)) if !c.ergo => {
            tally.rejected += 1;
            Ok(())
        }
        (SigmaKind::FlippedResponse, Err(SigmaError::ResponseOutOfRange)) if !c.ergo => {
            tally.response_out_of_range += 1;
            Ok(())
        }
        (SigmaKind::TrailingByte | SigmaKind::Truncated, Err(SigmaError::ProofLength { expected, actual })) => {
            let off_by = if c.kind == SigmaKind::TrailingByte { *expected + 1 } else { *expected - 1 };
            tally.wrong_length += 1;
            tally.ergo_accepts_trailing += usize::from(c.kind == SigmaKind::TrailingByte && c.ergo);
            if *actual == off_by && *expected == u64::try_from(prop.proof_length()).unwrap() {
                Ok(())
            } else {
                Err(CaseFailure::WrongLength { expected: *expected, actual: *actual, proposition: prop.proof_length() })
            }
        }
        _ => Err(CaseFailure::Verdict { ours: ours.clone(), ergo: c.ergo }),
    }
}

/// A sigma vector file with Ergo's verdict on every case, each read through its own schema: `sigma-vectors.cddl` and
/// `sigma-dilf4s-vectors.cddl`, which share the case and differ in their version alone.
#[derive(Clone, Copy, Debug)]
enum SigmaFile {
    /// `sigma_v1.json`: Ergo's proofs.
    Ergo,
    /// `sigma_dilf4s_v2.json`: the Scala prover's.
    Dilf4s,
}

impl SigmaFile {
    const fn name(self) -> &'static str {
        match self {
            Self::Ergo => "sigma_v1.json",
            Self::Dilf4s => "sigma_dilf4s_v2.json",
        }
    }

    fn cases(self) -> Vec<SigmaCase> {
        match self {
            Self::Ergo => load::<SigmaVectors>(self.name()).cases,
            Self::Dilf4s => load::<SigmaDilf4sVectors>(self.name()).cases,
        }
    }
}

fn run(source: SigmaFile) -> Tally {
    let (file, cases) = (source.name(), source.cases());
    let mut tally = Tally::default();
    let failures: Vec<Failed> = cases.iter().filter_map(|c| check(c, &mut tally).err()).collect();
    assert!(failures.is_empty(), "{file}: {} of {} cases failed:\n{failures:#?}", failures.len(), cases.len());
    println!("{file}: {tally:?}");
    assert_eq!(tally.cases, 120, "{file}: case count");
    assert_eq!(tally.valid, 20, "{file}: valid proofs");
    assert_eq!(tally.wrong_length, 40, "{file}: trailing and truncated proofs");
    assert_eq!(tally.rejected + tally.response_out_of_range, 60, "{file}: tampered proofs");
    assert!(tally.ergo_accepts_trailing > 0, "{file}: Ergo ignores trailing bytes, so some trailing-byte case is true");
    tally
}

#[test]
fn ergo_proofs() {
    run(SigmaFile::Ergo);
}

#[test]
fn dilf4s_proofs() {
    run(SigmaFile::Dilf4s);
}

/// The harness names a failure by its typed cause: a valid proof whose row says Ergo rejects it fails on its verdict.
#[test]
fn a_case_against_its_verdict_fails_with_both_verdicts() {
    let mut c = SigmaFile::Dilf4s.cases().into_iter().find(|c| c.kind == SigmaKind::Valid).unwrap();
    c.ergo = false;
    let failure = CaseFailure::Verdict { ours: Ok(true), ergo: false };
    assert_eq!(check(&c, &mut Tally::default()), Err(Failed { name: c.name.clone(), kind: SigmaKind::Valid, failure }));
}

/// A case whose proposition does not decode fails with the decoder's whole refusal: a `dlog` key with the uncompressed
/// prefix 04.
#[test]
fn a_case_whose_proposition_does_not_decode_keeps_the_refusal() {
    let dlog = |c: &SigmaCase| c.kind == SigmaKind::Valid && c.proposition.r#type == SigmaType::Dlog;
    let mut c = SigmaFile::Dilf4s.cases().into_iter().find(dlog).unwrap();
    let pk = c.proposition.pk.as_mut().unwrap();
    pk.replace_range(2..4, "04");
    let refusal =
        SigmaError::InvalidPoint { role: SigmaPointRole::Pk, reason: GroupDecodeReason::InvalidPrefix { actual: 4 } };
    let failure = CaseFailure::Proposition(refusal);
    assert_eq!(check(&c, &mut Tally::default()), Err(Failed { name: c.name.clone(), kind: SigmaKind::Valid, failure }));
}

/// A wrong-length case whose refusal is off the other way fails with both lengths and the proposition's: a truncated
/// proof read as one with a trailing byte.
#[test]
fn a_length_refusal_off_the_other_way_fails_with_its_lengths() {
    let mut c = SigmaFile::Dilf4s.cases().into_iter().find(|c| c.kind == SigmaKind::Truncated).unwrap();
    let short = hex0x(&c.proof).len();
    c.kind = SigmaKind::TrailingByte;
    let failure = CaseFailure::WrongLength {
        expected: u64::try_from(short + 1).unwrap(),
        actual: u64::try_from(short).unwrap(),
        proposition: short + 1,
    };
    let failed = Failed { name: c.name.clone(), kind: SigmaKind::TrailingByte, failure };
    assert_eq!(check(&c, &mut Tally::default()), Err(failed));
}

#[test]
fn the_vectors_cover_every_connective_and_threshold_shape() {
    let vectors: SigmaVectors = load("sigma_v1.json");
    let names: Vec<&str> = vectors.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(names.iter().any(|n| n.starts_with("ZeroJoin")), "ZeroJoin");
    assert!(names.iter().any(|n| n.contains("3-of-5")), "3-of-5");
}

// ---- malformed input

fn valid_dlog() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let vectors: SigmaVectors = load("sigma_v1.json");
    let c =
        vectors.cases.iter().find(|c| c.kind == SigmaKind::Valid && c.proposition.r#type == SigmaType::Dlog).unwrap();
    (hex0x(c.proposition.pk.as_ref().unwrap()), hex0x(&c.message), hex0x(&c.proof))
}

fn generator() -> Vec<u8> {
    hex0x("0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
}

/// `02 ‖ x` with `x = 5`, which has no `y` on secp256k1.
fn off_curve() -> Vec<u8> {
    let mut p = vec![0x02];
    p.extend([0; 31]);
    p.push(5);
    p
}

/// A call's outcome without its value: `Ok`, or the whole refusal.
fn outcome<T>(r: Result<T, SigmaError>) -> Result<(), SigmaError> {
    r.map(|_| ())
}

/// An `InvalidProposition` refusal.
const fn proposition(reason: SigmaPropositionReason) -> Result<(), SigmaError> {
    Err(SigmaError::InvalidProposition { reason })
}

/// An `InvalidPoint` refusal of `pk`.
const fn pk(reason: GroupDecodeReason) -> Result<(), SigmaError> {
    Err(SigmaError::InvalidPoint { role: SigmaPointRole::Pk, reason })
}

const fn identity(role: SigmaPointRole) -> Result<(), SigmaError> {
    proposition(SigmaPropositionReason::Identity { role })
}

#[test]
fn group_elements_decode_only_in_canonical_form() {
    let g = generator();
    let x5 = off_curve();
    let mut beyond = vec![0x02];
    beyond.extend([0xff; 32]);
    let mut prefix04 = g.clone();
    prefix04[0] = 0x04;
    let uncompressed = hex0x(
        "0x0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
         483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    assert_eq!(outcome(Proposition::dlog(&g)), Ok(()));
    assert_eq!(
        outcome(Proposition::dlog(&uncompressed)),
        pk(GroupDecodeReason::Width { expected: 33, actual: 65 }),
        "uncompressed"
    );
    assert_eq!(
        outcome(Proposition::dlog(&prefix04)),
        pk(GroupDecodeReason::InvalidPrefix { actual: 4 }),
        "prefix 04 at 33 bytes"
    );
    // x is checked below the field modulus before it is decompressed (sigma.md section 1)
    assert_eq!(outcome(Proposition::dlog(&beyond)), pk(GroupDecodeReason::CoordinateRange), "x beyond the field");
    let mut at_p = vec![0x02];
    at_p.extend(hex0x("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"));
    assert_eq!(outcome(Proposition::dlog(&at_p)), pk(GroupDecodeReason::CoordinateRange), "x = p");
    assert_eq!(outcome(Proposition::dlog(&x5)), pk(GroupDecodeReason::NotOnCurve), "x = 5 has no y");
    assert_eq!(outcome(Proposition::dlog(&g[1..])), pk(GroupDecodeReason::Width { expected: 33, actual: 32 }), "short");
    let mut odd = g.clone();
    odd[0] = 0x03;
    assert_eq!(outcome(Proposition::dlog(&odd)), Ok(()), "-G");
    assert_ne!(Proposition::dlog(&odd).unwrap(), Proposition::dlog(&g).unwrap());
}

#[test]
fn the_identity_is_no_statement_point() {
    let (g, o) = (generator(), [0u8; 33]);
    assert_eq!(outcome(Proposition::dlog(&o)), identity(SigmaPointRole::Pk), "dlog(O)");
    assert_eq!(outcome(Proposition::dh_tuple(&g, &g, &o, &o)), identity(SigmaPointRole::U), "u = v = O");
    assert_eq!(outcome(Proposition::dh_tuple(&o, &g, &g, &g)), identity(SigmaPointRole::G), "an identity base");
    assert_eq!(outcome(sigma::verify_dlog_bytes(&o, b"m", &[0; 56])), identity(SigmaPointRole::Pk), "the identity key");
    assert_eq!(
        outcome(sigma::verify_dlog_bytes(&g[1..], b"m", &[0; 56])),
        pk(GroupDecodeReason::Width { expected: 33, actual: 32 }),
        "a short key"
    );
}

#[test]
fn connectives_are_bounded_and_never_trivial() {
    let leaf = || Proposition::dlog(&generator()).unwrap();
    let leaves = |n: usize| (0..n).map(|_| leaf()).collect::<Vec<_>>();
    let empty = proposition(SigmaPropositionReason::EmptyChildren);
    let too_wide = proposition(SigmaPropositionReason::Children { max: 255 });
    assert_eq!(outcome(Proposition::and(vec![])), empty, "empty and");
    assert_eq!(outcome(Proposition::or(vec![])), empty, "empty or");
    assert_eq!(
        outcome(Proposition::threshold(0, leaves(1))),
        proposition(SigmaPropositionReason::Threshold { k: 0, children: 1 }),
        "k = 0"
    );
    assert_eq!(
        outcome(Proposition::threshold(2, leaves(1))),
        proposition(SigmaPropositionReason::Threshold { k: 2, children: 1 }),
        "k > n"
    );
    assert_eq!(outcome(Proposition::and(leaves(255))), Ok(()), "255 children");
    assert_eq!(outcome(Proposition::and(leaves(256))), too_wide, "256 children");
    assert_eq!(outcome(Proposition::threshold(1, leaves(256))), too_wide, "a threshold of 256");

    let nest = |depth: usize| (1..depth).try_fold(leaf(), |c, _| Proposition::and(vec![c]));
    assert_eq!(nest(MAX_DEPTH).unwrap().depth(), 64);
    assert_eq!(outcome(nest(MAX_DEPTH + 1)), proposition(SigmaPropositionReason::Depth { max: 64 }), "65 deep");

    let wide = |groups: usize, each: usize| {
        Proposition::and((0..groups).map(|_| Proposition::and(leaves(each)).unwrap()).collect())
    };
    assert_eq!(wide(16, 255).unwrap().leaves(), 4080);
    assert_eq!(outcome(wide(17, 241)), proposition(SigmaPropositionReason::Leaves { max: 4096 }), "4097 leaves");
}

fn map(entries: &[(&str, Value)]) -> Value {
    Value::map(entries.iter().map(|(k, v)| ((*k).to_owned(), v.clone()))).unwrap()
}

#[test]
fn the_canonical_form_takes_exactly_its_types_fields() {
    let g = Value::bytes(generator());
    let dlog = map(&[("type", Value::text("dlog")), ("pk", g.clone())]);
    let children = |cs: Vec<Value>| Value::array(cs).unwrap();
    let decode = |v: &Value| outcome(Proposition::from_value(v));
    assert_eq!(decode(&dlog), Ok(()));
    assert_eq!(decode(&Value::text("dlog")), proposition(SigmaPropositionReason::ExpectedObject), "not an object");
    let unknown = proposition(SigmaPropositionReason::UnknownType);
    assert_eq!(decode(&map(&[("type", Value::text("xor")), ("pk", g.clone())])), unknown, "type");
    assert_eq!(decode(&map(&[("pk", g.clone())])), unknown, "no type");
    assert_eq!(
        decode(&map(&[("type", Value::text("dlog")), ("pk", g.clone()), ("g", g.clone())])),
        proposition(SigmaPropositionReason::Fields { proposition: SigmaPropositionType::Dlog, count: 3 }),
        "an extra field"
    );
    assert_eq!(
        decode(&map(&[("type", Value::text("dlog")), ("pk", Value::text("02"))])),
        proposition(SigmaPropositionReason::PointBytes { role: SigmaPointRole::Pk, actual: Some(ValueKind::Text) }),
        "pk text"
    );
    assert_eq!(
        decode(&map(&[("type", Value::text("dlog")), ("pk", Value::bytes(off_curve()))])),
        pk(GroupDecodeReason::NotOnCurve)
    );
    assert_eq!(
        decode(&map(&[("type", Value::text("and")), ("children", children(vec![dlog.clone()]))])),
        Ok(()),
        "and"
    );
    assert_eq!(
        decode(&map(&[("type", Value::text("and")), ("children", dlog.clone())])),
        proposition(SigmaPropositionReason::ChildrenArray)
    );
    let threshold = |k: Value| {
        map(&[("type", Value::text("threshold")), ("k", k), ("children", children(vec![dlog.clone(), dlog.clone()]))])
    };
    let integer = proposition(SigmaPropositionReason::ThresholdInteger);
    assert_eq!(decode(&threshold(Value::int(2))), Ok(()), "2-of-2");
    assert_eq!(
        decode(&threshold(Value::int(3))),
        proposition(SigmaPropositionReason::Threshold { k: 3, children: 2 }),
        "3-of-2"
    );
    assert_eq!(
        decode(&threshold(Value::int(-1))),
        proposition(SigmaPropositionReason::Threshold { k: -1, children: 2 }),
        "k = -1"
    );
    assert_eq!(decode(&threshold(Value::int(1u64 << 40))), integer, "k beyond an Int");
    assert_eq!(decode(&threshold(Value::text("2"))), integer, "k text");
}

fn dlog_of(pk: Vec<u8>) -> Value {
    map(&[("type", Value::text("dlog")), ("pk", Value::bytes(pk))])
}

fn connective(ty: &str, children: Vec<Value>) -> Value {
    map(&[("type", Value::text(ty)), ("children", Value::array(children).unwrap())])
}

fn threshold_of(k: i64, children: Vec<Value>) -> Value {
    map(&[("type", Value::text("threshold")), ("k", Value::int(k)), ("children", Value::array(children).unwrap())])
}

/// A canonical form's decoding: `Ok`, or the whole refusal.
fn reason(v: &Value) -> Result<(), SigmaError> {
    outcome(Proposition::from_value(v))
}

/// `n` children, the first `bad` of them with an off-curve point.
fn with_bad_first(n: usize, bad: usize) -> Vec<Value> {
    (0..n).map(|i| dlog_of(if i < bad { off_curve() } else { generator() })).collect()
}

/// `groups` `or`s of `each` leaves under an `and`, the last leaf replaced by `last`.
fn grouped(groups: usize, each: usize, last: Value) -> Value {
    let mut leaves: Vec<Value> = (0..groups * each).map(|_| dlog_of(generator())).collect();
    *leaves.last_mut().unwrap() = last;
    connective("and", leaves.chunks(each).map(|c| connective("or", c.to_vec())).collect())
}

#[test]
fn a_connective_wider_than_255_is_refused_before_its_children_are_decoded() {
    let too_wide = proposition(SigmaPropositionReason::Children { max: 255 });
    assert_eq!(reason(&connective("and", with_bad_first(256, 1))), too_wide, "256 children, child 0 off the curve");
    assert_eq!(reason(&connective("or", with_bad_first(256, 256))), too_wide, "256 children, all off the curve");
    assert_eq!(reason(&threshold_of(0, with_bad_first(256, 1))), too_wide, "the width before k = 0");
    assert_eq!(reason(&threshold_of(1, with_bad_first(256, 1))), too_wide, "a threshold of 256");
    // within the width, the children are decoded before the connective's other checks
    assert_eq!(
        reason(&connective("and", with_bad_first(255, 1))),
        pk(GroupDecodeReason::NotOnCurve),
        "255 children, child 0 off the curve"
    );
    assert_eq!(
        reason(&threshold_of(0, with_bad_first(2, 1))),
        pk(GroupDecodeReason::NotOnCurve),
        "a bad child before k = 0"
    );
    assert_eq!(reason(&connective("and", vec![])), proposition(SigmaPropositionReason::EmptyChildren));
}

#[test]
fn the_4097th_leaf_is_refused_before_its_points_are_decoded() {
    let too_many = proposition(SigmaPropositionReason::Leaves { max: 4096 });
    assert_eq!(reason(&grouped(16, 255, dlog_of(generator()))), Ok(()), "4080 leaves");
    assert_eq!(
        reason(&grouped(32, 128, dlog_of(off_curve()))),
        pk(GroupDecodeReason::NotOnCurve),
        "4096 leaves, the last off the curve"
    );
    assert_eq!(reason(&grouped(32, 128, dlog_of(generator()))), Ok(()), "4096 leaves");
    assert_eq!(reason(&grouped(17, 241, dlog_of(generator()))), too_many, "4097 leaves");
    assert_eq!(reason(&grouped(17, 241, dlog_of(off_curve()))), too_many, "4097 leaves, the last off the curve");
    // a leaf's own fields are checked before the bound
    assert_eq!(
        reason(&grouped(17, 241, map(&[("type", Value::text("dlog"))]))),
        proposition(SigmaPropositionReason::Fields { proposition: SigmaPropositionType::Dlog, count: 1 }),
        "4097 leaves, the last without its pk"
    );
}

#[test]
fn depth_is_checked_once_the_children_are_decoded() {
    let chain = |leaf: Value| (1..=MAX_DEPTH).fold(leaf, |c, _| connective("and", vec![c]));
    assert_eq!(reason(&chain(dlog_of(generator()))), proposition(SigmaPropositionReason::Depth { max: 64 }), "65 deep");
    assert_eq!(
        reason(&chain(dlog_of(off_curve()))),
        pk(GroupDecodeReason::NotOnCurve),
        "65 deep over a point off the curve"
    );
}

/// The heaviest valid proposition (`docs/specs/sigma.md` section 3): a one-`k` threshold over 255 more, which share
/// 4096 chains of 61 one-`k` thresholds, each over a `dhtuple` leaf at depth 64.
fn heaviest() -> Value {
    let g = Value::bytes(generator());
    let leaf = map(&[("type", Value::text("dhtuple")), ("g", g.clone()), ("h", g.clone()), ("u", g.clone()), ("v", g)]);
    let chain = (0..61).fold(leaf, |c, _| threshold_of(1, vec![c]));
    threshold_of(1, (0..255).map(|i| threshold_of(1, vec![chain.clone(); if i < 16 { 17 } else { 16 }])).collect())
}

#[test]
fn a_proposition_heavier_than_the_heaviest_valid_one_is_refused_before_decoding() {
    assert_eq!(heaviest().weight(), MAX_WEIGHT, "the heaviest valid proposition weighs exactly the bound");
    let p = Proposition::from_value(&heaviest()).unwrap();
    assert_eq!((p.depth(), p.leaves()), (MAX_DEPTH, 4096));

    // a dlog weighs 15 plus its key's length
    let at = |n: u64| dlog_of(vec![2; usize::try_from(n).unwrap()]);
    assert_eq!(at(MAX_WEIGHT - 15).weight(), MAX_WEIGHT);
    assert_eq!(
        reason(&at(MAX_WEIGHT - 15)),
        pk(GroupDecodeReason::Width { expected: 33, actual: MAX_WEIGHT - 15 }),
        "at the bound, the key is decoded"
    );
    let over = proposition(SigmaPropositionReason::Weight { max: 7_900_416 });
    assert_eq!(reason(&at(MAX_WEIGHT - 14)), over, "one over the bound, before the key is decoded");
    assert_eq!(
        reason(&connective("and", vec![dlog_of(off_curve()), dlog_of(vec![2; 7_900_400])])),
        over,
        "before the first child"
    );
    assert_eq!(reason(&Value::text("x".repeat(7_900_416))), over, "before the type");
    assert_eq!(
        reason(&Value::text("x".repeat(7_900_415))),
        proposition(SigmaPropositionReason::ExpectedObject),
        "a value at the bound"
    );
}

#[test]
fn a_deep_canonical_form_is_malformed_not_a_stack_overflow() {
    let deep = (0..120).fold(map(&[("type", Value::text("dlog")), ("pk", Value::bytes(generator()))]), |c, _| {
        map(&[("type", Value::text("or")), ("children", Value::array(vec![c]).unwrap())])
    });
    assert_eq!(reason(&deep), proposition(SigmaPropositionReason::Depth { max: 64 }));
}

#[test]
fn proofs_of_the_wrong_length_or_with_z_beyond_the_order_are_malformed() {
    let (pk, message, proof) = valid_dlog();
    assert_eq!(sigma::verify_dlog_bytes(&pk, &message, &proof), Ok(true));
    assert_eq!(
        sigma::verify_dlog_bytes(&pk, &message, &proof[..55]),
        Err(SigmaError::ProofLength { expected: 56, actual: 55 })
    );
    assert_eq!(sigma::verify_dlog_bytes(&pk, &message, &[]), Err(SigmaError::ProofLength { expected: 56, actual: 0 }));
    let mut high = proof.clone();
    high[24..].fill(0xff);
    assert_eq!(sigma::verify_dlog_bytes(&pk, &message, &high), Err(SigmaError::ResponseOutOfRange));
    // q itself is out of range; q - 1 is a response
    let q = hex0x("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut at_q = proof.clone();
    at_q[24..].copy_from_slice(&q);
    assert_eq!(sigma::verify_dlog_bytes(&pk, &message, &at_q), Err(SigmaError::ResponseOutOfRange));
    at_q[55] = 0x40;
    assert_eq!(sigma::verify_dlog_bytes(&pk, &message, &at_q), Ok(false));
}

#[test]
fn a_proof_is_bound_to_its_proposition() {
    let (pk, message, proof) = valid_dlog();
    let leaf = || Proposition::dlog(&pk).unwrap();
    let and = Proposition::and(vec![leaf()]).unwrap();
    assert_eq!(and.proof_length(), 56);
    assert_eq!(sigma::verify(&and, &proof, &message), Ok(false), "and(dlog) has its own transcript");
    let or = Proposition::or(vec![leaf(), leaf()]).unwrap();
    assert_eq!(or.proof_length(), 24 + 24 + 64);
    let two_of_three = Proposition::threshold(2, vec![leaf(), leaf(), leaf()]).unwrap();
    assert_eq!(two_of_three.proof_length(), 24 + 24 + 96);
    assert_eq!(sigma::verify(&or, &proof, &message), Err(SigmaError::ProofLength { expected: 112, actual: 56 }));
}

/// The schema's outcome of a verification: a result, or the whole refusal.
fn sigma_outcome(r: &Result<bool, SigmaError>) -> SigmaOutcome {
    match r {
        Ok(true) => SigmaOutcome::Accepted,
        Ok(false) => SigmaOutcome::Rejected,
        Err(e) => SigmaOutcome::SigmaFailure(SigmaFailure { error: e.clone() }),
    }
}

/// Every `sigma_refusals_v3.json` case gives its whole outcome, the proposition decoded from its canonical CBOR.
#[test]
fn refusals_whole() {
    let v: SigmaRefusalVectors = load("sigma_refusals_v3.json");
    // each failing case by name, with the outcome its row records and the one it gave
    let failures: Vec<(&str, &SigmaOutcome, SigmaOutcome)> = v
        .cases
        .iter()
        .filter_map(|c| {
            let proposition = dilf4s_core::cbor::decode(&bytes(&c.proposition)).unwrap();
            let actual = sigma_outcome(&sigma::verify_value(&proposition, &bytes(&c.proof), &bytes(&c.message)));
            (actual != c.outcome).then_some((c.name.as_str(), &c.outcome, actual))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(v.cases.len(), 21, "refusal cases");
}

/// The reference's outcome on every case of the two Ergo-checked files, in order: exact where those files allow
/// `false` or an error.
#[test]
fn ergo_checked_cases_whole() {
    let v: SigmaRefusalVectors = load("sigma_refusals_v3.json");
    for (source, outcomes) in [(SigmaFile::Ergo, &v.ergo_cases), (SigmaFile::Dilf4s, &v.dilf4s_cases)] {
        let (file, cases) = (source.name(), source.cases());
        assert_eq!(cases.len(), outcomes.len(), "{file}: one outcome per case");
        for (i, (c, expected)) in cases.iter().zip(outcomes).enumerate() {
            let actual =
                sigma_outcome(&sigma::verify_value(&to_value(&c.proposition), &hex0x(&c.proof), &hex0x(&c.message)));
            assert_eq!(&actual, expected, "{file} case {i} {} ({:?})", c.name, c.kind);
        }
    }
}

/// The coverage gate (conformance.md section 6) for `SigmaError`: every outcome of the schema has a row. The outcomes
/// are both results and every `SigmaErrorKind`, and the SDK's `SigmaError` is generated with those kinds, so a kind
/// added to the schema is a variant here, and needs a row.
#[test]
fn every_sigma_error_kind_has_a_row() {
    let v: SigmaRefusalVectors = load("sigma_refusals_v3.json");
    let kind = |o: &SigmaOutcome| match o {
        SigmaOutcome::SigmaFailure(SigmaFailure { error }) => Some(error.kind()),
        SigmaOutcome::Accepted | SigmaOutcome::Rejected => None,
    };
    for k in SigmaErrorKind::ALL {
        assert!(
            v.cases.iter().any(|c| kind(&c.outcome) == Some(k)),
            "no sigma_refusals_v3.json row has a {k:?} outcome"
        );
    }
    for result in [SigmaOutcome::Accepted, SigmaOutcome::Rejected] {
        assert!(v.cases.iter().any(|c| c.outcome == result), "no sigma_refusals_v3.json row has outcome {result:?}");
    }
}
