//! The conformance vectors `shared/vectors/jlvm_v3.json`, run as the reference's `JlvmVectors.run` runs them: parse the
//! host bindings (the first failure is the outcome, with no gas), add the bindings built with shared parts (`built`,
//! which no JSON text could carry), then evaluate the program and the data as given (text, or the canonical CBOR of
//! `programCbor` and `dataCbor`) with the case's gas limit (the file's when absent), the latest schedule and the native
//! cryptographic backend. Every case must
//! give the same value (canonical CBOR) or the same whole typed error (its view, every field of which is normative), the
//! same gas and the same ordered warning kinds and preview contents.
//!
//! `JLVM_CASE=<substring>` runs only the matching cases and prints each outcome.

#![allow(clippy::panic, clippy::print_stdout, reason = "tests report by printing and fail by panicking")]

extern crate alloc;

#[path = "../../core/tests/common/mod.rs"]
mod common;

#[path = "common/programs.rs"]
mod programs;

use alloc::collections::BTreeMap;
use std::path::PathBuf;

use common::{Step, build};
use dilf4s_core::codec::Model;
use dilf4s_core::generated::jlvm_errors::{self as views, JlvmErrorKind};
use dilf4s_core::generated::jlvm_vectors::{BuiltStep, BuiltValue, JlvmCase, JlvmOutcome, JlvmSweep, JlvmVectors};
use dilf4s_core::hash::HashAlgorithm;
use dilf4s_core::{cbor, hex, json};
use dilf4s_jlvm::{
    Compiled, Config, ErrorSite as _, Gas, GasLimit, GasSchedule, Input, Jlvm, JlvmError, JlvmErrorView,
    MAX_CANONICAL_WEIGHT, Native, Op, OpClass, Outcome, Site, Value, decode, from_canonical, parse, parse_value,
    render,
};

fn load() -> JlvmVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/vectors/jlvm_v3.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let value = json::parse(&text).unwrap_or_else(|e| panic!("jlvm_v3.json is not canonical JSON: {e}"));
    JlvmVectors::from_value(&value).unwrap_or_else(|e| panic!("jlvm_v3.json does not fit its schema: {e}"))
}

/// A `built-value` binding, built with sharing.
fn built(b: &BuiltValue) -> Value {
    let steps: Vec<Step<'_>> = b
        .steps
        .iter()
        .flatten()
        .map(|s| match s {
            BuiltStep::BuiltWrap(w) => Step::Wrap { template: &w.template, times: w.times },
            BuiltStep::BuiltCopies(c) => Step::Copies(c.copies),
        })
        .collect();
    build(&b.leaf, &steps)
}

/// A case's hex field, as bytes: a field that is not hex is a broken vector file, not an outcome.
fn bytes_of(case: &JlvmCase, field: Option<&String>) -> Option<Vec<u8>> {
    field.map(|h| hex::decode(h).unwrap_or_else(|e| panic!("{}: not hex: {e}", case.name)))
}

/// `JlvmVectors.run`: the first binding's parse failure is the outcome, with no gas; then the program and the data are
/// evaluated as given.
fn run(jlvm: &Jlvm<Native>, case: &JlvmCase, default_limit: u64) -> Outcome {
    let failed = |e: JlvmError| Outcome { gas_used: Gas::ZERO, result: Err(e), warnings: Vec::new() };
    let (program_cbor, data_cbor) =
        (bytes_of(case, case.program_cbor.as_ref()), bytes_of(case, case.data_cbor.as_ref()));
    let program = program_cbor.as_deref().map_or(Input::Text(&case.program), Input::Cbor);
    let data = data_cbor.as_deref().map_or(Input::Text(&case.data), Input::Cbor);
    let mut env = BTreeMap::new();
    for (k, v) in case.env.iter().flatten() {
        match parse_value(v) {
            Ok(x) => {
                env.insert(k.clone(), x);
            }
            Err(e) => return failed(e),
        }
    }
    for (k, b) in case.built.iter().flatten() {
        env.insert(k.clone(), built(b));
    }
    // a limit past the largest is named by its own bit length, before a Gas would saturate it
    match GasLimit::requested(case.gas_limit.unwrap_or(default_limit)) {
        Ok(limit) => jlvm.evaluate_input(program, data, &env, &Config { limit, schedule: GasSchedule::LATEST }),
        Err(reason) => failed(JlvmError::Limit(reason)),
    }
}

/// An outcome as the vectors record it: a value's canonical CBOR (hex), or the whole typed error.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Value(String),
    Error(JlvmErrorView),
    /// A result whose encoding passes the ceiling, which no row records.
    Unencodable(cbor::TooLarge),
}

fn recorded(o: &JlvmOutcome) -> Seen {
    match o {
        JlvmOutcome::JlvmValue(v) => Seen::Value(v.cbor.clone()),
        JlvmOutcome::JlvmError(e) => Seen::Error(e.error.clone()),
    }
}

fn actual(o: &Outcome) -> Seen {
    match &o.result {
        Ok(v) => cbor::encode(v).map_or_else(Seen::Unencodable, |b| Seen::Value(hex::encode(&b))),
        Err(e) => Seen::Error(e.view()),
    }
}

/// Each alias row (jlvm.md section 1): the alias parses to the program its own name writes, whose canonical form names
/// the operation, and whose identity is the row's.
#[test]
fn aliases_parse_to_their_operations() {
    let vectors = load();
    assert_eq!(vectors.aliases.len(), 4, "one row per alias");
    for row in &vectors.aliases {
        let alias = parse(&row.program).unwrap_or_else(|e| panic!("{}: {e}", row.alias));
        let own = parse(&row.own).unwrap_or_else(|e| panic!("{}: {e}", row.op));
        assert_eq!(alias, own, "{} parses as {}", row.alias, row.op);
        assert_eq!(Op::from_name(&row.alias), Some(row.op), "{} names {}", row.alias, row.op);
        assert_eq!(hex::encode(&alias.encode().unwrap()), row.cbor, "{}: canonical form", row.alias);
        assert_eq!(hex::encode(&alias.id(HashAlgorithm::Sha256).unwrap()), row.id, "{}: identity", row.alias);
        let written = hex::encode(row.alias.as_bytes());
        assert!(!row.cbor.contains(&written), "{}: the canonical form never names the alias", row.alias);
    }
}

/// Where a case's outcome differs from the vector's, if it does: the bucket and a description.
fn mismatch(case: &JlvmCase, o: &Outcome) -> Option<(&'static str, String)> {
    let (want, got) = (recorded(&case.outcome), actual(o));
    let bucket = if want != got {
        "outcome"
    } else if o.gas_used.value() != case.gas_used {
        "gas"
    } else if o.warnings != case.warnings {
        "warnings"
    } else {
        return None;
    };
    Some((
        bucket,
        format!(
            "{}: want {want:?} gas {} warnings {:?}, got {got:?} gas {} warnings {:?} ({:?})",
            case.name,
            case.gas_used,
            case.warnings,
            o.gas_used.value(),
            o.warnings,
            o.result.as_ref().err()
        ),
    ))
}

#[test]
fn conformance_vectors() {
    let vectors = load();
    assert_eq!(vectors.cases.len(), 3563, "conformance corpus");
    // the operation sweep, by its typed field: each of the 94 operations on no arguments, and on 1 to 3 copies of a
    // sample of each of the 8 kinds
    let sweeps: Vec<&JlvmSweep> = vectors.cases.iter().filter_map(|c| c.sweep.as_ref()).collect();
    assert_eq!(sweeps.len(), 94 * 25, "sweep rows");
    assert_eq!(sweeps.iter().filter(|s| matches!(s, JlvmSweep::JlvmSweepEmpty(_))).count(), 94, "sweeps on nothing");
    let filter = std::env::var("JLVM_CASE").ok();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let mut passed = 0usize;
    let mut failures: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for case in &vectors.cases {
        if filter.as_ref().is_some_and(|f| !case.name.contains(f.as_str())) {
            continue;
        }
        let o = run(&jlvm, case, vectors.gas_limit);
        if filter.is_some() {
            println!("{}: {:?} gas {} ({:?})", case.name, actual(&o), o.gas_used.value(), o.result.as_ref().err());
        }
        match mismatch(case, &o) {
            None => passed += 1,
            Some((bucket, why)) => failures.entry(bucket).or_default().push(why),
        }
    }
    println!("{passed} of {} cases pass", vectors.cases.len());
    for (bucket, cases) in &failures {
        println!("-- {bucket}: {}", cases.len());
        for c in cases.iter().take(40) {
            println!("   {c}");
        }
    }
    assert!(failures.is_empty(), "{} buckets of failures", failures.len());
    let selected = vectors.cases.iter().filter(|c| filter.as_ref().is_none_or(|f| c.name.contains(f.as_str()))).count();
    assert!(selected > 0, "JLVM_CASE matched no cases");
    assert_eq!(passed, selected, "every selected case passed");
}

/// Whether a kind carries a normative `op` (jlvm.md section 3). Exhaustive, so a new kind must decide.
const fn has_site(k: JlvmErrorKind) -> bool {
    match k {
        JlvmErrorKind::Type
        | JlvmErrorKind::Arity
        | JlvmErrorKind::Arithmetic
        | JlvmErrorKind::Domain
        | JlvmErrorKind::Crypto => true,
        JlvmErrorKind::Malformed | JlvmErrorKind::Limit | JlvmErrorKind::OutOfGas => false,
    }
}

/// An outcome's whole error, if it is one.
const fn error_of(o: &JlvmOutcome) -> Option<&JlvmErrorView> {
    match o {
        JlvmOutcome::JlvmError(e) => Some(&e.error),
        JlvmOutcome::JlvmValue(_) => None,
    }
}

/// Rows' whole errors, each with its row's name.
type ErrorRows<'a> = Vec<(&'a str, &'a JlvmErrorView)>;

/// The error rows: every case's, then every decoding's.
fn error_rows(vectors: &JlvmVectors) -> (ErrorRows<'_>, ErrorRows<'_>) {
    (
        vectors.cases.iter().filter_map(|c| error_of(&c.outcome).map(|e| (c.name.as_str(), e))).collect(),
        vectors.decodings.iter().filter_map(|d| error_of(&d.outcome).map(|e| (d.name.as_str(), e))).collect(),
    )
}

/// The coverage gate (conformance.md section 6) for `JlvmError`: every kind of the schema has a row, each pinning the
/// whole error. [`kind`] maps every SDK variant onto a schema kind, so every SDK kind has a row too. Each row's `op` is
/// present exactly for the kinds that carry one, and names a site the SDK has: an operation's wire name, or `var`,
/// which has a row of its own.
#[test]
fn every_jlvm_error_kind_has_a_row() {
    let vectors = load();
    let (cases, decodings) = error_rows(&vectors);
    assert_eq!(cases.len(), 2369, "case error rows");
    assert_eq!(decodings.len(), 32, "decoding error rows");
    for k in JlvmErrorKind::ALL {
        assert!(cases.iter().any(|(_, e)| e.kind() == k), "no jlvm_v3.json row has error {k:?}");
    }
    for (name, e) in cases.iter().chain(&decodings) {
        assert_eq!(has_site(e.kind()), e.site().is_some(), "{name}: {:?} with op {:?}", e.kind(), e.site());
    }
    assert!(cases.iter().any(|(_, e)| e.site() == Some(Site::Var)), "no row has op var");
}

/// Each case whose program text the parser refuses (the 77 of `jlvm_parse_refusals_v3.tsv`) is refused with exactly
/// its row's whole error.
#[test]
fn every_parse_refusal_is_its_rows_whole_error() {
    let vectors = load();
    let refused: Vec<_> = vectors.cases.iter().filter_map(|c| parse(&c.program).err().map(|e| (c, e))).collect();
    assert_eq!(refused.len(), 77, "program parse refusals");
    for (case, e) in refused {
        assert_eq!(Seen::Error(e.view()), recorded(&case.outcome), "{}", case.name);
    }
}

/// What reading a form gave, for comparison with a `decodings` row: the program's canonical CBOR, or the whole error
/// (the order of the refusals is normative, jlvm.md section 1).
fn read_as(r: Result<dilf4s_jlvm::Program, JlvmError>) -> Seen {
    match r {
        Ok(p) => Seen::Value(hex::encode(&p.encode().unwrap_or_else(|e| panic!("{e}")))),
        Err(e) => Seen::Error(e.view()),
    }
}

/// Each canonical-form row (`decodings`, jlvm.md section 1, "Reading a canonical form"), a form built with shared
/// parts, is read by `from_canonical` as the row says: the program's canonical CBOR, or the whole error the normative
/// order of the refusals gives. Every form but the two too heavy to write out is read from its CBOR by `decode` alike;
/// those two are refused from their weight, before anything reads them. Each form that reads as a program renders
/// exactly, those at the depth bound included: its rendering parses back to it.
#[test]
fn every_canonical_form_is_read_as_its_row_says() {
    let vectors = load();
    assert_eq!(vectors.decodings.len(), 37, "decodings rows");
    let mut unwritten = Vec::new();
    let mut written = 0usize;
    let mut rendered = Vec::new();
    for row in &vectors.decodings {
        let form = built(&row.form);
        let want = recorded(&row.outcome);
        assert_eq!(read_as(from_canonical(&form)), want, "{}", row.name);
        if let Ok(program) = from_canonical(&form) {
            let surface = render(&program).unwrap_or_else(|e| panic!("{}: renders: {e}", row.name));
            let back = parse(&surface).unwrap_or_else(|e| panic!("{}: its rendering parses: {e}", row.name));
            assert_eq!(back, program, "{}: its rendering reads back as itself", row.name);
            rendered.push(row.name.as_str());
        }
        if form.weight() <= 1 << 20 {
            assert_eq!(read_as(decode(&cbor::encode(&form).unwrap())), want, "{}, from its CBOR", row.name);
            written += 1;
        } else {
            unwritten.push((row.name.as_str(), want));
        }
    }
    let overweight = Seen::Error(JlvmErrorView::Limit {
        reason: views::JlvmLimitReason::CanonicalWeight { max: MAX_CANONICAL_WEIGHT },
    });
    assert_eq!(
        unwritten,
        [
            ("an overweight form that is not a map is Limit, before its shape is read", overweight.clone()),
            ("an overweight map with a wrong version is Limit, before its version is read", overweight),
        ],
        "the forms too heavy to write out as CBOR, each refused from its weight"
    );
    assert_eq!(written, 35, "decodings rows also read from their CBOR");
    assert_eq!(
        rendered,
        [
            "a program of shared parts reads as itself",
            "a null var default reads as none: the canonical form drops null",
            "a var default 253 arrays deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
            "a var default 253 maps deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
            "a 0x-hex map key, and text with an uppercase digit or an odd count of digits, are text: the program reads as itself",
        ],
        "the forms that read as programs, each rendered and read back"
    );
}

/// Every program the vectors hold (each case that parses, and each alias row's two texts) round-trips through its
/// canonical form and that form's CBOR: decoding gives the program back, with its CBOR and its identity; and each
/// alias row's CBOR decodes to the program its own name writes, with the row's identity.
#[test]
fn every_vector_program_round_trips_through_its_canonical_form() {
    let vectors = load();
    let programs = programs::read(&vectors, |text| parse(text).map_err(|e| e.kind()));
    for p in programs {
        let text = format!("{p:?}");
        let bytes = p.encode().unwrap();
        let back = decode(&bytes).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(back, p, "{text}: decoded");
        assert_eq!(back.encode().unwrap(), bytes, "{text}: re-encoded");
        assert_eq!(back.id(HashAlgorithm::Sha256).unwrap(), p.id(HashAlgorithm::Sha256).unwrap(), "{text}: identity");
        assert_eq!(from_canonical(&p.canonical().unwrap()).as_ref(), Ok(&p), "{text}: from its form");
    }
    for row in &vectors.aliases {
        let p = decode(&hex::decode(&row.cbor).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", row.alias));
        assert_eq!(hex::encode(&p.id(HashAlgorithm::Sha256).unwrap()), row.id, "{}: identity", row.alias);
        assert_eq!(p, parse(&row.own).unwrap(), "{}: the program its own name writes", row.alias);
    }
}

#[test]
fn compiled_programs_evaluate_alike() {
    let p = parse(r#"{"+": [1, {"var": "x"}]}"#).unwrap();
    let c = Compiled::new(p.clone()).unwrap();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let data = parse_value(r#"{"x": 2}"#).unwrap();
    let a = jlvm.evaluate(&p, &data, &BTreeMap::new(), &Config::default());
    let b = jlvm.evaluate_compiled(&c, &data, &BTreeMap::new(), &Config::default());
    assert_eq!(a, b);
    assert_eq!(a.result, Ok(Value::int(3)));
}

/// The bindings a case runs with, if its texts read: the case's own, and those built with shared parts.
fn bindings_of(case: &JlvmCase) -> Option<BTreeMap<String, Value>> {
    let mut env = BTreeMap::new();
    for (k, v) in case.env.iter().flatten() {
        env.insert(k.clone(), parse_value(v).ok()?);
    }
    for (k, b) in case.built.iter().flatten() {
        env.insert(k.clone(), built(b));
    }
    Some(env)
}

/// An outcome as the vectors compare it: an `OutOfGas` refusal's `required` is informative (conformance.md), and an
/// input measured only as far as the gas pays for names a length past it, not the whole length.
fn normative(o: Outcome) -> Outcome {
    let result = o.result.map_err(|e| match e {
        JlvmError::OutOfGas { available, .. } => JlvmError::OutOfGas { required: 0, available },
        other => other,
    });
    Outcome { result, ..o }
}

/// Each form an input is given in is charged as jlvm.md section 7 says, on every case whose program and data are text
/// that reads: a program and data given as values are charged as their canonical encodings given as CBOR would be, in
/// outcome and gas; a program compiled from its text (`Compiled::read`) and then evaluated is charged as the same
/// evaluation of its text; and one compiled from its value (`Compiled::new`), as the evaluation of that value.
#[test]
fn every_form_of_an_input_is_charged_as_given() {
    let vectors = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let (mut compared, mut unencodable, mut skipped) = (0usize, Vec::new(), BTreeMap::<Skip, usize>::new());
    for case in &vectors.cases {
        let limit = GasLimit::requested(case.gas_limit.unwrap_or(vectors.gas_limit));
        let skip = match (
            &case.program_cbor,
            &case.data_cbor,
            parse(&case.program),
            parse_value(&case.data),
            bindings_of(case),
            limit,
        ) {
            (Some(_), _, _, _, _, _) | (_, Some(_), _, _, _, _) => Err(Skip::GivenAsCbor),
            (None, None, Err(_), _, _, _) => Err(Skip::ProgramRefused),
            (None, None, Ok(_), Err(_), _, _) => Err(Skip::DataRefused),
            (None, None, Ok(_), Ok(_), None, _) => Err(Skip::BindingRefused),
            (None, None, Ok(_), Ok(_), Some(_), Err(_)) => Err(Skip::LimitRefused),
            (None, None, Ok(program), Ok(data), Some(env), Ok(limit)) => Ok((program, data, env, limit)),
        };
        let (program, data, env, limit) = match skip {
            Ok(read) => read,
            Err(why) => {
                *skipped.entry(why).or_default() += 1;
                continue;
            }
        };
        let config = Config { limit, schedule: GasSchedule::LATEST };
        let (Ok(p), Ok(d)) = (program.encode(), cbor::encode(&data)) else {
            unencodable.push(case.name.as_str());
            continue;
        };
        let as_values = jlvm.evaluate(&program, &data, &env, &config);
        let as_cbor = jlvm.evaluate_input(Input::Cbor(&p), Input::Cbor(&d), &env, &config);
        assert_eq!(
            normative(as_values.clone()),
            normative(as_cbor),
            "{}: values are charged as their encodings",
            case.name
        );
        let as_text = jlvm.evaluate_input(Input::Text(&case.program), Input::Text(&case.data), &env, &config);
        let read = Compiled::read(Input::Text(&case.program), limit, GasSchedule::LATEST);
        let compiled = read.map(|c| jlvm.evaluate_compiled_input(&c, Input::Text(&case.data), &env, &config));
        match compiled {
            Ok(o) => assert_eq!(
                normative(o),
                normative(as_text.clone()),
                "{}: a compiled text is charged as the text",
                case.name
            ),
            // a read's refusal is the evaluation's, with the charges before it: the limit, out of gas; else the
            // program's, which an evaluation on the one-byte data `0` adds that byte's charge to
            Err(r) => {
                let refused =
                    normative(Outcome { gas_used: r.gas_used, result: Err(r.error.clone()), warnings: Vec::new() });
                assert_eq!(
                    refused.result,
                    normative(as_text.clone()).result,
                    "{}: a read refused as the evaluation is",
                    case.name
                );
                let on_zero = jlvm.evaluate_input(Input::Text(&case.program), Input::Text("0"), &env, &config);
                let byte = GasSchedule::LATEST.io.map_or(Gas::ZERO, |io| io.data_byte);
                let expected = match r.error {
                    JlvmError::OutOfGas { .. } => limit.0,
                    _ => r.gas_used.plus(byte),
                };
                let on_zero = normative(on_zero);
                assert_eq!(
                    (on_zero.gas_used, on_zero.result),
                    (expected, refused.result),
                    "{}: the read's charges",
                    case.name
                );
            }
        }
        if let Ok(c) = Compiled::new(program.clone()) {
            let o = jlvm.evaluate_compiled(&c, &data, &env, &config);
            assert_eq!(normative(o), normative(as_values), "{}: compiled from its value", case.name);
        }
        compared += 1;
    }
    assert_eq!(unencodable, Vec::<&str>::new(), "every case's program and data encode");
    assert_eq!(
        skipped,
        BTreeMap::from([
            (Skip::GivenAsCbor, 22),
            (Skip::ProgramRefused, 77),
            (Skip::DataRefused, 9),
            (Skip::BindingRefused, 3),
            (Skip::LimitRefused, 4)
        ]),
        "the cases not compared, by why"
    );
    assert_eq!(compared, 3448, "cases compared in every form");
}

/// Why a case is not compared in every form: it is given as CBOR, or its program, data, a binding or its limit is
/// refused before an evaluation reads anything it could be given as otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Skip {
    GivenAsCbor,
    ProgramRefused,
    DataRefused,
    BindingRefused,
    LimitRefused,
}
