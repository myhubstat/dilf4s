//! `shared/vectors/zk_jlvm_v5.json` (docs/specs/zk-jlvm.md): each call's statement, computed from its texts by this
//! crate's `proved::statement`, is the file's, and its public values are that statement's canonical CBOR;
//! `proved::check_statement` accepts each call's public values and refuses each field changed, naming it; each real SP1 Groth16
//! proof the file pins verifies under the guest's key, by the Rust SDK's verifier and through the JLVM's
//! `groth16_verify`, and a proof of other public values does not. The SP1 guest harness (`lang/rust/zk`) checks the guest
//! commits these same bytes and has this key.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking and report by printing"
)]

extern crate alloc;

use alloc::collections::BTreeMap;

use dilf4s_core::cbor::{MAX_ENCODED_BYTES, TooLarge};
use dilf4s_core::codec::Model;
use dilf4s_core::generated::codec_errors::{CanonicalError, DecodeReason, ValueKind};
use dilf4s_core::generated::hash_errors::HashErrorKind;
use dilf4s_core::generated::jlvm_errors::{JlvmErrorKind, JlvmSite};
use dilf4s_core::generated::zk_jlvm::{
    ZkJlvmCause, ZkJlvmError, ZkJlvmHashCause, ZkJlvmOutcome, ZkJlvmResult, ZkJlvmStatement,
};
use dilf4s_core::generated::zk_jlvm_vectors::{
    ZkJlvmCall, ZkJlvmOutcomeHex, ZkJlvmResultHex, ZkJlvmStatementHex, ZkJlvmVectors,
};
use dilf4s_core::hash::HashAlgorithm;
use dilf4s_core::{DecodeFailure, Preview, Value, hex, json};
use dilf4s_jlvm::proved::{self, CheckRefusal, Mismatch, NoStatement, StatementField, Undecodable};
use dilf4s_jlvm::{Config, Jlvm, JlvmError, Native, decode, parse, parse_value};
use dilf4s_proofs::zk::groth16;

fn load() -> ZkJlvmVectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../shared/vectors/zk_jlvm_v5.json");
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    ZkJlvmVectors::from_value(&json::parse(&text).unwrap()).unwrap()
}

/// The call a row writes, read from its texts.
fn call(c: &ZkJlvmCall) -> proved::Call {
    proved::Call {
        program: parse(&c.program).unwrap(),
        data: parse_value(&c.data).unwrap(),
        env: c.env.iter().flatten().map(|(k, v)| (k.clone(), parse_value(v).unwrap())).collect(),
        gas_limit: c.gas_limit,
    }
}

/// The statement's hex form, as the file writes it.
fn as_hex(s: &ZkJlvmStatement) -> ZkJlvmStatementHex {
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

/// The file's calls, by name, in its order.
const CALLS: [&str; 10] = [
    "contract multisig_wallet: 2 of 3 owners sign",
    "contract multisig_wallet: an unrecoverable signature is an error",
    "contract erc721: mint with too little gas",
    "contract threshold_treasury: 2 of 3 sign",
    "contract vesting: release at 1333",
    "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)",
    "metakit JsonLogicSpec: division by zero should throw error for integer division",
    "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes",
    "dilf4s gas limit: 2^53 is Limit, with no gas used",
    "dilf4s input charges: a program that does not compile uses its input charges",
];

#[test]
fn each_statement_is_its_calls_and_the_public_values_are_its_encoding() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    assert_eq!(v.calls.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), CALLS, "zk_jlvm_v5.json's calls");
    for c in &v.calls {
        let s = proved::statement(&jlvm, &call(c)).unwrap();
        assert_eq!(as_hex(&s), c.statement, "{}: the statement", c.name);
        let public = hex::decode(&c.public_values).unwrap();
        assert_eq!(proved::public_values(&s).unwrap(), public, "{}: the public values are its encoding", c.name);
        assert_eq!(proved::decode_statement(&public), Ok(s), "{}: and decode to it", c.name);
    }
}

/// `field` of `s` changed: an integer's low bit flipped, a digest's first byte's, and an outcome made another (a
/// result's digest with its first byte's low bit flipped; an error, the result of 32 zero bytes).
fn mutated(mut s: ZkJlvmStatement, field: StatementField) -> ZkJlvmStatement {
    match field {
        StatementField::Language => s.language ^= 1,
        StatementField::Schedule => s.schedule ^= 1,
        StatementField::Program => s.program[0] ^= 1,
        StatementField::Input => s.input[0] ^= 1,
        StatementField::Bindings => s.bindings[0] ^= 1,
        StatementField::GasLimit => s.gas_limit ^= 1,
        StatementField::GasUsed => s.gas_used ^= 1,
        StatementField::Outcome => {
            s.outcome = match s.outcome {
                ZkJlvmOutcome::ZkJlvmResult(mut r) => {
                    r.result[0] ^= 1;
                    ZkJlvmOutcome::ZkJlvmResult(r)
                }
                ZkJlvmOutcome::ZkJlvmError(_) => ZkJlvmOutcome::ZkJlvmResult(ZkJlvmResult { result: [0; 32] }),
            }
        }
    }
    s
}

/// The refusal of `committed` for a call whose statement is `s`, at `field`.
fn mismatch(s: &ZkJlvmStatement, committed: &ZkJlvmStatement, field: StatementField) -> CheckRefusal {
    let m = match field {
        StatementField::Language => Mismatch::Language { expected: s.language, committed: committed.language },
        StatementField::Schedule => Mismatch::Schedule { expected: s.schedule, committed: committed.schedule },
        StatementField::Program => Mismatch::Program { expected: s.program, committed: committed.program },
        StatementField::Input => Mismatch::Input { expected: s.input, committed: committed.input },
        StatementField::Bindings => Mismatch::Bindings { expected: s.bindings, committed: committed.bindings },
        StatementField::GasLimit => Mismatch::GasLimit { expected: s.gas_limit, committed: committed.gas_limit },
        StatementField::GasUsed => Mismatch::GasUsed { expected: s.gas_used, committed: committed.gas_used },
        StatementField::Outcome => {
            Mismatch::Outcome { expected: s.outcome.clone(), committed: committed.outcome.clone() }
        }
    };
    assert_eq!(m.field(), field, "the case names its field");
    CheckRefusal::Mismatch(Box::new(m))
}

#[test]
fn check_statement_accepts_each_calls_public_values_and_refuses_each_field_changed() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let mut refused = 0;
    for c in &v.calls {
        let call = call(c);
        let public = hex::decode(&c.public_values).unwrap();
        let s = proved::decode_statement(&public).unwrap();
        assert_eq!(proved::check_statement(&jlvm, &call, &public), Ok(s.clone()), "{}: accepted", c.name);
        for field in StatementField::ALL {
            let changed = mutated(s.clone(), field);
            let bytes = proved::public_values(&changed).unwrap();
            assert_eq!(
                proved::check_statement(&jlvm, &call, &bytes),
                Err(mismatch(&s, &changed, field)),
                "{}: {} changed",
                c.name,
                field.wire()
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 80, "10 calls, each with its 8 fields changed in turn");
}

/// The order `check_statement` compares the fields in: those the call alone gives, the cheapest first, then those its
/// run gives.
const CHECK_ORDER: [StatementField; 8] = [
    StatementField::Language,
    StatementField::Schedule,
    StatementField::GasLimit,
    StatementField::Program,
    StatementField::Input,
    StatementField::Bindings,
    StatementField::GasUsed,
    StatementField::Outcome,
];

#[test]
fn check_statement_refuses_the_first_field_in_its_order_that_differs() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    assert_eq!(CHECK_ORDER.len(), StatementField::ALL.len(), "every field, once");
    for c in &v.calls {
        let call = call(c);
        let s = proved::decode_statement(&hex::decode(&c.public_values).unwrap()).unwrap();
        // every field from the k-th in the check's order on changed: the k-th is refused
        for (k, first) in CHECK_ORDER.iter().enumerate() {
            let changed = CHECK_ORDER[k..].iter().fold(s.clone(), |acc, f| mutated(acc, *f));
            let bytes = proved::public_values(&changed).unwrap();
            assert_eq!(
                proved::check_statement(&jlvm, &call, &bytes),
                Err(mismatch(&s, &changed, *first)),
                "{}: from {} on",
                c.name,
                first.wire()
            );
        }
    }
}

#[test]
fn check_statement_refuses_public_values_that_are_not_a_statement() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let c = &v.calls[0];
    let mut trailing = hex::decode(&c.public_values).unwrap();
    let at = u64::try_from(trailing.len()).unwrap();
    trailing.push(0);
    assert_eq!(
        proved::check_statement(&jlvm, &call(c), &trailing),
        Err(CheckRefusal::PublicValues(Undecodable::Cbor(CanonicalError::TrailingBytes { offset: at }))),
        "trailing bytes"
    );
    assert_eq!(
        proved::check_statement(&jlvm, &call(c), &[0xf6]),
        Err(CheckRefusal::PublicValues(Undecodable::Statement(DecodeFailure {
            path: vec![],
            reason: DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Null },
        }))),
        "null"
    );
}

/// An error's record holds `op` exactly for the kinds with a site, and `cause` for `Crypto` alone (zk-jlvm.md section
/// 2): public values whose outcome is any other record are no statement, even in their canonical encoding.
#[test]
fn public_values_whose_outcome_is_no_errors_record_are_refused() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let c = &v.calls[0];
    let s = proved::decode_statement(&hex::decode(&c.public_values).unwrap()).unwrap();
    let hash = || Some(ZkJlvmCause::ZkJlvmHashCause(ZkJlvmHashCause { hash: HashErrorKind::InvalidLength }));
    let records = [
        ("Type without op", ZkJlvmError { error: JlvmErrorKind::Type, op: None, cause: None }),
        ("Limit with op", ZkJlvmError { error: JlvmErrorKind::Limit, op: Some(JlvmSite::Var), cause: None }),
        ("Arity with a cause", ZkJlvmError { error: JlvmErrorKind::Arity, op: Some(JlvmSite::Var), cause: hash() }),
        ("OutOfGas with a cause", ZkJlvmError { error: JlvmErrorKind::OutOfGas, op: None, cause: hash() }),
    ];
    for (name, record) in records {
        let bytes = proved::public_values(&ZkJlvmStatement {
            outcome: ZkJlvmOutcome::ZkJlvmError(record.clone()),
            ..s.clone()
        })
        .unwrap();
        assert_eq!(proved::decode_statement(&bytes), Err(Undecodable::ErrorRecord(record.clone())), "{name}");
        assert_eq!(
            proved::check_statement(&jlvm, &call(c), &bytes),
            Err(CheckRefusal::PublicValues(Undecodable::ErrorRecord(record))),
            "{name}: checked"
        );
    }
    // the records an error has decode
    let crypto = ZkJlvmError { error: JlvmErrorKind::Crypto, op: Some(JlvmSite::Var), cause: hash() };
    let limit = ZkJlvmError { error: JlvmErrorKind::Limit, op: None, cause: None };
    for record in [crypto, limit] {
        let changed = ZkJlvmStatement { outcome: ZkJlvmOutcome::ZkJlvmError(record), ..s.clone() };
        assert_eq!(proved::decode_statement(&proved::public_values(&changed).unwrap()), Ok(changed.clone()));
    }
}

/// `k` doublings of `leaf`: a value of `2^k` leaves held in `k` arrays, whose commitment passes the ceiling from 31 on.
fn doubled(leaf: Value, k: usize) -> Value {
    (0..k).fold(leaf, |v, _| Value::array(vec![v.clone(), v]).unwrap())
}

/// A call whose data or binding value commits past the ceiling has no statement, refused where its digest is computed:
/// for `check_statement`, after the fields compared before it.
#[test]
fn a_call_whose_data_or_binding_commits_past_the_ceiling_has_no_statement() {
    let v = load();
    let jlvm = Jlvm::new(Native::new().unwrap());
    let c = &v.calls[0];
    let public = hex::decode(&c.public_values).unwrap();
    let heavy = doubled(Value::Null, 40);
    let ceiling = TooLarge { limit: MAX_ENCODED_BYTES };
    let data = proved::Call { data: heavy.clone(), ..call(c) };
    assert_eq!(proved::statement(&jlvm, &data), Err(NoStatement::Input(ceiling)), "data");
    assert_eq!(
        proved::check_statement(&jlvm, &data, &public),
        Err(CheckRefusal::NoStatement(NoStatement::Input(ceiling))),
        "data, checked"
    );
    let mut env = call(c).env;
    env.insert(String::from("x"), heavy);
    let bound = proved::Call { env, ..call(c) };
    let binding = NoStatement::BindingValue { name: Preview::of("x"), cause: ceiling };
    assert_eq!(proved::statement(&jlvm, &bound), Err(binding.clone()), "binding");
    assert_eq!(
        proved::check_statement(&jlvm, &bound, &public),
        Err(CheckRefusal::NoStatement(binding)),
        "binding, checked"
    );
}

/// The guest reads each call's program in canonical form (zk-jlvm.md section 1): the form of the call's text decodes
/// to the program the text parses to, whose identity is the statement's.
#[test]
fn each_calls_program_read_from_its_canonical_form_has_the_statements_identity() {
    let v = load();
    for c in &v.calls {
        let parsed = parse(&c.program).unwrap();
        let decoded = decode(&parsed.encode().unwrap()).unwrap();
        assert_eq!(decoded, parsed, "{}: the program", c.name);
        assert_eq!(hex::encode(&decoded.id(HashAlgorithm::Sha256).unwrap()), c.statement.program, "{}", c.name);
    }
}

/// The file's `programVKey` and a call's `proofBytes` are SP1's 32-byte key and 356-byte proof in the schema: a value of
/// any other width does not decode, refused whole at its path by its length, before any reader takes it as bytes.
#[test]
fn the_program_key_and_a_proof_are_their_widths_in_the_schema() {
    use dilf4s_core::error::PathSegment;
    let v = load();
    let text = json::render_within(&v.to_value().unwrap(), usize::MAX).unwrap();
    let decoded = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        ZkJlvmVectors::from_value(&json::parse(&text.replacen(from, to, 1)).unwrap())
    };
    let key = |path: Vec<PathSegment>, actual: usize, width: u32| DecodeFailure {
        path,
        reason: DecodeReason::TextLength { actual: u64::try_from(actual).unwrap(), lower: width, upper: Some(width) },
    };
    let at = |k: &str| PathSegment::Key { key: Preview::of(k) };
    let committed = format!(r#""programVKey":"{}""#, v.program_vkey);
    for digits in [2, 62, 66] {
        assert_eq!(
            decoded(&committed, &format!(r#""programVKey":"{}""#, "0".repeat(digits))),
            Err(key(vec![at("programVKey")], digits, 64)),
            "a key of {digits} hex digits"
        );
    }
    let proof = v.calls[0].proof_bytes.clone().expect("the first call's proof");
    let committed = format!(r#""proofBytes":"{proof}""#);
    for changed in [format!("{proof}00"), proof[..710].to_owned()] {
        assert_eq!(
            decoded(&committed, &format!(r#""proofBytes":"{changed}""#)),
            Err(key(vec![at("calls"), PathSegment::Index { index: 0 }, at("proofBytes")], changed.len(), 712)),
            "a proof of {} hex digits",
            changed.len()
        );
    }
    assert_eq!(ZkJlvmVectors::from_value(&json::parse(&text).unwrap()), Ok(v), "the file as committed");
}

fn run(jlvm: &Jlvm<Native>, vkey: &str, public: &str, proof: &str) -> Result<Value, JlvmError> {
    let program = parse(&format!(r#"{{"groth16_verify": ["0x{vkey}", "0x{public}", "0x{proof}"]}}"#)).unwrap();
    jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &Config::default()).result
}

#[test]
fn each_pinned_proof_verifies_under_the_guests_key_and_only_for_its_public_values() {
    let v = load();
    let proved: Vec<&ZkJlvmCall> = v.calls.iter().filter(|c| c.proof_bytes.is_some()).collect();
    assert_eq!(
        proved.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        ["contract multisig_wallet: 2 of 3 owners sign"],
        "exact pinned Groth16 proof coverage"
    );
    let jlvm = Jlvm::new(Native::new().unwrap());
    let vkey = hex::decode(&v.program_vkey).unwrap();
    for c in proved {
        let proof = c.proof_bytes.as_deref().unwrap();
        let public = hex::decode(&c.public_values).unwrap();
        groth16::sp1::verify(&vkey, &public, &hex::decode(proof).unwrap())
            .unwrap_or_else(|e| panic!("{}: the SDK's verifier refuses it: {e:?}", c.name));
        assert_eq!(run(&jlvm, &v.program_vkey, &c.public_values, proof), Ok(Value::Bool(true)), "{}", c.name);
        // the same proof claims nothing else: another statement's bytes, or this one's with a byte changed
        let mut other = public.clone();
        let last = other.last_mut().unwrap();
        *last ^= 1;
        assert_eq!(run(&jlvm, &v.program_vkey, &hex::encode(&other), proof), Ok(Value::Bool(false)), "{}", c.name);
        let mut key = vkey.clone();
        key[31] ^= 1;
        assert_eq!(run(&jlvm, &hex::encode(&key), &c.public_values, proof), Ok(Value::Bool(false)), "{}", c.name);
    }
}
