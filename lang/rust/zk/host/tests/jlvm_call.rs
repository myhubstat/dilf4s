//! The JLVM call guest (docs/specs/zk-jlvm.md), executed (no proving):
//! - for each call of `zk_jlvm_v3.json`, the guest commits exactly the statement native code computes, which agrees
//!   with the call's `jlvm_v3.json` row; a success, refusals, out of gas and cryptographic operations among them;
//! - a call with no statement halts non-zero and commits nothing;
//! - the committed `zk_jlvm_v3.json` is what the guest's key and the native statements make it: a changed guest, call
//!   or statement fails here until the file is regenerated, and a pinned proof that no longer verifies, until the call
//!   is proved again.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "tests fail by panicking and report by printing"
)]

use std::collections::BTreeMap;

use dilf4s_core::codec::Model as _;
use dilf4s_core::generated::codec_errors::{CanonicalError, DecodeReason, NonCanonicalReason, UnsupportedItem};
use dilf4s_core::generated::jlvm::{JlvmExpr, JlvmOp, JlvmProgram, JlvmSpread, JlvmVar};
use dilf4s_core::hash::HashError;
use dilf4s_core::{DecodeFailure, Preview};
use dilf4s_jlvm::proved::{decode_statement, public_values};
use dilf4s_jlvm::{JlvmError, MalformedReason};
use dilf4s_zk_cases::call::{Call, Rejected, jlvm, statement};
use dilf4s_zk_host::vector::ProofBytesError;
use dilf4s_zk_host::{GuestKey, JLVM_CALL, execute_call, guest_key, vector};
use sp1_core_executor::SyscallCode;
use sp1_sdk::{SP1Proof, SP1ProofWithPublicValues};

/// The file pins exactly one call's proof, the one the re-proving instructions name.
#[test]
fn the_file_pins_one_proof() {
    let required: Vec<&str> =
        vector::CALLS.iter().filter(|c| c.proof == vector::Proof::Required).map(|c| c.name).collect();
    assert_eq!(required, [vector::PROVED]);
}

#[tokio::test]
async fn the_guest_commits_the_native_statement_of_each_call() {
    let jlvm = jlvm().unwrap();
    for (covered, row, call) in vector::calls().unwrap() {
        let native = vector::native(&jlvm, &row, &call).unwrap();
        let run = execute_call(&call).await.unwrap();
        assert_eq!(run.exit_code, 0, "{}: exit code", row.name);
        assert_eq!(run.public_values, public_values(&native).unwrap(), "{}: guest and native statements", row.name);
        assert_eq!(decode_statement(&run.public_values).unwrap(), native, "{}: the public values decode", row.name);
        println!("{}: {} cycles, gas {:?}, {:?}", row.name, run.cycles(), run.report.gas(), native.outcome);
        if covered.proof == vector::Proof::Required {
            for code in [SyscallCode::SECP256K1_ADD, SyscallCode::SECP256K1_DOUBLE, SyscallCode::KECCAK_PERMUTE] {
                assert!(run.report.syscall_counts[code] > 0, "{}: no {code:?}: the patched path did not run", row.name);
            }
        }
    }
}

/// The call of surface texts, its data null, in canonical form.
fn call(program: &str, env: &[(&str, &str)]) -> Call {
    let env: Vec<(String, String)> = env.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
    Call::of_surface(program, "null", &env, 1_000_000).unwrap()
}

/// `call` with one part replaced by bytes no surface text gives.
fn with(mut c: Call, change: impl FnOnce(&mut Call)) -> Call {
    change(&mut c);
    c
}

#[tokio::test]
async fn a_call_with_no_statement_halts_with_exit_code_1_and_commits_nothing() {
    let jlvm = jlvm().unwrap();
    let base = || call("{\"var\": \"$x\"}", &[("x", "1")]);
    // a spread of a non-variadic operation: a jlvm-program by the schema, but no surface writes it (jlvm.md section 1)
    let var = JlvmExpr::JlvmVar(JlvmVar { var: "xs".into(), default: None });
    let spread = JlvmProgram { expr: JlvmExpr::JlvmSpread(JlvmSpread { spread: JlvmOp::Sub, arg: Box::new(var) }) };
    let not_cbor = CanonicalError::Unsupported { offset: 0, item: UnsupportedItem::FloatOrSimple { info: 31 } };
    let malformed = |reason| Rejected::Program(JlvmError::Malformed(reason));
    let no_version = DecodeFailure { path: vec![], reason: DecodeReason::MissingKey { key: Preview::of("jlvm") } };
    let trailing = with(base(), |c| c.program.push(0xf6));
    let trailing_at = u64::try_from(trailing.program.len() - 1).unwrap();
    for (what, c, rejected) in [
        (
            "a program's bytes that are not CBOR",
            with(base(), |c| c.program = vec![0xff]),
            malformed(MalformedReason::Canonical(not_cbor.clone())),
        ),
        (
            "a program's form that is no program",
            with(base(), |c| c.program = vec![0xa0]),
            malformed(MalformedReason::Decode(no_version)),
        ),
        (
            "a program's form no surface writes",
            with(base(), |c| c.program = spread.to_cbor().unwrap()),
            malformed(MalformedReason::SpreadUnsupported(JlvmOp::Sub)),
        ),
        (
            "a program's form with trailing bytes",
            trailing,
            malformed(MalformedReason::Canonical(CanonicalError::TrailingBytes { offset: trailing_at })),
        ),
        (
            "data that is not canonical CBOR",
            with(base(), |c| c.data = vec![0x18, 0x01]),
            Rejected::Data(CanonicalError::NonCanonical { offset: 0, reason: NonCanonicalReason::NonShortestArgument }),
        ),
        (
            "a binding that is not CBOR",
            with(base(), |c| c.env[0].value = vec![0xff]),
            Rejected::Binding("x".into(), not_cbor.clone()),
        ),
        (
            "a binding named twice",
            call("{\"var\": \"$x\"}", &[("x", "1"), ("x", "2")]),
            Rejected::Duplicate("x".into()),
        ),
    ] {
        assert_eq!(statement(&jlvm, &c), Err(rejected), "{what}: natively, no statement");
        let run = execute_call(&c).await.unwrap();
        assert_eq!(run.exit_code, 1, "{what}: exit code");
        assert!(run.public_values.is_empty(), "{what}: committed {:?}", run.public_values);
    }
}

#[test]
fn a_binding_to_null_and_an_unbound_name_are_different_statements() {
    let jlvm = jlvm().unwrap();
    let bound = statement(&jlvm, &call("{\"var\": \"$x\"}", &[("x", "null")])).unwrap();
    let unbound = statement(&jlvm, &call("{\"var\": \"$x\"}", &[])).unwrap();
    assert_ne!(bound.bindings, unbound.bindings, "the bindings digest tells them apart");
    assert_ne!(bound.outcome, unbound.outcome, "null, against Malformed");
    // the same value under another name, and the bytes 0x6161 against the text "a", commit apart too
    let renamed = statement(&jlvm, &call("{\"var\": \"$y\"}", &[("y", "null")])).unwrap();
    assert_ne!(bound.bindings, renamed.bindings);
    let text = statement(&jlvm, &call("{\"var\": \"$x\"}", &[("x", "\"aa\"")])).unwrap();
    let bytes = statement(&jlvm, &call("{\"var\": \"$x\"}", &[("x", "\"0x6161\"")])).unwrap();
    assert_ne!(text.bindings, bytes.bindings);
    assert_ne!(text.outcome, bytes.outcome);
}

#[test]
fn the_gas_limit_and_the_program_are_in_the_statement() {
    let jlvm = jlvm().unwrap();
    let mut c = call("{\"+\": [1, 2]}", &[]);
    let a = statement(&jlvm, &c).unwrap();
    c.gas_limit = 2_000_000;
    let b = statement(&jlvm, &c).unwrap();
    assert_eq!(a.outcome, b.outcome);
    assert_ne!(a, b, "another limit is another call");
    // the surface text is transport: a program written another way is the same program, in the same canonical form
    let spaced = call("{ \"+\" : [ 1 , 2 ] }", &[]);
    assert_eq!(spaced.program, c.program);
    assert_eq!(statement(&jlvm, &spaced).unwrap(), a);
}

/// The file's calls, statements and public values are what native code makes them under the key the file pins, with
/// its pinned proof: checked whatever the guest built here, so a stale statement shows even while the guest's key
/// moves (the strict check below then fails first, on the key).
#[test]
fn the_committed_calls_are_current_under_the_pinned_key() {
    let committed = vector::committed().unwrap();
    let file = committed.as_ref().unwrap_or_else(|| panic!("{} is missing", vector::path().display()));
    let pinned = GuestKey { vkey: format!("0x{}", file.program_vkey), elf_sha256: file.elf_sha256.clone() };
    let expected = vector::expected(&pinned, committed.as_ref(), &BTreeMap::new()).unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(vector::path()).unwrap();
    assert!(
        text == vector::render(&expected).unwrap(),
        "{} is stale against the calls' statements under its pinned key",
        vector::path().display()
    );
}

/// A proof for a call the file does not hold is refused by its name, before any statement is computed: never dropped.
#[test]
fn a_proof_for_no_call_of_the_file_is_refused() {
    let key = GuestKey { vkey: String::from("0x00"), elf_sha256: String::new() };
    let proofs = BTreeMap::from([(String::from("nope"), Vec::new())]);
    assert!(matches!(
        vector::expected(&key, None, &proofs),
        Err(vector::VectorError::NoCall(name)) if name == "nope"
    ));
}

#[tokio::test]
async fn the_committed_vector_file_is_current() {
    let key = guest_key().await.unwrap();
    println!("guest vkey {}, ELF sha256 {}", key.vkey, key.elf_sha256);
    let committed = vector::committed().unwrap();
    let file = committed.as_ref().unwrap_or_else(|| panic!("{} is missing", vector::path().display()));
    // strict: the guest's key is the pinned one, or the pinned proof is of another program
    let pinned = format!("0x{}", file.program_vkey);
    assert!(
        key.vkey == pinned,
        "the JLVM call guest's verifying key changed: zk_jlvm_v3.json pins {pinned} (ELF sha256 {}), the guest built \
         here is {} (ELF sha256 {}). Any change to the code the guest links (lang/rust/{{core,proofs,signing,jlvm}}, \
         lang/rust/zk/{{cases,guest}}, lang/rust/Cargo.lock) does this, and the pinned proof no longer proves this guest; {}",
        file.elf_sha256,
        key.vkey,
        key.elf_sha256,
        vector::reprove()
    );
    let problems = vector::check_public_values(file);
    assert!(problems.is_empty(), "{}", problems.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"));
    // the pinned proof verifies, under the pinned key, by dilf4s's verifier
    let proved = file.calls.iter().find(|c| c.name == vector::PROVED).expect("the proved call");
    let proof =
        proved.proof_bytes.as_deref().unwrap_or_else(|| panic!("{} has no proof; {}", proved.name, vector::reprove()));
    let public = dilf4s_core::hex::decode(&proved.public_values).unwrap();
    vector::verify(&key, &public, &dilf4s_core::hex::decode(proof).unwrap())
        .unwrap_or_else(|e| panic!("{}: the pinned proof does not verify ({e}); {}", proved.name, vector::reprove()));
    // and the rest of the file is what the guest and native code make it
    let expected = vector::expected(&key, committed.as_ref(), &BTreeMap::new()).unwrap_or_else(|e| panic!("{e}"));
    let text = std::fs::read_to_string(vector::path()).unwrap();
    assert!(
        text == vector::render(&expected).unwrap(),
        "{} is stale against the calls' statements: regenerate it with `cargo run --release --manifest-path \
         host/Cargo.toml --bin dilf4s-zk-jlvm -- vector` in lang/rust/zk (the pinned proof is kept while it verifies)",
        vector::path().display()
    );
}

/// SP1 frames a proof's bytes by panicking on a proof of another mode and on hex it cannot decode, and gives none for
/// its mock: the CLI's `--proof` refuses each, cheapest first (mode, mock, the frame's width from the stored lengths,
/// then one decode), by its mode, its lengths or the decoder's refusal.
#[tokio::test]
async fn a_proof_gives_bytes_only_as_a_real_groth16_proof() {
    use sp1_sdk::{Prover as _, ProverClient, ProvingKey as _, SP1ProofMode, SP1PublicValues};
    let client = ProverClient::builder().light().build().await;
    let pk = client.setup(JLVM_CALL).await.unwrap();
    let mock = |mode| SP1ProofWithPublicValues::create_mock_proof(pk.verifying_key(), SP1PublicValues::new(), mode, "");
    let groth16 = |encoded: &str, tee: Option<Vec<u8>>| {
        let mut proof = mock(SP1ProofMode::Groth16);
        if let SP1Proof::Groth16(g) = &mut proof.proof {
            g.encoded_proof = encoded.into();
            g.groth16_vkey_hash = [7; 32];
        }
        proof.tee_proof = tee;
        proof
    };
    // the verifier's frame is 356 bytes: a 4-byte selector, then 352 bytes, 704 digits
    let digits = |body: &str| format!("{}{body}", "00".repeat(352 - body.len() / 2));
    let width = |digits: u64, tee: u64| Err(ProofBytesError::Width { digits, tee });
    assert_eq!(
        vector::groth16_bytes(&mock(SP1ProofMode::Core)),
        Err(ProofBytesError::NotGroth16(SP1ProofMode::Core)),
        "a core proof"
    );
    assert_eq!(vector::groth16_bytes(&mock(SP1ProofMode::Groth16)), Err(ProofBytesError::Mock), "SP1's mock");
    assert_eq!(vector::groth16_bytes(&groth16("0g", None)), width(2, 0), "the width before the digits");
    assert_eq!(vector::groth16_bytes(&groth16(&"0".repeat(703), None)), width(703, 0), "an odd number of digits");
    assert_eq!(vector::groth16_bytes(&groth16(&"0".repeat(706), None)), width(706, 0), "a byte too many");
    assert_eq!(
        vector::groth16_bytes(&groth16(&digits("fF"), Some(vec![1; 3]))),
        width(704, 3),
        "a TEE proof SP1 would put first"
    );
    let bad = format!("{}g{}", "0".repeat(5), "0".repeat(698));
    assert_eq!(
        vector::groth16_bytes(&groth16(&bad, None)),
        Err(ProofBytesError::Hex(HashError::InvalidHex { offset: 5 })),
        "a digit that is not hex, at the frame's width"
    );
    let framed = vector::groth16_bytes(&groth16(&digits("fF"), None)).unwrap();
    assert_eq!(framed.len(), 356, "the verifier's width");
    assert_eq!(framed.get(..4), Some(&[7u8; 4][..]), "the key hash's first four bytes");
    assert_eq!(framed.get(4..355), Some(&[0u8; 351][..]), "then the proof's");
    assert_eq!(framed.last(), Some(&0xff), "to its last byte");
}

/// A proof `prove` wrote, before it goes into the vectors: `DILF4S_ZK_PROOF` names its `proof-groth16.bin`, and
/// `DILF4S_ZK_CASE` the call (default: the one the vectors prove).
#[tokio::test]
#[ignore = "needs a proof file: DILF4S_ZK_PROOF=.../proof-groth16.bin"]
async fn a_proof_fixture_verifies_with_dilf4s_and_states_its_call() {
    let path = std::env::var("DILF4S_ZK_PROOF").expect("DILF4S_ZK_PROOF");
    let name = std::env::var("DILF4S_ZK_CASE").unwrap_or_else(|_| vector::PROVED.into());
    let proof = SP1ProofWithPublicValues::load(&path).unwrap();
    let bytes = vector::groth16_bytes(&proof).unwrap_or_else(|e| panic!("{path}: {e}"));
    let key = guest_key().await.unwrap();
    let public = proof.public_values.to_vec();
    let call = vector::call(&name).unwrap();
    let native = statement(&jlvm().unwrap(), &call).unwrap();
    assert_eq!(decode_statement(&public).unwrap(), native, "the proof states its call's statement");
    vector::verify(&key, &public, &bytes).unwrap();
    let mut other = public.clone();
    if let Some(b) = other.last_mut() {
        *b ^= 1;
    }
    assert!(matches!(vector::verify(&key, &other, &bytes), Err(vector::VerifyError::Proof(_))), "and only that");
}
