//! A `Crypto` error names the typed refusal it wraps (`cause`, jlvm-errors.cddl), as the reference's does: the family
//! the operation called and that family's error. The operation's own checks of its arguments' shape name none.

#![allow(clippy::panic, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::BTreeMap;

use dilf4s_jlvm::{Config, CryptoCause, Jlvm, JlvmError, Native, Value, parse};
use dilf4s_signing::{CryptoErrorKind, SigmaErrorKind};

/// Runs `op` on its arguments, each the bytes of its hex.
fn refusal(op: &str, args: &[String]) -> JlvmError {
    let args: Vec<String> = args.iter().map(|h| format!("{{\"unhex\": \"0x{h}\"}}")).collect();
    let program = parse(&format!("{{\"{op}\": [{}]}}", args.join(", "))).unwrap_or_else(|e| panic!("{op}: {e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    match jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &Config::default()).result {
        Err(e) => e,
        Ok(v) => panic!("{op}: accepted as {v:?}"),
    }
}

fn cause(e: &JlvmError) -> Option<&CryptoCause> {
    match e {
        JlvmError::Crypto { .. } => e.cause(),
        other => panic!("not a Crypto error: {other:?}"),
    }
}

#[test]
fn a_crypto_error_names_the_refusal_it_wraps() {
    let short_key = refusal("ed25519_verify", &["01".repeat(31), String::new(), "00".repeat(64)]);
    assert!(
        matches!(cause(&short_key), Some(CryptoCause::Signing { error }) if error.kind() == CryptoErrorKind::InvalidEncoding),
        "{short_key:?}"
    );
    let bad_point = refusal("schnorr_verify", &["09".repeat(33), String::new(), "00".repeat(56)]);
    assert!(
        matches!(cause(&bad_point), Some(CryptoCause::Sigma { error }) if error.kind() == SigmaErrorKind::InvalidPoint),
        "{bad_point:?}"
    );
    let bad_g1 = refusal("bn254_add", &["01".repeat(64), "00".repeat(64)]);
    assert!(matches!(cause(&bad_g1), Some(CryptoCause::Zk { .. })), "{bad_g1:?}");
    let short_g1 = refusal("bn254_add", &["00".repeat(63), "00".repeat(64)]);
    assert_eq!(cause(&short_g1), None, "a width the operation checks itself");
}

/// Runs a program and returns its error.
fn refused(source: &str) -> JlvmError {
    let program = parse(source).unwrap_or_else(|e| panic!("{source}: {e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    match jlvm.evaluate(&program, &Value::Null, &BTreeMap::new(), &Config::default()).result {
        Err(e) => e,
        Ok(v) => panic!("{source}: accepted as {v:?}"),
    }
}

/// Cheap checks first (conformance.md, decoding order): the trie operations check their arguments in order, the root's
/// width (the hash's refusal, with its expected and actual widths) before the key, the entries or the proof.
#[test]
fn a_trie_operation_refuses_a_root_of_the_wrong_width_first() {
    let short_root = format!("{{\"unhex\": \"0x{}\"}}", "00".repeat(31));
    let expected = CryptoCause::Hash {
        error: dilf4s_core::hash::HashError::InvalidLength {
            algorithm: dilf4s_core::hash::HashAlgorithm::Sha256,
            expected: 32,
            actual: 31,
        },
    };
    let programs = [
        // a two-byte key in a fixed(1) trie, and a proof that is not one
        format!(
            "{{\"trie_verify\": [{{\"literal\": {{\"fixed\": 1}}}}, {short_root}, {{\"unhex\": \"0x0102\"}}, null, 1]}}"
        ),
        format!(
            "{{\"trie_prefix_verify\": [{{\"literal\": {{\"fixed\": 1}}}}, {short_root}, {{\"unhex\": \"0x\"}}, [[{{\"unhex\": \"0x0102\"}}, 1]], 1]}}"
        ),
        format!(
            "{{\"trie_range_verify\": [{{\"literal\": {{\"fixed\": 1}}}}, {short_root}, {{\"unhex\": \"0x\"}}, null, [[{{\"unhex\": \"0x0102\"}}, 1]], 1]}}"
        ),
    ];
    for source in &programs {
        let e = refused(source);
        assert_eq!(cause(&e), Some(&expected), "{source}: {e:?}");
    }
}

/// Cheap checks first: under `"rfc6962"` a leaf's kind is its argument's shape, refused before the proof is decoded.
#[test]
fn an_rfc6962_leaf_that_is_not_bytes_is_refused_before_the_proof() {
    let head = Value::map([(String::from("root"), Value::bytes(vec![0; 32])), (String::from("size"), Value::int(1))])
        .unwrap_or_else(|e| panic!("{e}"));
    let data = Value::map([(String::from("head"), head)]).unwrap_or_else(|e| panic!("{e}"));
    let source = "{\"merkle_verify\": [{\"var\": \"head\"}, \"a\", 1, \"rfc6962\"]}";
    let program = parse(source).unwrap_or_else(|e| panic!("{source}: {e}"));
    let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
    match jlvm.evaluate(&program, &data, &BTreeMap::new(), &Config::default()).result {
        Err(e) => assert_eq!(e.kind(), dilf4s_jlvm::JlvmErrorKind::Type, "{source}: {e:?}"),
        Ok(v) => panic!("{source}: accepted as {v:?}"),
    }
}

/// Cheap checks first (#298): `sigma_verify` checks that its proof and its message are bytes, each in O(1), before it
/// decodes the proposition, so a proposition that does not decode is refused only once both are bytes.
#[test]
fn sigma_verify_checks_the_proof_and_the_message_before_decoding_the_proposition() {
    use dilf4s_jlvm::{CryptoReason, Op, Role, Site, TypeReason, ValueKind};
    use dilf4s_signing::error::{SigmaError, SigmaPropositionReason};
    let op = Site::JlvmOp(Op::SigmaVerify);
    let bad = r#"{"type": "xor", "children": []}"#;
    let not_bytes = |actual| JlvmError::Type {
        op,
        reason: TypeReason::Expected { expected: &[ValueKind::Bytes], actual, role: Role::Argument },
    };
    assert_eq!(refused(&format!(r#"{{"sigma_verify": [{bad}, 1, {{"unhex": "0x00"}}]}}"#)), not_bytes(ValueKind::Int));
    assert_eq!(
        refused(&format!(r#"{{"sigma_verify": [{bad}, {{"unhex": "0x00"}}, "m"]}}"#)),
        not_bytes(ValueKind::Text)
    );
    assert_eq!(refused(&format!(r#"{{"sigma_verify": [{bad}, null, true]}}"#)), not_bytes(ValueKind::Null));
    assert_eq!(
        refused(&format!(r#"{{"sigma_verify": [{bad}, {{"unhex": "0x00"}}, {{"unhex": "0x00"}}]}}"#)),
        JlvmError::Crypto {
            op,
            reason: CryptoReason::Refused {
                cause: Box::new(CryptoCause::Sigma {
                    error: SigmaError::InvalidProposition { reason: SigmaPropositionReason::UnknownType },
                }),
                role: Role::Argument,
            },
        }
    );
}
