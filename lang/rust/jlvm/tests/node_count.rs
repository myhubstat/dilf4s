//! The node count cached beside the weight ([`Value::nodes`]) over every value `shared/vectors/jlvm_v4.json` gives the
//! evaluator, read as `vectors.rs` reads it: each case's data (its canonical CBOR when given, else its text), host
//! bindings (text, and those built with shared parts) and value result (canonical CBOR). Each is checked against the
//! count from its definition (`core/tests/common/nodes.rs`): equal to it, never over the weight, and the weight less it
//! is the payload.

#![allow(clippy::panic, reason = "tests fail by panicking")]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::nodes::agrees;
use common::{Step, build, bytes, load};
use dilf4s_core::cbor;
use dilf4s_core::generated::jlvm_vectors::{BuiltStep, BuiltValue, JlvmOutcome, JlvmVectors};
use dilf4s_jlvm::{Value, parse_value};

/// A `built-value` binding, built with sharing, as `vectors.rs` builds it.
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

/// How many values of one source were read and checked, and how many its reader refused (so carry no value).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Read {
    checked: usize,
    refused: usize,
}

impl Read {
    /// Checks `read`'s value against the reference, or counts its refusal.
    fn check<E>(&mut self, case: &str, what: &str, read: Result<Value, E>) {
        match read {
            Ok(v) => {
                agrees(&v).unwrap_or_else(|d| panic!("{case}: {what}: {d:?}"));
                self.checked = self.checked.saturating_add(1);
            }
            Err(_) => self.refused = self.refused.saturating_add(1),
        }
    }
}

#[test]
fn every_vector_value_counts_as_its_definition() {
    let vectors: JlvmVectors = load("jlvm_v4.json");
    let (mut text, mut encoded, mut bound, mut shared, mut results) =
        (Read::default(), Read::default(), Read::default(), Read::default(), Read::default());
    for case in &vectors.cases {
        match &case.data_cbor {
            Some(h) => encoded.check(&case.name, "data CBOR", cbor::decode(&bytes(h))),
            None => text.check(&case.name, "data", parse_value(&case.data)),
        }
        for (k, v) in case.env.iter().flatten() {
            bound.check(&case.name, k, parse_value(v));
        }
        for (k, b) in case.built.iter().flatten() {
            shared.check::<()>(&case.name, k, Ok(built(b)));
        }
        if let JlvmOutcome::JlvmValue(v) = &case.outcome {
            results.check(&case.name, "result", cbor::decode(&bytes(&v.cbor)));
        }
    }
    let read = |checked, refused| Read { checked, refused };
    assert_eq!(vectors.cases.len(), 3569, "cases");
    assert_eq!(
        (text, encoded, bound, shared, results),
        (read(3543, 10), read(11, 5), read(47, 4), read(32, 0), read(1194, 0)),
        "data as text, data as CBOR, text bindings, built bindings and value results"
    );
}
